use crate::{
    engines::{ActiveEngines, EngineConfig, Scope},
    network::{dns::Dns, openvpn::OpenVpn, wireguard::WireGuard},
    process, strategy,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use spodpi_core::{
    config::{DnsMode, DpiMethod, DpiPlan, EngineKind, MAX_REQUEST_BYTES, Profile, TrafficMode},
    ipc::{LogEntry, MANAGE_ACTION, OpenvpnConfigRequest, PROTOCOL_VERSION, Status},
    profiles::Catalog,
};
use spodpi_updater::{
    data::{SignedCatalog, Store},
    releases::UpdateConfig,
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::{Mutex, watch},
    task::JoinHandle,
};
use zbus::{Variant, fdo, names::OwnedUniqueName};

#[derive(Clone)]
pub struct Control {
    data: Arc<Mutex<State>>,
    lifecycle: Arc<Mutex<()>>,
    inspection: Arc<Mutex<Option<NetworkInspection>>>,
    authorized_clients: Arc<Mutex<HashSet<(OwnedUniqueName, u32)>>>,
}

struct Client {
    name: OwnedUniqueName,
    uid: u32,
}

struct NetworkInspection {
    revision: u64,
    checked: std::time::Instant,
    dns: spodpi_core::ipc::DnsEnvironment,
    openvpn: crate::network::openvpn::OpenvpnSummary,
    wireguard_imported: bool,
}

struct State {
    activating: bool,
    network_revision: u64,
    active: Option<Active>,
    job: Option<Job>,
    catalog: Catalog,
    logs: VecDeque<(u32, LogEntry)>,
    errors: HashMap<u32, String>,
    recommendations: HashMap<u32, spodpi_core::config::Strategy>,
    recommended_methods: HashMap<u32, DpiMethod>,
    account: (u32, u32),
}

struct Job {
    owner: Client,
    cancel: watch::Sender<bool>,
    progress: watch::Receiver<strategy::Progress>,
    task: JoinHandle<()>,
}

struct Active {
    owner_uid: u32,
    engine: ActiveEngines,
    profile: Profile,
    dns: Option<Dns>,
    wireguard: Option<WireGuard>,
    openvpn: Option<OpenVpn>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BootProfile {
    uid: u32,
    profile: Profile,
}

impl Active {
    async fn stop(mut self) -> Result<()> {
        let engine_result = self.engine.stop().await;
        let openvpn_result = match self.openvpn.take() {
            Some(openvpn) => openvpn.stop().await,
            None => Ok(()),
        };
        let wireguard_result = match self.wireguard.take() {
            Some(wireguard) => wireguard.stop().await,
            None => Ok(()),
        };
        let dns_result = match self.dns.as_mut() {
            Some(dns) => dns.stop().await,
            None => Ok(()),
        };
        engine_result
            .and(openvpn_result)
            .and(wireguard_result)
            .and(dns_result)
    }
}

impl State {
    fn record(&mut self, uid: u32, message: impl Into<String>) {
        let message = message.into();
        tracing::info!(uid, %message);
        self.logs.push_back((
            uid,
            LogEntry {
                time_unix: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
                message,
            },
        ));
        if self.logs.len() > 150 {
            self.logs.pop_front();
        }
    }

    fn error(&mut self, uid: u32, error: &anyhow::Error) {
        self.errors.insert(uid, error.to_string());
        self.record(uid, format!("Hata · {error:#}"));
    }

    async fn stop(&mut self) -> Result<()> {
        self.network_revision += 1;
        if let Some(active) = self.active.take() {
            let uid = active.owner_uid;
            if let Err(error) = active.stop().await {
                self.error(uid, &error);
                return Err(error);
            }
            self.record(uid, "Ağ profili durduruldu");
        }
        Ok(())
    }

    async fn reap_job(&mut self) {
        if !self.job.as_ref().is_some_and(|job| job.task.is_finished()) {
            return;
        }
        let mut job = self.job.take().expect("finished job exists");
        let uid = job.owner.uid;
        if let Err(error) = (&mut job.task).await {
            self.error(uid, &error.into());
            return;
        }
        let progress = job.progress.borrow().clone();
        for measurement in &progress.measurements {
            self.record(uid, measurement);
        }
        if *job.cancel.borrow() {
            self.record(uid, "Strateji araması iptal edildi");
        } else if let Some(error) = progress.error {
            self.error(uid, &anyhow::anyhow!(error));
        } else if let Some(method) = progress.recommended_method {
            self.recommended_methods.insert(uid, method);
            if let Some(strategy) = progress.recommendation {
                self.recommendations.insert(uid, strategy);
            }
            self.record(
                uid,
                format!("Daha iyi bir DPI yöntemi bulundu · {}", method.label()),
            );
        } else if let Some(strategy) = progress.recommendation {
            self.recommendations.insert(uid, strategy);
            self.record(uid, "Daha iyi bir strateji bulundu");
        } else {
            self.record(uid, "Temel ölçümü iyileştiren bir strateji bulunamadı");
        }
    }
}

impl Control {
    async fn activate(&self, bus: &zbus::Connection, uid: u32, profile: Profile) -> Result<()> {
        let mut state = self.data.lock().await;
        state.reap_job().await;
        ensure!(state.job.is_none(), "Strateji araması sürüyor");
        ensure!(
            state
                .active
                .as_ref()
                .is_none_or(|current| current.owner_uid == uid),
            "Ağ profili başka bir kullanıcının denetiminde"
        );
        let (plan, domains) = profile.activation(&state.catalog)?;
        ensure!(
            !((profile.wireguard || profile.openvpn)
                && plan == DpiPlan::Legacy(EngineKind::Zapret)
                && crate::network::iptables::configured()?),
            "VPN tüneli ile ağ ad alanı yedeği birlikte kullanılamaz"
        );
        ActiveEngines::preflight(plan)?;
        let previous = state.active.as_ref().map(|active| active.profile.clone());
        let account = state.account;
        state.stop().await?;
        state.activating = true;
        drop(state);
        let mut dns = None;
        let mut wireguard = None;
        let mut openvpn = None;
        let scoped_domains = (profile.traffic_mode != TrafficMode::System).then_some(&domains);
        let result = async {
            if profile.dns != DnsMode::Off {
                dns =
                    Some(Dns::start(bus, profile.dns, profile.dns_provider, scoped_domains).await?);
            }
            if profile.wireguard {
                wireguard = Some(WireGuard::start(&domains).await?);
            }
            if profile.openvpn {
                openvpn = Some(OpenVpn::start(scoped_domains).await?);
            }
            ActiveEngines::start(
                plan,
                EngineConfig {
                    domains: &domains,
                    strategy: profile.strategy,
                    dpi_method: profile.dpi_method,
                    quic_mode: profile.quic_mode,
                    scope: Scope::Host,
                    account,
                    unfiltered: false,
                },
            )
            .await
        }
        .await;
        match result {
            Ok(engine) => {
                let mut state = self.data.lock().await;
                state.activating = false;
                state.network_revision += 1;
                state.active = Some(Active {
                    owner_uid: uid,
                    engine,
                    profile,
                    dns,
                    wireguard,
                    openvpn,
                });
                state.errors.remove(&uid);
                state.record(uid, "Ağ profili etkinleştirildi");
                Ok(())
            }
            Err(mut error) => {
                if let Some(openvpn) = openvpn {
                    let _ = openvpn.stop().await;
                }
                if let Some(wireguard) = wireguard {
                    let _ = wireguard.stop().await;
                }
                if let Some(mut dns) = dns {
                    let _ = dns.stop().await;
                }
                if let Some(previous) = previous
                    && let Err(restore) = Box::pin(self.activate(bus, uid, previous)).await
                {
                    error = error.context(format!("Önceki profil yeniden açılamadı: {restore:#}"));
                }
                let mut state = self.data.lock().await;
                state.activating = false;
                state.network_revision += 1;
                state.error(uid, &error);
                Err(error)
            }
        }
    }
    pub fn new(account: (u32, u32)) -> Self {
        let catalog = match load_catalog() {
            Ok(catalog) => catalog,
            Err(error) => {
                tracing::error!(%error, "İmzalı katalog okunamadı, yerleşik katalog kullanılıyor");
                Catalog::built_in()
            }
        };
        Self {
            lifecycle: Default::default(),
            inspection: Default::default(),
            authorized_clients: Default::default(),
            data: Arc::new(Mutex::new(State {
                activating: false,
                network_revision: 0,
                active: None,
                job: None,
                catalog,
                logs: VecDeque::new(),
                errors: HashMap::new(),
                recommendations: HashMap::new(),
                recommended_methods: HashMap::new(),
                account,
            })),
        }
    }

    async fn inspect_network(
        &self,
        bus: &zbus::Connection,
    ) -> (
        spodpi_core::ipc::DnsEnvironment,
        crate::network::openvpn::OpenvpnSummary,
        bool,
    ) {
        let mut cached = self.inspection.lock().await;
        let revision = self.data.lock().await.network_revision;
        if let Some(entry) = &*cached
            && entry.revision == revision
            && entry.checked.elapsed() < std::time::Duration::from_secs(5)
        {
            return (entry.dns, entry.openvpn.clone(), entry.wireguard_imported);
        }
        let dns = crate::network::dns::environment(bus)
            .await
            .unwrap_or_default();
        let openvpn = crate::network::openvpn::summary();
        let wireguard_imported = crate::network::wireguard::imported();
        *cached = Some(NetworkInspection {
            revision,
            checked: std::time::Instant::now(),
            dns,
            openvpn: openvpn.clone(),
            wireguard_imported,
        });
        (dns, openvpn, wireguard_imported)
    }

    async fn authorize(
        &self,
        bus: &zbus::Connection,
        header: &zbus::message::Header<'_>,
    ) -> fdo::Result<Client> {
        let client = authenticated_client(bus, header).await.map_err(failed)?;
        let key = (client.name.clone(), client.uid);
        if self.authorized_clients.lock().await.contains(&key) {
            return Ok(client);
        }
        let authorized = authorized_client(bus, header).await?;
        self.authorized_clients
            .lock()
            .await
            .insert((authorized.name.clone(), authorized.uid));
        Ok(authorized)
    }

    pub async fn tick(&self, connection: &zbus::Connection) -> Result<()> {
        let mut stale = Vec::new();
        {
            let clients = self.authorized_clients.lock().await;
            if !clients.is_empty() {
                let dbus = fdo::DBusProxy::new(connection).await?;
                for key in clients.iter() {
                    if !dbus.name_has_owner(key.0.as_ref().into()).await? {
                        stale.push(key.clone());
                    }
                }
            }
        }
        if !stale.is_empty() {
            let mut clients = self.authorized_clients.lock().await;
            for key in stale {
                clients.remove(&key);
            }
        }
        let mut state = self.data.lock().await;
        state.reap_job().await;
        if let Some(job) = &state.job
            && !fdo::DBusProxy::new(connection)
                .await?
                .name_has_owner(job.owner.name.as_ref().into())
                .await?
        {
            job.cancel.send_replace(true);
        }
        let mut failure = None;
        if let Some(active) = &mut state.active {
            if !active.engine.status().is_ok_and(|status| status.running) {
                failure = Some((active.owner_uid, "Motor beklenmedik biçimde durdu"));
            } else if let Some(openvpn) = active.openvpn.as_mut()
                && !openvpn.running().unwrap_or(false)
            {
                failure = Some((
                    active.owner_uid,
                    "OpenVPN bağlantısı beklenmedik biçimde koptu",
                ));
            }
        }
        if let Some((uid, reason)) = failure {
            state.stop().await?;
            state.error(uid, &anyhow::anyhow!(reason));
        }
        Ok(())
    }

    pub async fn shutdown(&self) -> Result<()> {
        let _operation = self.lifecycle.lock().await;
        let mut state = self.data.lock().await;
        if let Some(job) = state.job.take() {
            job.cancel.send_replace(true);
            let _ = job.task.await;
        }
        state.stop().await
    }
}

#[zbus::interface(name = "io.github.spodpi.Spodpi1")]
impl Control {
    fn protocol_version(&self) -> u32 {
        PROTOCOL_VERSION
    }

    async fn status(
        &self,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<String> {
        let client = authenticated_client(bus, &header).await.map_err(failed)?;
        let (dns_environment, ovpn_summary, wireguard_imported) = self.inspect_network(bus).await;
        let mut state = self.data.lock().await;
        state.reap_job().await;
        let mut status = Status {
            autostart: read_autostart(client.uid).map_err(failed)?.is_some(),
            boot_autostart: Some(boot_profile_path().try_exists().map_err(failed)?),
            active: state.active.is_some(),
            activating: state.activating,
            traffic_mode: Some(TrafficMode::Legacy),
            last_error: state.errors.get(&client.uid).cloned(),
            recommendation: state.recommendations.get(&client.uid).copied(),
            recommended_method: state.recommended_methods.get(&client.uid).copied(),
            dns_environment,
            wireguard_imported,
            openvpn_profile: ovpn_summary.profile_name,
            openvpn_has_auth: ovpn_summary.has_auth,
            ..Status::default()
        };
        if let Some(active) = state.active.as_mut() {
            status.active_dpi_method = active.profile.dpi_method;
            status.can_stop = active.owner_uid == client.uid;
            status.traffic_mode = Some(active.profile.traffic_mode);
            status.dns_active = active.dns.is_some();
            status.dns_only_active = active.profile.dns_only;
            status.wireguard_active = active.wireguard.is_some();
            status.openvpn_active = active.openvpn.is_some();
            status.connected_server = active
                .openvpn
                .as_ref()
                .map(|openvpn| openvpn.server().to_owned())
                .or_else(|| {
                    active
                        .wireguard
                        .as_ref()
                        .map(|wireguard| wireguard.server().to_owned())
                });
            if status.can_stop {
                status.proxy_port = active.engine.status().map_err(failed)?.proxy_port;
            }
        }
        if let Some(job) = &state.job
            && job.owner.name == client.name
        {
            let progress = job.progress.borrow();
            status.testing = !progress.done;
            status.tested = progress.tested;
            status.candidate_count = progress.count;
        }
        serde_json::to_string(&status).map_err(failed)
    }

    async fn start(
        &self,
        json: &str,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<()> {
        let profile = Profile::from_request(json).map_err(failed)?;
        let client = self.authorize(bus, &header).await?;
        let _operation = self.lifecycle.lock().await;
        self.activate(bus, client.uid, profile)
            .await
            .map_err(failed)
    }

    async fn stop(
        &self,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<()> {
        let client = authenticated_client(bus, &header).await.map_err(failed)?;
        let _operation = self.lifecycle.lock().await;
        let mut state = self.data.lock().await;
        if state
            .active
            .as_ref()
            .is_some_and(|active| active.owner_uid != client.uid)
        {
            return Err(fdo::Error::AccessDenied(
                "Ağ profili başka bir kullanıcı için etkin".into(),
            ));
        }
        state.stop().await.map_err(failed)
    }

    async fn restore_dns(
        &self,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<()> {
        let client = authenticated_client(bus, &header).await.map_err(failed)?;
        let _operation = self.lifecycle.lock().await;
        let mut state = self.data.lock().await;
        state.network_revision += 1;
        if let Some(active) = state.active.as_mut() {
            if active.owner_uid != client.uid {
                return Err(fdo::Error::AccessDenied(
                    "DNS başka bir kullanıcı için etkin".into(),
                ));
            }
            if let Some(dns) = active.dns.as_mut() {
                dns.stop().await.map_err(failed)?;
                active.dns = None;
                active.profile.dns = DnsMode::Off;
                state.record(client.uid, "Önceki DNS ayarlarına dönüldü");
            }
        }
        Ok(())
    }

    async fn save_wireguard_config(
        &self,
        config: &str,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<()> {
        if config.len() > 64 * 1024 {
            return Err(fdo::Error::InvalidArgs(
                "WireGuard profili 64 KiB sınırını aşıyor".into(),
            ));
        }
        let client = self.authorize(bus, &header).await?;
        let _operation = self.lifecycle.lock().await;
        let mut state = self.data.lock().await;
        if state.active.as_ref().is_some_and(|a| a.wireguard.is_some()) {
            return Err(failed(
                "WireGuard profilini değiştirmeden önce tüneli durdurun",
            ));
        }
        crate::network::wireguard::save(config).map_err(failed)?;
        state.network_revision += 1;
        state.record(client.uid, "WireGuard profili doğrulandı ve kaydedildi");
        Ok(())
    }

    async fn remove_wireguard_config(
        &self,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<()> {
        let client = self.authorize(bus, &header).await?;
        let _operation = self.lifecycle.lock().await;
        let mut state = self.data.lock().await;
        if state.active.as_ref().is_some_and(|a| a.wireguard.is_some()) {
            return Err(failed(
                "WireGuard profilini kaldırmadan önce tüneli durdurun",
            ));
        }
        crate::network::wireguard::remove().map_err(failed)?;
        state.network_revision += 1;
        state.record(client.uid, "İçe aktarılan WireGuard profili kaldırıldı");
        Ok(())
    }

    async fn save_openvpn_config(
        &self,
        json: &str,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<()> {
        if json.len() > 300 * 1024 {
            return Err(fdo::Error::InvalidArgs(
                "OpenVPN yapılandırma isteği çok büyük".into(),
            ));
        }
        let request: OpenvpnConfigRequest = serde_json::from_str(json).map_err(failed)?;
        let client = self.authorize(bus, &header).await?;
        let _operation = self.lifecycle.lock().await;
        let mut state = self.data.lock().await;
        state.network_revision += 1;
        crate::network::openvpn::save_config(request).map_err(failed)?;
        state.record(client.uid, "OpenVPN profili doğrulandı ve kaydedildi");
        Ok(())
    }

    async fn remove_openvpn_config(
        &self,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<()> {
        let client = self.authorize(bus, &header).await?;
        let _operation = self.lifecycle.lock().await;
        let mut state = self.data.lock().await;
        if state
            .active
            .as_ref()
            .is_some_and(|active| active.openvpn.is_some())
        {
            return Err(fdo::Error::Failed(
                "OpenVPN profilini silmeden önce etkin bağlantıyı durdurun".into(),
            ));
        }
        state.network_revision += 1;
        crate::network::openvpn::remove_config().map_err(failed)?;
        state.record(client.uid, "Kayıtlı OpenVPN profili kaldırıldı");
        Ok(())
    }

    async fn find_strategy(
        &self,
        json: &str,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<()> {
        let profile = Profile::from_request(json).map_err(failed)?;
        let client = self.authorize(bus, &header).await?;
        let _operation = self.lifecycle.lock().await;
        let mut state = self.data.lock().await;
        state.reap_job().await;
        if state
            .active
            .as_ref()
            .is_some_and(|active| active.wireguard.is_some() || active.openvpn.is_some())
        {
            return Err(fdo::Error::Failed(
                "Strateji aramadan önce etkin VPN profilini durdurun".into(),
            ));
        }
        if state.job.is_some() {
            return Err(fdo::Error::Failed("Strateji araması zaten sürüyor".into()));
        }
        if state
            .active
            .as_ref()
            .is_some_and(|active| active.engine.isolated())
        {
            return Err(fdo::Error::Failed(
                "Ağ ad alanı yedeğinde strateji aramadan önce etkin profili durdurun".into(),
            ));
        }
        if !state.catalog.isps.contains_key(&profile.isp) {
            return Err(fdo::Error::Failed(
                "Seçili internet servis sağlayıcısı bulunamadı".into(),
            ));
        }
        if profile.traffic_mode != TrafficMode::System {
            profile.selected_domains(&state.catalog).map_err(failed)?;
        }
        let (cancel, cancel_receiver) = watch::channel(false);
        let (progress_sender, progress) = watch::channel(strategy::Progress::default());
        let task = tokio::spawn(strategy::run(
            profile,
            state.catalog.clone(),
            progress_sender,
            cancel_receiver,
            state.account,
        ));
        state.errors.remove(&client.uid);
        state.recommendations.remove(&client.uid);
        state.recommended_methods.remove(&client.uid);
        state.record(client.uid, "Strateji araması başladı");
        state.job = Some(Job {
            owner: client,
            cancel,
            progress,
            task,
        });
        Ok(())
    }

    async fn cancel_strategy(
        &self,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<()> {
        let client = authenticated_client(bus, &header).await.map_err(failed)?;
        let state = self.data.lock().await;
        if let Some(job) = &state.job
            && job.owner.name == client.name
        {
            job.cancel.send_replace(true);
        }
        Ok(())
    }

    async fn set_autostart(
        &self,
        enabled: bool,
        json: &str,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<()> {
        let client = self.authorize(bus, &header).await?;
        let state = self.data.lock().await;
        let path = autostart_path(client.uid);
        if enabled {
            let profile = Profile::from_request(json).map_err(failed)?;
            profile.activation(&state.catalog).map_err(failed)?;
            let toml = toml::to_string(&profile).map_err(failed)?;
            process::atomic_write(&path, toml.as_bytes(), 0o600).map_err(failed)?;
        } else if let Err(error) = std::fs::remove_file(&path)
            && error.kind() != ErrorKind::NotFound
        {
            return Err(failed(error));
        }
        Ok(())
    }

    async fn start_saved(
        &self,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<()> {
        let client = authenticated_client(bus, &header).await.map_err(failed)?;
        let _operation = self.lifecycle.lock().await;
        let state = self.data.lock().await;
        // The root-owned file can only be created by an authorization for this UID.
        if !boot_profile_path().try_exists().map_err(failed)?
            && state.active.is_none()
            && let Some(profile) = read_autostart(client.uid).map_err(failed)?
        {
            drop(state);
            self.activate(bus, client.uid, profile)
                .await
                .map_err(failed)?;
        }
        Ok(())
    }

    async fn set_boot_profile(
        &self,
        enabled: bool,
        json: &str,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<()> {
        let client = self.authorize(bus, &header).await?;
        let mut state = self.data.lock().await;
        let path = boot_profile_path();
        if enabled {
            let profile = Profile::from_request(json).map_err(failed)?;
            profile.activation(&state.catalog).map_err(failed)?;
            let boot = BootProfile {
                uid: client.uid,
                profile,
            };
            let bytes = serde_json::to_vec(&boot).map_err(failed)?;
            process::atomic_write(&path, &bytes, 0o600).map_err(failed)?;
            state.record(client.uid, "Sistem açılışı için ağ profili kaydedildi");
        } else {
            if let Err(error) = std::fs::remove_file(&path)
                && error.kind() != ErrorKind::NotFound
            {
                return Err(failed(error));
            }
            state.record(client.uid, "Sistem açılışında otomatik başlatma kapatıldı");
        }
        Ok(())
    }

    async fn start_at_boot(
        &self,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<()> {
        let client = authenticated_client(bus, &header).await.map_err(failed)?;
        if client.uid != 0 {
            return Err(fdo::Error::AccessDenied(
                "Sistem açılışı root gerektirir".into(),
            ));
        }
        let _operation = self.lifecycle.lock().await;
        let state = self.data.lock().await;
        let path = boot_profile_path();
        if state.active.is_none() && path.try_exists().map_err(failed)? {
            process::ensure_root_file(&path).map_err(failed)?;
            let mut data = Vec::new();
            const MAX_BOOT_BYTES: usize = MAX_REQUEST_BYTES + 64;
            std::fs::File::open(&path)
                .map_err(failed)?
                .take((MAX_BOOT_BYTES + 1) as u64)
                .read_to_end(&mut data)
                .map_err(failed)?;
            if data.len() > MAX_BOOT_BYTES {
                return Err(failed("Açılış profili dosyası çok büyük"));
            }
            let boot: BootProfile = serde_json::from_slice(&data).map_err(failed)?;
            drop(state);
            self.activate(bus, boot.uid, boot.profile)
                .await
                .map_err(failed)?;
        }
        Ok(())
    }

    async fn logs(
        &self,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<String> {
        let client = authenticated_client(bus, &header).await.map_err(failed)?;
        let state = self.data.lock().await;
        let logs: Vec<_> = state
            .logs
            .iter()
            .filter(|(uid, _)| *uid == client.uid)
            .map(|(_, log)| log)
            .collect();
        serde_json::to_string(&logs).map_err(failed)
    }

    async fn catalog(&self) -> fdo::Result<String> {
        let state = self.data.lock().await;
        serde_json::to_string(&state.catalog).map_err(failed)
    }

    fn engines(&self) -> fdo::Result<Vec<(String, String)>> {
        Ok(process::installed_pins().unwrap_or_default())
    }

    async fn install_catalog(
        &self,
        document: String,
        signature: Vec<u8>,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<()> {
        if document.len() > spodpi_updater::data::MAX_BYTES || signature.len() != 64 {
            return Err(fdo::Error::InvalidArgs(
                "Profil paketi boyutu geçersiz".into(),
            ));
        }
        let client = self.authorize(bus, &header).await?;
        let mut state = self.data.lock().await;
        let config = update_config().map_err(failed)?;
        let key = config.key().map_err(failed)?;
        let mut store = load_store(&config).map_err(failed)?;
        let catalog = store
            .install(
                SignedCatalog {
                    document,
                    signature,
                },
                &key,
            )
            .map_err(failed)?;
        save_store(&store).map_err(failed)?;
        state.record(
            client.uid,
            format!("İmzalı profil paketi yüklendi · {}", catalog.version),
        );
        state.catalog = catalog;
        Ok(())
    }

    async fn rollback_catalog(
        &self,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<()> {
        let client = self.authorize(bus, &header).await?;
        let mut state = self.data.lock().await;
        let config = update_config().map_err(failed)?;
        let mut store = load_store(&config).map_err(failed)?;
        let catalog = store
            .rollback(&config.key().map_err(failed)?)
            .map_err(failed)?;
        save_store(&store).map_err(failed)?;
        state.record(
            client.uid,
            format!("Önceki profil paketi etkin · {}", catalog.version),
        );
        state.catalog = catalog;
        Ok(())
    }
}

fn update_config() -> Result<UpdateConfig> {
    UpdateConfig::load()?.context("Güncelleme güven yapılandırması eksik")
}

fn load_store(config: &UpdateConfig) -> Result<Store> {
    let path = Path::new(process::STATE).join("catalog.json");
    if !path.try_exists()? {
        return Ok(Store::default());
    }
    process::ensure_root_file(&path)?;
    Store::load(&std::fs::read(path)?, &config.key()?)
}

fn load_catalog() -> Result<Catalog> {
    let Some(config) = UpdateConfig::load()? else {
        return Ok(Catalog::built_in());
    };
    load_store(&config)?.catalog(&config.key()?)
}

fn save_store(store: &Store) -> Result<()> {
    let path = Path::new(process::STATE).join("catalog.json");
    process::atomic_write(&path, &serde_json::to_vec(store)?, 0o600)
}

async fn authenticated_client(
    bus: &zbus::Connection,
    header: &zbus::message::Header<'_>,
) -> Result<Client> {
    let name = header.sender().context("D-Bus göndereni eksik")?.to_owned();
    let proxy = fdo::DBusProxy::new(bus).await?;
    let uid = proxy.get_connection_unix_user(name.clone().into()).await?;
    Ok(Client {
        name: name.into(),
        uid,
    })
}

async fn authorized_client(
    bus: &zbus::Connection,
    header: &zbus::message::Header<'_>,
) -> fdo::Result<Client> {
    let client = authenticated_client(bus, header).await.map_err(failed)?;
    let subject = (
        "system-bus-name",
        HashMap::from([("name", Variant::from(client.name.as_str()))]),
    );
    let details = HashMap::<&str, &str>::new();
    let polkit = zbus::Proxy::new(
        bus,
        "org.freedesktop.PolicyKit1",
        "/org/freedesktop/PolicyKit1/Authority",
        "org.freedesktop.PolicyKit1.Authority",
    )
    .await
    .map_err(failed)?;
    let (authorized, _, _): (bool, bool, HashMap<String, String>) = polkit
        .call(
            "CheckAuthorization",
            &(subject, MANAGE_ACTION, details, 1u32, ""),
        )
        .await
        .map_err(failed)?;
    if !authorized {
        return Err(fdo::Error::AccessDenied(
            "Bu işlem için polkit yetkisi gerekli".into(),
        ));
    }
    Ok(client)
}

fn failed(error: impl std::fmt::Display) -> fdo::Error {
    fdo::Error::Failed(error.to_string())
}

fn autostart_path(uid: u32) -> PathBuf {
    Path::new(process::STATE).join(format!("autostart-{uid}.toml"))
}

fn boot_profile_path() -> PathBuf {
    Path::new(process::STATE).join("boot-profile.json")
}

fn read_autostart(uid: u32) -> Result<Option<Profile>> {
    let path = autostart_path(uid);
    if !path.try_exists()? {
        return Ok(None);
    }
    process::ensure_root_file(&path)?;
    let mut config = String::new();
    std::fs::File::open(path)?
        .take((MAX_REQUEST_BYTES + 1) as u64)
        .read_to_string(&mut config)?;
    Ok(Some(Profile::from_toml(&config)?))
}
