use crate::{
    engines::{ActiveEngines, EngineConfig, Scope, validate_custom_dpi_args},
    network::{
        KillSwitchConfig, OVPN_MARK, OVPN_OUTER_MARK, WG_MARK, WG_OUTER_MARK,
        dns::{self, Dns, VpnSyncSpec},
        http_proxy::{HttpProxyBridge, LanSocksBridge, PacPolicy},
        openvpn::{self, OpenVpn},
        singbox::SingBox,
        wireguard::{self, WireGuard},
    },
    process, strategy,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use spodpi_core::{
    config::{
        DnsMode, DpiMethod, DpiPlan, EngineKind, MAX_REQUEST_BYTES, Profile, RouteScope,
        TrafficMode, VpnProvider, select_vpn_provider,
    },
    domain::Domain,
    ipc::{
        LogEntry, MANAGE_ACTION, OpenvpnConfigRequest, PROTOCOL_VERSION, Status,
        WireguardConfigRequest, WireguardProfileInfo,
    },
    profiles::Catalog,
};
use spodpi_updater::{
    data::{SignedCatalog, Store},
    releases::UpdateConfig,
};
use std::{
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::{Mutex, watch},
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use zbus::{Variant, fdo, names::OwnedUniqueName};

const MAX_BOOT_BYTES: usize = MAX_REQUEST_BYTES + 64;
const BOOT_TOTAL_BUDGET: Duration = Duration::from_secs(48);
const MAX_FAILOVER_ATTEMPTS: u8 = 3;
const FAILOVER_WINDOW: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub struct Control {
    data: Arc<Mutex<State>>,
    lifecycle: Arc<Mutex<()>>,
    persistence_lock: Arc<Mutex<()>>,
    inspection: Arc<Mutex<Option<NetworkInspection>>>,
    authorized_clients: Arc<Mutex<HashSet<(OwnedUniqueName, u32)>>>,
    bg_tasks: Arc<Mutex<JoinSet<()>>>,
}

struct Client {
    name: OwnedUniqueName,
    uid: u32,
}

struct NetworkInspection {
    revision: u64,
    checked: Instant,
    dns: spodpi_core::ipc::DnsEnvironment,
    openvpn: openvpn::OpenvpnSummary,
    wireguard_profiles: Vec<WireguardProfileInfo>,
    wireguard_legacy: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct DirtyResources {
    engine: bool,
    dns: bool,
    wireguard: bool,
    openvpn: bool,
    singbox: bool,
    kill_switch: bool,
    ipv6_block: bool,
    cgroup: bool,
}

impl DirtyResources {
    fn any(self) -> bool {
        self.engine
            || self.dns
            || self.wireguard
            || self.openvpn
            || self.singbox
            || self.kill_switch
            || self.ipv6_block
            || self.cgroup
    }

    async fn retry_all(&mut self, preserve_kill_switch: bool) -> Result<()> {
        let mut first_err: Option<anyhow::Error> = None;
        let mut track = |flag: &mut bool, res: Result<()>| match res {
            Ok(()) => *flag = false,
            Err(err) => {
                *flag = true;
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        };
        if self.engine {
            track(&mut self.engine, crate::engines::cleanup().await);
        }
        if self.openvpn {
            track(&mut self.openvpn, openvpn::cleanup().await);
        }
        if self.wireguard {
            track(&mut self.wireguard, wireguard::cleanup().await);
        }
        if self.singbox {
            track(&mut self.singbox, crate::network::singbox::cleanup().await);
        }
        if self.dns {
            track(&mut self.dns, dns::cleanup().await);
        }
        if self.ipv6_block {
            track(
                &mut self.ipv6_block,
                crate::network::cleanup_ipv6_block().await,
            );
        }
        if self.cgroup {
            track(
                &mut self.cgroup,
                crate::network::cleanup_cgroup_routing().await,
            );
        }
        if self.kill_switch && !preserve_kill_switch {
            track(
                &mut self.kill_switch,
                crate::network::cleanup_killswitch().await,
            );
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

struct State {
    activating: bool,
    network_revision: u64,
    intent_gen: u64,
    intent_tx: watch::Sender<u64>,
    kill_switch_owned: Option<KillSwitchConfig>,
    dirty: DirtyResources,
    failover_attempts: u8,
    failover_window: Option<Instant>,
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
    started_at: u64,
    ipv6_blocked: bool,
    cgroup_active: bool,
    engine: ActiveEngines,
    profile: Profile,
    dns: Option<Dns>,
    wireguard: Option<WireGuard>,
    openvpn: Option<OpenVpn>,
    singbox: Option<SingBox>,
    lan_socks: Option<LanSocksBridge>,
    http_proxy: Option<HttpProxyBridge>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BootProfile {
    uid: u32,
    profile: Profile,
}

impl Active {
    async fn stop(mut self, dirty: &mut DirtyResources) -> Result<()> {
        let mut first_err: Option<anyhow::Error> = None;
        let mut record_err = |res: Result<()>, flag: &mut bool| {
            if let Err(err) = res {
                *flag = true;
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        };

        if let Some(http_proxy) = self.http_proxy.take() {
            http_proxy.stop().await;
        }
        if let Some(lan_socks) = self.lan_socks.take() {
            lan_socks.stop().await;
        }
        record_err(self.engine.stop().await, &mut dirty.engine);
        if let Some(openvpn) = self.openvpn.take() {
            record_err(openvpn.stop().await, &mut dirty.openvpn);
        }
        if let Some(wireguard) = self.wireguard.take() {
            record_err(wireguard.stop().await, &mut dirty.wireguard);
        }
        if let Some(mut dns) = self.dns.take() {
            record_err(dns.stop().await, &mut dirty.dns);
        }
        if let Some(singbox) = self.singbox.take() {
            record_err(singbox.stop().await, &mut dirty.singbox);
        }
        if self.ipv6_blocked {
            record_err(
                crate::network::cleanup_ipv6_block().await,
                &mut dirty.ipv6_block,
            );
        }
        if self.cgroup_active {
            record_err(
                crate::network::cleanup_cgroup_routing().await,
                &mut dirty.cgroup,
            );
        }
        // Not: Kill Switch Active dışında State.kill_switch_owned olarak yönetilir (K02).
        // Çevrimdışı cgroup tablosu VPN Stop'tan bağımsızdır (O03).
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

impl State {
    fn bump_intent(&mut self) -> u64 {
        self.intent_gen = self.intent_gen.wrapping_add(1);
        self.intent_tx.send_replace(self.intent_gen);
        self.intent_gen
    }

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

    fn take_finished_job(&mut self) -> Option<Job> {
        if self.job.as_ref().is_some_and(|job| job.task.is_finished()) {
            self.job.take()
        } else {
            None
        }
    }

    fn record_reaped_job(&mut self, uid: u32, progress: strategy::Progress, cancelled: bool) {
        for measurement in &progress.measurements {
            self.record(uid, measurement);
        }
        if cancelled {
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

/// Hibrit mod için sağlayıcı seçimi: açık seçime uyar, yalnızca eski belirsiz kayıtlarda belgelenmiş varsayılana düşer (Y05).
pub fn resolve_hybrid_provider(
    profile: &Profile,
    wg_ready: bool,
    ovpn_ready: bool,
) -> Result<VpnProvider> {
    match profile.hybrid_provider() {
        Some(VpnProvider::WireGuard) => {
            ensure!(
                wg_ready,
                "Hibrit modda seçilen WireGuard sağlayıcısı için kayıtlı profil bulunamadı"
            );
            Ok(VpnProvider::WireGuard)
        }
        Some(VpnProvider::OpenVpn) => {
            ensure!(
                ovpn_ready,
                "Hibrit modda seçilen OpenVPN sağlayıcısı için kayıtlı profil bulunamadı"
            );
            Ok(VpnProvider::OpenVpn)
        }
        None => select_vpn_provider(true, true, wg_ready, ovpn_ready).context(
            "Hibrit mod için VPN sekmesinden en az bir OpenVPN veya WireGuard profili ekleyin",
        ),
    }
}

/// Boot / autostart serileştirilmiş baytlarının okuyucu sınırlarına sığdığını yazmadan önce doğrular (O14).
fn serialize_boot_profile_checked(uid: u32, profile: &Profile) -> Result<Vec<u8>> {
    let mut normalized = profile.clone();
    normalized.normalize();
    let boot = BootProfile {
        uid,
        profile: normalized,
    };
    let bytes = serde_json::to_vec(&boot)?;
    ensure!(
        bytes.len() <= MAX_BOOT_BYTES,
        "Açılış profili serileştirilmiş boyutu ({} bayt) sınırı aşıyor",
        bytes.len()
    );
    Ok(bytes)
}

fn serialize_autostart_profile_checked(profile: &Profile) -> Result<String> {
    let mut normalized = profile.clone();
    normalized.normalize();
    let toml_text = toml::to_string(&normalized)?;
    ensure!(
        toml_text.len() <= MAX_REQUEST_BYTES,
        "Otomatik başlatma profili serileştirilmiş boyutu ({} bayt) sınırı aşıyor",
        toml_text.len()
    );
    Ok(toml_text)
}

impl Control {
    pub fn new(account: (u32, u32)) -> Self {
        let catalog = match load_catalog() {
            Ok(catalog) => catalog,
            Err(error) => {
                tracing::error!(%error, "İmzalı katalog okunamadı, yerleşik katalog kullanılıyor");
                Catalog::built_in()
            }
        };
        let (intent_tx, _) = watch::channel(0u64);
        Self {
            lifecycle: Default::default(),
            persistence_lock: Default::default(),
            inspection: Default::default(),
            authorized_clients: Default::default(),
            bg_tasks: Arc::new(Mutex::new(JoinSet::new())),
            data: Arc::new(Mutex::new(State {
                activating: false,
                network_revision: 0,
                intent_gen: 0,
                intent_tx,
                kill_switch_owned: None,
                dirty: DirtyResources::default(),
                failover_attempts: 0,
                failover_window: None,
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

    /// Daemon başlangıcında önceki çöküşten kalan Kill Switch durumunu uzlaştırır (K02).
    pub async fn reconcile_startup_state(&self) {
        let ownership = crate::network::load_ownership();
        if let Some(ks) = ownership.kill_switch {
            if crate::network::killswitch_table_exists().await {
                let mut state = self.data.lock().await;
                state.kill_switch_owned = Some(ks);
                tracing::warn!(
                    "Önceki beklenmeyen sonlanmadan kalan Kill Switch koruması etkin durumda devralındı"
                );
            } else {
                let _ = crate::network::cleanup_killswitch().await;
            }
        }
    }

    async fn reap_finished_job(&self) {
        let finished = {
            let mut state = self.data.lock().await;
            state.take_finished_job()
        };
        let Some(mut job) = finished else { return };
        let uid = job.owner.uid;
        let join_res = (&mut job.task).await;
        let mut state = self.data.lock().await;
        match join_res {
            Err(error) => state.error(uid, &error.into()),
            Ok(()) => {
                let progress = job.progress.borrow().clone();
                let cancelled = *job.cancel.borrow();
                state.record_reaped_job(uid, progress, cancelled);
            }
        }
    }

    /// Etkin oturumu ve varsa önceki kısmi temizlik hatalarını kilidi tutmadan temizler (O02, O03).
    async fn stop_active_unlocked(&self, preserve_kill_switch: bool) -> Result<()> {
        let (active, mut dirty) = {
            let mut state = self.data.lock().await;
            state.network_revision += 1;
            (state.active.take(), state.dirty)
        };
        let mut stop_err: Option<anyhow::Error> = None;
        let owner_uid = active.as_ref().map(|a| a.owner_uid);
        if let Some(active) = active
            && let Err(err) = active.stop(&mut dirty).await
        {
            stop_err = Some(err);
        }
        if dirty.any()
            && let Err(err) = dirty.retry_all(preserve_kill_switch).await
            && stop_err.is_none()
        {
            stop_err = Some(err);
        }
        let mut state = self.data.lock().await;
        state.dirty = dirty;
        if let Some(err) = stop_err {
            if let Some(uid) = owner_uid {
                state.error(uid, &err);
            }
            return Err(err);
        }
        if let Some(uid) = owner_uid {
            state.record(uid, "Ağ profili durduruldu");
        }
        Ok(())
    }

    async fn activate(
        &self,
        bus: &zbus::Connection,
        uid: u32,
        mut profile: Profile,
        ovpn_override_id: Option<&str>,
    ) -> Result<Profile> {
        profile.normalize();
        self.reap_finished_job().await;

        // 1. Ön doğrulama (preflight): mevcut etkin oturumu KESMEDEN tüm profil, araç ve sağlayıcı şartlarını doğrula (Y01, Y05, Y20).
        let (plan, domains, route_scope, account, had_ks_cfg, previous) = {
            let state = self.data.lock().await;
            ensure!(state.job.is_none(), "Strateji araması sürüyor");
            ensure!(
                state
                    .active
                    .as_ref()
                    .is_none_or(|current| current.owner_uid == uid),
                "Ağ profili başka bir kullanıcının denetiminde"
            );
            let (plan, domains) = profile.activation(&state.catalog)?;
            let route_scope = profile.route_scope(&state.catalog)?;
            if plan.starts_nfqws() {
                validate_custom_dpi_args(&profile.custom_dpi_args)?;
            }
            ensure!(
                !((profile.wireguard || profile.openvpn || profile.hybrid_vpn)
                    && plan == DpiPlan::Legacy(EngineKind::Zapret)
                    && crate::network::iptables::configured()?),
                "VPN tüneli ile ağ ad alanı yedeği birlikte kullanılamaz"
            );
            ActiveEngines::preflight(plan)?;
            dns::preflight_config(
                profile.dns,
                profile.dns_provider,
                &profile.custom_dns,
                &profile.custom_dns_records,
            )?;
            (
                plan,
                domains,
                route_scope,
                state.account,
                state.kill_switch_owned.clone(),
                state.active.as_ref().map(|a| a.profile.clone()),
            )
        };

        // Sağlayıcı seçimini ve ön denetimini eski oturumu kesmeden yap (Y05, Y20)
        let use_split_for_hybrid_vpn = profile.uses_split_for_hybrid_vpn();
        let selected_vpn: Option<VpnProvider> = if profile.hybrid_vpn && !profile.dns_only {
            if use_split_for_hybrid_vpn {
                ensure!(
                    !matches!(route_scope, RouteScope::Empty) || profile.cgroup_tunnel,
                    "Bölünmüş tünellemeye göre Hibrit VPN için en az bir servis, alan adı, IP veya doğrudan VPN uygulaması seçin"
                );
            } else {
                ensure!(
                    !profile.hybrid_vpn_domains.is_empty() || profile.cgroup_tunnel,
                    "Hibrit mod için VPN sekmesinden en az bir Hibrit VPN alanı veya doğrudan VPN uygulaması ekleyin"
                );
            }
            let ovpn_ready = openvpn::summary_strict()?.profile_name.is_some();
            let wg_ready =
                !wireguard::store_list_strict()?.is_empty() || wireguard::has_legacy_etc_profile();
            let provider = resolve_hybrid_provider(&profile, wg_ready, ovpn_ready)?;
            match provider {
                VpnProvider::WireGuard => wireguard::preflight_available()?,
                VpnProvider::OpenVpn => openvpn::preflight_available(ovpn_override_id)?,
            }
            Some(provider)
        } else if profile.wireguard {
            wireguard::preflight_available()?;
            Some(VpnProvider::WireGuard)
        } else if profile.openvpn {
            openvpn::preflight_available(ovpn_override_id)?;
            Some(VpnProvider::OpenVpn)
        } else {
            None
        };

        if !profile.dns_only && profile.singbox_enabled {
            SingBox::preflight(&profile.singbox_uri, profile.singbox_tun).await?;
        }

        let needs_ks = profile.kill_switch
            && profile.traffic_mode == TrafficMode::System
            && !profile.hybrid_vpn
            && selected_vpn.is_some();
        let preserve_ks_during_transition = had_ks_cfg.is_some() || needs_ks;

        // 2. Eski oturumu durdur (Kill Switch gerekiyorsa veya önceden açıksa fail-closed koru — K02).
        self.stop_active_unlocked(preserve_ks_during_transition)
            .await?;
        {
            let mut state = self.data.lock().await;
            state.activating = true;
        }

        let mut dns_srv: Option<Dns> = None;
        let mut wireguard: Option<WireGuard> = None;
        let mut openvpn: Option<OpenVpn> = None;
        let mut singbox: Option<SingBox> = None;
        let mut lan_socks: Option<LanSocksBridge> = None;
        let mut http_proxy: Option<HttpProxyBridge> = None;
        let mut ipv6_blocked = false;
        let mut cgroup_active = false;
        let mut engine_opt: Option<ActiveEngines> = None;
        let mut applied_ks: Option<KillSwitchConfig> = had_ks_cfg.clone();

        let dns_domains_owned: BTreeSet<Domain> = if use_split_for_hybrid_vpn {
            domains.clone()
        } else if profile.hybrid_vpn {
            domains
                .iter()
                .chain(profile.hybrid_vpn_domains.iter())
                .cloned()
                .collect()
        } else {
            domains.clone()
        };
        let dns_scoped = if profile.singbox_enabled && profile.singbox_tun {
            None
        } else {
            match &route_scope {
                RouteScope::System => None,
                RouteScope::Split { .. } | RouteScope::Empty => Some(&dns_domains_owned),
            }
        };
        let selected_ip_targets = profile.selected_ip_targets()?;
        let selected_ips: Vec<String> = selected_ip_targets
            .iter()
            .map(|t| t.to_nft_element())
            .collect();
        let bypass_domains = profile.effective_vpn_bypass_domains();
        let bypass_domain_strings: Vec<String> = bypass_domains
            .iter()
            .map(|d| d.as_str().to_owned())
            .collect();

        let result = async {
            let uses_vpn = selected_vpn.is_some();
            let start_dns = profile.dns != DnsMode::Off
                && (dns_scoped.is_none() || !dns_domains_owned.is_empty());
            if start_dns {
                dns_srv = Some(
                    Dns::start(
                        bus,
                        profile.dns,
                        profile.dns_provider,
                        &profile.custom_dns,
                        profile.dns_adblock,
                        profile.dns_categories,
                        profile.dns_whitelist.clone(),
                        profile.dns_blacklist.clone(),
                        &profile.dns_blocklist_urls,
                        &profile.custom_dns_records,
                        dns_scoped,
                        uses_vpn && dns_scoped.is_some(),
                    )
                    .await?,
                );
            }

            let dns_upstream_ips = dns_srv
                .as_ref()
                .map(|d| d.upstream_ips().to_vec())
                .unwrap_or_default();
            let dns_upstream_ports: Vec<u16> =
                if profile.dns_provider == spodpi_core::config::DnsProvider::Custom {
                    let trimmed = profile.custom_dns.trim();
                    let port = if let Ok(url) = reqwest::Url::parse(trimmed) {
                        url.port()
                    } else {
                        trimmed
                            .rsplit_once(':')
                            .and_then(|(_, p)| p.parse::<u16>().ok())
                    };
                    port.into_iter().collect()
                } else {
                    Vec::new()
                };

            // K02: Yeni oturum Kill Switch istiyorsa, tünel başlamadan önce atomik geçiş Kill Switch'ini uygula!
            if needs_ks {
                let outer_mark = match selected_vpn {
                    Some(VpnProvider::OpenVpn) => OVPN_OUTER_MARK,
                    Some(VpnProvider::WireGuard) => WG_OUTER_MARK,
                    None => 0,
                };
                let transition_ks = KillSwitchConfig {
                    interface: None,
                    outer_mark,
                    allow_dns_ips: dns_upstream_ips.clone(),
                    allow_dns_ports: dns_upstream_ports.clone(),
                    allow_plain_dns: profile.dns == DnsMode::Off,
                    owner_uid: Some(uid),
                };
                crate::network::install_killswitch_atomic(&transition_ks).await?;
                applied_ks = Some(transition_ks);
                self.data.lock().await.kill_switch_owned = applied_ks.clone();
            }

            let enc_resolver = dns_srv.as_ref().map(Dns::resolver);
            let live_dns_active = dns_srv.is_some();

            if let Some(provider) = selected_vpn {
                let vpn_scope = if profile.hybrid_vpn {
                    if use_split_for_hybrid_vpn {
                        route_scope.clone()
                    } else {
                        RouteScope::Split {
                            domains: profile.hybrid_vpn_domains.clone(),
                            ips: Vec::new(),
                        }
                    }
                } else {
                    route_scope.clone()
                };
                let vpn_bypass = if profile.hybrid_vpn {
                    BTreeSet::new()
                } else {
                    bypass_domains.clone()
                };
                match provider {
                    VpnProvider::WireGuard => {
                        let wg = WireGuard::start(
                            &vpn_scope,
                            &vpn_bypass,
                            profile.custom_mtu,
                            enc_resolver.clone(),
                            live_dns_active,
                            profile.cgroup_tunnel,
                        )
                        .await?;
                        if let Some(dns) = &dns_srv {
                            let target_domains = match &vpn_scope {
                                RouteScope::Split { domains, .. } => domains.clone(),
                                _ => BTreeSet::new(),
                            };
                            dns.set_vpn_sync(VpnSyncSpec {
                                table: wg.nft_table(),
                                target_domains,
                                bypass_domains: if vpn_scope.is_system() {
                                    vpn_bypass.clone()
                                } else {
                                    BTreeSet::new()
                                },
                                excluded_ips: wg.excluded_ips().clone(),
                                allowed: Some(wg.allowed_nets().to_vec()),
                                enabled: wg.enabled_families(),
                            });
                        }
                        wireguard = Some(wg);
                    }
                    VpnProvider::OpenVpn => {
                        let ovpn = OpenVpn::start(
                            &vpn_scope,
                            &vpn_bypass,
                            profile.custom_mtu,
                            enc_resolver.clone(),
                            live_dns_active,
                            ovpn_override_id,
                            profile.cgroup_tunnel,
                        )
                        .await?;
                        if let Some(dns) = &dns_srv {
                            let target_domains = match &vpn_scope {
                                RouteScope::Split { domains, .. } => domains.clone(),
                                _ => BTreeSet::new(),
                            };
                            dns.set_vpn_sync(VpnSyncSpec {
                                table: ovpn.nft_table(),
                                target_domains,
                                bypass_domains: if vpn_scope.is_system() {
                                    vpn_bypass.clone()
                                } else {
                                    BTreeSet::new()
                                },
                                excluded_ips: ovpn.excluded_ips().clone(),
                                allowed: None,
                                enabled: ovpn.enabled_families(),
                            });
                        }
                        openvpn = Some(ovpn);
                    }
                }
            } else if let Some(dns) = &dns_srv {
                dns.mark_sync_ready();
            }

            if !profile.dns_only && profile.singbox_enabled {
                singbox = Some(
                    SingBox::start(
                        &profile.singbox_uri,
                        profile.singbox_tun,
                        &bypass_domain_strings,
                    )
                    .await?,
                );
            }

            if profile.cgroup_tunnel && (openvpn.is_some() || wireguard.is_some()) {
                let (mark, outer, enabled) = if let Some(ovpn) = &openvpn {
                    (OVPN_MARK, OVPN_OUTER_MARK, ovpn.enabled_families())
                } else if let Some(wg) = &wireguard {
                    (WG_MARK, WG_OUTER_MARK, wg.enabled_families())
                } else {
                    unreachable!()
                };
                // Y03: Cgroup yönlendirmesi başarısız olursa hatayı yutma, açıkça bildir!
                crate::network::install_cgroup_routing(uid, mark, outer, enabled).await?;
                cgroup_active = true;
            }

            if needs_ks {
                let (iface, mark) = if openvpn.is_some() {
                    ("spodpi-ovpn", OVPN_OUTER_MARK)
                } else {
                    ("spodpi-wg", WG_OUTER_MARK)
                };
                let final_ks = KillSwitchConfig {
                    interface: Some(iface.to_owned()),
                    outer_mark: mark,
                    allow_dns_ips: dns_upstream_ips,
                    allow_dns_ports: dns_upstream_ports,
                    allow_plain_dns: false,
                    owner_uid: Some(uid),
                };
                crate::network::install_killswitch_atomic(&final_ks).await?;
                applied_ks = Some(final_ks);
                self.data.lock().await.kill_switch_owned = applied_ks.clone();
            }

            if profile.block_ipv6_on_vpn
                && (openvpn.is_some()
                    || wireguard.is_some()
                    || (singbox.is_some() && profile.singbox_tun))
            {
                let mut exempt_v6 = Vec::new();
                if singbox.is_some()
                    && profile.singbox_tun
                    && let Ok(parsed) = spodpi_core::singbox_uri::parse_share_uri(&profile.singbox_uri)
                {
                    if let Ok(ip) = parsed.server.parse::<std::net::IpAddr>() {
                        if ip.is_ipv6() {
                            exempt_v6.push(ip);
                        }
                    } else if let Ok(addrs) = tokio::net::lookup_host((parsed.server.as_str(), parsed.port)).await {
                        for addr in addrs {
                            if addr.ip().is_ipv6() {
                                exempt_v6.push(addr.ip());
                            }
                        }
                    }
                }
                crate::network::install_ipv6_block_with_exempt(&exempt_v6).await?;
                ipv6_blocked = true;
            }

            let mut started_engine = ActiveEngines::start(
                plan,
                EngineConfig {
                    domains: &domains,
                    ipset: &selected_ips,
                    strategy: profile.strategy,
                    dpi_method: profile.dpi_method,
                    custom_dpi_args: &profile.custom_dpi_args,
                    quic_mode: profile.quic_mode,
                    scope: Scope::Host,
                    account,
                    unfiltered: false,
                },
            )
            .await?;
            let socks_port = singbox
                .as_ref()
                .map(SingBox::port)
                .or_else(|| started_engine.status().ok().and_then(|s| s.proxy_port));
            engine_opt = Some(started_engine);

            if profile.lan_proxy
                && let Some(socks_port) = socks_port
            {
                lan_socks = LanSocksBridge::start(socks_port).await?;
            }

            if profile.http_proxy {
                let socks_port = socks_port.context(
                    "HTTP proxy için etkin bir SOCKS5 sağlayıcısı (ByeDPI veya sing-box proxy) gerekli",
                )?;
                let pac_policy = match &route_scope {
                    RouteScope::System => PacPolicy::System,
                    RouteScope::Split { domains, ips } => PacPolicy::Split {
                        domains: domains.iter().map(|d| d.as_str().to_owned()).collect(),
                        ips: ips.clone(),
                    },
                    RouteScope::Empty => PacPolicy::Split {
                        domains: Vec::new(),
                        ips: Vec::new(),
                    },
                };
                http_proxy = Some(
                    HttpProxyBridge::start(
                        socks_port,
                        profile.lan_proxy,
                        lan_socks.as_ref().map(LanSocksBridge::port),
                        pac_policy,
                    )
                    .await?,
                );
            }
            Ok::<_, anyhow::Error>(())
        }
        .await;

        match result {
            Ok(()) => {
                // K02: Bilinçli olarak korumasız moda geçiş tamamlandığında eski Kill Switch'i kaldır.
                if !needs_ks && had_ks_cfg.is_some() {
                    if let Err(err) = crate::network::cleanup_killswitch().await {
                        let mut st = self.data.lock().await;
                        st.dirty.kill_switch = true;
                        tracing::warn!(%err, "Eski Kill Switch temizlenemedi");
                    } else {
                        applied_ks = None;
                    }
                }
                let engine = engine_opt.expect("engine started");
                let started_at = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let mut state = self.data.lock().await;
                state.activating = false;
                state.network_revision += 1;
                state.kill_switch_owned = applied_ks;
                state.active = Some(Active {
                    owner_uid: uid,
                    started_at,
                    ipv6_blocked,
                    cgroup_active,
                    engine,
                    profile: profile.clone(),
                    dns: dns_srv,
                    wireguard,
                    openvpn,
                    singbox,
                    lan_socks,
                    http_proxy,
                });
                state.errors.remove(&uid);
                state.record(uid, "Ağ profili etkinleştirildi");
                Ok(profile)
            }
            Err(mut error) => {
                let mut cleanup_dirty = DirtyResources::default();
                if let Some(http_proxy) = http_proxy {
                    http_proxy.stop().await;
                }
                if let Some(lan_socks) = lan_socks {
                    lan_socks.stop().await;
                }
                if let Some(mut engine) = engine_opt
                    && engine.stop().await.is_err()
                {
                    cleanup_dirty.engine = true;
                }
                if let Some(singbox) = singbox
                    && singbox.stop().await.is_err()
                {
                    cleanup_dirty.singbox = true;
                }
                if cgroup_active && crate::network::cleanup_cgroup_routing().await.is_err() {
                    cleanup_dirty.cgroup = true;
                }
                if ipv6_blocked && crate::network::cleanup_ipv6_block().await.is_err() {
                    cleanup_dirty.ipv6_block = true;
                }
                if let Some(openvpn) = openvpn
                    && openvpn.stop().await.is_err()
                {
                    cleanup_dirty.openvpn = true;
                }
                if let Some(wireguard) = wireguard
                    && wireguard.stop().await.is_err()
                {
                    cleanup_dirty.wireguard = true;
                }
                if let Some(mut dns) = dns_srv
                    && dns.stop().await.is_err()
                {
                    cleanup_dirty.dns = true;
                }
                // K02: Fail-closed Kill Switch hata halinde SİLİNMEZ; önceki profil geri gelmezse görünür biçimde korunur.
                if let Some(previous) = previous
                    && let Err(restore) = Box::pin(self.activate(bus, uid, previous, None)).await
                {
                    error = error.context(format!("Önceki profil yeniden açılamadı: {restore:#}"));
                }
                let mut state = self.data.lock().await;
                state.activating = false;
                state.network_revision += 1;
                if cleanup_dirty.engine {
                    state.dirty.engine = true;
                }
                if cleanup_dirty.dns {
                    state.dirty.dns = true;
                }
                if cleanup_dirty.wireguard {
                    state.dirty.wireguard = true;
                }
                if cleanup_dirty.openvpn {
                    state.dirty.openvpn = true;
                }
                if cleanup_dirty.singbox {
                    state.dirty.singbox = true;
                }
                if cleanup_dirty.ipv6_block {
                    state.dirty.ipv6_block = true;
                }
                if cleanup_dirty.cgroup {
                    state.dirty.cgroup = true;
                }
                state.error(uid, &error);
                Err(error)
            }
        }
    }

    async fn inspect_network(
        &self,
        bus: &zbus::Connection,
    ) -> (
        spodpi_core::ipc::DnsEnvironment,
        openvpn::OpenvpnSummary,
        Vec<WireguardProfileInfo>,
        bool,
    ) {
        let mut cached = self.inspection.lock().await;
        let revision = self.data.lock().await.network_revision;
        if let Some(entry) = &*cached
            && entry.revision == revision
            && entry.checked.elapsed() < Duration::from_secs(5)
        {
            return (
                entry.dns,
                entry.openvpn.clone(),
                entry.wireguard_profiles.clone(),
                entry.wireguard_legacy,
            );
        }
        let dns = dns::environment(bus).await.unwrap_or_default();
        let ovpn = openvpn::summary();
        let wg_profiles = wireguard::list();
        let wg_legacy = wireguard::has_legacy_etc_profile();
        *cached = Some(NetworkInspection {
            revision,
            checked: Instant::now(),
            dns,
            openvpn: ovpn.clone(),
            wireguard_profiles: wg_profiles.clone(),
            wireguard_legacy: wg_legacy,
        });
        (dns, ovpn, wg_profiles, wg_legacy)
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

    pub async fn reactivate_if_active(&self, bus: &zbus::Connection, reason: &str) {
        let _operation = self.lifecycle.lock().await;
        let current = {
            let state = self.data.lock().await;
            if state.activating {
                return;
            }
            state
                .active
                .as_ref()
                .map(|a| (a.owner_uid, a.profile.clone(), state.intent_gen))
        };
        let Some((uid, profile, expected_gen)) = current else {
            return;
        };
        {
            let mut state = self.data.lock().await;
            if state.intent_gen != expected_gen {
                return;
            }
            state.record(uid, format!("{reason} · profil yeniden etkinleştiriliyor"));
        }
        if let Err(error) = self.activate(bus, uid, profile, None).await {
            tracing::warn!(%error, reason, "Otomatik yeniden bağlanma başarısız");
        }
    }

    pub async fn tick(&self, connection: &zbus::Connection) -> Result<()> {
        // 1. Stale D-Bus client cleanup WITHOUT holding self.data lock (O02).
        let clients_snapshot: Vec<(OwnedUniqueName, u32)> = {
            let clients = self.authorized_clients.lock().await;
            clients.iter().cloned().collect()
        };
        if !clients_snapshot.is_empty() {
            let dbus = fdo::DBusProxy::new(connection).await?;
            let mut stale = Vec::new();
            for key in clients_snapshot {
                if !dbus.name_has_owner(key.0.as_ref().into()).await? {
                    stale.push(key);
                }
            }
            if !stale.is_empty() {
                let mut clients = self.authorized_clients.lock().await;
                for key in stale {
                    clients.remove(&key);
                }
            }
        }

        // Reap finished background tasks cleanly
        {
            let mut bg = self.bg_tasks.lock().await;
            while bg.try_join_next().is_some() {}
        }

        self.reap_finished_job().await;

        let job_owner = {
            let state = self.data.lock().await;
            state
                .job
                .as_ref()
                .map(|job| (job.owner.name.clone(), job.cancel.clone()))
        };
        if let Some((owner_name, cancel)) = job_owner
            && !fdo::DBusProxy::new(connection)
                .await?
                .name_has_owner(owner_name.as_ref().into())
                .await?
        {
            cancel.send_replace(true);
        }

        // 2. Gerçek oturum sağlık denetimi (Y10) — kilit kısa tutulur, tüm async ip/link kontrolleri kilit dışında yapılır (O02)!
        let check_snapshot = {
            let mut state = self.data.lock().await;
            if state.activating {
                return Ok(());
            }
            let Some(active) = &mut state.active else {
                return Ok(());
            };
            let engine_ok = active.engine.status().is_ok_and(|s| s.running);
            let dns_ok = active.dns.as_ref().is_none_or(Dns::running);
            let wg_params = active.wireguard.as_ref().map(WireGuard::health_params);
            let ovpn_child_ok = active
                .openvpn
                .as_mut()
                .is_none_or(|o| o.child_running().unwrap_or(false));
            let ovpn_params = active.openvpn.as_ref().map(OpenVpn::health_params);
            let sb_child_ok = active
                .singbox
                .as_mut()
                .is_none_or(|s| s.child_running().unwrap_or(false));
            let sb_tun_ifindex = active
                .singbox
                .as_ref()
                .and_then(SingBox::tun_health_ifindex);
            (
                active.owner_uid,
                active.profile.clone(),
                state.intent_gen,
                engine_ok,
                dns_ok,
                wg_params,
                ovpn_child_ok,
                ovpn_params,
                sb_child_ok,
                sb_tun_ifindex,
            )
        };
        let (
            owner_uid,
            active_profile,
            observed_gen,
            engine_ok,
            dns_ok,
            wg_params,
            ovpn_child_ok,
            ovpn_params,
            sb_child_ok,
            sb_tun_ifindex,
        ) = check_snapshot;

        let mut failure: Option<&'static str> = None;
        let mut ovpn_failed = false;

        if !engine_ok {
            failure = Some("Motor beklenmedik biçimde durdu");
        } else if !dns_ok {
            failure = Some("Şifreli DNS dinleyicisi beklenmedik biçimde durdu");
        } else if !ovpn_child_ok {
            ovpn_failed = true;
            failure = Some("OpenVPN bağlantısı beklenmedik biçimde koptu");
        } else if !sb_child_ok {
            failure = Some("3. nesil protokol (sing-box) bağlantısı koptu");
        } else {
            if let Some((ifindex, enabled)) = wg_params
                && !wireguard::check_link_health(ifindex, enabled)
                    .await
                    .unwrap_or(false)
            {
                failure = Some("WireGuard tüneli veya yönlendirme kuralları bozuldu");
            }
            if failure.is_none()
                && let Some((ifindex, enabled)) = ovpn_params
                && !openvpn::check_link_health(ifindex, enabled)
                    .await
                    .unwrap_or(false)
            {
                ovpn_failed = true;
                failure = Some("OpenVPN arayüzü veya yönlendirme kuralları bozuldu");
            }
            if failure.is_none()
                && let Some(tun_idx) = sb_tun_ifindex
                && !crate::network::singbox::check_tun_health(tun_idx)
                    .await
                    .unwrap_or(false)
            {
                failure = Some("3. nesil protokol (sing-box) TUN arayüzü koptu");
            }
        }

        let Some(reason) = failure else {
            return Ok(());
        };

        // Niyet nesli değiştiyse (ör. kullanıcı az önce Stop/Start verdiyse) bu kopmayı yok say (Y02).
        let (preserve_ks, can_failover, intent_rx) = {
            let mut state = self.data.lock().await;
            if state.intent_gen != observed_gen || state.active.is_none() {
                return Ok(());
            }
            let preserve_ks = state.kill_switch_owned.is_some();
            let now = Instant::now();
            if state
                .failover_window
                .is_none_or(|t| now.duration_since(t) > FAILOVER_WINDOW)
            {
                state.failover_window = Some(now);
                state.failover_attempts = 0;
            }
            let can_failover = ovpn_failed
                && active_profile.vpn_failover
                && state.failover_attempts < MAX_FAILOVER_ATTEMPTS
                && openvpn::summary().profiles.len() > 1;
            if can_failover {
                state.failover_attempts += 1;
            }
            (preserve_ks, can_failover, state.intent_tx.subscribe())
        };

        // Oturumu durdur; Kill Switch açıksa fail-closed koru (K02).
        self.stop_active_unlocked(preserve_ks).await?;

        if can_failover {
            {
                let mut state = self.data.lock().await;
                if state.intent_gen != observed_gen {
                    return Ok(());
                }
                state.network_revision += 1;
                state.record(owner_uid, "VPN Failover · yedek OpenVPN profili deneniyor");
            }
            let control = self.clone();
            let bus = connection.clone();
            let profile = active_profile.clone();
            let mut bg = self.bg_tasks.lock().await;
            bg.spawn(async move {
                // Y02 + O01: Kilit öncesi ve sonrası nesil kontrolü; profil seçimi kilit içinde yapılır,
                // yalnızca aktivasyon BAŞARILI olursa diske kalıcılaştırılır!
                if control.data.lock().await.intent_gen != observed_gen {
                    return;
                }
                let _op = control.lifecycle.lock().await;
                if control.data.lock().await.intent_gen != observed_gen {
                    return;
                }
                let profiles = openvpn::summary().profiles;
                if profiles.len() <= 1 {
                    return;
                }
                let Some(cur) = profiles.iter().position(|p| p.selected) else {
                    return;
                };
                let next_id = profiles[(cur + 1) % profiles.len()].id.clone();
                match control
                    .activate(&bus, owner_uid, profile, Some(&next_id))
                    .await
                {
                    Ok(_) => {
                        if let Err(err) = openvpn::select_config(&next_id) {
                            tracing::warn!(%err, next_id, "Failover profil seçimi kaydedilemedi");
                        }
                        let mut st = control.data.lock().await;
                        st.network_revision += 1;
                        st.record(
                            owner_uid,
                            format!("VPN Failover başarılı · aktif profil: {next_id}"),
                        );
                    }
                    Err(err) => {
                        let mut st = control.data.lock().await;
                        st.error(owner_uid, &err);
                    }
                }
            });
            return Ok(());
        }

        if active_profile.auto_reconnect {
            {
                let mut state = self.data.lock().await;
                if state.intent_gen != observed_gen {
                    return Ok(());
                }
                state.network_revision += 1;
                state.record(
                    owner_uid,
                    format!("{reason} · Otomatik yeniden bağlanma (Watchdog) 3 sn sonra deneniyor"),
                );
            }
            let control = self.clone();
            let bus = connection.clone();
            let profile = active_profile;
            let mut intent_rx = intent_rx;
            let mut bg = self.bg_tasks.lock().await;
            bg.spawn(async move {
                // Y02: 3 sn bekleme Stop veya yeni Start geldiğinde anında iptal olur!
                let sleep_fut = tokio::time::sleep(Duration::from_secs(3));
                tokio::select! {
                    _ = intent_rx.wait_for(|&g| g != observed_gen) => return,
                    _ = sleep_fut => {}
                }
                if control.data.lock().await.intent_gen != observed_gen {
                    return;
                }
                let _op = control.lifecycle.lock().await;
                {
                    let st = control.data.lock().await;
                    if st.intent_gen != observed_gen || st.active.is_some() {
                        return;
                    }
                }
                if let Err(err) = control.activate(&bus, owner_uid, profile, None).await {
                    let mut st = control.data.lock().await;
                    st.error(owner_uid, &err);
                }
            });
            return Ok(());
        }

        let mut state = self.data.lock().await;
        state.error(owner_uid, &anyhow::anyhow!(reason));
        Ok(())
    }

    pub async fn shutdown(&self) -> Result<()> {
        // Y02: Tüm bekleyen watchdog/failover/strateji görevlerini geçersiz kıl, iptal et ve topla!
        {
            let mut state = self.data.lock().await;
            state.bump_intent();
        }
        let job = {
            let mut state = self.data.lock().await;
            state.job.take()
        };
        if let Some(job) = job {
            job.cancel.send_replace(true);
            let _ = job.task.await;
        }
        {
            let mut bg = self.bg_tasks.lock().await;
            bg.abort_all();
            while bg.join_next().await.is_some() {}
        }
        let _operation = self.lifecycle.lock().await;
        let stop_res = self.stop_active_unlocked(false).await;
        let ks_res = if self.data.lock().await.kill_switch_owned.is_some() {
            let res = crate::network::cleanup_killswitch().await;
            if res.is_ok() {
                self.data.lock().await.kill_switch_owned = None;
            }
            res
        } else {
            Ok(())
        };
        stop_res.and(ks_res)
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
        let (dns_environment, ovpn_summary, wireguard_profiles, wireguard_legacy) =
            self.inspect_network(bus).await;
        self.reap_finished_job().await;
        let wireguard_imported = !wireguard_profiles.is_empty() || wireguard_legacy;
        let autostart = read_autostart(client.uid).map_err(failed)?.is_some();
        let boot_autostart = Some(boot_profile_path().try_exists().map_err(failed)?);

        let mut state = self.data.lock().await;
        let ks_owned = state.kill_switch_owned.clone();
        let mut status = Status {
            autostart,
            boot_autostart,
            active: state.active.is_some(),
            activating: state.activating,
            traffic_mode: Some(TrafficMode::Legacy),
            last_error: state.errors.get(&client.uid).cloned(),
            recommendation: state.recommendations.get(&client.uid).copied(),
            recommended_method: state.recommended_methods.get(&client.uid).copied(),
            dns_environment,
            wireguard_imported,
            wireguard_profiles,
            openvpn_profile: ovpn_summary.profile_name,
            openvpn_has_auth: ovpn_summary.has_auth,
            openvpn_profiles: ovpn_summary.profiles,
            kill_switch_active: ks_owned.is_some(),
            ..Status::default()
        };
        if let Some(active) = state.active.as_mut() {
            let dpi_running = active.engine.dpi_active();
            status.dpi_active = dpi_running;
            status.active_dpi_method = dpi_running.then_some(active.profile.dpi_method).flatten();
            status.can_stop = active.owner_uid == client.uid;
            status.traffic_mode = Some(active.profile.traffic_mode);
            status.dns_active = active.dns.is_some();
            status.dns_only_active = active.profile.dns_only;
            status.wireguard_active = active.wireguard.is_some();
            status.openvpn_active = active.openvpn.is_some();
            status.singbox_active = active.singbox.is_some();
            status.hybrid_vpn_active = active.profile.hybrid_vpn
                && (active.openvpn.is_some() || active.wireguard.is_some());
            status.cgroup_active = active.cgroup_active;
            status.http_proxy_port = active.http_proxy.as_ref().map(HttpProxyBridge::port);
            status.connected_since_unix = Some(active.started_at);
            status.kill_switch_active = ks_owned.is_some();
            status.blocked_dns_queries = active.dns.as_ref().map_or(0, Dns::blocked_count);

            let mut lan_addrs = Vec::new();
            if let Some(bridge) = &active.lan_socks {
                lan_addrs.extend(bridge.lan_addresses().iter().cloned());
            }
            if let Some(http) = &active.http_proxy {
                lan_addrs.extend(http.lan_addresses().iter().cloned());
            }
            status.lan_proxy_addresses = lan_addrs;

            if let Some(iface) = if active.openvpn.is_some() {
                Some("spodpi-ovpn")
            } else if active.wireguard.is_some() {
                Some("spodpi-wg")
            } else if active.singbox.is_some() && active.profile.singbox_tun {
                Some(crate::network::SINGBOX_TUN_IFACE)
            } else {
                None
            } {
                status.rx_bytes = read_iface_stat(iface, "rx_bytes");
                status.tx_bytes = read_iface_stat(iface, "tx_bytes");
            }
            status.connected_server = active
                .openvpn
                .as_ref()
                .map(|openvpn| openvpn.server().to_owned())
                .or_else(|| {
                    active
                        .wireguard
                        .as_ref()
                        .map(|wireguard| wireguard.server().to_owned())
                })
                .or_else(|| active.singbox.as_ref().map(|sb| sb.server().to_owned()));
            if status.can_stop {
                status.proxy_port = active.singbox.as_ref().map(SingBox::port).or(active
                    .engine
                    .status()
                    .map_err(failed)?
                    .proxy_port);
            }
        } else if let Some(ks) = &ks_owned {
            // K02: Active boşken bile Kill Switch etkinse GUI bunu görmeli ve Durdur gönderebilmeli!
            status.kill_switch_active = true;
            status.can_stop = ks.owner_uid.is_none_or(|owner| owner == client.uid);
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
        {
            // Y02: Yeni Start isteği eski watchdog/failover görevlerini anında geçersiz kılar.
            let mut state = self.data.lock().await;
            state.bump_intent();
        }
        let _operation = self.lifecycle.lock().await;
        let normalized_profile = self
            .activate(bus, client.uid, profile, None)
            .await
            .map_err(failed)?;

        // O14: Normalleştirilmiş etkin profili boyut sınırıyla doğrula, seri biçimde yaz ve hatayı bildir!
        let _persist = self.persistence_lock.lock().await;
        if let Ok(Some(boot)) = read_boot_profile()
            && boot.uid == client.uid
        {
            let bytes =
                serialize_boot_profile_checked(client.uid, &normalized_profile).map_err(failed)?;
            process::atomic_write(&boot_profile_path(), &bytes, 0o600).map_err(failed)?;
        }
        Ok(())
    }

    async fn stop(
        &self,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<()> {
        let client = authenticated_client(bus, &header).await.map_err(failed)?;
        {
            let state = self.data.lock().await;
            if state
                .active
                .as_ref()
                .is_some_and(|active| active.owner_uid != client.uid)
            {
                return Err(fdo::Error::AccessDenied(
                    "Ağ profili başka bir kullanıcı için etkin".into(),
                ));
            }
            if state.active.is_none()
                && state
                    .kill_switch_owned
                    .as_ref()
                    .and_then(|ks| ks.owner_uid)
                    .is_some_and(|owner| owner != client.uid)
            {
                return Err(fdo::Error::AccessDenied(
                    "Kill Switch koruması başka bir kullanıcı için etkin".into(),
                ));
            }
        }
        {
            // Y02: Stop isteği hemen nesli artırıp bekleyen watchdog/failover görevlerini iptal eder.
            let mut state = self.data.lock().await;
            state.bump_intent();
        }
        let _operation = self.lifecycle.lock().await;
        let stop_res = self.stop_active_unlocked(false).await;
        let ks_res = crate::network::cleanup_killswitch().await;
        let ipv6_res = crate::network::cleanup_ipv6_block().await;

        let mut state = self.data.lock().await;
        if ks_res.is_ok() {
            state.kill_switch_owned = None;
            state.dirty.kill_switch = false;
        } else {
            state.dirty.kill_switch = true;
        }
        state.dirty.ipv6_block = ipv6_res.is_err();
        stop_res.and(ks_res).and(ipv6_res).map_err(failed)?;
        Ok(())
    }

    async fn ensure_offline_firewall(
        &self,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<()> {
        let client = authenticated_client(bus, &header).await.map_err(failed)?;
        crate::network::install_offline_cgroup_block(client.uid)
            .await
            .map_err(failed)?;
        Ok(())
    }

    async fn restore_dns(
        &self,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<()> {
        let client = authenticated_client(bus, &header).await.map_err(failed)?;
        let _operation = self.lifecycle.lock().await;
        let (is_dns_only, dns_to_stop) = {
            let mut state = self.data.lock().await;
            state.network_revision += 1;
            let Some(active) = state.active.as_mut() else {
                return Ok(());
            };
            if active.owner_uid != client.uid {
                return Err(fdo::Error::AccessDenied(
                    "DNS başka bir kullanıcı için etkin".into(),
                ));
            }
            if active.profile.dns_only {
                (true, None)
            } else {
                let dns = active.dns.take();
                active.profile.dns = DnsMode::Off;
                (false, dns)
            }
        };
        if is_dns_only {
            // Y10: DNS-only profilde RestoreDns oturumun tamamını temizce sonlandırır!
            self.data.lock().await.bump_intent();
            self.stop_active_unlocked(false).await.map_err(failed)?;
            self.data.lock().await.record(
                client.uid,
                "Önceki DNS ayarlarına dönüldü (Sadece DNS oturumu kapatıldı)",
            );
            return Ok(());
        }
        if let Some(mut dns) = dns_to_stop {
            if let Err(err) = dns.stop().await {
                self.data.lock().await.dirty.dns = true;
                return Err(failed(err));
            }
            self.data
                .lock()
                .await
                .record(client.uid, "Önceki DNS ayarlarına dönüldü");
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
        wireguard::save(config).map_err(failed)?;
        state.network_revision += 1;
        state.record(client.uid, "WireGuard profili doğrulandı ve kaydedildi");
        Ok(())
    }

    async fn save_wireguard_profile(
        &self,
        json: &str,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<()> {
        if json.len() > 80 * 1024 {
            return Err(fdo::Error::InvalidArgs(
                "WireGuard yapılandırma isteği çok büyük".into(),
            ));
        }
        let request: WireguardConfigRequest = serde_json::from_str(json).map_err(failed)?;
        let client = self.authorize(bus, &header).await?;
        let _operation = self.lifecycle.lock().await;
        let mut state = self.data.lock().await;
        if state.active.as_ref().is_some_and(|a| a.wireguard.is_some()) {
            return Err(failed(
                "WireGuard profilini değiştirmeden önce tüneli durdurun",
            ));
        }
        wireguard::save_named(&request.name, &request.config).map_err(failed)?;
        state.network_revision += 1;
        state.record(
            client.uid,
            format!("WireGuard profili kaydedildi · {}", request.name),
        );
        Ok(())
    }

    async fn select_wireguard_profile(
        &self,
        id: &str,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<()> {
        let client = self.authorize(bus, &header).await?;
        let _operation = self.lifecycle.lock().await;
        let mut state = self.data.lock().await;
        if state.active.as_ref().is_some_and(|a| a.wireguard.is_some()) {
            return Err(failed(
                "WireGuard profilini değiştirmeden önce etkin bağlantıyı durdurun",
            ));
        }
        wireguard::select(id).map_err(failed)?;
        state.network_revision += 1;
        state.record(client.uid, format!("WireGuard profili seçildi · {id}"));
        Ok(())
    }

    async fn remove_wireguard_profile(
        &self,
        id: &str,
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
        wireguard::remove_by_id(id).map_err(failed)?;
        if wireguard::list().is_empty() && !wireguard::has_legacy_etc_profile() {
            let _persist = self.persistence_lock.lock().await;
            clear_boot_vpn_flag(true, false);
        }
        state.network_revision += 1;
        state.record(client.uid, format!("WireGuard profili kaldırıldı · {id}"));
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
        wireguard::remove().map_err(failed)?;
        if wireguard::list().is_empty() && !wireguard::has_legacy_etc_profile() {
            let _persist = self.persistence_lock.lock().await;
            clear_boot_vpn_flag(true, false);
        }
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
        if state
            .active
            .as_ref()
            .is_some_and(|active| active.openvpn.is_some())
        {
            return Err(fdo::Error::Failed(
                "OpenVPN profilini değiştirmeden önce etkin bağlantıyı durdurun".into(),
            ));
        }
        state.network_revision += 1;
        let name = request.name.clone();
        openvpn::save_config(request).map_err(failed)?;
        state.record(client.uid, format!("OpenVPN profili kaydedildi · {name}"));
        Ok(())
    }

    async fn select_openvpn_profile(
        &self,
        id: &str,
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
                "OpenVPN profilini değiştirmeden önce etkin bağlantıyı durdurun".into(),
            ));
        }
        state.network_revision += 1;
        openvpn::select_config(id).map_err(failed)?;
        state.record(client.uid, format!("OpenVPN profili seçildi · {id}"));
        Ok(())
    }

    async fn remove_openvpn_profile(
        &self,
        id: &str,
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
        openvpn::remove_config_by_id(id).map_err(failed)?;
        if openvpn::summary().profile_name.is_none() {
            let _persist = self.persistence_lock.lock().await;
            clear_boot_vpn_flag(false, true);
        }
        state.record(client.uid, format!("OpenVPN profili kaldırıldı · {id}"));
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
        openvpn::remove_config().map_err(failed)?;
        if openvpn::summary().profile_name.is_none() {
            let _persist = self.persistence_lock.lock().await;
            clear_boot_vpn_flag(false, true);
        }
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
        self.reap_finished_job().await;
        let mut state = self.data.lock().await;
        if state.active.as_ref().is_some_and(|active| {
            active.wireguard.is_some() || active.openvpn.is_some() || active.singbox.is_some()
        }) {
            return Err(fdo::Error::Failed(
                "Strateji aramadan önce etkin VPN veya 3. Nesil bağlantısını durdurun".into(),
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
        validate_custom_dpi_args(&profile.custom_dpi_args).map_err(failed)?;
        if profile.traffic_mode != TrafficMode::System
            && profile.selected_domains(&state.catalog).is_err()
            && profile.selected_ip_targets().map_err(failed)?.is_empty()
        {
            return Err(failed(spodpi_core::config::ProfileError::Empty));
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
        let _persist = self.persistence_lock.lock().await;
        let path = autostart_path(client.uid);
        if enabled {
            let mut profile = Profile::from_request(json).map_err(failed)?;
            profile.normalize();
            {
                let state = self.data.lock().await;
                let (plan, _) = profile.activation(&state.catalog).map_err(failed)?;
                if plan.starts_nfqws() {
                    validate_custom_dpi_args(&profile.custom_dpi_args).map_err(failed)?;
                }
                dns::preflight_config(
                    profile.dns,
                    profile.dns_provider,
                    &profile.custom_dns,
                    &profile.custom_dns_records,
                )
                .map_err(failed)?;
            }
            let toml = serialize_autostart_profile_checked(&profile).map_err(failed)?;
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
        if self.data.lock().await.active.is_some() {
            return Ok(());
        }
        // Y04: boot-profile.json farklı UID'e aitse erken dönmek yerine kullanıcının kendi autostart kaydına geç!
        if let Some(boot) = read_boot_profile().map_err(failed)?
            && boot.uid == client.uid
        {
            self.activate(bus, client.uid, boot.profile, None)
                .await
                .map_err(failed)?;
            return Ok(());
        }
        if let Some(profile) = read_autostart(client.uid).map_err(failed)? {
            self.activate(bus, client.uid, profile, None)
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
        let _persist = self.persistence_lock.lock().await;
        let path = boot_profile_path();
        if enabled {
            let mut profile = Profile::from_request(json).map_err(failed)?;
            profile.normalize();
            {
                let state = self.data.lock().await;
                let (plan, _) = profile.activation(&state.catalog).map_err(failed)?;
                if plan.starts_nfqws() {
                    validate_custom_dpi_args(&profile.custom_dpi_args).map_err(failed)?;
                }
                dns::preflight_config(
                    profile.dns,
                    profile.dns_provider,
                    &profile.custom_dns,
                    &profile.custom_dns_records,
                )
                .map_err(failed)?;
            }
            let bytes = serialize_boot_profile_checked(client.uid, &profile).map_err(failed)?;
            process::atomic_write(&path, &bytes, 0o600).map_err(failed)?;
            self.data
                .lock()
                .await
                .record(client.uid, "Sistem açılışı için ağ profili kaydedildi");
        } else {
            if let Err(error) = std::fs::remove_file(&path)
                && error.kind() != ErrorKind::NotFound
            {
                return Err(failed(error));
            }
            self.data
                .lock()
                .await
                .record(client.uid, "Sistem açılışında otomatik başlatma kapatıldı");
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
        if self.data.lock().await.active.is_some() {
            return Ok(());
        }
        let Some(boot) = read_boot_profile().map_err(failed)? else {
            return Ok(());
        };
        // Y04: Eksik veya bozuk VPN deposunda VPN bayraklarını ASLA sessizce kapatma veya boot-profile.json'ı değiştirme!
        if boot.profile.openvpn {
            let sum = openvpn::summary_strict().map_err(failed)?;
            if sum.profile_name.is_none() {
                return Err(failed(
                    "Açılış profili OpenVPN gerektiriyor ancak kayıtlı OpenVPN profili bulunamadı; tünelsiz başlatma reddedildi",
                ));
            }
        }
        if boot.profile.wireguard {
            let wg_list = wireguard::store_list_strict().map_err(failed)?;
            if wg_list.is_empty() && !wireguard::has_legacy_etc_profile() {
                return Err(failed(
                    "Açılış profili WireGuard gerektiriyor ancak kayıtlı WireGuard profili bulunamadı; tünelsiz başlatma reddedildi",
                ));
            }
        }
        if boot.profile.hybrid_vpn {
            let ovpn_ready = openvpn::summary_strict()
                .map_err(failed)?
                .profile_name
                .is_some();
            let wg_ready = !wireguard::store_list_strict().map_err(failed)?.is_empty()
                || wireguard::has_legacy_etc_profile();
            resolve_hybrid_provider(&boot.profile, wg_ready, ovpn_ready).map_err(failed)?;
        }

        // O02: Toplam açılış süre bütçesi <= 48 sn (busctl 75s ve systemd 2dk sınırları içinde).
        let deadline = Instant::now() + BOOT_TOTAL_BUDGET;
        let mut last_error = None;
        for attempt in 1..=3u8 {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            match timeout(
                remaining,
                self.activate(bus, boot.uid, boot.profile.clone(), None),
            )
            .await
            {
                Ok(Ok(_)) => return Ok(()),
                Ok(Err(error)) => {
                    tracing::warn!(attempt, %error, "Açılış profili başlatılamadı, tekrar denenecek");
                    last_error = Some(error);
                }
                Err(_) => {
                    last_error = Some(anyhow::anyhow!(
                        "Açılış profili başlatma süre bütçesini ({} sn) aştı",
                        BOOT_TOTAL_BUDGET.as_secs()
                    ));
                    break;
                }
            }
            if attempt < 3 {
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    break;
                };
                if rem < Duration::from_secs(4) {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        }
        Err(failed(last_error.map(|e| e.to_string()).unwrap_or_else(
            || "Açılış profili başlatılamadı".to_owned(),
        )))
    }

    async fn dns_query_log(
        &self,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<String> {
        let client = authenticated_client(bus, &header).await.map_err(failed)?;
        let state = self.data.lock().await;
        let entries = state
            .active
            .as_ref()
            .filter(|active| active.owner_uid == client.uid)
            .and_then(|active| active.dns.as_ref())
            .map(Dns::query_log)
            .unwrap_or_default();
        serde_json::to_string(&entries).map_err(failed)
    }

    async fn export_wireguard_profile(
        &self,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<String> {
        let _client = self.authorize(bus, &header).await?;
        wireguard::export_selected_raw().map_err(failed)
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

    async fn install_engine(
        &self,
        engine: &str,
        #[zbus(connection)] bus: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<String> {
        let client = self.authorize(bus, &header).await?;
        let _operation = self.lifecycle.lock().await;
        if self.data.lock().await.active.is_some() {
            return Err(failed(
                "Motor kurmadan veya güncellemeden önce etkin bağlantıyı durdurun",
            ));
        }
        let version = process::install_engine(engine).await.map_err(failed)?;
        let mut state = self.data.lock().await;
        state.record(client.uid, format!("{engine} motoru kuruldu · v{version}"));
        Ok(version)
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

fn read_iface_stat(iface: &str, stat: &str) -> u64 {
    std::fs::read_to_string(format!("/sys/class/net/{iface}/statistics/{stat}"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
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

fn read_boot_profile() -> Result<Option<BootProfile>> {
    read_boot_profile_at(&boot_profile_path(), true)
}

fn read_boot_profile_at(path: &Path, require_root: bool) -> Result<Option<BootProfile>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    if require_root {
        process::ensure_root_file(path)?;
    }
    let mut data = Vec::new();
    std::fs::File::open(path)?
        .take((MAX_BOOT_BYTES + 1) as u64)
        .read_to_end(&mut data)?;
    ensure!(
        data.len() <= MAX_BOOT_BYTES,
        "Açılış profili dosyası çok büyük"
    );
    Ok(Some(serde_json::from_slice(&data)?))
}

fn clear_boot_vpn_flag(clear_wireguard: bool, clear_openvpn: bool) {
    let Ok(Some(mut boot)) = read_boot_profile() else {
        return;
    };
    let mut changed = false;
    let had_kill_switch_vpn = boot.profile.kill_switch
        && ((clear_wireguard && boot.profile.wireguard) || (clear_openvpn && boot.profile.openvpn));
    if clear_wireguard && boot.profile.wireguard {
        boot.profile.wireguard = false;
        changed = true;
    }
    if clear_openvpn && boot.profile.openvpn {
        boot.profile.openvpn = false;
        changed = true;
    }
    if boot.profile.hybrid_vpn
        && openvpn::summary().profile_name.is_none()
        && wireguard::list().is_empty()
        && !wireguard::has_legacy_etc_profile()
    {
        boot.profile.hybrid_vpn = false;
        changed = true;
    }
    if changed {
        let invalid = boot
            .profile
            .activation(&spodpi_core::profiles::Catalog::built_in())
            .is_err();
        if had_kill_switch_vpn || invalid {
            // Fail-closed: Kill Switch'li VPN açılış profilini korumasız DPI'ya düşürme, kaldır.
            let _ = std::fs::remove_file(boot_profile_path());
        } else if let Ok(bytes) = serialize_boot_profile_checked(boot.uid, &boot.profile) {
            let _ = process::atomic_write(&boot_profile_path(), &bytes, 0o600);
        }
    }
}

fn read_autostart(uid: u32) -> Result<Option<Profile>> {
    read_autostart_at(&autostart_path(uid), true)
}

fn read_autostart_at(path: &Path, require_root: bool) -> Result<Option<Profile>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    if require_root {
        process::ensure_root_file(path)?;
    }
    let mut config = String::new();
    std::fs::File::open(path)?
        .take((MAX_REQUEST_BYTES + 1) as u64)
        .read_to_string(&mut config)?;
    Ok(Some(Profile::from_toml(&config)?))
}

/// `start_saved` için test edilebilir karar fonksiyonu: boot farklı UID'e aitse autostart'a düşer (Y04).
#[cfg(test)]
fn select_saved_profile_for_uid(
    uid: u32,
    boot_path: &Path,
    autostart_path: &Path,
) -> Result<Option<Profile>> {
    if let Some(boot) = read_boot_profile_at(boot_path, false)?
        && boot.uid == uid
    {
        return Ok(Some(boot.profile));
    }
    read_autostart_at(autostart_path, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_provider_selection_respects_explicit_choice_and_legacy_fallback() {
        let mut wg_explicit = Profile {
            hybrid_vpn: true,
            wireguard: true,
            openvpn: false,
            ..Profile::default()
        };
        wg_explicit.normalize();
        // Even when both OpenVPN and WireGuard are ready, explicit WireGuard must win (Y05)
        assert_eq!(
            resolve_hybrid_provider(&wg_explicit, true, true).unwrap(),
            VpnProvider::WireGuard
        );
        // If explicit WireGuard is NOT ready, do NOT silently switch to OpenVPN!
        assert!(resolve_hybrid_provider(&wg_explicit, false, true).is_err());

        // Legacy ambiguous profile (wireguard=false, openvpn=false) uses documented fallback (OpenVPN first)
        let legacy = Profile {
            hybrid_vpn: true,
            wireguard: false,
            openvpn: false,
            ..Profile::default()
        };
        assert_eq!(
            resolve_hybrid_provider(&legacy, true, true).unwrap(),
            VpnProvider::OpenVpn
        );
        assert_eq!(
            resolve_hybrid_provider(&legacy, true, false).unwrap(),
            VpnProvider::WireGuard
        );
        assert!(resolve_hybrid_provider(&legacy, false, false).is_err());
    }

    #[test]
    fn start_saved_falls_through_to_caller_autostart_when_boot_belongs_to_another_uid() {
        let dir = tempfile::tempdir().unwrap();
        let boot_path = dir.path().join("boot-profile.json");
        let auto_1001 = dir.path().join("autostart-1001.toml");

        let boot_p = Profile {
            traffic_mode: TrafficMode::System,
            ..Profile::default()
        };
        let bytes = serialize_boot_profile_checked(1000, &boot_p).unwrap();
        process::atomic_write(&boot_path, &bytes, 0o600).unwrap();

        let auto_p = Profile {
            traffic_mode: TrafficMode::Split,
            ..Profile::default()
        };
        let toml_text = serialize_autostart_profile_checked(&auto_p).unwrap();
        process::atomic_write(&auto_1001, toml_text.as_bytes(), 0o600).unwrap();

        let chosen_1000 = select_saved_profile_for_uid(1000, &boot_path, &auto_1001)
            .unwrap()
            .unwrap();
        assert_eq!(chosen_1000.traffic_mode, TrafficMode::System);

        let chosen_1001 = select_saved_profile_for_uid(1001, &boot_path, &auto_1001)
            .unwrap()
            .unwrap();
        assert_eq!(chosen_1001.traffic_mode, TrafficMode::Split);
    }

    #[test]
    fn boot_and_autostart_serialization_enforces_reader_size_limits_before_write() {
        let mut huge = Profile::default();
        for i in 0..400 {
            huge.custom_dns_records.insert(
                format!("very-long-subdomain-entry-number-{i}.example.org")
                    .parse()
                    .unwrap(),
                "2001:0db8:85a3:0000:0000:8a2e:0370:7334".into(),
            );
        }
        // If serialized size exceeds MAX_REQUEST_BYTES / MAX_BOOT_BYTES, it must be rejected BEFORE writing
        let json_len = serde_json::to_vec(&BootProfile {
            uid: 1000,
            profile: huge.clone(),
        })
        .unwrap()
        .len();
        if json_len <= MAX_BOOT_BYTES {
            // Ensure an actually oversized profile fails
            for i in 400..1500 {
                huge.custom_dns_records.insert(
                    format!("very-long-subdomain-entry-number-{i}.example.org")
                        .parse()
                        .unwrap(),
                    "2001:0db8:85a3:0000:0000:8a2e:0370:7334".into(),
                );
            }
        }
        assert!(serialize_boot_profile_checked(1000, &huge).is_err());
        assert!(serialize_autostart_profile_checked(&huge).is_err());
    }

    #[tokio::test]
    async fn intent_generation_cancels_pending_watchdog_after_stop() {
        let control = Control::new((1000, 1000));
        let (expected_gen, mut intent_rx) = {
            let st = control.data.lock().await;
            (st.intent_gen, st.intent_tx.subscribe())
        };
        let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let started_clone = started.clone();
        let data_clone = control.data.clone();
        {
            let mut bg = control.bg_tasks.lock().await;
            bg.spawn(async move {
                tokio::select! {
                    _ = intent_rx.wait_for(|&g| g != expected_gen) => return,
                    _ = tokio::time::sleep(Duration::from_millis(120)) => {}
                }
                if data_clone.lock().await.intent_gen != expected_gen {
                    return;
                }
                started_clone.store(true, std::sync::atomic::Ordering::SeqCst);
            });
        }
        // User calls Stop after 20ms -> bumps intent_gen
        tokio::time::sleep(Duration::from_millis(20)).await;
        control.data.lock().await.bump_intent();
        tokio::time::sleep(Duration::from_millis(150)).await;
        let mut bg = control.bg_tasks.lock().await;
        while bg.join_next().await.is_some() {}
        assert!(!started.load(std::sync::atomic::Ordering::SeqCst));
    }
}
