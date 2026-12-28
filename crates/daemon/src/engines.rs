use crate::{
    network::{
        BYPASS_MASK, DESYNC_MARK, HOST_SYN_MARK, PROBE_SYN_MARK, QUIC_TAG_MARK, QUIC_TTL1_MARK,
        http_proxy::probe_socks5_ready,
        iptables::{self, Isolated},
    },
    process::{self, FileGuard, RUNTIME, stop_child},
};
use anyhow::{Context, Result, ensure};
use spodpi_core::{
    config::{DpiMethod, DpiPlan, EngineKind, QuicMode, Strategy},
    domain::Domain,
};
use std::{
    collections::BTreeSet,
    fs,
    net::{Ipv4Addr, SocketAddr, TcpListener},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    process::Child,
    time::{Instant, sleep},
};

const HOST_TABLE: &str = "spodpi_dpi";
const PROBE_TABLE: &str = "spodpi_probe";
const LISTS_SUBDIR: &str = "lists";
const TCP_PORTS_NFT: &str = "80, 443, 2053, 2083, 2087, 2096, 8080, 8443, 8880";
pub(crate) const TCP_PORTS_NFQWS: &str = "80,443,2053,2083,2087,2096,8080,8443,8880";
const VOICE_UDP_PORTS_NFT: &str = "3478-3479, 19294-19344, 50000-65535";
const VOICE_UDP_PORTS_NFQWS: &str = "3478-3479,19294-19344,50000-65535";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    Host,
    Probe,
}

impl Scope {
    fn table(self) -> &'static str {
        match self {
            Self::Host => HOST_TABLE,
            Self::Probe => PROBE_TABLE,
        }
    }

    pub fn queue(self) -> u16 {
        match self {
            Self::Host => 42147,
            Self::Probe => 42148,
        }
    }

    pub fn list(self) -> &'static str {
        match self {
            Self::Host => "hosts",
            Self::Probe => "probe-hosts",
        }
    }
}

#[derive(Clone, Copy)]
pub struct EngineConfig<'a> {
    pub domains: &'a BTreeSet<Domain>,
    pub ipset: &'a [String],
    pub strategy: Strategy,
    pub dpi_method: Option<DpiMethod>,
    pub custom_dpi_args: &'a str,
    pub quic_mode: QuicMode,
    pub scope: Scope,
    pub account: (u32, u32),
    pub unfiltered: bool,
}

#[derive(Clone, Copy)]
pub struct EngineStatus {
    pub running: bool,
    pub proxy_port: Option<u16>,
}

pub trait Engine: Send {
    async fn start(config: EngineConfig<'_>) -> Result<Self>
    where
        Self: Sized;
    async fn stop(&mut self) -> Result<()>;
    fn status(&mut self) -> Result<EngineStatus>;
    async fn test(
        &mut self,
        targets: &[String],
        account: (u32, u32),
    ) -> Result<crate::strategy::Score> {
        let status = self.status()?;
        ensure!(status.running, "Test motoru çalışmıyor");
        crate::strategy::probe(targets, status.proxy_port, account).await
    }
}

pub enum RunningEngine {
    Zapret(Zapret),
    ByeDpi(ByeDpi),
    Isolated(Isolated),
}

impl RunningEngine {
    pub async fn start(kind: EngineKind, config: EngineConfig<'_>) -> Result<Self> {
        ensure!(
            config.unfiltered || !config.domains.is_empty() || !config.ipset.is_empty(),
            "Boş alan adı veya IP hedef listesi"
        );
        match kind {
            EngineKind::Zapret if !config.unfiltered && iptables::configured()? => {
                Ok(Self::Isolated(Isolated::start(config).await?))
            }
            EngineKind::Zapret => Self::start_native_zapret(config).await,
            EngineKind::ByeDpi => Ok(Self::ByeDpi(ByeDpi::start(config).await?)),
        }
    }

    pub async fn start_native_zapret(config: EngineConfig<'_>) -> Result<Self> {
        Zapret::start(config).await.map(Self::Zapret)
    }

    pub async fn stop(&mut self) -> Result<()> {
        match self {
            Self::Zapret(engine) => engine.stop().await,
            Self::ByeDpi(engine) => engine.stop().await,
            Self::Isolated(engine) => engine.stop().await,
        }
    }

    pub fn status(&mut self) -> Result<EngineStatus> {
        match self {
            Self::Zapret(engine) => engine.status(),
            Self::ByeDpi(engine) => engine.status(),
            Self::Isolated(engine) => engine.status(),
        }
    }

    pub async fn test(
        &mut self,
        targets: &[String],
        account: (u32, u32),
    ) -> Result<crate::strategy::Score> {
        match self {
            Self::Zapret(engine) => engine.test(targets, account).await,
            Self::ByeDpi(engine) => engine.test(targets, account).await,
            Self::Isolated(engine) => engine.test(targets, account).await,
        }
    }
}

pub struct ActiveEngines {
    primary: Option<RunningEngine>,
    applications: Option<ByeDpi>,
}

impl ActiveEngines {
    pub fn preflight(plan: DpiPlan) -> Result<()> {
        match plan {
            DpiPlan::Legacy(kind) => {
                process::pinned_engine(kind)?;
            }
            DpiPlan::System => {
                process::pinned_engine(EngineKind::Zapret)?;
                process::tool("nft")?;
            }
            DpiPlan::Split {
                services,
                applications,
            } => {
                if services {
                    process::pinned_engine(EngineKind::Zapret)?;
                    process::tool("nft")?;
                }
                if applications {
                    process::pinned_engine(EngineKind::ByeDpi)?;
                }
            }
            DpiPlan::DnsOnly | DpiPlan::TunnelOnly => {}
        }
        Ok(())
    }

    pub async fn start(plan: DpiPlan, config: EngineConfig<'_>) -> Result<Self> {
        ensure!(
            !matches!(
                plan,
                DpiPlan::Split {
                    services: false,
                    applications: false
                }
            ),
            "{}",
            spodpi_core::config::ProfileError::Empty
        );
        if plan.starts_nfqws() {
            validate_custom_dpi_args(config.custom_dpi_args)?;
        }
        let unfiltered = EngineConfig {
            unfiltered: true,
            ..config
        };
        let mut primary = match plan {
            DpiPlan::Legacy(kind) => Some(RunningEngine::start(kind, config).await?),
            DpiPlan::System => Some(RunningEngine::start_native_zapret(unfiltered).await?),
            DpiPlan::Split { services: true, .. } => {
                Some(RunningEngine::start_native_zapret(config).await?)
            }
            DpiPlan::Split {
                services: false, ..
            }
            | DpiPlan::DnsOnly
            | DpiPlan::TunnelOnly => None,
        };
        let applications = if matches!(
            plan,
            DpiPlan::Split {
                applications: true,
                ..
            }
        ) {
            match ByeDpi::start(unfiltered).await {
                Ok(engine) => Some(engine),
                Err(error) => {
                    if let Some(engine) = &mut primary {
                        let _ = engine.stop().await;
                    }
                    return Err(error);
                }
            }
        } else {
            None
        };
        Ok(Self {
            primary,
            applications,
        })
    }

    pub fn dpi_active(&self) -> bool {
        self.primary.is_some() || self.applications.is_some()
    }

    pub fn isolated(&self) -> bool {
        matches!(self.primary, Some(RunningEngine::Isolated(_)))
    }

    pub async fn stop(&mut self) -> Result<()> {
        let primary = match &mut self.primary {
            Some(engine) => engine.stop().await,
            None => Ok(()),
        };
        let applications = match &mut self.applications {
            Some(engine) => engine.stop().await,
            None => Ok(()),
        };
        primary.and(applications)
    }

    pub fn status(&mut self) -> Result<EngineStatus> {
        let mut status = EngineStatus {
            running: true,
            proxy_port: None,
        };
        if let Some(engine) = &mut self.primary {
            status = engine.status()?;
        }
        if let Some(engine) = &mut self.applications {
            let app_status = engine.status()?;
            status.running &= app_status.running;
            status.proxy_port = app_status.proxy_port;
        }
        Ok(status)
    }
}

pub struct Zapret {
    child: Child,
    scope: Scope,
    backlog: Backlog,
    list_path: Option<PathBuf>,
    ipset_path: Option<PathBuf>,
}

impl Engine for Zapret {
    async fn start(config: EngineConfig<'_>) -> Result<Self> {
        let program = process::pinned_engine(EngineKind::Zapret)?;
        let scope = config.scope;
        let queue = scope.queue();
        let _ = process::tool("nft")?;
        validate_custom_dpi_args(config.custom_dpi_args)?;
        ensure!(!queue_ready(queue), "NFQUEUE {queue} zaten kullanımda");
        let list = hostlist(&config)?;
        let mut list_guard = list.as_ref().map(|p| FileGuard::new(PathBuf::from(p)));
        let ipset = ipset_file(&config)?;
        let mut ipset_guard = ipset.as_ref().map(|p| FileGuard::new(PathBuf::from(p)));
        ensure!(
            config.unfiltered || list.is_some() || ipset.is_some(),
            "nfqws için geçerli alan adı veya IP hedefi bulunamadı"
        );
        let args = nfqws_command_args(&config, list.as_deref(), ipset.as_deref())?;
        let mut child = process::command(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .context("nfqws başlatılamadı")?;
        let stderr = process::stderr_tail(&mut child);
        let mut engine = Self {
            child,
            scope,
            backlog: Backlog::default(),
            list_path: list.map(PathBuf::from),
            ipset_path: ipset.map(PathBuf::from),
        };
        let result = async {
            wait_ready(&mut engine.child, || async { queue_ready(queue) }).await?;
            let batch = native_rules(&config);
            process::nft_batch(&batch).await
        }
        .await;
        if let Err(error) = result {
            let _ = stop_child(&mut engine.child).await;
            return Err(process::startup_error(error, stderr).await);
        }
        if let Some(g) = &mut list_guard {
            g.defuse();
        }
        if let Some(g) = &mut ipset_guard {
            g.defuse();
        }
        Ok(engine)
    }

    async fn stop(&mut self) -> Result<()> {
        let rules = remove_table(self.scope.table()).await;
        let process = stop_child(&mut self.child).await;
        if let Some(path) = self.list_path.take() {
            let _ = fs::remove_file(path);
        }
        if let Some(path) = self.ipset_path.take() {
            let _ = fs::remove_file(path);
        }
        rules.and(process)
    }

    fn status(&mut self) -> Result<EngineStatus> {
        let running = self.child.try_wait()?.is_none()
            && queue_sample(self.scope.queue())
                .is_some_and(|sample| self.backlog.progresses(sample, Instant::now()));
        Ok(EngineStatus {
            running,
            proxy_port: None,
        })
    }
}

fn native_rules(config: &EngineConfig<'_>) -> String {
    let scope = config.scope;
    let table = scope.table();
    let queue = scope.queue();
    let uid = config.account.0;
    let scope_match = match scope {
        Scope::Host => format!("meta skuid != {uid}"),
        Scope::Probe => format!("meta skuid {uid}"),
    };
    let ip_only_split = !config.unfiltered && config.domains.is_empty() && !config.ipset.is_empty();
    let quic_rule = if ip_only_split {
        // Yalnız IP seçiminde filtresiz/alan-adı bazlı QUIC kuralı kurulmaz (Y01).
        String::new()
    } else {
        match (config.quic_mode, config.unfiltered, scope) {
            (QuicMode::Off, _, _) | (_, _, Scope::Probe) => String::new(),
            (QuicMode::Block, true, Scope::Host) => format!(
                "add rule inet {table} output oifname != \"lo\" {scope_match} meta mark & {BYPASS_MASK:#x} == 0 udp dport 443 reject\n"
            ),
            (QuicMode::Block, false, Scope::Host) => quic_block_rules(table, &scope_match, queue),
            (QuicMode::Desync, _, Scope::Host) => format!(
                "add rule inet {table} output oifname != \"lo\" {scope_match} meta mark & {BYPASS_MASK:#x} == 0 udp dport 443 ct original packets 1-6 queue num {queue} bypass\n"
            ),
        }
    };
    let discord_voice_rule = if needs_discord_voice(config) {
        format!(
            "add rule inet {table} output oifname != \"lo\" {scope_match} meta mark & {BYPASS_MASK:#x} == 0 udp dport {{ {VOICE_UDP_PORTS_NFT} }} ct original packets 1-6 queue num {queue} bypass\n"
        )
    } else {
        String::new()
    };
    let mut handshake = String::new();
    let custom_needs_syn = validate_custom_dpi_args(config.custom_dpi_args)
        .unwrap_or_default()
        .iter()
        .any(|arg| arg.starts_with("--wssize=") || arg.starts_with("--dpi-desync-autottl="));
    if custom_needs_syn
        || nfqws_method_args(config)
            .iter()
            .any(|arg| arg.starts_with("--wssize=") || arg.starts_with("--dpi-desync-autottl="))
    {
        // HOST_SYN_MARK ve PROBE_SYN_MARK VPN_BYPASS_MARK ile tamamen ayrıktır (Y19).
        let bit = match scope {
            Scope::Host => HOST_SYN_MARK,
            Scope::Probe => PROBE_SYN_MARK,
        };
        handshake = format!(
            "add rule inet {table} output oifname != \"lo\" {scope_match} meta mark & {BYPASS_MASK:#x} == 0 tcp dport {{ {TCP_PORTS_NFT} }} tcp flags & (syn|ack) == syn ct mark set ct mark | {bit:#x}\nadd rule inet {table} input iifname != {{ \"lo\", \"spodpi-ovpn\", \"spodpi-wg\" }} ct direction reply ct mark & {bit:#x} != 0 tcp sport {{ {TCP_PORTS_NFT} }} tcp flags & (syn|ack) == (syn|ack) queue num {queue} bypass\n"
        );
    }
    format!(
        "create table inet {table}\nadd chain inet {table} spodpi_owned\nadd chain inet {table} output {{ type filter hook output priority mangle; policy accept; }}\nadd chain inet {table} input {{ type filter hook input priority mangle; policy accept; }}\n{handshake}add rule inet {table} output oifname != \"lo\" {scope_match} meta mark & {BYPASS_MASK:#x} == 0 tcp dport {{ {TCP_PORTS_NFT} }} ct original packets 1-12 queue num {queue} bypass\n{quic_rule}{discord_voice_rule}"
    )
}

pub struct ByeDpi {
    child: Child,
    port: u16,
    hostlist: Option<String>,
}

impl Engine for ByeDpi {
    async fn start(config: EngineConfig<'_>) -> Result<Self> {
        let program = process::pinned_engine(EngineKind::ByeDpi)?;
        // İç motor her zaman loopback'e (127.0.0.1) bağlanır; LAN paylaşımı LanSocksBridge ile yapılır (Y13).
        for attempt in 1..=3 {
            let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
                .local_addr()?
                .port();
            let list = hostlist(&config)?;
            let mut list_guard = list.as_ref().map(|p| FileGuard::new(PathBuf::from(p)));
            let mut command = process::command(&program);
            process::unprivileged(&mut command, config.account.0, config.account.1);
            command.args(["--ip", "127.0.0.1", "--port", &port.to_string()]);
            if let Some(list) = &list {
                command.args(["--hosts", list]);
            }
            command.args(ciadpi_method_args(&config));
            if list.is_some() {
                command.arg("--auto=none");
            }
            let mut child = command
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .context("ciadpi başlatılamadı")?;
            let stderr = process::stderr_tail(&mut child);
            let probe_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            let ready = wait_ready(&mut child, || async {
                probe_socks5_ready(probe_addr).await
            })
            .await;
            if let Err(error) = ready {
                let _ = stop_child(&mut child).await;
                let error = process::startup_error(error, stderr).await;
                if attempt < 3
                    && error
                        .to_string()
                        .to_ascii_lowercase()
                        .contains("address already in use")
                {
                    continue;
                }
                return Err(error);
            }
            if let Some(g) = &mut list_guard {
                g.defuse();
            }
            return Ok(Self {
                child,
                port,
                hostlist: list,
            });
        }
        unreachable!()
    }

    async fn stop(&mut self) -> Result<()> {
        let result = stop_child(&mut self.child).await;
        remove_hostlist(self.hostlist.as_deref());
        result
    }

    fn status(&mut self) -> Result<EngineStatus> {
        let running = self.child.try_wait()?.is_none();
        Ok(EngineStatus {
            running,
            proxy_port: running.then_some(self.port),
        })
    }
}

// nfqws v72 supports hostlist-selected original TTL modification. Drop those
// packets in the following base chain after the NFQUEUE verdict. Preserve an
// original TTL of one across classification using a temporary packet mark.
fn quic_block_rules(table: &str, scope_match: &str, queue: u16) -> String {
    let select = format!(
        "oifname != \"lo\" {scope_match} meta mark & {BYPASS_MASK:#x} == 0 udp dport 443 @th,64,8 & 0xc0 == 0xc0"
    );
    let mut rules = format!(
        "add chain inet {table} quic_verdict {{ type filter hook output priority mangle + 1; policy accept; }}\n"
    );
    use std::fmt::Write;
    let vpn_marks = BYPASS_MASK & !DESYNC_MARK;
    let clear_ttl1 = !QUIC_TTL1_MARK;
    let clear_tag = !QUIC_TAG_MARK;
    let classified = format!(
        "oifname != \"lo\" meta mark & {vpn_marks:#x} == 0 udp dport 443 @th,64,8 & 0xc0 == 0xc0 meta mark & {QUIC_TAG_MARK:#x} != 0"
    );
    for (family, field, address_type) in [
        ("ip", "ip ttl", "ipv4_addr"),
        ("ip6", "ip6 hoplimit", "ipv6_addr"),
    ] {
        let set = format!("quic_blocked_{family}");
        let flow = format!("{family} saddr . udp sport . {family} daddr");
        writeln!(rules, "add set inet {table} {set} {{ type {address_type} . inet_service . {address_type}; flags dynamic,timeout; timeout 2s; size 4096; }}").unwrap();
        writeln!(rules, "add rule inet {table} output {select} {field} 1 meta mark set meta mark | {QUIC_TTL1_MARK:#x} {field} set 2").unwrap();
        writeln!(
            rules,
            "add rule inet {table} quic_verdict {classified} {field} 1 add @{set} {{ {flow} }}"
        )
        .unwrap();
        writeln!(
            rules,
            "add rule inet {table} quic_verdict {classified} {field} 1 drop"
        )
        .unwrap();
        writeln!(rules, "add rule inet {table} quic_verdict {classified} meta mark & {DESYNC_MARK:#x} != 0 {flow} @{set} drop").unwrap();
        writeln!(rules, "add rule inet {table} quic_verdict {classified} meta mark & {QUIC_TTL1_MARK:#x} != 0 {field} 2 {field} set 1 meta mark set meta mark & {clear_ttl1:#x}").unwrap();
    }
    writeln!(rules, "add rule inet {table} output {select} meta mark set meta mark | {QUIC_TAG_MARK:#x} queue num {queue} bypass").unwrap();
    writeln!(
        rules,
        "add rule inet {table} quic_verdict {classified} meta mark set meta mark & {clear_tag:#x}"
    )
    .unwrap();
    rules
}

fn nfqws_method_args(config: &EngineConfig<'_>) -> &'static [&'static str] {
    match config.dpi_method {
        None => match config.strategy {
            Strategy::Split => &["--dpi-desync=multisplit", "--dpi-desync-split-pos=2"],
            Strategy::Disorder => &["--dpi-desync=multidisorder", "--dpi-desync-split-pos=2"],
        },
        Some(method) => match method {
            DpiMethod::MultisplitSni => {
                &["--dpi-desync=multisplit", "--dpi-desync-split-pos=2,sniext"]
            }
            DpiMethod::MultidisorderMidsld => &[
                "--dpi-desync=multidisorder",
                "--dpi-desync-split-pos=1,midsld",
            ],
            DpiMethod::FakeMultisplitBadseq => &[
                "--dpi-desync=fake,multisplit",
                "--dpi-desync-split-pos=1,midsld",
                "--dpi-desync-fooling=badseq",
                "--dpi-desync-repeats=6",
                "--dpi-desync-fake-tls-mod=rnd,rndsni",
            ],
            DpiMethod::FakeMultidisorderBadseq => &[
                "--dpi-desync=fake,multidisorder",
                "--dpi-desync-split-pos=1,midsld",
                "--dpi-desync-fooling=badseq",
                "--dpi-desync-repeats=6",
                "--dpi-desync-fake-tls-mod=rnd,rndsni",
            ],
            DpiMethod::FakeMultisplitMd5sig => &[
                "--dpi-desync=fake,multisplit",
                "--dpi-desync-split-pos=2,sniext",
                "--dpi-desync-fooling=md5sig",
                "--dpi-desync-repeats=6",
            ],
            DpiMethod::FakeMultidisorderMd5sig => &[
                "--dpi-desync=fake,multidisorder",
                "--dpi-desync-split-pos=2,midsld",
                "--dpi-desync-fooling=md5sig",
                "--dpi-desync-repeats=6",
            ],
            DpiMethod::FakeAutottlMultisplit => &[
                "--dpi-desync=fake,multisplit",
                "--dpi-desync-split-pos=1,sniext",
                "--dpi-desync-autottl=2:3-20",
                "--dpi-desync-fooling=badseq,md5sig",
                "--dpi-desync-fake-tls-mod=rnd,dupsid,rndsni",
            ],
            DpiMethod::FakeAutottlMultidisorder => &[
                "--dpi-desync=fake,multidisorder",
                "--dpi-desync-split-pos=1,midsld",
                "--dpi-desync-autottl=2:3-20",
                "--dpi-desync-fooling=ts",
                "--dpi-desync-fake-tls-mod=rnd,rndsni,padencap",
            ],
            DpiMethod::FakedsplitBadseq => &[
                "--dpi-desync=fakedsplit",
                "--dpi-desync-split-pos=midsld",
                "--dpi-desync-fooling=badseq",
                "--dpi-desync-repeats=4",
            ],
            DpiMethod::FakeddisorderBadseqMd5 => &[
                "--dpi-desync=fakeddisorder",
                "--dpi-desync-split-pos=midsld",
                "--dpi-desync-fooling=badseq,md5sig",
                "--dpi-desync-repeats=4",
            ],
            DpiMethod::HostfakesplitCloudflare => &[
                "--dpi-desync=hostfakesplit",
                "--dpi-desync-hostfakesplit-mod=host=www.cloudflare.com",
                "--dpi-desync-hostfakesplit-midhost=midsld",
                "--dpi-desync-fooling=badseq",
            ],
            DpiMethod::SeqovlMultisplit => &[
                "--dpi-desync=multisplit",
                "--dpi-desync-split-seqovl=1",
                "--dpi-desync-split-pos=2,midsld",
            ],
            DpiMethod::Ttl4FakeMultisplit => &[
                "--dpi-desync=fake,multisplit",
                "--dpi-desync-ttl=4",
                "--dpi-desync-split-pos=1,sniext",
                "--dpi-desync-repeats=6",
                "--dpi-desync-fake-tls-mod=rnd,rndsni",
            ],
            DpiMethod::WssizeMultidisorder => &[
                "--wssize=1:6",
                "--dpi-desync=multidisorder",
                "--dpi-desync-split-pos=1,sniext",
                "--hostcase",
                "--domcase",
            ],
            DpiMethod::DatanoackFakeDisorder => &[
                "--dpi-desync=fake,multidisorder",
                "--dpi-desync-split-pos=1,midsld",
                "--dpi-desync-fooling=datanoack,badseq",
                "--dpi-desync-repeats=6",
                "--dpi-desync-fake-tls-mod=rnd,rndsni,padencap",
            ],
        },
    }
}

fn ciadpi_method_args(config: &EngineConfig<'_>) -> &'static [&'static str] {
    match config.dpi_method {
        None => match config.strategy {
            Strategy::Split => &["--split", "2"],
            Strategy::Disorder => &["--disorder", "2"],
        },
        Some(method) => match method {
            DpiMethod::MultisplitSni => &["--split", "2", "--split", "1+s"],
            DpiMethod::MultidisorderMidsld => &["--disorder", "1", "--disorder", "0+sm"],
            DpiMethod::FakeMultisplitBadseq => &[
                "--fake",
                "-1",
                "--ttl",
                "6",
                "--fake-sni",
                "www.cloudflare.com",
                "--split",
                "1+s",
            ],
            DpiMethod::FakeMultidisorderBadseq => &[
                "--fake",
                "-1",
                "--ttl",
                "6",
                "--fake-sni",
                "www.cloudflare.com",
                "--disorder",
                "1+s",
            ],
            DpiMethod::FakeMultisplitMd5sig => {
                &["--fake", "-1", "--md5sig", "--split", "2", "--split", "1+s"]
            }
            DpiMethod::FakeMultidisorderMd5sig => &[
                "--fake",
                "-1",
                "--md5sig",
                "--disorder",
                "2",
                "--disorder",
                "0+sm",
            ],
            DpiMethod::FakeAutottlMultisplit => &[
                "--fake",
                "-1",
                "--ttl",
                "5",
                "--md5sig",
                "--fake-tls-mod",
                "rand",
                "--split",
                "1+s",
            ],
            DpiMethod::FakeAutottlMultidisorder => &[
                "--fake",
                "-1",
                "--ttl",
                "5",
                "--fake-tls-mod",
                "rand",
                "--disorder",
                "0+sm",
            ],
            DpiMethod::FakedsplitBadseq => &["--oob", "1+s", "--split", "2"],
            DpiMethod::FakeddisorderBadseqMd5 => &["--disoob", "1+s", "--md5sig"],
            DpiMethod::HostfakesplitCloudflare => &[
                "--fake",
                "-1",
                "--fake-sni",
                "www.cloudflare.com",
                "--mod-http",
                "h,d",
                "--split",
                "0+sm",
            ],
            DpiMethod::SeqovlMultisplit => &["--tlsrec", "1+s", "--split", "2"],
            DpiMethod::Ttl4FakeMultisplit => &[
                "--fake",
                "-1",
                "--ttl",
                "4",
                "--split",
                "1+s",
                "--udp-fake",
                "2",
            ],
            DpiMethod::WssizeMultidisorder => {
                &["--tlsrec", "1+s", "--disorder", "1", "--mod-http", "h,d,r"]
            }
            DpiMethod::DatanoackFakeDisorder => &[
                "--fake",
                "-1",
                "--ttl",
                "5",
                "--md5sig",
                "--tlsrec",
                "1+s",
                "--disorder",
                "0+sm",
                "--udp-fake",
                "3",
            ],
        },
    }
}

fn needs_discord_voice(config: &EngineConfig<'_>) -> bool {
    config.scope == Scope::Host
        && (config.unfiltered
            || config
                .domains
                .iter()
                .any(|domain| domain.as_str() == "discord.com"))
}

const ALLOWED_NFQWS_BOOL_FLAGS: &[&str] = &[
    "--hostcase",
    "--domcase",
    "--hostnospace",
    "--methodeol",
    "--unixeol",
    "--hostdot",
    "--hosttab",
];

const ALLOWED_NFQWS_KV_FLAGS: &[&str] = &[
    "--dpi-desync",
    "--dpi-desync-repeats",
    "--dpi-desync-skip-nosni",
    "--dpi-desync-split-pos",
    "--dpi-desync-split-seqovl",
    "--dpi-desync-split-http-req",
    "--dpi-desync-split-tls",
    "--dpi-desync-fooling",
    "--dpi-desync-ttl",
    "--dpi-desync-ttl6",
    "--dpi-desync-autottl",
    "--dpi-desync-autottl6",
    "--dpi-desync-badseq-increment",
    "--dpi-desync-badseq-ack-increment",
    "--dpi-desync-any-protocol",
    "--dpi-desync-cutoff",
    "--dpi-desync-start",
    "--dpi-desync-fake-tls-mod",
    "--dpi-desync-fake-http-mod",
    "--dpi-desync-fake-quic-mod",
    "--dpi-desync-hostfakesplit-mod",
    "--dpi-desync-hostfakesplit-midhost",
    "--dpi-desync-fakedsplit-mod",
    "--dpi-desync-udplen-increment",
    "--wssize",
    "--wssize-cutoff",
    "--hostpad",
    "--hostspell",
    "--orig-ttl",
    "--orig-ttl6",
    "--orig-autottl",
    "--orig-autottl6",
    "--orig-mod-start",
    "--orig-mod-cutoff",
];

/// Özel DPI motor seçeneklerini sıkı beyaz liste ve değer doğrulamasıyla ayrıştırır (O08).
pub fn validate_custom_dpi_args(raw: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for token in raw.split_whitespace() {
        ensure!(
            out.len() < 16,
            "Özel DPI seçenekleri en fazla 16 parametre içerebilir"
        );
        ensure!(
            token.len() <= 96 && !token.chars().any(char::is_control),
            "Özel DPI seçeneği geçersiz veya çok uzun: {token}"
        );
        ensure!(
            token.starts_with("--"),
            "Özel DPI seçeneklerinde kısa bayraklara izin verilmiyor: {token}"
        );
        if let Some((key, val)) = token.split_once('=') {
            let key_lower = key.to_ascii_lowercase();
            ensure!(
                ALLOWED_NFQWS_KV_FLAGS.contains(&key_lower.as_str()),
                "Desteklenmeyen veya yönetilen DPI seçeneğine izin verilmiyor: {key}"
            );
            ensure!(
                !val.is_empty()
                    && val.bytes().all(|b| {
                        b.is_ascii_alphanumeric()
                            || matches!(b, b',' | b':' | b'-' | b'_' | b'.' | b'+' | b'=')
                    }),
                "Özel DPI seçeneği değeri geçersiz: {token}"
            );
            // Sayısal aralık kontrolleri
            if matches!(
                key_lower.as_str(),
                "--dpi-desync-repeats"
                    | "--dpi-desync-ttl"
                    | "--dpi-desync-ttl6"
                    | "--orig-ttl"
                    | "--orig-ttl6"
            ) {
                let n: u32 = val
                    .parse()
                    .with_context(|| format!("{key} sayısal bir değer olmalı"))?;
                let max = if key_lower.ends_with("repeats") {
                    20
                } else {
                    255
                };
                ensure!(
                    (1..=max).contains(&n),
                    "{key} değeri 1..={max} aralığında olmalı"
                );
            }
            out.push(format!("{key_lower}={val}"));
        } else {
            let key_lower = token.to_ascii_lowercase();
            ensure!(
                ALLOWED_NFQWS_BOOL_FLAGS.contains(&key_lower.as_str()),
                "Desteklenmeyen veya yönetilen DPI seçeneğine izin verilmiyor: {token}"
            );
            out.push(key_lower);
        }
    }
    Ok(out)
}

pub fn nfqws_command_args(
    config: &EngineConfig<'_>,
    list: Option<&str>,
    ipset: Option<&str>,
) -> Result<Vec<String>> {
    let custom = validate_custom_dpi_args(config.custom_dpi_args)?;
    let mut args = vec![
        format!("--qnum={}", config.scope.queue()),
        "--user=spodpi".into(),
    ];

    // Yalnız IP seçili bölünmüş modda ASLA filtresiz TCP veya QUIC profili üretme (Y01)!
    let ip_only_split = !config.unfiltered && list.is_none() && ipset.is_some();
    if ip_only_split {
        let ipset_path = ipset.expect("checked");
        args.extend([
            format!("--filter-tcp={TCP_PORTS_NFQWS}"),
            format!("--dpi-desync-fwmark={DESYNC_MARK:#x}"),
        ]);
        args.extend(
            nfqws_method_args(config)
                .iter()
                .map(|value| (*value).to_owned()),
        );
        args.extend(custom);
        args.push(format!("--ipset={ipset_path}"));
        return Ok(args);
    }

    args.extend([
        format!("--filter-tcp={TCP_PORTS_NFQWS}"),
        "--filter-l7=http,tls".into(),
        format!("--dpi-desync-fwmark={DESYNC_MARK:#x}"),
    ]);
    args.extend(
        nfqws_method_args(config)
            .iter()
            .map(|value| (*value).to_owned()),
    );
    args.extend(custom.iter().cloned());
    if let Some(list) = list {
        args.push(format!("--hostlist={list}"));
    }
    let needs_quic_desync = config.scope == Scope::Host
        && (config.quic_mode == QuicMode::Desync
            || (config.quic_mode == QuicMode::Block && !config.unfiltered));
    if needs_quic_desync {
        args.extend([
            "--new".into(),
            "--filter-udp=443".into(),
            "--filter-l7=quic".into(),
        ]);
        if config.quic_mode == QuicMode::Block {
            args.push("--orig-ttl=1".into());
        } else {
            args.extend(["--dpi-desync=fake".into(), "--dpi-desync-repeats=6".into()]);
        }
        if let Some(list) = list {
            args.push(format!("--hostlist={list}"));
        }
    }
    if needs_discord_voice(config) {
        args.extend([
            "--new".into(),
            format!("--filter-udp={VOICE_UDP_PORTS_NFQWS}"),
            "--filter-l7=discord,stun".into(),
            "--dpi-desync=fake".into(),
            "--dpi-desync-repeats=6".into(),
            format!("--dpi-desync-fwmark={DESYNC_MARK:#x}"),
        ]);
    }
    if let Some(ipset_path) = ipset {
        args.extend([
            "--new".into(),
            format!("--filter-tcp={TCP_PORTS_NFQWS}"),
            format!("--dpi-desync-fwmark={DESYNC_MARK:#x}"),
        ]);
        args.extend(
            nfqws_method_args(config)
                .iter()
                .map(|value| (*value).to_owned()),
        );
        args.extend(custom);
        args.push(format!("--ipset={ipset_path}"));
    }
    Ok(args)
}

fn private_lists_dir(base_runtime: &Path, account: (u32, u32)) -> Result<PathBuf> {
    let dir = base_runtime.join(LISTS_SUBDIR);
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o750))?;
    if unsafe { libc::geteuid() } == 0 {
        use std::ffi::CString;
        if let Ok(c_dir) = CString::new(dir.as_os_str().as_encoded_bytes()) {
            let _ = unsafe { libc::chown(c_dir.as_ptr(), 0, account.1) };
        }
    }
    Ok(dir)
}

fn write_private_engine_file(
    base_runtime: &Path,
    filename: &str,
    contents: &[u8],
    account: (u32, u32),
) -> Result<PathBuf> {
    let dir = private_lists_dir(base_runtime, account)?;
    let path = dir.join(filename);
    // 0640 + root:spodpi_gid -> diğer yerel kullanıcılar seçili alan/IP listelerini okuyamaz (Y17).
    process::atomic_write(&path, contents, 0o640)?;
    if unsafe { libc::geteuid() } == 0 {
        use std::ffi::CString;
        if let Ok(c_path) = CString::new(path.as_os_str().as_encoded_bytes()) {
            let _ = unsafe { libc::chown(c_path.as_ptr(), 0, account.1) };
        }
    }
    Ok(path)
}

fn hostlist(config: &EngineConfig<'_>) -> Result<Option<String>> {
    if config.unfiltered || (config.domains.is_empty() && !config.ipset.is_empty()) {
        Ok(None)
    } else {
        ensure!(!config.domains.is_empty(), "Boş alan adı listesi");
        write_hostlist(config).map(Some)
    }
}

fn ipset_file(config: &EngineConfig<'_>) -> Result<Option<String>> {
    if config.unfiltered || config.ipset.is_empty() {
        return Ok(None);
    }
    let mut content = String::new();
    for entry in config.ipset {
        let trimmed = entry.trim();
        let valid =
            trimmed.parse::<std::net::IpAddr>().is_ok() || trimmed.parse::<ipnet::IpNet>().is_ok();
        if valid {
            content.push_str(trimmed);
            content.push('\n');
        }
    }
    if content.is_empty() {
        return Ok(None);
    }
    let path = write_private_engine_file(
        Path::new(RUNTIME),
        &format!("ipset-{}", config.scope.list()),
        content.as_bytes(),
        config.account,
    )?;
    Ok(Some(
        path.to_str().context("ipset yolu UTF-8 değil")?.to_owned(),
    ))
}

fn remove_hostlist(path: Option<&str>) {
    if let Some(path) = path {
        let _ = fs::remove_file(path);
    }
}

pub fn write_hostlist(config: &EngineConfig<'_>) -> Result<String> {
    let mut contents = String::new();
    for domain in config.domains {
        contents.push_str(domain.as_str());
        contents.push('\n');
    }
    let path = write_private_engine_file(
        Path::new(RUNTIME),
        config.scope.list(),
        contents.as_bytes(),
        config.account,
    )?;
    Ok(path.to_string_lossy().into_owned())
}

fn queue_ready(queue: u16) -> bool {
    queue_sample(queue).is_some()
}

#[derive(Clone, Copy)]
struct QueueSample {
    pending: u32,
    processed: u32,
}

fn queue_sample(queue: u16) -> Option<QueueSample> {
    let queues = fs::read_to_string("/proc/net/netfilter/nfnetlink_queue").ok()?;
    queues.lines().find_map(|line| parse_sample(line, queue))
}

fn parse_sample(line: &str, queue: u16) -> Option<QueueSample> {
    let mut fields = line.split_whitespace();
    if fields.next()?.parse::<u16>().ok()? != queue {
        return None;
    }
    let pending = fields.nth(1)?.parse::<u32>().ok()?;
    let userspace_drops = fields.nth(3)?.parse::<u32>().ok()?;
    let sequence = fields.next()?.parse::<u32>().ok()?;
    Some(QueueSample {
        pending,
        processed: sequence.wrapping_sub(userspace_drops).wrapping_sub(pending),
    })
}

#[derive(Default)]
struct Backlog(Option<(u32, Instant)>);

impl Backlog {
    fn progresses(&mut self, sample: QueueSample, now: Instant) -> bool {
        if sample.pending == 0 {
            self.0 = None;
        } else if let Some((processed, since)) = self.0
            && processed == sample.processed
        {
            return now.duration_since(since) < Duration::from_secs(2);
        } else {
            self.0 = Some((sample.processed, now));
        }
        true
    }
}

async fn wait_ready<F, Fut>(child: &mut Child, mut ready: F) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        ensure!(
            child.try_wait()?.is_none(),
            "Motor başlatma sırasında kapandı"
        );
        if ready().await {
            sleep(Duration::from_millis(30)).await;
            ensure!(
                child.try_wait()?.is_none(),
                "Motor başlatma sırasında kapandı"
            );
            return Ok(());
        }
        ensure!(Instant::now() < deadline, "Motor hazır duruma gelmedi");
        sleep(Duration::from_millis(50)).await;
    }
}

pub async fn remove_table(table: &str) -> Result<()> {
    if process::tool("nft").is_err() {
        return Ok(());
    }
    let ownership =
        process::output("nft", &["list", "chain", "inet", table, "spodpi_owned"]).await?;
    let error = String::from_utf8_lossy(&ownership.stderr);
    if !ownership.status.success() && error.contains("No such file or directory") {
        return Ok(());
    }
    ensure!(ownership.status.success(), "nft: {error}");
    let output = process::output("nft", &["delete", "table", "inet", table]).await?;
    let error = String::from_utf8_lossy(&output.stderr);
    ensure!(
        output.status.success() || error.contains("No such file or directory"),
        "nft: {error}"
    );
    Ok(())
}

pub async fn cleanup() -> Result<()> {
    let probe = remove_table(PROBE_TABLE).await;
    let host = remove_table(HOST_TABLE).await;
    for dir in [Path::new(RUNTIME), &Path::new(RUNTIME).join(LISTS_SUBDIR)] {
        for name in ["hosts", "probe-hosts", "ipset-hosts", "ipset-probe-hosts"] {
            let _ = fs::remove_file(dir.join(name));
        }
    }
    probe.and(host)
}

#[cfg(test)]
mod tests {
    use super::{
        ActiveEngines, Backlog, Duration, Engine, EngineConfig, EngineStatus, Instant, Scope,
        nfqws_command_args, parse_sample, validate_custom_dpi_args, write_private_engine_file,
    };
    use crate::network::{HOST_SYN_MARK, PROBE_SYN_MARK};
    use crate::strategy::Score;
    use spodpi_core::{
        config::{DpiMethod, DpiPlan, QuicMode, Strategy},
        domain::Domain,
    };
    use std::{collections::BTreeSet, os::unix::fs::PermissionsExt};

    #[test]
    fn queue_with_stalled_verdicts_expires_but_idle_queue_stays_healthy() {
        let sample = parse_sample("42147 123 12 2 65531 0 0 100 1", 42147).unwrap();
        let idle = parse_sample("42147 123 0 2 65531 0 0 100 1", 42147).unwrap();
        assert!(parse_sample("42148 123 0 2 65531 0 0 100 1", 42147).is_none());
        let now = Instant::now();
        let mut backlog = Backlog::default();
        assert!(backlog.progresses(sample, now));
        assert!(!backlog.progresses(sample, now + Duration::from_secs(2)));
        assert!(backlog.progresses(idle, now + Duration::from_secs(3)));
    }

    #[test]
    fn every_dpi_method_renders_valid_nfqws_command_arguments() {
        let domains = BTreeSet::from(["discord.com".parse::<Domain>().unwrap()]);
        for method in DpiMethod::ALL {
            let args = nfqws_command_args(
                &EngineConfig {
                    domains: &domains,
                    ipset: &[],
                    strategy: Strategy::Split,
                    dpi_method: Some(method),
                    custom_dpi_args: "",
                    quic_mode: QuicMode::Desync,
                    scope: Scope::Host,
                    account: (1000, 1000),
                    unfiltered: true,
                },
                None,
                None,
            )
            .unwrap();
            assert!(args.iter().any(|arg| arg.starts_with("--dpi-desync=")));
            assert!(args.iter().any(|arg| arg == "--filter-udp=443"));
            assert!(
                args.iter()
                    .any(|arg| arg == "--filter-udp=3478-3479,19294-19344,50000-65535")
            );
            assert!(args.iter().any(|arg| arg == "--filter-l7=discord,stun"));
        }
    }

    #[test]
    fn split_ip_only_emits_only_ipset_profile_without_unfiltered_tcp_or_quic() {
        let empty_domains = BTreeSet::new();
        let ipset = ["162.159.128.0/24".to_owned()];
        let config = EngineConfig {
            domains: &empty_domains,
            ipset: &ipset,
            strategy: Strategy::Split,
            dpi_method: Some(DpiMethod::MultisplitSni),
            custom_dpi_args: "",
            quic_mode: QuicMode::Block,
            scope: Scope::Host,
            account: (1000, 1000),
            unfiltered: false,
        };
        let args =
            nfqws_command_args(&config, None, Some("/run/spodpi/lists/ipset-hosts")).unwrap();
        assert!(
            args.iter()
                .any(|a| a == "--ipset=/run/spodpi/lists/ipset-hosts")
        );
        assert!(!args.iter().any(|a| a == "--new"));
        assert!(!args.iter().any(|a| a == "--filter-udp=443"));
        assert!(!args.iter().any(|a| a == "--filter-l7=quic"));

        let rules = super::native_rules(&config);
        assert!(!rules.contains("quic_verdict"));
    }

    #[test]
    fn split_block_tags_selected_quic_and_scopes_syn_ack_with_disjoint_probe_mark() {
        let domains = BTreeSet::from(["selected.example".parse().unwrap()]);
        let mut config = EngineConfig {
            domains: &domains,
            ipset: &[],
            strategy: Strategy::Split,
            dpi_method: Some(DpiMethod::WssizeMultidisorder),
            custom_dpi_args: "",
            quic_mode: QuicMode::Block,
            scope: Scope::Host,
            account: (1000, 1000),
            unfiltered: false,
        };
        let args = nfqws_command_args(&config, Some("/hosts"), None).unwrap();
        let quic = args.split(|arg| arg == "--new").nth(1).unwrap();
        assert!(quic.iter().any(|arg| arg == "--orig-ttl=1"));
        assert!(quic.iter().any(|arg| arg == "--hostlist=/hosts"));
        assert!(!quic.iter().any(|arg| arg == "--dpi-desync=fake"));
        let host = super::native_rules(&config);
        assert!(host.contains("ip6 hoplimit 1 drop"));
        assert!(host.contains(&format!("ct mark & {HOST_SYN_MARK:#x} != 0")));
        config.scope = Scope::Probe;
        let probe = super::native_rules(&config);
        assert!(probe.contains(&format!("ct mark & {PROBE_SYN_MARK:#x} != 0")));
        assert!(!probe.contains("ct mark & 0x800000 != 0"));
        assert!(!probe.contains("quic_verdict"));
    }

    #[test]
    fn custom_dpi_args_allowlist_accepts_safe_flags_and_rejects_managed_or_unknown() {
        let ok = validate_custom_dpi_args(
            "--dpi-desync=fake,multisplit --dpi-desync-ttl=4 --hostcase --wssize=1:6",
        )
        .unwrap();
        assert_eq!(ok.len(), 4);

        for bad in [
            "--new --dpi-desync=fake",
            "--dpi-desync-fwmark=0x1",
            "--filter-tcp=80",
            "--hostlist=/etc/passwd",
            "--ipset=/tmp/a",
            "-q 1",
            "-u root",
            "--lua-init=/tmp/x.lua",
            "--dpi-desync-ttl=0",
            "--dpi-desync-repeats=999",
            "--unknown-flag=1",
        ] {
            assert!(
                validate_custom_dpi_args(bad).is_err(),
                "expected rejection for: {bad}"
            );
        }
    }

    #[tokio::test]
    async fn tunnel_only_plan_starts_no_dpi_engine_and_reports_dpi_inactive() {
        assert!(ActiveEngines::preflight(DpiPlan::TunnelOnly).is_ok());
        let empty = BTreeSet::new();
        let mut active = ActiveEngines::start(
            DpiPlan::TunnelOnly,
            EngineConfig {
                domains: &empty,
                ipset: &[],
                strategy: Strategy::Split,
                dpi_method: None,
                custom_dpi_args: "",
                quic_mode: QuicMode::Block,
                scope: Scope::Host,
                account: (1000, 1000),
                unfiltered: false,
            },
        )
        .await
        .unwrap();
        assert!(!active.dpi_active());
        assert!(active.status().unwrap().running);
        active.stop().await.unwrap();
    }

    #[test]
    fn private_hostlist_dir_and_files_block_other_users() {
        let tmp = tempfile::tempdir().unwrap();
        let path =
            write_private_engine_file(tmp.path(), "hosts", b"example.com\n", (1000, 1000)).unwrap();
        let dir_mode = std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let file_mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode & 0o007, 0, "dir must not be world-accessible");
        assert_eq!(file_mode & 0o007, 0, "file must not be world-readable");
    }

    struct MockEngine {
        running: bool,
        events: Vec<&'static str>,
    }

    impl Engine for MockEngine {
        async fn start(config: EngineConfig<'_>) -> anyhow::Result<Self> {
            anyhow::ensure!(!config.domains.is_empty(), "empty fixture");
            Ok(Self {
                running: true,
                events: vec!["start"],
            })
        }

        async fn stop(&mut self) -> anyhow::Result<()> {
            self.events.push("stop");
            self.running = false;
            Ok(())
        }

        fn status(&mut self) -> anyhow::Result<EngineStatus> {
            self.events.push("status");
            Ok(EngineStatus {
                running: self.running,
                proxy_port: None,
            })
        }

        async fn test(
            &mut self,
            targets: &[String],
            _account: (u32, u32),
        ) -> anyhow::Result<Score> {
            anyhow::ensure!(self.running && !targets.is_empty(), "test engine inactive");
            self.events.push("test");
            Ok(Score::default())
        }
    }

    #[tokio::test]
    async fn mock_engine_exercises_engine_contract_without_network_access() {
        let domain: Domain = "target.example".parse().unwrap();
        let domains = BTreeSet::from([domain.clone()]);
        let mut engine = MockEngine::start(EngineConfig {
            domains: &domains,
            ipset: &[],
            strategy: Strategy::Split,
            dpi_method: None,
            custom_dpi_args: "",
            quic_mode: QuicMode::Block,
            scope: Scope::Probe,
            account: (1000, 1000),
            unfiltered: false,
        })
        .await
        .unwrap();
        assert!(engine.status().unwrap().running);
        engine
            .test(&[domain.as_str().to_owned()], (1000, 1000))
            .await
            .unwrap();
        engine.stop().await.unwrap();
        assert!(!engine.status().unwrap().running);
        assert!(
            engine
                .test(&[domain.as_str().to_owned()], (1000, 1000))
                .await
                .is_err()
        );
        assert_eq!(engine.events, ["start", "status", "test", "stop", "status"]);
    }
}
