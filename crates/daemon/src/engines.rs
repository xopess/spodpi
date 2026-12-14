use crate::network::iptables::{self, Isolated};
use crate::process::{self, RUNTIME};
use anyhow::{Context, Result, ensure};
use spodpi_core::{
    config::{DpiMethod, DpiPlan, EngineKind, QuicMode, Strategy},
    domain::Domain,
};
use std::{
    collections::BTreeSet,
    fs,
    net::{Ipv4Addr, TcpListener},
    path::Path,
    process::Stdio,
    time::Duration,
};
use tokio::{
    process::Child,
    time::{Instant, sleep},
};

const HOST_TABLE: &str = "spodpi_dpi";
const PROBE_TABLE: &str = "spodpi_probe";
use crate::network::{BYPASS_MASK, DESYNC_MARK};
use crate::process::stop_child;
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
    pub strategy: Strategy,
    pub dpi_method: Option<DpiMethod>,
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
        domains: &[Domain],
        account: (u32, u32),
    ) -> Result<crate::strategy::Score> {
        let status = self.status()?;
        ensure!(status.running, "Test motoru çalışmıyor");
        crate::strategy::probe(domains, status.proxy_port, account).await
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
            config.unfiltered || !config.domains.is_empty(),
            "Boş alan adı listesi"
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
        domains: &[Domain],
        account: (u32, u32),
    ) -> Result<crate::strategy::Score> {
        match self {
            Self::Zapret(engine) => engine.test(domains, account).await,
            Self::ByeDpi(engine) => engine.test(domains, account).await,
            Self::Isolated(engine) => engine.test(domains, account).await,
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
            DpiPlan::DnsOnly => {}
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
            | DpiPlan::DnsOnly => None,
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
}

impl Engine for Zapret {
    async fn start(config: EngineConfig<'_>) -> Result<Self> {
        let program = process::pinned_engine(EngineKind::Zapret)?;
        let scope = config.scope;
        let queue = scope.queue();
        let _ = process::tool("nft")?;
        ensure!(!queue_ready(queue), "NFQUEUE {queue} zaten kullanımda");
        let list = hostlist(&config)?;
        let mut child = process::command(program)
            .args(nfqws_command_args(&config, list.as_deref()))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .inspect_err(|_| remove_hostlist(list.as_deref()))
            .context("nfqws başlatılamadı")?;
        let stderr = process::stderr_tail(&mut child);
        let mut engine = Self {
            child,
            scope,
            backlog: Backlog::default(),
        };
        let result = async {
            wait_ready(&mut engine.child, || async { queue_ready(queue) }).await?;
            let batch = native_rules(&config);
            process::nft_batch(&batch).await
        }
        .await;
        if let Err(error) = result {
            let _ = stop_child(&mut engine.child).await;
            remove_hostlist(list.as_deref());
            return Err(process::startup_error(error, stderr).await);
        }
        Ok(engine)
    }

    async fn stop(&mut self) -> Result<()> {
        let rules = remove_table(self.scope.table()).await;
        let process = stop_child(&mut self.child).await;
        let _ = fs::remove_file(Path::new(RUNTIME).join(self.scope.list()));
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
    let quic_rule = match (config.quic_mode, config.unfiltered, scope) {
        (QuicMode::Off, _, _) | (_, _, Scope::Probe) => String::new(),
        (QuicMode::Block, true, Scope::Host) => format!(
            "add rule inet {table} output oifname != \"lo\" {scope_match} meta mark & {BYPASS_MASK:#x} == 0 udp dport 443 reject\n"
        ),
        (QuicMode::Block, false, Scope::Host) => quic_block_rules(table, &scope_match, queue),
        (QuicMode::Desync, _, Scope::Host) => format!(
            "add rule inet {table} output oifname != \"lo\" {scope_match} meta mark & {BYPASS_MASK:#x} == 0 udp dport 443 ct original packets 1-6 queue num {queue} bypass\n"
        ),
    };
    let discord_voice_rule = if needs_discord_voice(config) {
        format!(
            "add rule inet {table} output oifname != \"lo\" {scope_match} meta mark & {BYPASS_MASK:#x} == 0 udp dport {{ {VOICE_UDP_PORTS_NFT} }} ct original packets 1-6 queue num {queue} bypass\n"
        )
    } else {
        String::new()
    };
    let mut handshake = String::new();
    if nfqws_method_args(config)
        .iter()
        .any(|arg| arg.starts_with("--wssize=") || arg.starts_with("--dpi-desync-autottl="))
    {
        let bit = match scope {
            Scope::Host => 0x00400000,
            Scope::Probe => 0x00800000,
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
        for attempt in 1..=3 {
            let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
                .local_addr()?
                .port();
            let list = hostlist(&config)?;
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
                .inspect_err(|_| remove_hostlist(list.as_deref()))
                .context("ciadpi başlatılamadı")?;
            let stderr = process::stderr_tail(&mut child);
            let ready = wait_ready(&mut child, || async {
                tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                    .await
                    .is_ok()
            })
            .await;
            if let Err(error) = ready {
                let _ = stop_child(&mut child).await;
                remove_hostlist(list.as_deref());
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
    // Reassembled Initials are reinjected from nfqws's socket. Carry
    // classification across reinjection, independently of its UID and fwmark.
    let vpn_marks = BYPASS_MASK & !DESYNC_MARK;
    let classified = format!(
        "oifname != \"lo\" meta mark & {vpn_marks:#x} == 0 udp dport 443 @th,64,8 & 0xc0 == 0xc0 meta mark & 0x02000000 != 0"
    );
    for (family, field, address_type) in [
        ("ip", "ip ttl", "ipv4_addr"),
        ("ip6", "ip6 hoplimit", "ipv6_addr"),
    ] {
        let set = format!("quic_blocked_{family}");
        let flow = format!("{family} saddr . udp sport . {family} daddr");
        writeln!(rules, "add set inet {table} {set} {{ type {address_type} . inet_service . {address_type}; flags dynamic,timeout; timeout 2s; size 4096; }}").unwrap();
        writeln!(rules, "add rule inet {table} output {select} {field} 1 meta mark set meta mark | 0x01000000 {field} set 2").unwrap();
        // Only the first fragment of a reassembled ClientHello is tagged.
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
        writeln!(rules, "add rule inet {table} quic_verdict {classified} meta mark & 0x01000000 != 0 {field} 2 {field} set 1 meta mark set meta mark & 0xfeffffff").unwrap();
    }
    writeln!(rules, "add rule inet {table} output {select} meta mark set meta mark | 0x02000000 queue num {queue} bypass").unwrap();
    writeln!(
        rules,
        "add rule inet {table} quic_verdict {classified} meta mark set meta mark & 0xfdffffff"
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

pub fn nfqws_command_args(config: &EngineConfig<'_>, list: Option<&str>) -> Vec<String> {
    let mut args = vec![
        format!("--qnum={}", config.scope.queue()),
        "--user=spodpi".into(),
        format!("--filter-tcp={TCP_PORTS_NFQWS}"),
        "--filter-l7=http,tls".into(),
        format!("--dpi-desync-fwmark={DESYNC_MARK:#x}"),
    ];
    args.extend(
        nfqws_method_args(config)
            .iter()
            .map(|value| (*value).to_owned()),
    );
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
    args
}

fn hostlist(config: &EngineConfig<'_>) -> Result<Option<String>> {
    if config.unfiltered {
        Ok(None)
    } else {
        ensure!(!config.domains.is_empty(), "Boş alan adı listesi");
        write_hostlist(config).map(Some)
    }
}

fn remove_hostlist(path: Option<&str>) {
    if let Some(path) = path {
        let _ = fs::remove_file(path);
    }
}

pub fn write_hostlist(config: &EngineConfig<'_>) -> Result<String> {
    let path = Path::new(RUNTIME).join(config.scope.list());
    let mut contents = String::new();
    for domain in config.domains {
        contents.push_str(domain.as_str());
        contents.push('\n');
    }
    process::atomic_write(&path, contents.as_bytes(), 0o644)?;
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
    probe.and(host)
}

#[cfg(test)]
mod tests {
    use super::{
        Backlog, Duration, Engine, EngineConfig, EngineStatus, Instant, Scope, nfqws_command_args,
        parse_sample,
    };
    use crate::strategy::Score;
    use spodpi_core::{
        config::{DpiMethod, QuicMode, Strategy},
        domain::Domain,
    };
    use std::collections::BTreeSet;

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
                    strategy: Strategy::Split,
                    dpi_method: Some(method),
                    quic_mode: QuicMode::Desync,
                    scope: Scope::Host,
                    account: (1000, 1000),
                    unfiltered: true,
                },
                None,
            );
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
    fn split_block_tags_selected_quic_and_scopes_syn_ack_to_each_queue() {
        let domains = BTreeSet::from(["selected.example".parse().unwrap()]);
        let mut config = EngineConfig {
            domains: &domains,
            strategy: Strategy::Split,
            dpi_method: Some(DpiMethod::WssizeMultidisorder),
            quic_mode: QuicMode::Block,
            scope: Scope::Host,
            account: (1000, 1000),
            unfiltered: false,
        };
        let args = nfqws_command_args(&config, Some("/hosts"));
        let quic = args.split(|arg| arg == "--new").nth(1).unwrap();
        assert!(quic.iter().any(|arg| arg == "--orig-ttl=1"));
        assert!(quic.iter().any(|arg| arg == "--hostlist=/hosts"));
        assert!(!quic.iter().any(|arg| arg == "--dpi-desync=fake"));
        let host = super::native_rules(&config);
        assert!(host.contains("ip6 hoplimit 1 drop"));
        assert!(host.contains("ct mark & 0x400000 != 0"));
        config.scope = Scope::Probe;
        let probe = super::native_rules(&config);
        assert!(probe.contains("ct mark & 0x800000 != 0"));
        assert!(!probe.contains("quic_verdict"));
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
            domains: &[Domain],
            _account: (u32, u32),
        ) -> anyhow::Result<Score> {
            anyhow::ensure!(self.running && !domains.is_empty(), "test engine inactive");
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
            strategy: Strategy::Split,
            dpi_method: None,
            quic_mode: QuicMode::Block,
            scope: Scope::Probe,
            account: (1000, 1000),
            unfiltered: false,
        })
        .await
        .unwrap();
        assert!(engine.status().unwrap().running);
        engine
            .test(std::slice::from_ref(&domain), (1000, 1000))
            .await
            .unwrap();
        engine.stop().await.unwrap();
        assert!(!engine.status().unwrap().running);
        assert!(engine.test(&[domain], (1000, 1000)).await.is_err());
        assert_eq!(engine.events, ["start", "status", "test", "stop", "status"]);
    }
}
