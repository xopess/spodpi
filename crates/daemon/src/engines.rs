use crate::network::iptables::{self, Isolated};
use crate::process::{self, RUNTIME};
use anyhow::{Context, Result, ensure};
use spodpi_core::{
    config::{EngineKind, Strategy},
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
const DESYNC_MARK: &str = "0x40000000";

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

pub struct EngineConfig<'a> {
    pub domains: &'a BTreeSet<Domain>,
    pub strategy: Strategy,
    pub scope: Scope,
    pub account: (u32, u32),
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
        ensure!(!config.domains.is_empty(), "Boş alan adı listesi");
        match kind {
            EngineKind::Zapret if iptables::configured()? => {
                Ok(Self::Isolated(Isolated::start(config).await?))
            }
            EngineKind::Zapret => Ok(Self::Zapret(Zapret::start(config).await?)),
            EngineKind::ByeDpi => Ok(Self::ByeDpi(ByeDpi::start(config).await?)),
        }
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

pub struct Zapret {
    child: Child,
    scope: Scope,
    backlog: Backlog,
}

impl Engine for Zapret {
    async fn start(config: EngineConfig<'_>) -> Result<Self> {
        let program = process::pinned_engine(EngineKind::Zapret)?;
        let scope = config.scope;
        let table = scope.table();
        let queue = scope.queue();
        let _ = process::tool("nft")?;
        ensure!(!queue_ready(queue), "NFQUEUE {queue} zaten kullanımda");
        let list = write_hostlist(&config)?;
        let child = process::command(program)
            .args(nfqws_command_args(&config, list.clone()))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .context("nfqws başlatılamadı")?;
        let mut engine = Self {
            child,
            scope,
            backlog: Backlog::default(),
        };
        let result = async {
            wait_ready(&mut engine.child, || async { queue_ready(queue) }).await?;
            let uid = config.account.0;
            let scope_match = match scope {
                Scope::Host => format!("meta skuid != {uid}"),
                Scope::Probe => format!("meta skuid {uid}"),
            };
            let batch = format!(
                "create table inet {table}\nadd chain inet {table} spodpi_owned\nadd chain inet {table} output {{ type filter hook output priority mangle; policy accept; }}\n                 add rule inet {table} output oifname != \"lo\" {scope_match} meta mark & {DESYNC_MARK} == 0 tcp dport {{ 80, 443 }} ct original packets 1-12 queue num {queue} bypass\n"
            );
            process::nft_batch(&batch).await
        }.await;
        if let Err(error) = result {
            let _ = stop_child(&mut engine.child).await;
            let _ = fs::remove_file(list);
            return Err(error);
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

pub struct ByeDpi {
    child: Child,
    port: u16,
    scope: Scope,
}

impl Engine for ByeDpi {
    async fn start(config: EngineConfig<'_>) -> Result<Self> {
        let program = process::pinned_engine(EngineKind::ByeDpi)?;
        let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
            .local_addr()?
            .port();
        let list = write_hostlist(&config)?;
        let mode = match config.strategy {
            Strategy::Split => "--split",
            Strategy::Disorder => "--disorder",
        };
        let mut command = process::command(program);
        process::unprivileged(&mut command, config.account.0, config.account.1);
        let mut child = command
            .args([
                "--ip",
                "127.0.0.1",
                "--port",
                &port.to_string(),
                "--hosts",
                &list,
                mode,
                "2",
                "--auto=none",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .context("ciadpi başlatılamadı")?;
        let ready = wait_ready(&mut child, || async {
            tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .is_ok()
        })
        .await;
        if let Err(error) = ready {
            let _ = stop_child(&mut child).await;
            let _ = fs::remove_file(list);
            return Err(error);
        }
        Ok(Self {
            child,
            port,
            scope: config.scope,
        })
    }

    async fn stop(&mut self) -> Result<()> {
        let result = stop_child(&mut self.child).await;
        let _ = fs::remove_file(Path::new(RUNTIME).join(self.scope.list()));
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

pub fn nfqws_command_args(config: &EngineConfig<'_>, list: String) -> Vec<String> {
    let mode = match config.strategy {
        Strategy::Split => "multisplit",
        Strategy::Disorder => "multidisorder",
    };
    vec![
        format!("--qnum={}", config.scope.queue()),
        "--user=spodpi".into(),
        format!("--hostlist={list}"),
        "--filter-tcp=80,443".into(),
        "--filter-l7=http,tls".into(),
        format!("--dpi-desync={mode}"),
        "--dpi-desync-split-pos=2".into(),
        format!("--dpi-desync-fwmark={DESYNC_MARK}"),
    ]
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

async fn stop_child(child: &mut Child) -> Result<()> {
    if child.try_wait()?.is_none() {
        child.kill().await?;
    }
    Ok(())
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
        Backlog, Duration, Engine, EngineConfig, EngineStatus, Instant, Scope, parse_sample,
    };
    use crate::strategy::Score;
    use spodpi_core::{config::Strategy, domain::Domain};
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
            scope: Scope::Probe,
            account: (1000, 1000),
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
