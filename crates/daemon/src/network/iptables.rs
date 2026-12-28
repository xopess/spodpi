use crate::{
    engines::{Engine, EngineConfig, EngineStatus, Scope, nfqws_command_args, write_hostlist},
    process::{self, ETC},
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use spodpi_core::config::EngineKind;
use std::{
    fs,
    io::ErrorKind,
    net::{Ipv4Addr, SocketAddrV4},
    os::unix::fs::MetadataExt,
    path::Path,
    process::Stdio,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    sync::Semaphore,
    task::{JoinHandle, JoinSet},
    time::{sleep, timeout},
};

const NAMESPACE: &str = "spodpi-egress";
const PATH: &str = "/run/netns/spodpi-egress";
const TAG: &str = "spodpi-owned";
const TOOLS: [&str; 2] = ["iptables-nft", "ip6tables-nft"];

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    proxy_address: Ipv4Addr,
}

impl Settings {
    fn read() -> Result<Option<Self>> {
        let path = Path::new(ETC).join("iptables.toml");
        match fs::symlink_metadata(&path) {
            Ok(_) => process::ensure_root_file(&path)?,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        }
        let settings: Self = toml::from_str(&fs::read_to_string(path)?)?;
        ensure!(
            settings.proxy_address.is_private() || settings.proxy_address.is_link_local(),
            "Ağ ad alanı proxy adresi özel veya bağlantı yerel IPv4 adresi olmalı"
        );
        Ok(Some(settings))
    }
}

pub fn configured() -> Result<bool> {
    Ok(Settings::read()?.is_some())
}

fn verify_namespace() -> Result<()> {
    let path = Path::new(PATH);
    process::ensure_root_file(path)?;
    let local = fs::metadata("/proc/self/ns/net")?;
    let isolated = fs::metadata(path)?;
    ensure!(
        isolated.ino() != local.ino() || isolated.dev() != local.dev(),
        "iptables-nft için ayrı bir ağ ad alanı gerekli"
    );
    Ok(())
}

fn command(program: &Path) -> Result<Command> {
    let mut command = process::command(process::tool("ip")?);
    command.args(["netns", "exec", NAMESPACE]).arg(program);
    Ok(command)
}

fn chain(scope: Scope) -> &'static str {
    match scope {
        Scope::Host => "SPODPI_DPI",
        Scope::Probe => "SPODPI_PROBE",
    }
}

async fn iptables(tool: &str, args: &[&str]) -> Result<std::process::Output> {
    Ok(timeout(
        Duration::from_secs(4),
        command(&process::tool(tool)?)?
            .args(["-w", "2", "-t", "mangle"])
            .args(args)
            .output(),
    )
    .await??)
}

async fn rule(tool: &str, args: &[&str]) -> Result<()> {
    let output = iptables(tool, args).await?;
    ensure!(
        output.status.success(),
        "{tool}: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

fn jump<'a>(op: &'a str, uid: &'a str, chain: &'a str) -> [&'a str; 12] {
    [
        op,
        "OUTPUT",
        "-m",
        "owner",
        "--uid-owner",
        uid,
        "-m",
        "comment",
        "--comment",
        TAG,
        "-j",
        chain,
    ]
}

async fn install(scope: Scope, uid: u32) -> Result<()> {
    let chain = chain(scope);
    let queue = scope.queue().to_string();
    let uid = uid.to_string();
    for tool in TOOLS {
        rule(tool, &["-N", chain]).await?;
        if let Err(error) = rule(tool, &["-A", chain, "-m", "comment", "--comment", TAG]).await {
            let _ = rule(tool, &["-X", chain]).await;
            return Err(error);
        }
        rule(
            tool,
            &[
                "-A",
                chain,
                "-p",
                "tcp",
                "-m",
                "multiport",
                "--dports",
                crate::engines::TCP_PORTS_NFQWS,
                "-m",
                "connbytes",
                "--connbytes",
                "1:12",
                "--connbytes-dir",
                "original",
                "--connbytes-mode",
                "packets",
                "-m",
                "mark",
                "!",
                "--mark",
                "0x40000000/0x40000000",
                "-j",
                "NFQUEUE",
                "--queue-num",
                &queue,
                "--queue-bypass",
            ],
        )
        .await?;
        rule(tool, &jump("-A", &uid, chain)).await?;
    }
    Ok(())
}

async fn remove_family(tool: &str, chain: &str, uid: &str) -> Result<()> {
    let ownership = iptables(tool, &["-C", chain, "-m", "comment", "--comment", TAG]).await?;
    if ownership.status.code() == Some(1) {
        return Ok(());
    }
    ensure!(
        ownership.status.success(),
        "{tool}: {}",
        String::from_utf8_lossy(&ownership.stderr)
    );
    if iptables(tool, &jump("-C", uid, chain))
        .await?
        .status
        .success()
    {
        rule(tool, &jump("-D", uid, chain)).await?;
    }
    rule(tool, &["-F", chain]).await?;
    rule(tool, &["-X", chain]).await
}

async fn remove(scope: Scope, uid: u32) -> Result<()> {
    let chain = chain(scope);
    let uid = uid.to_string();
    let ipv4 = remove_family(TOOLS[0], chain, &uid).await;
    let ipv6 = remove_family(TOOLS[1], chain, &uid).await;
    ipv4.and(ipv6)
}

pub struct Isolated {
    nfqws: Child,
    proxy: Child,
    bridge: JoinHandle<()>,
    scope: Scope,
    uid: u32,
    port: u16,
}

impl Engine for Isolated {
    async fn start(config: EngineConfig<'_>) -> Result<Self> {
        let settings =
            Settings::read()?.context("iptables-nft ağ ad alanı yapılandırması eksik")?;
        verify_namespace()?;
        for tool in TOOLS {
            process::tool(tool)?;
        }
        let nfqws = process::pinned_engine(EngineKind::Zapret)?;
        let ciadpi = process::pinned_engine(EngineKind::ByeDpi)?;
        let setpriv = process::tool("setpriv")?;
        let namespace_port = match config.scope {
            Scope::Host => 42171,
            Scope::Probe => 42172,
        };
        let endpoint = SocketAddrV4::new(settings.proxy_address, namespace_port);
        let bridge = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = bridge.local_addr()?.port();
        let mut proxy_command = command(&setpriv)?;
        let mut nfqws_command = command(&nfqws)?;
        let list = write_hostlist(&config)?;
        let nfqws_args = nfqws_command_args(&config, Some(&list), None)?;
        let mut nfqws = nfqws_command
            .args(nfqws_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .inspect_err(|_| {
                let _ = fs::remove_file(&list);
            })
            .context("nfqws başlatılamadı")?;
        let (uid, gid) = config.account;
        let nfqws_stderr = process::stderr_tail(&mut nfqws);
        let proxy = proxy_command
            .args([
                "--reuid",
                &uid.to_string(),
                "--regid",
                &gid.to_string(),
                "--clear-groups",
                "--",
            ])
            .arg(ciadpi)
            .args([
                "--ip",
                &settings.proxy_address.to_string(),
                "--port",
                &namespace_port.to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn();
        let mut proxy = match proxy {
            Ok(child) => child,
            Err(error) => {
                let _ = stop(&mut nfqws).await;
                let _ = fs::remove_file(list);
                return Err(error.into());
            }
        };
        let proxy_stderr = process::stderr_tail(&mut proxy);
        let result = async {
            timeout(Duration::from_secs(3), async {
                loop {
                    ensure!(
                        proxy.try_wait()?.is_none() && nfqws.try_wait()?.is_none(),
                        "Ağ ad alanındaki motor başlatılamadı"
                    );
                    if timeout(Duration::from_millis(100), TcpStream::connect(endpoint))
                        .await
                        .is_ok_and(|result| result.is_ok())
                    {
                        break;
                    }
                    sleep(Duration::from_millis(75)).await;
                }
                Ok::<_, anyhow::Error>(())
            })
            .await
            .context("Ağ ad alanı proxy adresine erişilemiyor")??;
            install(config.scope, uid).await
        }
        .await;
        if let Err(error) = result {
            let _ = stop(&mut nfqws).await;
            let _ = stop(&mut proxy).await;
            let error = process::startup_error(error, nfqws_stderr).await;
            let error = process::startup_error(error, proxy_stderr).await;
            let _ = remove(config.scope, uid).await;
            let _ = fs::remove_file(list);
            return Err(error);
        }
        Ok(Self {
            nfqws,
            proxy,
            bridge: tokio::spawn(forward(bridge, endpoint)),
            scope: config.scope,
            uid,
            port,
        })
    }

    async fn stop(&mut self) -> Result<()> {
        self.bridge.abort();
        let rules = remove(self.scope, self.uid).await;
        let nfqws = stop(&mut self.nfqws).await;
        let proxy = stop(&mut self.proxy).await;
        let _ = fs::remove_file(Path::new(process::RUNTIME).join(self.scope.list()));
        rules.and(nfqws).and(proxy)
    }

    fn status(&mut self) -> Result<EngineStatus> {
        let running = !self.bridge.is_finished()
            && self.nfqws.try_wait()?.is_none()
            && self.proxy.try_wait()?.is_none();
        Ok(EngineStatus {
            running,
            proxy_port: running.then_some(self.port),
        })
    }
}

use crate::process::stop_child as stop;

async fn forward(listener: TcpListener, endpoint: SocketAddrV4) {
    let limit = std::sync::Arc::new(Semaphore::new(256));
    let mut tasks = JoinSet::new();
    while let Ok((mut inbound, _)) = listener.accept().await {
        while tasks.try_join_next().is_some() {}
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        tasks.spawn(async move {
            let _permit = permit;
            if let Ok(Ok(mut outbound)) =
                timeout(Duration::from_secs(4), TcpStream::connect(endpoint)).await
            {
                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
            }
        });
    }
}

pub async fn cleanup() -> Result<()> {
    // /etc/spodpi/iptables.toml silinmiş olsa bile sahipli ağ ad alanı zincirlerini temizle (O03).
    if !Path::new(PATH).exists() {
        return Ok(());
    }
    verify_namespace()?;
    let (uid, _) = process::service_account()?;
    let host = remove(Scope::Host, uid).await;
    let probe = remove(Scope::Probe, uid).await;
    host.and(probe)
}
