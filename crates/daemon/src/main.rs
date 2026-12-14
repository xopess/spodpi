mod diagnose;
mod engines;
mod network;
mod process;
mod service;
mod strategy;

use anyhow::{Context, Result, bail, ensure};
use spodpi_core::{
    domain::Domain,
    ipc::{BUS_NAME, OBJECT_PATH},
};
use std::{os::fd::AsRawFd, path::Path, time::Duration};
use tokio::{
    signal::unix::{SignalKind, signal},
    time::interval,
};

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("--probe") => {
            ensure!(
                unsafe { libc::geteuid() } != 0,
                "Test root olarak çalıştırılamaz"
            );
            let port = args.next().context("Test proxy portu eksik")?.parse()?;
            let domains = args
                .map(|value| value.parse())
                .collect::<Result<Vec<Domain>, _>>()?;
            ensure!(
                !domains.is_empty() && domains.len() <= 6,
                "Test alan adı sayısı geçersiz"
            );
            return strategy::worker(port, domains).await;
        }
        Some("--version") => {
            println!("spodpi-daemon {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Some("--diagnose") => {
            diagnose::report().await;
            return Ok(());
        }
        Some("--cleanup") => {
            ensure!(unsafe { libc::geteuid() } == 0, "Temizlik root gerektirir");
            return cleanup().await;
        }
        Some(argument) => bail!("Bilinmeyen seçenek: {argument}"),
        None => (),
    }
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "spodpi-daemon systemd altında root olarak çalışır"
    );
    tracing_subscriber::fmt().with_target(false).init();
    let account = process::service_account()?;
    let lock = Path::new(process::RUNTIME).join("daemon.lock");
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock)?;
    // The file remains open until all service resources have been released.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("Bir Spodpi daemon süreci zaten çalışıyor");
    }
    cleanup().await?;
    for name in [
        "hosts.new",
        "probe-hosts.new",
        "openvpn.conf.new",
        "openvpn.log.new",
    ] {
        let _ = std::fs::remove_file(Path::new(process::RUNTIME).join(name));
    }
    let service = service::Control::new(account);
    let bus = zbus::connection::Builder::system()
        .name(BUS_NAME)
        .serve_at(OBJECT_PATH, service.clone())
        .build()
        .await?;
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut health = interval(Duration::from_millis(750));
    let stopped = loop {
        tokio::select! {
            _ = sigterm.recv() => break Ok(()),
            _ = sigint.recv() => break Ok(()),
            _ = health.tick() => {
                if let Err(error) = service.tick(&bus).await {
                    tracing::error!(%error, "Daemon sağlık denetimi başarısız");
                    break Err(error);
                }
            }
        }
    };
    let service_stop = service.shutdown().await;
    let cleaned = cleanup().await;
    stopped.and(service_stop).and(cleaned)
}

async fn cleanup() -> Result<()> {
    let engine = engines::cleanup().await;
    let dns = network::dns::cleanup().await;
    let wireguard = network::wireguard::cleanup().await;
    let openvpn = network::openvpn::cleanup().await;
    let fallback = network::iptables::cleanup().await;
    engine.and(dns).and(wireguard).and(openvpn).and(fallback)
}
