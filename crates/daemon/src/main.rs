mod diagnose;
mod engines;
mod network;
mod process;
mod service;
mod strategy;

use anyhow::{Context, Result, bail, ensure};
use spodpi_core::ipc::{BUS_NAME, OBJECT_PATH};
use std::{fs::File, os::fd::AsRawFd, path::Path, time::Duration};
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::{mpsc, watch},
    time::{Instant, interval},
};

const RUNTIME_TEMP_BASES: &[&str] = &[
    "hosts",
    "probe-hosts",
    "ipset-hosts",
    "ipset-probe-hosts",
    "singbox.json",
    "openvpn.conf",
    "openvpn.log",
    "ownership.json",
];

fn acquire_daemon_lock(non_blocking: bool) -> Result<File> {
    std::fs::create_dir_all(process::RUNTIME)?;
    let lock_path = Path::new(process::RUNTIME).join("daemon.lock");
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)?;
    let flags = if non_blocking {
        libc::LOCK_EX | libc::LOCK_NB
    } else {
        libc::LOCK_EX
    };
    if unsafe { libc::flock(lock.as_raw_fd(), flags) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("Bir Spodpi daemon süreci zaten çalışıyor");
    }
    Ok(lock)
}

/// Beklenmeyen daemon çöküşünde (SERVICE_RESULT != "success") Kill Switch korunur (K02).
fn should_preserve_killswitch_on_cleanup(service_result: Option<&str>) -> bool {
    matches!(service_result, Some(res) if !res.is_empty() && res != "success")
}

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
            let targets = args
                .map(|value| strategy::parse_probe_target(&value))
                .collect::<Result<Vec<_>, _>>()?;
            ensure!(
                !targets.is_empty() && targets.len() <= 6,
                "Test hedef sayısı geçersiz"
            );
            return strategy::worker(port, targets).await;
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
            // O03: --cleanup daemon kilidini alarak eşzamanlı çalışma yarışını önler.
            let _lock = acquire_daemon_lock(false)?;
            let svc_res = std::env::var("SERVICE_RESULT").ok();
            let preserve_ks = should_preserve_killswitch_on_cleanup(svc_res.as_deref());
            return cleanup(preserve_ks, false).await;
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
    // The lock file remains open until all service resources have been released.
    let _lock = acquire_daemon_lock(true)?;

    // Önceki çöküşten kalan Kill Switch varsa başlangıç temizliğinde koru ve Control'e devret (K02).
    let persisted_ks = network::load_ownership().kill_switch.is_some();
    cleanup(persisted_ks, false).await?;
    process::cleanup_stale_temp_files(Path::new(process::RUNTIME), RUNTIME_TEMP_BASES);
    if let Err(err) = network::reconcile_offline_cgroup_blocks().await {
        tracing::warn!(%err, "Çevrimdışı cgroup kuralları uzlaştırılamadı");
    }

    let service = service::Control::new(account);
    service.reconcile_startup_state().await;

    let bus = zbus::connection::Builder::system()
        .name(BUS_NAME)
        .serve_at(OBJECT_PATH, service.clone())
        .build()
        .await?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let watcher_bus = bus.clone();
    let watcher_service = service.clone();
    let watcher_task = tokio::spawn(async move {
        watch_system_events(watcher_bus, watcher_service, shutdown_rx).await;
    });

    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut health = interval(Duration::from_millis(750));
    let stopped = loop {
        tokio::select! {
            _ = sigterm.recv() => break Ok(()),
            _ = sigint.recv() => break Ok(()),
            _ = health.tick() => {
                // O02: tick() sinyal geldiğinde beklemeden iptal edilebilir.
                let tick_outcome = tokio::select! {
                    _ = sigterm.recv() => break Ok(()),
                    _ = sigint.recv() => break Ok(()),
                    res = service.tick(&bus) => res,
                };
                if let Err(error) = tick_outcome {
                    tracing::error!(%error, "Daemon sağlık denetimi başarısız");
                    break Err(error);
                }
            }
        }
    };
    // Y02: Olay dinleyicilerini iptal edip temizce topla!
    shutdown_tx.send_replace(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), watcher_task).await;
    let service_stop = service.shutdown().await;
    let cleaned = cleanup(false, false).await;
    stopped.and(service_stop).and(cleaned)
}

#[derive(Clone, Debug)]
struct ReactivationEvent {
    reason: &'static str,
}

/// Olay fırtınalarını 2 saniyelik pencerede birleştirip tek yeniden etkinleştirmeye indirger (O01).
async fn run_coalesced_worker<F, Fut>(
    mut rx: mpsc::Receiver<ReactivationEvent>,
    mut shutdown: watch::Receiver<bool>,
    debounce: Duration,
    mut on_reactivate: F,
) where
    F: FnMut(&'static str) -> Fut,
    Fut: Future<Output = ()>,
{
    loop {
        let first = tokio::select! {
            _ = shutdown.wait_for(|v| *v) => return,
            ev = rx.recv() => match ev {
                Some(ev) => ev,
                None => return,
            }
        };
        let mut latest_reason = first.reason;
        let mut deadline = Instant::now() + debounce;
        while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
            tokio::select! {
                _ = shutdown.wait_for(|v| *v) => return,
                _ = tokio::time::sleep(remaining) => break,
                ev = rx.recv() => match ev {
                    Some(ev) => {
                        latest_reason = ev.reason;
                        deadline = Instant::now() + debounce;
                    }
                    None => return,
                }
            }
        }
        if *shutdown.borrow() {
            return;
        }
        tokio::select! {
            _ = shutdown.wait_for(|v| *v) => return,
            _ = on_reactivate(latest_reason) => {}
        }
    }
}

async fn watch_system_events(
    bus: zbus::Connection,
    service: service::Control,
    shutdown: watch::Receiver<bool>,
) {
    let (tx, rx) = mpsc::channel::<ReactivationEvent>(32);

    let worker_bus = bus.clone();
    let worker_service = service.clone();
    let worker_shutdown = shutdown.clone();
    let worker = tokio::spawn(async move {
        run_coalesced_worker(rx, worker_shutdown, Duration::from_secs(2), |reason| {
            let bus = worker_bus.clone();
            let svc = worker_service.clone();
            async move {
                svc.reactivate_if_active(&bus, reason).await;
            }
        })
        .await;
    });

    let sleep_bus = bus.clone();
    let sleep_tx = tx.clone();
    let mut sleep_shutdown = shutdown.clone();
    let sleep_watcher = tokio::spawn(async move {
        use futures_util::StreamExt;
        let mut backoff = Duration::from_secs(1);
        loop {
            if *sleep_shutdown.borrow() {
                return;
            }
            let proxy = match zbus::Proxy::new(
                &sleep_bus,
                "org.freedesktop.login1",
                "/org/freedesktop/login1",
                "org.freedesktop.login1.Manager",
            )
            .await
            {
                Ok(p) => p,
                Err(err) => {
                    tracing::warn!(%err, "login1 D-Bus aboneliği kurulamadı; tekrar denenecek");
                    tokio::select! {
                        _ = sleep_shutdown.wait_for(|v| *v) => return,
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
            };
            let mut stream = match proxy.receive_signal("PrepareForSleep").await {
                Ok(s) => {
                    backoff = Duration::from_secs(1);
                    s
                }
                Err(err) => {
                    tracing::warn!(%err, "PrepareForSleep sinyali dinlenemedi; tekrar denenecek");
                    tokio::select! {
                        _ = sleep_shutdown.wait_for(|v| *v) => return,
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
            };
            loop {
                tokio::select! {
                    _ = sleep_shutdown.wait_for(|v| *v) => return,
                    item = stream.next() => match item {
                        Some(msg) => {
                            if let Ok(going_to_sleep) = msg.body().deserialize::<bool>()
                                && !going_to_sleep
                            {
                                let _ = sleep_tx.try_send(ReactivationEvent {
                                    reason: "Sistem uykudan uyandı",
                                });
                            }
                        }
                        None => {
                            tracing::warn!("login1 sinyal akışı kesildi; yeniden bağlanılıyor");
                            break;
                        }
                    }
                }
            }
            tokio::select! {
                _ = sleep_shutdown.wait_for(|v| *v) => return,
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    });

    let nm_bus = bus.clone();
    let nm_tx = tx;
    let mut nm_shutdown = shutdown.clone();
    let nm_watcher = tokio::spawn(async move {
        use futures_util::StreamExt;
        let mut backoff = Duration::from_secs(1);
        let mut was_offline = false;
        let mut last_primary: Option<String> = None;
        loop {
            if *nm_shutdown.borrow() {
                return;
            }
            let proxy = match zbus::Proxy::new(
                &nm_bus,
                "org.freedesktop.NetworkManager",
                "/org/freedesktop/NetworkManager",
                "org.freedesktop.NetworkManager",
            )
            .await
            {
                Ok(p) => p,
                Err(err) => {
                    tracing::warn!(%err, "NetworkManager D-Bus aboneliği kurulamadı; tekrar denenecek");
                    tokio::select! {
                        _ = nm_shutdown.wait_for(|v| *v) => return,
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
            };
            if last_primary.is_none()
                && let Ok(p) = proxy
                    .get_property::<zbus::OwnedObjectPath>("PrimaryConnection")
                    .await
            {
                last_primary = Some(p.as_str().to_owned());
            }
            let state_stream = proxy.receive_signal("StateChanged").await;
            let primary_stream = proxy
                .receive_property_changed::<zbus::OwnedObjectPath>("PrimaryConnection")
                .await;
            let mut state_stream = match state_stream {
                Ok(s) => {
                    backoff = Duration::from_secs(1);
                    s
                }
                Err(err) => {
                    tracing::warn!(%err, "NetworkManager StateChanged dinlenemedi; tekrar denenecek");
                    tokio::select! {
                        _ = nm_shutdown.wait_for(|v| *v) => return,
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
            };
            let mut primary_stream = primary_stream;
            loop {
                enum NmTick<'a> {
                    Shutdown,
                    State(Option<zbus::Message>),
                    Primary(Option<zbus::proxy::PropertyChanged<'a, zbus::OwnedObjectPath>>),
                }
                let ev = tokio::select! {
                    _ = nm_shutdown.wait_for(|v| *v) => NmTick::Shutdown,
                    item = state_stream.next() => NmTick::State(item),
                    prop = primary_stream.next() => NmTick::Primary(prop),
                };
                match ev {
                    NmTick::Shutdown => return,
                    NmTick::State(Some(msg)) => {
                        if let Ok(state) = msg.body().deserialize::<u32>() {
                            // 70 = NM_STATE_CONNECTED_GLOBAL
                            if state < 70 {
                                was_offline = true;
                            } else if was_offline {
                                was_offline = false;
                                let _ = nm_tx.try_send(ReactivationEvent {
                                    reason: "Ağ bağlantısı geri geldi",
                                });
                            }
                        }
                    }
                    NmTick::State(None) => {
                        tracing::warn!(
                            "NetworkManager StateChanged akışı kesildi; yeniden bağlanılıyor"
                        );
                        break;
                    }
                    NmTick::Primary(Some(changed)) => {
                        // O01: 70 -> 70 (ör. Wi-Fi'dan Ethernet'e kesintisiz geçiş) algılanır!
                        if let Ok(new_path) = changed.get().await {
                            let new_str = new_path.as_str().to_owned();
                            if new_str != "/" && last_primary.as_deref() != Some(new_str.as_str()) {
                                last_primary = Some(new_str);
                                let _ = nm_tx.try_send(ReactivationEvent {
                                    reason: "Birincil ağ bağlantısı değişti",
                                });
                            }
                        }
                    }
                    NmTick::Primary(None) => {
                        tracing::warn!(
                            "NetworkManager PrimaryConnection akışı kesildi; yeniden bağlanılıyor"
                        );
                        break;
                    }
                }
            }
            tokio::select! {
                _ = nm_shutdown.wait_for(|v| *v) => return,
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    });

    let _ = tokio::join!(worker, sleep_watcher, nm_watcher);
}

async fn cleanup(preserve_kill_switch: bool, include_offline_cgroup: bool) -> Result<()> {
    let engine = engines::cleanup().await;
    let dns = network::dns::cleanup().await;
    let wireguard = network::wireguard::cleanup().await;
    let openvpn = network::openvpn::cleanup().await;
    let singbox = network::singbox::cleanup().await;
    let fallback = network::iptables::cleanup().await;
    let killswitch = if preserve_kill_switch {
        Ok(())
    } else {
        network::cleanup_killswitch().await
    };
    let ipv6_block = network::cleanup_ipv6_block().await;
    let cgroup = network::cleanup_cgroup_routing().await;
    let offline_cgroup = if include_offline_cgroup {
        network::cleanup_offline_cgroup_block().await
    } else {
        Ok(())
    };
    engine
        .and(dns)
        .and(wireguard)
        .and(openvpn)
        .and(singbox)
        .and(fallback)
        .and(killswitch)
        .and(ipv6_block)
        .and(cgroup)
        .and(offline_cgroup)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[test]
    fn service_result_distinguishes_crash_from_clean_stop_for_killswitch() {
        assert!(!should_preserve_killswitch_on_cleanup(None));
        assert!(!should_preserve_killswitch_on_cleanup(Some("success")));
        assert!(should_preserve_killswitch_on_cleanup(Some("signal")));
        assert!(should_preserve_killswitch_on_cleanup(Some("exit-code")));
        assert!(should_preserve_killswitch_on_cleanup(Some("watchdog")));
    }

    #[tokio::test]
    async fn event_storm_coalesces_into_single_reactivation_and_cancels_on_shutdown() {
        let (tx, rx) = mpsc::channel(16);
        let (sd_tx, sd_rx) = watch::channel(false);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = calls.clone();
        let worker = tokio::spawn(run_coalesced_worker(
            rx,
            sd_rx,
            Duration::from_millis(60),
            move |_reason| {
                let c = calls_clone.clone();
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                }
            },
        ));

        // Burst of 5 sleep/NM events within 50ms -> must coalesce into exactly 1 call!
        for _ in 0..5 {
            tx.send(ReactivationEvent {
                reason: "Ağ bağlantısı geri geldi",
            })
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Shutdown cancels cleanly with zero hanging tasks
        sd_tx.send_replace(true);
        worker.await.unwrap();
    }
}
