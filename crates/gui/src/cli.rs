use crate::{
    backend::Backend,
    preferences::{self, Preferences},
    repair,
};
use anyhow::{Context, Result, bail};
use spodpi_core::{
    config::{ProbeTarget, QuickMode},
    ipc::{DnsEnvironment, LogEntry, Status},
    profiles::Catalog,
};
use std::{
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        io::AsRawFd,
    },
    path::Path,
    time::{Duration, Instant},
};

pub fn try_run() -> Option<Result<()>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let first = args.first().map(String::as_str)?;
    if matches!(first, "--autostart" | "--spodpi-health") {
        return None;
    }
    Some(run(&args))
}

struct ToggleLock {
    _file: File,
}

impl ToggleLock {
    async fn acquire(path: &Path) -> Result<Self> {
        let path = path.to_path_buf();
        tokio::task::spawn_blocking(move || {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
            let file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .mode(0o600)
                .open(&path)
                .with_context(|| format!("Toggle kilit dosyası açılamadı: {}", path.display()))?;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                return Err(std::io::Error::last_os_error()).context("Toggle kilidi alınamadı");
            }
            Ok(Self { _file: file })
        })
        .await
        .context("Toggle kilit görevi beklenmedik şekilde sonlandı")?
    }
}

fn parse_cli_quick_mode(target: &str) -> Option<QuickMode> {
    if target.eq_ignore_ascii_case("3nesil") {
        return Some(QuickMode::SingBox);
    }
    QuickMode::parse_id(target)
}

async fn fetch_status(backend: &Backend) -> Result<Status> {
    let raw: String = backend.call("Status", &()).await?;
    Ok(serde_json::from_str(&raw)?)
}

async fn fetch_catalog_or_builtin(backend: &Backend) -> Catalog {
    if let Ok(raw) = backend.call::<_, String>("Catalog", &()).await
        && let Ok(catalog) =
            serde_json::from_str::<Catalog>(&raw).or_else(|_| toml::from_str::<Catalog>(&raw))
    {
        return catalog;
    }
    Catalog::built_in()
}

fn build_probe_client(status: Option<&Status>, timeout: Duration) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .user_agent(concat!("spodpi/", env!("CARGO_PKG_VERSION")));
    if let Some(st) = status
        && st.active
    {
        if let Some(port) = st.proxy_port {
            builder = builder.proxy(reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}"))?);
        } else if let Some(port) = st.http_proxy_port {
            builder = builder.proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))?);
        }
    }
    Ok(builder.build()?)
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum ProbeOutcome {
    Reachable { status: u16, elapsed_ms: u128 },
    ServerError { status: u16, elapsed_ms: u128 },
    TransportError(String),
}

impl ProbeOutcome {
    fn is_ok(&self) -> bool {
        matches!(self, Self::Reachable { .. })
    }
}

fn classify_http_probe(status: u16, elapsed_ms: u128) -> ProbeOutcome {
    if status < 500 {
        ProbeOutcome::Reachable { status, elapsed_ms }
    } else {
        ProbeOutcome::ServerError { status, elapsed_ms }
    }
}

#[derive(Debug)]
struct ProbeSummary {
    lines: Vec<String>,
    passed: usize,
    failed: usize,
}

async fn probe_urls(client: &reqwest::Client, targets: &[(String, String)]) -> ProbeSummary {
    let mut lines = Vec::with_capacity(targets.len());
    let mut passed = 0usize;
    let mut failed = 0usize;
    for (label, url) in targets {
        let t0 = Instant::now();
        let outcome = match client.head(url).send().await {
            Ok(resp) => classify_http_probe(resp.status().as_u16(), t0.elapsed().as_millis()),
            Err(err) => ProbeOutcome::TransportError(err.to_string()),
        };
        if outcome.is_ok() {
            passed += 1;
        } else {
            failed += 1;
        }
        let line = match outcome {
            ProbeOutcome::Reachable { status, elapsed_ms } => {
                format!("{label:<24} ERİŞİLDİ (HTTP {status}) · {elapsed_ms} ms")
            }
            ProbeOutcome::ServerError { status, elapsed_ms } => {
                format!("{label:<24} SUNUCU HATASI (HTTP {status}) · {elapsed_ms} ms")
            }
            ProbeOutcome::TransportError(err) => {
                format!("{label:<24} ERİŞİLEMİYOR ({err})")
            }
        };
        lines.push(line);
    }
    ProbeSummary {
        lines,
        passed,
        failed,
    }
}

fn run(args: &[String]) -> Result<()> {
    let cmd = args.first().map(String::as_str).unwrap_or("--help");
    if matches!(cmd, "-h" | "--help" | "help") {
        print_help();
        return Ok(());
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let backend = Backend::default();
    runtime.block_on(async move {
        match cmd {
            "status" => {
                let json_out = args.iter().any(|a| a == "--json");
                let raw: String = backend.call("Status", &()).await?;
                if json_out {
                    println!("{raw}");
                } else {
                    let status: Status = serde_json::from_str(&raw)?;
                    print!("{}", format_status(&status));
                }
            }
            "up" | "start" => {
                let status = fetch_status(&backend).await?;
                let prefs = Preferences::load()?;
                let profile = prefs
                    .effective_profile(status.wireguard_imported, status.openvpn_profile.is_some());
                if profile.cgroup_tunnel
                    && (profile.wireguard || profile.openvpn || profile.hybrid_vpn)
                {
                    preferences::ensure_user_slice(preferences::CGROUP_APP_SLICE)?;
                }
                let json = serde_json::to_string(&profile)?;
                backend.call::<_, ()>("Start", &(json,)).await?;
                println!("Spodpi etkinleştirildi.");
            }
            "down" | "stop" => {
                backend.call::<_, ()>("Stop", &()).await?;
                println!("Spodpi durduruldu.");
            }
            "toggle" => {
                let lock_path = preferences::config_dir()?.join(".toggle.lock");
                let _lock = ToggleLock::acquire(&lock_path).await?;
                let status = fetch_status(&backend).await?;
                if status.active {
                    backend.call::<_, ()>("Stop", &()).await?;
                } else {
                    let prefs = Preferences::load()?;
                    let profile = prefs.effective_profile(
                        status.wireguard_imported,
                        status.openvpn_profile.is_some(),
                    );
                    if profile.cgroup_tunnel
                        && (profile.wireguard || profile.openvpn || profile.hybrid_vpn)
                    {
                        preferences::ensure_user_slice(preferences::CGROUP_APP_SLICE)?;
                    }
                    let json = serde_json::to_string(&profile)?;
                    backend.call::<_, ()>("Start", &(json,)).await?;
                }
                let after = fetch_status(&backend).await?;
                if after.active {
                    println!("Spodpi etkinleştirildi.");
                } else {
                    println!("Spodpi durduruldu.");
                }
            }
            "logs" => {
                let raw: String = backend.call("Logs", &()).await?;
                let logs: Vec<LogEntry> = serde_json::from_str(&raw)?;
                for entry in logs {
                    println!("{}  {}", entry.time_unix, entry.message);
                }
            }
            "diagnose" => {
                let report = repair::diagnose().await;
                println!("{}", report.summary);
                for line in &report.details {
                    println!("{line}");
                }
                if !report.healthy {
                    bail!("Sistem tanılama kontrolleri başarısız oldu.");
                }
            }
            "ping" => {
                let status = fetch_status(&backend).await.ok();
                let client = build_probe_client(status.as_ref(), Duration::from_secs(4))?;
                let t0 = Instant::now();
                let resp = client.head("https://1.1.1.1").send().await;
                match resp {
                    Ok(r) if r.status().as_u16() < 500 => {
                        println!(
                            "HTTPS HEAD süresi (HTTP {}): {} ms",
                            r.status().as_u16(),
                            t0.elapsed().as_millis()
                        );
                    }
                    Ok(r) => {
                        bail!(
                            "HTTPS HEAD isteği sunucu hatası döndürdü: HTTP {}",
                            r.status().as_u16()
                        );
                    }
                    Err(e) => bail!("HTTPS HEAD süresi ölçülemedi: {e}"),
                }
            }
            "test" => {
                let prefs = Preferences::load().unwrap_or_default();
                let status = fetch_status(&backend).await.ok();
                let catalog = fetch_catalog_or_builtin(&backend).await;
                let probe_targets: Vec<ProbeTarget> = prefs.profile.probe_targets(&catalog);
                if probe_targets.is_empty() {
                    bail!("Test edilecek seçili hedef bulunamadı.");
                }
                let urls: Vec<(String, String)> = probe_targets
                    .iter()
                    .map(|t| (t.display_host(), t.https_url()))
                    .collect();
                let client = build_probe_client(status.as_ref(), Duration::from_secs(5))?;
                let summary = probe_urls(&client, &urls).await;
                for line in &summary.lines {
                    println!("{line}");
                }
                if summary.failed > 0 {
                    bail!(
                        "Erişim testi tamamlandı: {} başarılı, {} başarısız.",
                        summary.passed,
                        summary.failed
                    );
                }
            }
            "mode" => {
                let target = args.get(1).map(String::as_str).unwrap_or("");
                let Some(quick_mode) = parse_cli_quick_mode(target) else {
                    bail!("Kullanım: spodpi mode <dpi|hybrid|dns|wg|ovpn|singbox>");
                };
                let status = fetch_status(&backend).await?;
                let catalog = fetch_catalog_or_builtin(&backend).await;
                let mut prefs = Preferences::load()?;
                let wg_ready = status.wireguard_imported;
                let ovpn_ready = status.openvpn_profile.is_some();

                if let Err(msg) = prefs.apply_quick_mode(quick_mode, wg_ready, ovpn_ready) {
                    bail!("{msg}");
                }
                let profile = prefs.effective_profile(wg_ready, ovpn_ready);
                if let Err(err) = profile.activation(&catalog) {
                    bail!("Seçilen mod etkinleştirilemez: {err}");
                }

                if status.active {
                    let json = serde_json::to_string(&profile)?;
                    // Apply to daemon BEFORE writing settings.toml so failed Start never corrupts disk (O17/Y20).
                    backend.call::<_, ()>("Start", &(json,)).await?;
                    prefs.save()?;
                    println!(
                        "Bağlantı modu '{}' olarak değiştirildi ve yeniden uygulandı.",
                        quick_mode.label_tr()
                    );
                } else {
                    prefs.save()?;
                    println!(
                        "Bağlantı modu '{}' olarak ayarlandı.",
                        quick_mode.label_tr()
                    );
                }
            }
            "--version" | "-V" => {
                println!("spodpi {}", env!("CARGO_PKG_VERSION"));
            }
            other => {
                bail!("Bilinmeyen komut: {other}\nYardım için: spodpi --help");
            }
        }
        Ok(())
    })
}

pub(crate) fn format_status(status: &Status) -> String {
    let mut out = String::new();
    let state = if status.activating {
        "Bağlanıyor"
    } else if status.active {
        "Bağlı"
    } else {
        "Bağlı değil"
    };
    let _ = writeln!(out, "Durum: {state}");
    if let Some(mode) = status.traffic_mode {
        let _ = writeln!(out, "Kapsam: {}", mode.label_tr());
    }
    if let Some(method) = status.active_dpi_method {
        let _ = writeln!(out, "DPI Yöntemi: {}", method.label());
    }
    if status.openvpn_active {
        let _ = writeln!(
            out,
            "OpenVPN: Etkin ({})",
            status.connected_server.as_deref().unwrap_or("-")
        );
    } else if status.wireguard_active {
        let _ = writeln!(
            out,
            "WireGuard: Etkin ({})",
            status.connected_server.as_deref().unwrap_or("-")
        );
    }
    if status.hybrid_vpn_active {
        let _ = writeln!(out, "Hibrit VPN: Etkin");
    }
    if status.singbox_active {
        let _ = writeln!(out, "3. Nesil (sing-box): Etkin");
    }
    if status.dns_only_active {
        let _ = writeln!(out, "Mod: Sadece DNS");
    }
    if status.cgroup_active {
        let _ = writeln!(out, "Cgroup2 Yönlendirme: Etkin");
    }
    if let Some(port) = status.http_proxy_port {
        let _ = writeln!(out, "HTTP Proxy: 127.0.0.1:{port}");
    }
    if status.blocked_dns_queries > 0 {
        let _ = writeln!(
            out,
            "Engellenen DNS sorgusu: {}",
            status.blocked_dns_queries
        );
    }
    if status.dns_active {
        let _ = writeln!(out, "Şifreli DNS: Etkin");
    }
    if status.dns_environment != DnsEnvironment::Unknown {
        let _ = writeln!(out, "DNS Ortamı: {}", status.dns_environment.label_tr());
    }
    if status.kill_switch_active {
        let _ = writeln!(out, "Kill Switch: Etkin");
    }
    if let Some(port) = status.proxy_port {
        let _ = writeln!(out, "SOCKS5: 127.0.0.1:{port}");
    }
    if let Some(err) = &status.last_error {
        let _ = writeln!(out, "Son hata: {err}");
    }
    out
}

fn print_help() {
    println!(
        "Spodpi {} — Linux DPI aşımı, şifreli DNS ve bölünmüş tünelleme\n\n\
         Kullanım:\n  \
           spodpi                  Grafik arayüzü açar\n  \
           spodpi status [--json]  Bağlantı durumunu gösterir (Waybar/Polybar uyumlu)\n  \
           spodpi up | start       Kayıtlı profili etkinleştirir\n  \
           spodpi down | stop      Etkin bağlantıyı durdurur\n  \
           spodpi toggle           Bağlıysa durdurur, kapalıysa başlatır\n  \
           spodpi mode <dpi|hybrid|dns|wg|ovpn|singbox>  Bağlantı modunu değiştirir\n  \
           spodpi logs             Son servis günlüklerini yazdırır\n  \
           spodpi test             Seçili sitelere canlı HTTPS erişim testi yapar\n  \
           spodpi ping             Anlık HTTPS HEAD yanıt süresini (ms) ölçer\n  \
           spodpi diagnose         Sistem servis ve bağımlılık tanısı yapar\n  \
           spodpi --version        Sürüm bilgisini gösterir",
        env!("CARGO_PKG_VERSION")
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use spodpi_core::config::TrafficMode;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[test]
    fn status_output_uses_turkish_labels_while_json_stays_backward_compatible() {
        let status = Status {
            active: true,
            traffic_mode: Some(TrafficMode::Split),
            dns_active: true,
            dns_environment: DnsEnvironment::ResolvedStub,
            ..Status::default()
        };
        let human = format_status(&status);
        assert!(human.contains("Kapsam: Bölünmüş Tünel"), "{human}");
        assert!(
            human.contains("DNS Ortamı: systemd-resolved (yerel önbellek)"),
            "{human}"
        );
        assert!(!human.contains("Split"), "{human}");
        assert!(!human.contains("ResolvedStub"), "{human}");

        // JSON schema remains unchanged
        let json = serde_json::to_string(&status).unwrap();
        let roundtrip: Status = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtrip.traffic_mode, Some(TrafficMode::Split));
        assert_eq!(roundtrip.dns_environment, DnsEnvironment::ResolvedStub);
    }

    #[test]
    fn cli_mode_rejects_empty_or_invalid_singbox_uri() {
        let mut prefs = Preferences {
            singbox_enabled: true,
            ..Preferences::default()
        };
        prefs.profile.singbox_uri = String::new();
        assert!(
            prefs
                .apply_quick_mode(QuickMode::SingBox, false, false)
                .is_err()
        );
        assert!(!prefs.profile.singbox_enabled);

        prefs.profile.singbox_uri = "not-a-valid-uri".into();
        assert!(
            prefs
                .apply_quick_mode(QuickMode::SingBox, false, false)
                .is_err()
        );
        assert!(!prefs.profile.singbox_enabled);

        assert_eq!(parse_cli_quick_mode("3nesil"), Some(QuickMode::SingBox));
        assert_eq!(parse_cli_quick_mode("singbox"), Some(QuickMode::SingBox));
        assert_eq!(parse_cli_quick_mode("unknown"), None);
    }

    #[tokio::test]
    async fn concurrent_toggle_locks_serialize_and_return_to_initial_state() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join(".toggle.lock");
        let active = Arc::new(AtomicBool::new(false));

        let run_one = |lock_path: std::path::PathBuf, active: Arc<AtomicBool>| async move {
            let _lock = ToggleLock::acquire(&lock_path).await.unwrap();
            let current = active.load(Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(40)).await;
            active.store(!current, Ordering::SeqCst);
        };

        let (a, b) = tokio::join!(
            run_one(lock_path.clone(), active.clone()),
            run_one(lock_path.clone(), active.clone())
        );
        let _ = (a, b);
        assert!(!active.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn probe_urls_distinguishes_2xx_405_500_and_transport_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let n = stream.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp = if req.contains(" /ok ") {
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else if req.contains(" /method ") {
                    "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let targets = vec![
            ("ok.local".to_owned(), format!("http://{addr}/ok")),
            ("method.local".to_owned(), format!("http://{addr}/method")),
            ("err.local".to_owned(), format!("http://{addr}/err")),
            (
                "dead.local".to_owned(),
                "http://127.0.0.1:1/dead".to_owned(),
            ),
        ];

        let summary = probe_urls(&client, &targets).await;
        server.await.unwrap();

        assert_eq!(summary.passed, 2, "{:?}", summary.lines);
        assert_eq!(summary.failed, 2, "{:?}", summary.lines);
        assert!(summary.lines[0].contains("ERİŞİLDİ (HTTP 200)"));
        assert!(summary.lines[1].contains("ERİŞİLDİ (HTTP 405)"));
        assert!(summary.lines[2].contains("SUNUCU HATASI (HTTP 500)"));
        assert!(summary.lines[3].contains("ERİŞİLEMİYOR"));
    }
}
