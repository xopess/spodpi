use crate::{
    network::{SINGBOX_TUN_IFACE, http_proxy::probe_socks5_ready},
    process::{self, FileGuard, RUNTIME},
};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use spodpi_core::{
    redact::redact_diagnostics,
    singbox_uri::{self, ParsedShareUri, ShareProtocol, ShareTransport, VlessSecurity},
};
use std::{
    net::{Ipv4Addr, SocketAddr, TcpListener},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{process::Child, time::timeout};

const TUN_SUBNET: &str = "172.19.0.1/30";
const TUN_NETWORK: &str = "172.19.0.0/30";
const MIN_SINGBOX_VERSION: (u32, u32, u32) = (1, 11, 0);

fn runtime_config_path() -> PathBuf {
    Path::new(RUNTIME).join("singbox.json")
}

pub struct SingBox {
    child: Child,
    port: u16,
    server: String,
    tun: bool,
    tun_ifindex: Option<i32>,
}

/// sing-box `version` çıktısından semantik sürüm (major, minor, patch) ayrıştırır (O12).
pub fn parse_singbox_version(stdout: &str) -> Result<(u32, u32, u32)> {
    for line in stdout.lines() {
        if let Some(rest) = line.trim().strip_prefix("sing-box version ") {
            let ver_token = rest.split_whitespace().next().unwrap_or("");
            let core = ver_token
                .trim_start_matches('v')
                .split(['-', '+'])
                .next()
                .unwrap_or("");
            let parts: Vec<&str> = core.split('.').collect();
            if parts.len() >= 2
                && let (Ok(major), Ok(minor)) = (parts[0].parse::<u32>(), parts[1].parse::<u32>())
            {
                let patch = parts
                    .get(2)
                    .and_then(|p| p.parse::<u32>().ok())
                    .unwrap_or(0);
                return Ok((major, minor, patch));
            }
        }
    }
    bail!("sing-box sürümü belirlenemedi")
}

pub fn ensure_supported_singbox_version(ver: (u32, u32, u32)) -> Result<()> {
    ensure!(
        ver >= MIN_SINGBOX_VERSION,
        "Desteklenmeyen sing-box sürümü ({}.{}.{}); en az {}.{}.{} gerekli",
        ver.0,
        ver.1,
        ver.2,
        MIN_SINGBOX_VERSION.0,
        MIN_SINGBOX_VERSION.1,
        MIN_SINGBOX_VERSION.2
    );
    Ok(())
}

#[derive(Deserialize)]
struct RouteEntry {
    #[serde(default)]
    dst: String,
}

/// 172.19.0.0/30 alt ağının mevcut ana makine rotalarıyla çakışıp çakışmadığını denetler (O13).
pub fn check_tun_subnet_conflict(routes_json: &[u8]) -> Result<()> {
    if routes_json.is_empty() {
        return Ok(());
    }
    let target: ipnet::Ipv4Net = TUN_NETWORK.parse().expect("static TUN subnet");
    let entries: Vec<RouteEntry> = serde_json::from_slice(routes_json).unwrap_or_default();
    for entry in entries {
        let dst = entry.dst.trim();
        if dst.is_empty() || dst == "default" {
            continue;
        }
        let parsed = if dst.contains('/') {
            dst.parse::<ipnet::Ipv4Net>().ok()
        } else {
            dst.parse::<Ipv4Addr>()
                .ok()
                .and_then(|ip| ipnet::Ipv4Net::new(ip, 32).ok())
        };
        if let Some(net) = parsed
            && (net.contains(&target) || target.contains(&net))
        {
            bail!("sing-box TUN alt ağı ({TUN_NETWORK}) mevcut rota ({dst}) ile çakışıyor");
        }
    }
    Ok(())
}

pub fn build_config(
    uri: &str,
    port: u16,
    tun: bool,
    bypass_domains: &[String],
) -> Result<(serde_json::Value, String)> {
    let (outbound, server) = parse_share_uri(uri)?;
    // İç dinleyici her zaman loopback'te (127.0.0.1); LAN paylaşımı denetimli LanSocksBridge ile yapılır (Y13).
    // Modern sing-box 1.11+ route rule sniff kullanılır (O12).
    let mut inbounds = vec![serde_json::json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": "127.0.0.1",
        "listen_port": port
    })];
    if tun {
        inbounds.push(serde_json::json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": SINGBOX_TUN_IFACE,
            "address": [TUN_SUBNET],
            "auto_route": true,
            "strict_route": true,
            "stack": "system"
        }));
    }
    let mut rules = vec![
        serde_json::json!({
            "action": "sniff"
        }),
        serde_json::json!({
            "ip_is_private": true,
            "outbound": "direct"
        }),
    ];
    if !bypass_domains.is_empty() {
        rules.push(serde_json::json!({
            "domain_suffix": bypass_domains,
            "outbound": "direct"
        }));
    }
    let config = serde_json::json!({
        "log": { "level": "warn" },
        "inbounds": inbounds,
        "outbounds": [outbound, { "type": "direct", "tag": "direct" }],
        "route": {
            "auto_detect_interface": true,
            "rules": rules
        }
    });
    Ok((config, server))
}

impl SingBox {
    pub async fn preflight(uri: &str, tun: bool) -> Result<()> {
        let bin = process::tool("sing-box").context(
            "3. nesil protokoller (VLESS / Shadowsocks / Hysteria2 / Trojan) için sistemde 'sing-box' kurulu olmalıdır",
        )?;
        let _ = singbox_uri::parse_share_uri(uri)
            .map_err(|err| anyhow::anyhow!("Geçersiz sing-box bağlantısı: {err}"))?;
        let ver_out = timeout(
            Duration::from_secs(4),
            process::command(&bin).arg("version").output(),
        )
        .await
        .context("sing-box sürüm kontrolü zaman aşımına uğradı")?
        .context("sing-box sürümü okunamadı")?;
        ensure!(ver_out.status.success(), "sing-box version çalıştırılamadı");
        let version = parse_singbox_version(&String::from_utf8_lossy(&ver_out.stdout))?;
        ensure_supported_singbox_version(version)?;

        if tun {
            if let Some(existing) = super::find_link(SINGBOX_TUN_IFACE).await? {
                let owned = super::owned_link(SINGBOX_TUN_IFACE);
                ensure!(
                    super::verify_link_ownership(
                        existing.ifindex,
                        existing.ifalias.as_deref(),
                        owned.as_ref(),
                        None
                    ),
                    "sing-box TUN arayüzü ({SINGBOX_TUN_IFACE}) başka bir süreç tarafından kullanılıyor"
                );
                super::remove_owned_link(SINGBOX_TUN_IFACE, None).await?;
            }
            let routes = process::output("ip", &["-4", "-j", "route", "show"]).await?;
            if routes.status.success() {
                check_tun_subnet_conflict(&routes.stdout)?;
            }
        }
        Ok(())
    }

    pub async fn start(uri: &str, tun: bool, bypass_domains: &[String]) -> Result<Self> {
        Self::preflight(uri, tun).await?;
        let bin = process::tool("sing-box")?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        drop(listener);

        let (config, server) = build_config(uri, port, tun, bypass_domains)?;
        let path = runtime_config_path();
        process::atomic_write(&path, serde_json::to_vec_pretty(&config)?.as_slice(), 0o600)?;
        let mut conf_guard = FileGuard::new(path.clone());
        let path_str = path.to_str().context("sing-box yapılandırma yolu")?;

        // Başlatmadan önce `sing-box check` ön doğrulaması (O12)
        let check_out = timeout(
            Duration::from_secs(5),
            process::command(&bin)
                .args(["check", "-c", path_str])
                .stdin(Stdio::null())
                .output(),
        )
        .await
        .context("sing-box yapılandırma doğrulaması zaman aşımına uğradı")?
        .context("sing-box check çalıştırılamadı")?;
        if !check_out.status.success() {
            let detail = redact_diagnostics(&String::from_utf8_lossy(&check_out.stderr));
            let detail = detail.trim();
            if detail.is_empty() {
                bail!("sing-box yapılandırma doğrulaması başarısız");
            }
            bail!("sing-box yapılandırma doğrulaması başarısız: {detail}");
        }

        let mut child = process::command(bin)
            .args(["run", "-c", path_str])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .context("sing-box başlatılamadı")?;
        let stderr = process::stderr_tail(&mut child);

        let probe_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut tun_ifindex = None;
        loop {
            if let Some(status) = child.try_wait()? {
                let err = process::startup_error(
                    anyhow::anyhow!("sing-box beklenmedik şekilde sonlandı ({status})"),
                    stderr,
                )
                .await;
                bail!("{}", redact_diagnostics(&err.to_string()));
            }
            let proxy_ready = probe_socks5_ready(probe_addr).await;
            let tun_ready = if tun {
                match super::find_link(SINGBOX_TUN_IFACE).await? {
                    Some(link) if link.flags.iter().any(|f| f == "UP") => {
                        tun_ifindex = Some(link.ifindex);
                        true
                    }
                    _ => false,
                }
            } else {
                true
            };
            if proxy_ready && tun_ready {
                // Çocuk sürecin hâlâ ayakta olduğunu doğrula
                if let Some(status) = child.try_wait()? {
                    let err = process::startup_error(
                        anyhow::anyhow!("sing-box başlatma sonrası sonlandı ({status})"),
                        stderr,
                    )
                    .await;
                    bail!("{}", redact_diagnostics(&err.to_string()));
                }
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                let _ = process::stop_child(&mut child).await;
                let msg = if !proxy_ready {
                    "sing-box yerel proxy portu zaman aşımına uğradı"
                } else {
                    "sing-box TUN arayüzü (spodpi-sb0) hazır duruma gelmedi"
                };
                let err = process::startup_error(anyhow::anyhow!(msg), stderr).await;
                bail!("{}", redact_diagnostics(&err.to_string()));
            }
            tokio::time::sleep(Duration::from_millis(60)).await;
        }

        if let Some(idx) = tun_ifindex {
            let _ = super::record_owned_link(SINGBOX_TUN_IFACE, idx, None);
        }
        conf_guard.defuse();
        Ok(Self {
            child,
            port,
            server,
            tun,
            tun_ifindex,
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn server(&self) -> &str {
        &self.server
    }

    pub fn child_running(&mut self) -> Result<bool> {
        Ok(self.child.try_wait()?.is_none())
    }

    pub fn tun_health_ifindex(&self) -> Option<i32> {
        self.tun.then_some(self.tun_ifindex).flatten()
    }

    pub async fn stop(mut self) -> Result<()> {
        let res = process::stop_child(&mut self.child).await;
        let _ = super::remove_file_if_exists(&runtime_config_path());
        let link_res = if self.tun {
            super::remove_owned_link(SINGBOX_TUN_IFACE, None).await
        } else {
            Ok(())
        };
        res.and(link_res)
    }
}

pub async fn check_tun_health(expected_ifindex: i32) -> Result<bool> {
    match super::find_link(SINGBOX_TUN_IFACE).await? {
        Some(link) if link.ifindex == expected_ifindex && link.flags.iter().any(|f| f == "UP") => {
            Ok(true)
        }
        _ => Ok(false),
    }
}

pub async fn cleanup() -> Result<()> {
    let file_res = super::remove_file_if_exists(&runtime_config_path());
    // Yalnızca sahipliği ifindex ile kanıtlanan spodpi-sb0 kaldırılır; proxy modunda yabancı arayüze dokunulmaz (K01).
    let link_res = if super::owned_link(SINGBOX_TUN_IFACE).is_some() {
        super::remove_owned_link(SINGBOX_TUN_IFACE, None).await
    } else {
        Ok(())
    };
    file_res.and(link_res)
}

fn transport_json(transport: &ShareTransport) -> Option<serde_json::Value> {
    match transport {
        ShareTransport::Tcp => None,
        ShareTransport::Ws { path, host } => {
            let mut obj = serde_json::json!({
                "type": "ws",
                "path": path,
            });
            if let Some(h) = host {
                obj["headers"] = serde_json::json!({ "Host": h });
            }
            Some(obj)
        }
        ShareTransport::Grpc { service_name } => Some(serde_json::json!({
            "type": "grpc",
            "service_name": service_name,
        })),
        ShareTransport::Http { path, host } => {
            let mut obj = serde_json::json!({
                "type": "http",
                "path": path,
            });
            if let Some(h) = host {
                obj["host"] = serde_json::json!([h]);
            }
            Some(obj)
        }
    }
}

pub fn parse_share_uri(raw: &str) -> Result<(serde_json::Value, String)> {
    let parsed: ParsedShareUri = singbox_uri::parse_share_uri(raw)
        .map_err(|err| anyhow::anyhow!("Geçersiz sing-box bağlantısı: {err}"))?;
    let server_label = if parsed.server.contains(':') {
        format!("[{}]:{}", parsed.server, parsed.port)
    } else {
        format!("{}:{}", parsed.server, parsed.port)
    };

    let outbound = match parsed.protocol {
        ShareProtocol::Vless {
            uuid,
            flow,
            security,
            transport,
        } => {
            let tls = match security {
                VlessSecurity::None => serde_json::json!({ "enabled": false }),
                VlessSecurity::Tls { sni, fingerprint } => {
                    let mut tls = serde_json::json!({
                        "enabled": true,
                        "server_name": sni,
                    });
                    if let Some(fp) = fingerprint {
                        tls["utls"] = serde_json::json!({
                            "enabled": true,
                            "fingerprint": fp,
                        });
                    }
                    tls
                }
                VlessSecurity::Reality {
                    sni,
                    public_key,
                    short_id,
                    fingerprint,
                } => serde_json::json!({
                    "enabled": true,
                    "server_name": sni,
                    "reality": {
                        "enabled": true,
                        "public_key": public_key,
                        "short_id": short_id,
                    },
                    "utls": {
                        "enabled": true,
                        "fingerprint": fingerprint,
                    }
                }),
            };
            let mut out = serde_json::json!({
                "type": "vless",
                "tag": "proxy",
                "server": parsed.server,
                "server_port": parsed.port,
                "uuid": uuid,
                "tls": tls,
            });
            if let Some(f) = flow {
                out["flow"] = serde_json::json!(f);
            }
            if let Some(tr) = transport_json(&transport) {
                out["transport"] = tr;
            }
            out
        }
        ShareProtocol::Trojan {
            password,
            sni,
            transport,
        } => {
            let mut out = serde_json::json!({
                "type": "trojan",
                "tag": "proxy",
                "server": parsed.server,
                "server_port": parsed.port,
                "password": password,
                "tls": {
                    "enabled": true,
                    "server_name": sni,
                }
            });
            if let Some(tr) = transport_json(&transport) {
                out["transport"] = tr;
            }
            out
        }
        ShareProtocol::Hysteria2 {
            password,
            sni,
            obfs,
        } => {
            let mut out = serde_json::json!({
                "type": "hysteria2",
                "tag": "proxy",
                "server": parsed.server,
                "server_port": parsed.port,
                "password": password,
                "tls": {
                    "enabled": true,
                    "server_name": sni,
                }
            });
            if let Some((obfs_type, obfs_pass)) = obfs {
                out["obfs"] = serde_json::json!({
                    "type": obfs_type,
                    "password": obfs_pass,
                });
            }
            out
        }
        ShareProtocol::Shadowsocks { method, password } => serde_json::json!({
            "type": "shadowsocks",
            "tag": "proxy",
            "server": parsed.server,
            "server_port": parsed.port,
            "method": method,
            "password": password,
        }),
    };

    Ok((outbound, server_label))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_version_and_checks_minimum_compatibility() {
        let v = parse_singbox_version("sing-box version 1.11.4\nEnvironment: go1.23\n").unwrap();
        assert_eq!(v, (1, 11, 4));
        assert!(ensure_supported_singbox_version(v).is_ok());

        let old = parse_singbox_version("sing-box version 1.9.7\n").unwrap();
        assert!(ensure_supported_singbox_version(old).is_err());
    }

    #[test]
    fn builds_modern_route_sniff_loopback_config_for_all_protocols() {
        let vless = "vless://550e8400-e29b-41d4-a716-446655440000@[2001:db8::1]:443?security=reality&pbk=PUBKEY123&sid=ab&sni=cdn.example.com&type=ws&path=%2Fws&host=ws.example.com";
        let (cfg, server) = build_config(vless, 1080, true, &["turkiye.gov.tr".into()]).unwrap();
        assert_eq!(server, "[2001:db8::1]:443");
        assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
        assert!(cfg["inbounds"][0].get("sniff").is_none());
        assert!(cfg["inbounds"][1].get("sniff").is_none());
        assert_eq!(cfg["inbounds"][1]["interface_name"], SINGBOX_TUN_IFACE);
        assert_eq!(cfg["route"]["rules"][0]["action"], "sniff");
        assert_eq!(cfg["outbounds"][0]["transport"]["type"], "ws");
        assert_eq!(cfg["outbounds"][0]["transport"]["path"], "/ws");

        let tr = "trojan://p%40ss%3A1@example.com:443?sni=example.com&type=grpc&serviceName=mygrpc";
        let (tr_out, _) = parse_share_uri(tr).unwrap();
        assert_eq!(tr_out["password"], "p@ss:1");
        assert_eq!(tr_out["transport"]["type"], "grpc");
        assert_eq!(tr_out["transport"]["service_name"], "mygrpc");

        let hy2 =
            "hy2://pass%21@example.com:443?sni=example.com&obfs=salamander&obfs-password=obfs1";
        let (hy2_out, _) = parse_share_uri(hy2).unwrap();
        assert_eq!(hy2_out["password"], "pass!");
        assert_eq!(hy2_out["obfs"]["type"], "salamander");

        // Insecure TLS and bad UUID must be rejected
        assert!(parse_share_uri("hy2://pass@example.com:443?insecure=1").is_err());
        assert!(parse_share_uri("vless://not-uuid@example.com:443").is_err());
    }

    #[test]
    fn detects_tun_subnet_conflicts() {
        let ok_routes = br#"[{"dst":"default"},{"dst":"192.168.1.0/24"}]"#;
        assert!(check_tun_subnet_conflict(ok_routes).is_ok());

        let conflict_exact = br#"[{"dst":"172.19.0.0/30"}]"#;
        assert!(check_tun_subnet_conflict(conflict_exact).is_err());

        let conflict_super = br#"[{"dst":"172.19.0.0/16"}]"#;
        assert!(check_tun_subnet_conflict(conflict_super).is_err());
    }
}
