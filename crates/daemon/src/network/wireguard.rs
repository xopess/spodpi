use crate::process::{self, ETC};
use anyhow::{Context, Result, bail, ensure};
use hickory_resolver::{
    TokioResolver,
    proto::rr::{RData, RecordType},
};
use serde::Deserialize;
use spodpi_core::domain::Domain;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
    path::Path,
    time::{Duration, Instant},
};
use tokio::{
    task::JoinHandle,
    time::{sleep, timeout},
};

const INTERFACE: &str = "spodpi-wg";
const ALIAS: &str = "spodpi-wg";
const TABLE: &str = "spodpi_wg";
const MARK: &str = "0x00200000";
const MASK: &str = "0x00200000/0x00200000";
const ROUTE_TABLE: &str = "42147";
const PRIORITY: &str = "14217";
const ROUTE_PROTOCOL: &str = "214";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Peer {
    endpoint: SocketAddr,
    public_key: String,
    address_v4: Option<String>,
    address_v6: Option<String>,
}

impl Peer {
    fn read() -> Result<Self> {
        let path = Path::new(ETC).join("wireguard.toml");
        process::ensure_root_file(&path)?;
        let peer: Self = toml::from_str(&std::fs::read_to_string(path)?)?;
        ensure!(
            peer.public_key.len() == 44
                && peer.public_key.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')
                }),
            "Geçersiz WireGuard açık anahtarı"
        );
        ensure!(peer.endpoint.port() != 0, "WireGuard uç nokta portu eksik");
        ensure!(
            peer.address_v4.is_some() || peer.address_v6.is_some(),
            "WireGuard adresi eksik"
        );
        for (address, expects_v4) in [(&peer.address_v4, true), (&peer.address_v6, false)] {
            if let Some(address) = address {
                let (ip, prefix) = address
                    .split_once('/')
                    .context("WireGuard CIDR bekleniyor")?;
                let ip: IpAddr = ip.parse()?;
                let prefix: u8 = prefix.parse()?;
                ensure!(
                    ip.is_ipv4() == expects_v4 && prefix <= if expects_v4 { 32 } else { 128 },
                    "Geçersiz WireGuard arayüz adresi"
                );
            }
        }
        Ok(peer)
    }
}

pub struct WireGuard {
    refresh: JoinHandle<()>,
}

impl WireGuard {
    pub async fn start(domains: &BTreeSet<Domain>) -> Result<Self> {
        let peer = Peer::read()?;
        let private = Path::new(ETC).join("wireguard.key");
        process::ensure_root_file(&private)?;
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            std::fs::metadata(&private)?.permissions().mode() & 0o077 == 0,
            "WireGuard özel anahtarı yalnızca root tarafından okunabilmeli"
        );
        let _ = process::tool("wg")?;
        let _ = process::tool("nft")?;
        for family in ["-4", "-6"] {
            let existing = process::run("ip", &[family, "rule", "show", "pref", PRIORITY]).await?;
            ensure!(
                existing.is_empty(),
                "WireGuard yönlendirme kuralı önceliği kullanımda"
            );
            let routes =
                process::output("ip", &[family, "route", "show", "table", ROUTE_TABLE]).await?;
            let error = String::from_utf8_lossy(&routes.stderr);
            ensure!(
                routes.stdout.is_empty()
                    && (routes.status.success() || error.contains("FIB table does not exist")),
                "WireGuard yönlendirme tablosu kullanımda"
            );
        }
        process::run(
            "ip",
            &["link", "add", "dev", INTERFACE, "type", "wireguard"],
        )
        .await?;
        let result = async {
            process::run("ip", &["link", "set", "dev", INTERFACE, "alias", ALIAS]).await?;
            process::run("wg", &["set", INTERFACE, "private-key", private.to_str().context("WireGuard anahtar yolu")?,
                "peer", &peer.public_key, "endpoint", &peer.endpoint.to_string(),
                "allowed-ips", "0.0.0.0/0,::/0", "persistent-keepalive", "25"]).await?;
            for (address, family) in [(&peer.address_v4, "-4"), (&peer.address_v6, "-6")] {
                if let Some(address) = address {
                    process::run("ip", &[family, "address", "add", address, "dev", INTERFACE, "noprefixroute"]).await?;
                }
            }
            process::run("ip", &["link", "set", "dev", INTERFACE, "up"]).await?;
            let resolver = TokioResolver::builder_tokio()?.build()?;
            let enabled = (peer.address_v4.is_some(), peer.address_v6.is_some());
            let resolved = resolve(&resolver, domains, peer.endpoint.ip(), enabled).await;
            ensure!(!resolved.is_empty(), "WireGuard için seçili hedeflerin IP adresleri çözülemedi");
            for (has_address, family) in [(enabled.0, "-4"), (enabled.1, "-6")] {
                if has_address {
                    process::run("ip", &[family, "route", "add", "default", "dev", INTERFACE, "table", ROUTE_TABLE]).await?;
                    process::run("ip", &[family, "rule", "add", "pref", PRIORITY, "fwmark", MASK, "lookup", ROUTE_TABLE, "protocol", ROUTE_PROTOCOL]).await?;
                }
            }
            let initial = format!(
                "create table inet {TABLE}\n                 add chain inet {TABLE} spodpi_owned\n                 add set inet {TABLE} targets4 {{ type ipv4_addr; flags timeout; }}\n                 add set inet {TABLE} targets6 {{ type ipv6_addr; flags timeout; }}\n                 add chain inet {TABLE} output {{ type route hook output priority mangle - 10; policy accept; }}\n                 add rule inet {TABLE} output ip daddr @targets4 meta mark set meta mark | {MARK}\n                 add rule inet {TABLE} output ip6 daddr @targets6 meta mark set meta mark | {MARK}\n"
            );
            process::nft_batch(&format!("{initial}{}", elements(&resolved))).await?;
            let domains = domains.clone();
            let refresh = tokio::spawn(async move {
                let mut current = resolved;
                loop {
                    let now = Instant::now();
                    let interval = current.values().min().and_then(|expiry| expiry.checked_duration_since(now))
                        .unwrap_or(Duration::from_secs(10)).clamp(Duration::from_secs(1), Duration::from_secs(45));
                    sleep(interval).await;
                    let updated = resolve(&resolver, &domains, peer.endpoint.ip(), enabled).await;
                    if updated.is_empty() {
                        current.clear();
                        continue;
                    }
                    let batch = format!("flush set inet {TABLE} targets4\nflush set inet {TABLE} targets6\n{}", elements(&updated));
                    match process::nft_batch(&batch).await {
                        Ok(()) => current = updated,
                        Err(error) => tracing::warn!(%error, "WireGuard IP kümeleri yenilenemedi"),
                    }
                }
            });
            Ok(Self { refresh })
        }.await;
        if result.is_err() {
            let _ = cleanup().await;
            let _ = process::run("ip", &["link", "delete", "dev", INTERFACE]).await;
        }
        result
    }

    pub async fn stop(self) -> Result<()> {
        self.refresh.abort();
        let _ = self.refresh.await;
        cleanup().await
    }
}

async fn resolve(
    resolver: &TokioResolver,
    domains: &BTreeSet<Domain>,
    endpoint: IpAddr,
    enabled: (bool, bool),
) -> BTreeMap<IpAddr, Instant> {
    let resolver = resolver.clone();
    let mut tasks = tokio::task::JoinSet::new();
    for domain in domains {
        for (active, record_type) in [(enabled.0, RecordType::A), (enabled.1, RecordType::AAAA)] {
            if !active {
                continue;
            }
            let resolver = resolver.clone();
            let name = format!("{domain}.");
            tasks.spawn(async move {
                timeout(Duration::from_secs(4), resolver.lookup(name, record_type))
                    .await
                    .ok()?
                    .ok()
            });
        }
    }
    let mut resolved = BTreeMap::new();
    while let Some(Ok(lookup)) = tasks.join_next().await {
        let Some(lookup) = lookup else { continue };
        let expiry = lookup.valid_until();
        for record in lookup.answers() {
            let ip = match &record.data {
                RData::A(address) => IpAddr::V4(address.0),
                RData::AAAA(address) => IpAddr::V6(address.0),
                _ => continue,
            };
            if ip != endpoint && routable(ip) {
                resolved
                    .entry(ip)
                    .and_modify(|previous: &mut Instant| *previous = (*previous).min(expiry))
                    .or_insert(expiry);
            }
        }
    }
    resolved
}

fn routable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !ip.is_private()
                && !ip.is_link_local()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_broadcast()
                && !ip.is_unspecified()
                && ip.octets()[0] != 0
        }
        IpAddr::V6(ip) => {
            !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_unspecified()
                && !ip.is_unique_local()
                && !ip.is_unicast_link_local()
                && ip.to_ipv4_mapped().is_none()
        }
    }
}

fn elements(addresses: &BTreeMap<IpAddr, Instant>) -> String {
    use std::fmt::Write;
    let now = Instant::now();
    let mut batch = String::new();
    for (ip, expiry) in addresses {
        let Some(ttl) = expiry.checked_duration_since(now) else {
            continue;
        };
        let set = if ip.is_ipv4() { "targets4" } else { "targets6" };
        let secs = ttl.as_secs().clamp(1, 300);
        let _ = writeln!(
            batch,
            "add element inet {TABLE} {set} {{ {ip} timeout {secs}s }}"
        );
    }
    batch
}

pub async fn cleanup() -> Result<()> {
    let rules = crate::engines::remove_table(TABLE).await;
    let link = super::remove_link(INTERFACE, ALIAS).await;
    let mut error = None;
    if process::tool("ip").is_ok() {
        for family in ["-4", "-6"] {
            match process::output(
                "ip",
                &[
                    family,
                    "rule",
                    "del",
                    "pref",
                    PRIORITY,
                    "fwmark",
                    MASK,
                    "lookup",
                    ROUTE_TABLE,
                    "protocol",
                    ROUTE_PROTOCOL,
                ],
            )
            .await
            {
                Ok(output)
                    if output.status.success()
                        || String::from_utf8_lossy(&output.stderr)
                            .contains("No such file or directory") => {}
                Ok(output) => {
                    error = Some(String::from_utf8_lossy(&output.stderr).into_owned());
                }
                Err(err) => {
                    error = Some(err.to_string());
                }
            }
        }
    }
    rules.and(link)?;
    if let Some(error) = error {
        bail!("WireGuard yönlendirme temizliği: {error}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::routable;

    #[test]
    fn rejects_local_and_mapped_targets() {
        for address in [
            "127.0.0.1",
            "192.168.0.1",
            "169.254.142.53",
            "::1",
            "fe80::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(!routable(address.parse().unwrap()), "{address}");
        }
        assert!(routable("8.8.8.8".parse().unwrap()));
        assert!(routable("2606:4700::1111".parse().unwrap()));
    }
}
