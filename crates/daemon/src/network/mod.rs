pub mod dns;
pub mod iptables;
pub mod openvpn;
pub mod wireguard;

use crate::process;
use anyhow::{Context, Result, ensure};
use serde::Deserialize;

#[derive(Deserialize)]
pub(crate) struct Link {
    pub ifindex: i32,
    ifalias: Option<String>,
}

async fn find_link(name: &str) -> Result<Option<Link>> {
    let output = process::output("ip", &["-j", "link", "show", "dev", name]).await?;
    let error = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() && error.contains("does not exist") {
        return Ok(None);
    }
    ensure!(output.status.success(), "ip link: {error}");
    let links: Vec<Link> = serde_json::from_slice(&output.stdout)?;
    Ok(links.into_iter().next())
}

async fn link_index(name: &str) -> Result<i32> {
    Ok(find_link(name)
        .await?
        .context("DNS ağ arayüzü yok")?
        .ifindex)
}

async fn remove_link(name: &str, expected_alias: &str) -> Result<()> {
    let Some(link) = find_link(name).await? else {
        return Ok(());
    };
    ensure!(
        link.ifalias.as_deref() == Some(expected_alias),
        "{name} arayüzü Spodpi'a ait değil"
    );
    process::run("ip", &["link", "delete", "dev", name]).await?;
    Ok(())
}

pub(crate) async fn enable_mark_validation(interface: &str) -> Result<()> {
    if let Err(error) = process::run(
        "ip",
        &["link", "set", "dev", interface, "inet", "src_vmark", "on"],
    )
    .await
    {
        let path = format!("/proc/sys/net/ipv4/conf/{interface}/src_valid_mark");
        for _ in 0..20 {
            if tokio::fs::read_to_string(&path)
                .await
                .is_ok_and(|value| value.trim() == "1")
            {
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        return Err(error.context(format!(
            "{interface} dönüş paketleri için kaynak işareti etkinleştirilemedi"
        )));
    }
    Ok(())
}

pub(crate) const WG_OUTER_MARK: u32 = 0x00040000;
pub(crate) const OVPN_OUTER_MARK: u32 = 0x00080000;
pub(crate) const OVPN_MARK: u32 = 0x00100000;
pub(crate) const WG_MARK: u32 = 0x00200000;
pub(crate) const DESYNC_MARK: u32 = 0x40000000;
pub(crate) const BYPASS_MASK: u32 =
    DESYNC_MARK | OVPN_OUTER_MARK | WG_OUTER_MARK | OVPN_MARK | WG_MARK;

fn refresh_interval(
    addresses: &std::collections::BTreeMap<std::net::IpAddr, std::time::Instant>,
) -> std::time::Duration {
    use std::time::{Duration, Instant};
    addresses
        .values()
        .min()
        .map(|expiry| expiry.saturating_duration_since(Instant::now()))
        .unwrap_or_default()
        .clamp(Duration::from_secs(20), Duration::from_secs(60))
}

fn elements(
    table: &str,
    addresses: &std::collections::BTreeMap<std::net::IpAddr, std::time::Instant>,
) -> String {
    use std::fmt::Write;
    let now = std::time::Instant::now();
    let mut batch = String::new();
    for (ip, expiry) in addresses {
        let set = if ip.is_ipv4() { "targets4" } else { "targets6" };
        let secs = expiry
            .saturating_duration_since(now)
            .as_secs()
            .clamp(120, 300);
        // An add alone leaves the timeout of an existing element unchanged.
        // Ensure delete succeeds for fresh or already expired addresses too.
        writeln!(batch, "add element inet {table} {set} {{ {ip} }}").unwrap();
        writeln!(batch, "delete element inet {table} {set} {{ {ip} }}").unwrap();
        writeln!(
            batch,
            "add element inet {table} {set} {{ {ip} timeout {secs}s }}"
        )
        .unwrap();
    }
    batch
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expired_and_long_lived_answers_get_bounded_timeouts() {
        let now = std::time::Instant::now();
        let addresses = [
            ("1.1.1.1".parse().unwrap(), now),
            (
                "2001:db8::1".parse().unwrap(),
                now + std::time::Duration::from_secs(900),
            ),
        ]
        .into();
        assert_eq!(refresh_interval(&addresses).as_secs(), 20);
        let future = [(
            "8.8.8.8".parse().unwrap(),
            now + std::time::Duration::from_secs(500),
        )]
        .into();
        assert_eq!(refresh_interval(&future).as_secs(), 60);
        let rules = elements("fixture", &addresses);
        assert!(rules.contains("1.1.1.1 timeout 120s"));
        assert!(rules.contains("2001:db8::1 timeout 300s"));
        assert!(!rules.contains("flush"));
        assert_eq!(BYPASS_MASK, 0x403c0000);
    }
}
