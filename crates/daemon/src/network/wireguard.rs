mod profile;
use crate::{
    network::{
        IpExpiryTracker, VPN_BYPASS_MARK, WG_MARK as MARK, WG_OUTER_MARK, dns::EncryptedResolver,
        elements, elements_in, ip_eligible_for_bypass, ip_eligible_for_target, ipv4_guard_rules,
        record_owned_link, refresh_interval, remove_owned_link, render_static_cidr_sets,
    },
    process::{self, ETC},
};
use anyhow::{Context, Result, bail, ensure};
use hickory_resolver::{
    TokioResolver,
    proto::rr::{RData, RecordType},
};
pub use profile::{
    WgTransport, export_selected_raw, has_legacy_etc_profile, list, remove, remove_by_id, save,
    save_named, select, store_list_strict,
};
use serde::Deserialize;
use spodpi_core::{config::RouteScope, domain::Domain};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    sync::Semaphore,
    task::JoinHandle,
    time::{sleep, timeout},
};

const INTERFACE: &str = "spodpi-wg";
const ALIAS: &str = "spodpi-wg";
const TABLE: &str = "spodpi_wg";
const ROUTE_TABLE: &str = "42147";
const PRIORITY: &str = "14217";
const ROUTE_PROTOCOL: &str = "214";
const RESOLVE_CONCURRENCY: usize = 8;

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

fn legacy_profile() -> Result<profile::Profile> {
    let peer = Peer::read()?;
    let private = Path::new(ETC).join("wireguard.key");
    process::ensure_root_file(&private)?;
    use std::os::unix::fs::PermissionsExt;
    ensure!(
        std::fs::metadata(&private)?.permissions().mode() & 0o077 == 0,
        "WireGuard özel anahtarı yalnızca root tarafından okunabilmeli"
    );
    let private = std::fs::read_to_string(private)?;
    let addresses = peer
        .address_v4
        .into_iter()
        .chain(peer.address_v6)
        .collect::<Vec<_>>()
        .join(",");
    profile::Profile::parse(&format!(
        "[Interface]\nPrivateKey={}\nAddress={addresses}\n[Peer]\nPublicKey={}\nEndpoint={}\nAllowedIPs=0.0.0.0/0,::/0\nPersistentKeepalive=25",
        private.trim(),
        peer.public_key,
        peer.endpoint
    ))
}

/// AllowedIPs listesinin IPv4 (`0..=u32::MAX`) ve IPv6 (`0..=u128::MAX`) ailelerini tam kapsayıp kapsamadığını doğrular (O05).
pub fn allowed_covers_full_family(allowed: &[ipnet::IpNet]) -> (bool, bool) {
    let mut v4_ranges: Vec<(u32, u32)> = Vec::new();
    let mut v6_ranges: Vec<(u128, u128)> = Vec::new();
    for net in allowed {
        match net {
            ipnet::IpNet::V4(n) => {
                let start = u32::from(n.network());
                let end = u32::from(n.broadcast());
                v4_ranges.push((start, end));
            }
            ipnet::IpNet::V6(n) => {
                let start = u128::from(n.network());
                let end = u128::from(n.broadcast());
                v6_ranges.push((start, end));
            }
        }
    }
    let covers_v4 = covers_full_u32(&mut v4_ranges);
    let covers_v6 = covers_full_u128(&mut v6_ranges);
    (covers_v4, covers_v6)
}

fn covers_full_u32(ranges: &mut [(u32, u32)]) -> bool {
    if ranges.is_empty() {
        return false;
    }
    ranges.sort_unstable_by_key(|&(s, _)| s);
    if ranges[0].0 != 0 {
        return false;
    }
    let mut max_end = ranges[0].1;
    for &(s, e) in &ranges[1..] {
        if max_end == u32::MAX {
            return true;
        }
        if s > max_end.saturating_add(1) {
            return false;
        }
        max_end = max_end.max(e);
    }
    max_end == u32::MAX
}

fn covers_full_u128(ranges: &mut [(u128, u128)]) -> bool {
    if ranges.is_empty() {
        return false;
    }
    ranges.sort_unstable_by_key(|&(s, _)| s);
    if ranges[0].0 != 0 {
        return false;
    }
    let mut max_end = ranges[0].1;
    for &(s, e) in &ranges[1..] {
        if max_end == u128::MAX {
            return true;
        }
        if s > max_end.saturating_add(1) {
            return false;
        }
        max_end = max_end.max(e);
    }
    max_end == u128::MAX
}

pub fn preflight_available() -> Result<()> {
    let profile = match profile::load()? {
        Some(p) => p,
        None => legacy_profile()?,
    };
    let _ = profile.preflight_tool()?;
    let _ = process::tool("nft")?;
    let _ = process::tool("ip")?;
    Ok(())
}

/// Sistem WG nft kurallarını üretir: eski conntrack bypass bitini güncel küme üyeliğiyle doğrular (Y19),
/// tek aileli tünelde ters aileyi simetrik korur (Y09).
pub fn build_system_nft_batch(enabled: (bool, bool), endpoint_ip: IpAddr) -> String {
    let mut bypass4 = vec![
        "0.0.0.0/8".to_owned(),
        "10.0.0.0/8".to_owned(),
        "100.64.0.0/10".to_owned(),
        "127.0.0.0/8".to_owned(),
        "169.254.0.0/16".to_owned(),
        "172.16.0.0/12".to_owned(),
        "192.168.0.0/16".to_owned(),
        "224.0.0.0/4".to_owned(),
        "255.255.255.255/32".to_owned(),
    ];
    let mut bypass6 = vec![
        "::1/128".to_owned(),
        "fc00::/7".to_owned(),
        "fe80::/10".to_owned(),
        "ff00::/8".to_owned(),
    ];
    match endpoint_ip {
        IpAddr::V4(ip) => bypass4.push(format!("{ip}/32")),
        IpAddr::V6(ip) => bypass6.push(format!("{ip}/128")),
    }
    let outer = WG_OUTER_MARK;
    let bypass_mark = VPN_BYPASS_MARK;
    let clear_vpn_mask = !MARK;
    let clear_bypass_mask = !bypass_mark;
    let mut batch = format!(
        "create table inet {TABLE}\n\
         add chain inet {TABLE} spodpi_owned\n\
         add set inet {TABLE} bypass4 {{ type ipv4_addr; flags interval; auto-merge; elements = {{ {} }}; }}\n\
         add set inet {TABLE} bypass6 {{ type ipv6_addr; flags interval; auto-merge; elements = {{ {} }}; }}\n\
         add set inet {TABLE} bypass_dyn4 {{ type ipv4_addr; flags timeout; }}\n\
         add set inet {TABLE} bypass_dyn6 {{ type ipv6_addr; flags timeout; }}\n\
         add chain inet {TABLE} output {{ type route hook output priority mangle - 10; policy accept; }}\n\
         add chain inet {TABLE} prerouting {{ type filter hook prerouting priority mangle; policy accept; }}\n\
         add rule inet {TABLE} prerouting iifname \"{INTERFACE}\" ct direction reply ct mark & {MARK:#x} != 0 meta mark set meta mark | {MARK:#x}\n\
         add chain inet {TABLE} postrouting {{ type nat hook postrouting priority srcnat; policy accept; }}\n\
         add rule inet {TABLE} postrouting oifname \"{INTERFACE}\" masquerade\n",
        bypass4.join(", "),
        bypass6.join(", ")
    );
    if enabled.0 {
        batch.push_str(&format!(
            // Güncel istisna kümesine uyan IP'ler bypass edilir; artık istisna olmayan eski akışlardaki bayat bypass biti temizlenir (Y19).
            "add rule inet {TABLE} output meta mark & {outer:#x} == 0 oifname != \"lo\" ip daddr @bypass4 ct mark set (ct mark & {clear_vpn_mask:#x}) | {bypass_mark:#x} meta mark set (meta mark & {clear_vpn_mask:#x}) | {bypass_mark:#x} accept\n\
             add rule inet {TABLE} output meta mark & {outer:#x} == 0 oifname != \"lo\" ip daddr @bypass_dyn4 ct mark set (ct mark & {clear_vpn_mask:#x}) | {bypass_mark:#x} meta mark set (meta mark & {clear_vpn_mask:#x}) | {bypass_mark:#x} accept\n\
             add rule inet {TABLE} output meta mark & {outer:#x} == 0 oifname != \"lo\" ip daddr != @bypass4 ct mark set (ct mark & {clear_bypass_mask:#x}) | {MARK:#x}\n"
        ));
    } else {
        // IPv6-only tünelde IPv4 bypass işaretini bas ve kalan IPv4 sızıntısını engelle (Y09).
        batch.push_str(&format!(
            "add rule inet {TABLE} output meta mark & {outer:#x} == 0 oifname != \"lo\" ip daddr @bypass_dyn4 ct mark set (ct mark & {clear_vpn_mask:#x}) | {bypass_mark:#x} meta mark set (meta mark & {clear_vpn_mask:#x}) | {bypass_mark:#x} accept\n"
        ));
        batch.push_str(&ipv4_guard_rules(TABLE, outer));
    }
    if enabled.1 {
        batch.push_str(&format!(
            "add rule inet {TABLE} output meta mark & {outer:#x} == 0 oifname != \"lo\" ip6 daddr @bypass6 ct mark set (ct mark & {clear_vpn_mask:#x}) | {bypass_mark:#x} meta mark set (meta mark & {clear_vpn_mask:#x}) | {bypass_mark:#x} accept\n\
             add rule inet {TABLE} output meta mark & {outer:#x} == 0 oifname != \"lo\" ip6 daddr @bypass_dyn6 ct mark set (ct mark & {clear_vpn_mask:#x}) | {bypass_mark:#x} meta mark set (meta mark & {clear_vpn_mask:#x}) | {bypass_mark:#x} accept\n\
             add rule inet {TABLE} output meta mark & {outer:#x} == 0 oifname != \"lo\" ip6 daddr != @bypass6 ct mark set (ct mark & {clear_bypass_mask:#x}) | {MARK:#x}\n"
        ));
    } else {
        // IPv4-only tünelde IPv6 bypass işaretini bas (Kill Switch / IPv6 engeli ile uyumlu) ve sızıntıyı engelle.
        batch.push_str(&format!(
            "add rule inet {TABLE} output meta mark & {outer:#x} == 0 oifname != \"lo\" ip6 daddr @bypass_dyn6 ct mark set (ct mark & {clear_vpn_mask:#x}) | {bypass_mark:#x} meta mark set (meta mark & {clear_vpn_mask:#x}) | {bypass_mark:#x} accept\n\
             add chain inet {TABLE} ipv6_guard {{ type filter hook output priority filter; policy accept; }}\n\
             add rule inet {TABLE} ipv6_guard oifname != \"lo\" meta mark & {outer:#x} == 0 ip6 daddr @bypass_dyn6 accept\n\
             add rule inet {TABLE} ipv6_guard oifname != \"lo\" meta mark & {outer:#x} == 0 ip6 daddr != @bypass6 drop\n"
        ));
    }
    batch.push_str(&format!(
        "add rule inet {TABLE} output meta mark & {outer:#x} == 0 ct direction original ct mark & {MARK:#x} != 0 meta mark set meta mark | {MARK:#x}\n"
    ));
    batch
}

/// Bölünmüş WG nft kurallarını üretir: dinamik IP'ler için `flags timeout`, CIDR aralıkları için `flags interval` (Y01).
pub fn build_split_nft_batch(static_v4: &[String], static_v6: &[String]) -> String {
    let outer = WG_OUTER_MARK;
    let static4_elems = if static_v4.is_empty() {
        String::new()
    } else {
        format!(" elements = {{ {} }};", static_v4.join(", "))
    };
    let static6_elems = if static_v6.is_empty() {
        String::new()
    } else {
        format!(" elements = {{ {} }};", static_v6.join(", "))
    };
    format!(
        "create table inet {TABLE}\n\
         add chain inet {TABLE} spodpi_owned\n\
         add set inet {TABLE} targets4 {{ type ipv4_addr; flags timeout; }}\n\
         add set inet {TABLE} targets6 {{ type ipv6_addr; flags timeout; }}\n\
         add set inet {TABLE} targets_static4 {{ type ipv4_addr; flags interval; auto-merge;{static4_elems} }}\n\
         add set inet {TABLE} targets_static6 {{ type ipv6_addr; flags interval; auto-merge;{static6_elems} }}\n\
         add chain inet {TABLE} output {{ type route hook output priority mangle - 10; policy accept; }}\n\
         add chain inet {TABLE} prerouting {{ type filter hook prerouting priority mangle; policy accept; }}\n\
         add rule inet {TABLE} prerouting iifname \"{INTERFACE}\" ct direction reply ct mark & {MARK:#x} != 0 meta mark set meta mark | {MARK:#x}\n\
         add chain inet {TABLE} postrouting {{ type nat hook postrouting priority srcnat; policy accept; }}\n\
         add rule inet {TABLE} postrouting oifname \"{INTERFACE}\" masquerade\n\
         add rule inet {TABLE} output meta mark & {outer:#x} == 0 ip daddr @targets4 ct mark set ct mark | {MARK:#x}\n\
         add rule inet {TABLE} output meta mark & {outer:#x} == 0 ip6 daddr @targets6 ct mark set ct mark | {MARK:#x}\n\
         add rule inet {TABLE} output meta mark & {outer:#x} == 0 ip daddr @targets_static4 ct mark set ct mark | {MARK:#x}\n\
         add rule inet {TABLE} output meta mark & {outer:#x} == 0 ip6 daddr @targets_static6 ct mark set ct mark | {MARK:#x}\n\
         add rule inet {TABLE} output meta mark & {outer:#x} == 0 ct direction original ct mark & {MARK:#x} != 0 meta mark set meta mark | {MARK:#x}\n"
    )
}

pub struct WireGuard {
    refresh: Option<JoinHandle<()>>,
    server: String,
    excluded_ips: BTreeSet<IpAddr>,
    allowed: Vec<ipnet::IpNet>,
    enabled: (bool, bool),
    ifindex: i32,
}

impl WireGuard {
    pub async fn start(
        scope: &RouteScope,
        bypass_domains: &BTreeSet<Domain>,
        custom_mtu: Option<u16>,
        dns_resolver: Option<EncryptedResolver>,
        live_dns_active: bool,
        cgroup_tunnel: bool,
    ) -> Result<Self> {
        ensure!(
            !scope.is_empty() || cgroup_tunnel,
            "Bölünmüş WireGuard yönlendirmesi için en az bir servis, alan adı, IP/CIDR veya doğrudan uygulama (Cgroup2) seçin"
        );
        let profile = match profile::load()? {
            Some(profile) => profile,
            None => legacy_profile()?,
        };
        let _ = profile.preflight_tool()?;
        let _ = process::tool("nft")?;
        let _ = process::tool("ip")?;

        let has_v4 = profile.addresses.iter().any(|a| a.addr().is_ipv4());
        let has_v6 = profile.addresses.iter().any(|a| a.addr().is_ipv6());
        let enabled = if scope.is_system() {
            let (covers_v4, covers_v6) = allowed_covers_full_family(&profile.allowed);
            let eff = (has_v4 && covers_v4, has_v6 && covers_v6);
            ensure!(
                eff.0 || eff.1,
                "Sistem geneli WireGuard için profildeki AllowedIPs tam kapsam (0.0.0.0/0 veya ::/0) içermelidir"
            );
            eff
        } else {
            (has_v4, has_v6)
        };

        let endpoint = profile.endpoint().await?;
        let server = profile.server();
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

        // O04: Tek taşıyıcı türüne göre aygıt oluştur; AmneziaWG modülü yoksa sessizce standart WG'ye düşme!
        let link_type = profile.transport().link_type();
        process::run("ip", &["link", "add", "dev", INTERFACE, "type", link_type])
            .await
            .with_context(|| match profile.transport() {
                WgTransport::AmneziaWG => {
                    "amneziawg çekirdek modülü yüklü değil; AmneziaWG profili standart WireGuard'a düşürülmeden durduruldu"
                }
                WgTransport::WireGuard => "WireGuard ağ arayüzü oluşturulamadı",
            })?;

        let result = async {
            process::run("ip", &["link", "set", "dev", INTERFACE, "alias", ALIAS]).await?;
            let ifindex = super::link_index(INTERFACE).await?;
            record_owned_link(INTERFACE, ifindex, Some(ALIAS))?;
            profile.configure(INTERFACE, endpoint).await?;
            if enabled.0 {
                super::enable_mark_validation(INTERFACE).await?;
            }
            for address in &profile.addresses {
                process::run(
                    "ip",
                    &[
                        "address",
                        "add",
                        &address.to_string(),
                        "dev",
                        INTERFACE,
                        "noprefixroute",
                    ],
                )
                .await?;
            }
            if let Some(mtu) = custom_mtu
                .map(|m| m.clamp(1280, 1440))
                .or(profile.mtu)
            {
                process::run(
                    "ip",
                    &["link", "set", "dev", INTERFACE, "mtu", &mtu.to_string()],
                )
                .await?;
            }
            process::run("ip", &["link", "set", "dev", INTERFACE, "up"]).await?;
            for (has_address, family) in [(enabled.0, "-4"), (enabled.1, "-6")] {
                if has_address {
                    process::run(
                        "ip",
                        &[
                            family,
                            "route",
                            "add",
                            "default",
                            "dev",
                            INTERFACE,
                            "table",
                            ROUTE_TABLE,
                            "proto",
                            ROUTE_PROTOCOL,
                        ],
                    )
                    .await?;
                    process::run(
                        "ip",
                        &[
                            family,
                            "rule",
                            "add",
                            "pref",
                            PRIORITY,
                            "fwmark",
                            &format!("{MARK:#x}/{MARK:#x}"),
                            "lookup",
                            ROUTE_TABLE,
                            "protocol",
                            ROUTE_PROTOCOL,
                        ],
                    )
                    .await?;
                }
            }

            let mut excluded_ips = BTreeSet::new();
            excluded_ips.insert(endpoint.ip());

            let refresh = match scope {
                RouteScope::Empty if cgroup_tunnel => {
                    let initial = build_split_nft_batch(&[], &[]);
                    process::nft_batch(&initial).await?;
                    None
                }
                RouteScope::Empty => bail!("Boş WireGuard kapsamı"),
                RouteScope::Split { domains, ips } => {
                    let (static_v4, static_v6) = render_static_cidr_sets(
                        ips,
                        enabled,
                        &excluded_ips,
                        Some(&profile.allowed),
                    );
                    let resolved = if domains.is_empty() {
                        BTreeMap::new()
                    } else {
                        pre_resolve(
                            dns_resolver.as_ref(),
                            domains,
                            &excluded_ips,
                            enabled,
                            Some(&profile.allowed),
                            false,
                        )
                        .await?
                    };
                    if resolved.is_empty() && static_v4.is_empty() && static_v6.is_empty() {
                        ensure!(
                            (live_dns_active && !domains.is_empty()) || cgroup_tunnel,
                            "WireGuard için seçili hedeflerin IP adresleri çözülemedi (şifreli canlı DNS kapalıyken ön çözümleme zorunludur)"
                        );
                    }
                    let initial = build_split_nft_batch(&static_v4, &static_v6);
                    let dyn_elems = elements(TABLE, &resolved);
                    process::nft_batch(&format!("{initial}{dyn_elems}")).await?;

                    if domains.is_empty() {
                        None
                    } else {
                        let domains = domains.clone();
                        let excluded = excluded_ips.clone();
                        let allowed = profile.allowed.clone();
                        Some(tokio::spawn(async move {
                            let mut tracker = IpExpiryTracker::default();
                            let mut current = resolved;
                            for (&ip, &exp) in &current {
                                tracker.record("_initial", ip, exp);
                            }
                            loop {
                                sleep(refresh_interval(&current)).await;
                                let Ok(updated) = pre_resolve(
                                    dns_resolver.as_ref(),
                                    &domains,
                                    &excluded,
                                    enabled,
                                    Some(&allowed),
                                    false,
                                )
                                .await
                                else {
                                    continue;
                                };
                                let now = Instant::now();
                                tracker.prune_expired(now);
                                for (&ip, &exp) in &updated {
                                    tracker.record("_periodic", ip, exp);
                                }
                                let merged = tracker.snapshot(now);
                                if merged.is_empty() {
                                    current.clear();
                                    continue;
                                }
                                let batch = elements(TABLE, &merged);
                                match process::nft_batch(&batch).await {
                                    Ok(()) => current = merged,
                                    Err(error) => {
                                        tracing::warn!(%error, "WireGuard IP kümeleri yenilenemedi")
                                    }
                                }
                            }
                        }))
                    }
                }
                RouteScope::System => {
                    let batch = build_system_nft_batch(enabled, endpoint.ip());
                    if bypass_domains.is_empty() {
                        process::nft_batch(&batch).await?;
                        None
                    } else {
                        // Bypass ön çözümlemesi AllowedIPs ile sınırlanmaz (O05, O06)!
                        let resolved = pre_resolve(
                            dns_resolver.as_ref(),
                            bypass_domains,
                            &excluded_ips,
                            (true, true),
                            None,
                            true,
                        )
                        .await?;
                        let dyn_batch =
                            elements_in(TABLE, "bypass_dyn4", "bypass_dyn6", &resolved);
                        process::nft_batch(&format!("{batch}{dyn_batch}")).await?;
                        let bypass_domains = bypass_domains.clone();
                        let excluded = excluded_ips.clone();
                        Some(tokio::spawn(async move {
                            let mut tracker = IpExpiryTracker::default();
                            let mut current = resolved;
                            for (&ip, &exp) in &current {
                                tracker.record("_initial", ip, exp);
                            }
                            loop {
                                sleep(refresh_interval(&current)).await;
                                let Ok(updated) = pre_resolve(
                                    dns_resolver.as_ref(),
                                    &bypass_domains,
                                    &excluded,
                                    (true, true),
                                    None,
                                    true,
                                )
                                .await
                                else {
                                    continue;
                                };
                                let now = Instant::now();
                                tracker.prune_expired(now);
                                for (&ip, &exp) in &updated {
                                    tracker.record("_periodic", ip, exp);
                                }
                                let merged = tracker.snapshot(now);
                                if merged.is_empty() {
                                    current.clear();
                                    continue;
                                }
                                let batch =
                                    elements_in(TABLE, "bypass_dyn4", "bypass_dyn6", &merged);
                                match process::nft_batch(&batch).await {
                                    Ok(()) => current = merged,
                                    Err(error) => {
                                        tracing::warn!(%error, "WireGuard bypass IP kümeleri yenilenemedi")
                                    }
                                }
                            }
                        }))
                    }
                }
            };
            Ok(Self {
                refresh,
                server,
                excluded_ips,
                allowed: profile.allowed,
                enabled,
                ifindex,
            })
        }
        .await;
        if result.is_err() {
            // Koşulsuz `ip link delete` yerine yalnızca sahipliği doğrulanan temizlik (K01).
            let _ = cleanup().await;
        }
        result
    }

    pub fn server(&self) -> &str {
        &self.server
    }

    pub fn nft_table(&self) -> &'static str {
        TABLE
    }

    pub fn excluded_ips(&self) -> &BTreeSet<IpAddr> {
        &self.excluded_ips
    }

    pub fn allowed_nets(&self) -> &[ipnet::IpNet] {
        &self.allowed
    }

    pub fn enabled_families(&self) -> (bool, bool) {
        self.enabled
    }

    pub fn health_params(&self) -> (i32, (bool, bool)) {
        (self.ifindex, self.enabled)
    }

    pub async fn stop(self) -> Result<()> {
        if let Some(refresh) = self.refresh {
            refresh.abort();
            let _ = refresh.await;
        }
        cleanup().await
    }
}

async fn pre_resolve(
    encrypted: Option<&EncryptedResolver>,
    domains: &BTreeSet<Domain>,
    excluded: &BTreeSet<IpAddr>,
    enabled: (bool, bool),
    allowed: Option<&[ipnet::IpNet]>,
    is_bypass: bool,
) -> Result<BTreeMap<IpAddr, Instant>> {
    if let Some(enc) = encrypted {
        return Ok(enc
            .resolve_domains(domains, enabled, excluded, allowed, is_bypass)
            .await);
    }
    let resolver = TokioResolver::builder_tokio()?.build()?;
    let sem = Arc::new(Semaphore::new(RESOLVE_CONCURRENCY));
    let mut tasks = tokio::task::JoinSet::new();
    for domain in domains {
        let mut names = vec![format!("{domain}.")];
        if !domain.as_str().starts_with("www.") {
            names.push(format!("www.{domain}."));
        }
        for name in names {
            for (active, record_type) in [(enabled.0, RecordType::A), (enabled.1, RecordType::AAAA)]
            {
                if !active {
                    continue;
                }
                let resolver = resolver.clone();
                let sem = sem.clone();
                let name = name.clone();
                tasks.spawn(async move {
                    let Ok(_permit) = sem.acquire_owned().await else {
                        return None;
                    };
                    timeout(Duration::from_secs(4), resolver.lookup(name, record_type))
                        .await
                        .ok()?
                        .ok()
                });
            }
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
            let ok = if is_bypass {
                ip_eligible_for_bypass(ip, excluded)
            } else {
                ip_eligible_for_target(ip, enabled, excluded, allowed)
            };
            if ok {
                resolved
                    .entry(ip)
                    .and_modify(|previous: &mut Instant| *previous = (*previous).max(expiry))
                    .or_insert(expiry);
            }
        }
    }
    Ok(resolved)
}

/// Gerçek tünel sağlığı: link + ifindex + UP + rota + kural denetimi; boşta geçen handshake süresini arıza saymaz (Y10).
pub async fn check_link_health(ifindex: i32, enabled: (bool, bool)) -> Result<bool> {
    let Some(link) = super::find_link(INTERFACE).await? else {
        return Ok(false);
    };
    if link.ifindex != ifindex || !link.flags.iter().any(|f| f == "UP") {
        return Ok(false);
    }
    for (active, family) in [(enabled.0, "-4"), (enabled.1, "-6")] {
        if !active {
            continue;
        }
        let route = process::output(
            "ip",
            &[
                family,
                "route",
                "show",
                "default",
                "dev",
                INTERFACE,
                "table",
                ROUTE_TABLE,
                "proto",
                ROUTE_PROTOCOL,
            ],
        )
        .await?;
        if !route.status.success() || route.stdout.is_empty() {
            return Ok(false);
        }
        let rule = process::output("ip", &[family, "rule", "show", "pref", PRIORITY]).await?;
        if !rule.status.success() || rule.stdout.is_empty() {
            return Ok(false);
        }
    }
    Ok(true)
}

pub async fn cleanup() -> Result<()> {
    let rules = crate::engines::remove_table(TABLE).await;
    let mut error = None;
    if process::tool("ip").is_ok() {
        for family in ["-4", "-6"] {
            // Genel tablo boşaltma yerine yalnız tam sahipli varsayılan rotayı sil (K01).
            let _ = process::output(
                "ip",
                &[
                    family,
                    "route",
                    "del",
                    "default",
                    "dev",
                    INTERFACE,
                    "table",
                    ROUTE_TABLE,
                    "proto",
                    ROUTE_PROTOCOL,
                ],
            )
            .await;
            match process::output(
                "ip",
                &[
                    family,
                    "rule",
                    "del",
                    "pref",
                    PRIORITY,
                    "fwmark",
                    &format!("{MARK:#x}/{MARK:#x}"),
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
    let link = remove_owned_link(INTERFACE, Some(ALIAS)).await;
    rules.and(link)?;
    if let Some(error) = error {
        bail!("WireGuard yönlendirme temizliği: {error}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{allowed_covers_full_family, build_split_nft_batch, build_system_nft_batch};
    use crate::network::{VPN_BYPASS_MARK, is_routable_ip};
    use ipnet::IpNet;

    #[test]
    fn rejects_local_and_mapped_targets() {
        for address in [
            "127.0.0.1",
            "192.168.0.1",
            "169.254.142.53",
            "0.1.2.3",
            "::1",
            "fe80::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(!is_routable_ip(address.parse().unwrap()), "{address}");
        }
        assert!(is_routable_ip("8.8.8.8".parse().unwrap()));
        assert!(is_routable_ip("2606:4700::1111".parse().unwrap()));
    }

    #[test]
    fn allowed_ips_coverage_recognizes_full_and_split_half_defaults() {
        let full_v4: Vec<IpNet> = vec!["0.0.0.0/0".parse().unwrap()];
        assert_eq!(allowed_covers_full_family(&full_v4), (true, false));

        let halves_v4: Vec<IpNet> =
            vec!["0.0.0.0/1".parse().unwrap(), "128.0.0.0/1".parse().unwrap()];
        assert_eq!(allowed_covers_full_family(&halves_v4), (true, false));

        let halves_v6: Vec<IpNet> = vec!["::/1".parse().unwrap(), "8000::/1".parse().unwrap()];
        assert_eq!(allowed_covers_full_family(&halves_v6), (false, true));

        let narrow: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        assert_eq!(allowed_covers_full_family(&narrow), (false, false));
    }

    #[test]
    fn system_nft_verifies_bypass_membership_and_adds_symmetric_ipv4_guard() {
        let ipv6_only = build_system_nft_batch((false, true), "2001:db8::1".parse().unwrap());
        assert!(ipv6_only.contains("ipv4_guard"));
        assert!(!ipv6_only.contains("ipv6_guard"));
        // Stale conntrack bypass mark must NOT be trusted unconditionally without set match (Y19)
        assert!(!ipv6_only.contains(&format!(
            "ct mark & {VPN_BYPASS_MARK:#x} != 0 meta mark set"
        )));

        let dual = build_system_nft_batch((true, true), "198.51.100.1".parse().unwrap());
        assert!(!dual.contains("ipv4_guard"));
        assert!(!dual.contains("ipv6_guard"));
        assert!(dual.contains("ip daddr != @bypass4 ct mark set (ct mark &"));
    }

    #[test]
    fn split_nft_includes_interval_sets_for_cidrs() {
        let batch = build_split_nft_batch(&["162.159.128.0/24".into()], &["2001:db8::/48".into()]);
        assert!(batch.contains("targets_static4 { type ipv4_addr; flags interval; auto-merge; elements = { 162.159.128.0/24 }; }"));
        assert!(batch.contains("targets_static6 { type ipv6_addr; flags interval; auto-merge; elements = { 2001:db8::/48 }; }"));
    }
}
