pub mod dns;
pub mod http_proxy;
pub mod iptables;
pub mod openvpn;
pub mod singbox;
pub mod wireguard;

use crate::process::{self, RUNTIME};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use spodpi_core::config::IpOrCidr;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    io::ErrorKind,
    net::IpAddr,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub(crate) const SINGBOX_TUN_IFACE: &str = "spodpi-sb0";

// Merkezi, birbirinden tamamen ayrık fwmark / ctmark bitleri (Y19, O07)
pub(crate) const WG_OUTER_MARK: u32 = 0x0004_0000;
pub(crate) const OVPN_OUTER_MARK: u32 = 0x0008_0000;
pub(crate) const OVPN_MARK: u32 = 0x0010_0000;
pub(crate) const WG_MARK: u32 = 0x0020_0000;
pub(crate) const HOST_SYN_MARK: u32 = 0x0040_0000;
pub(crate) const VPN_BYPASS_MARK: u32 = 0x0080_0000;
pub(crate) const QUIC_TTL1_MARK: u32 = 0x0100_0000;
pub(crate) const QUIC_TAG_MARK: u32 = 0x0200_0000;
pub(crate) const PROBE_SYN_MARK: u32 = 0x0400_0000;
pub(crate) const DESYNC_MARK: u32 = 0x4000_0000;

pub(crate) const OUTER_VPN_MARKS: u32 = WG_OUTER_MARK | OVPN_OUTER_MARK;
pub(crate) const BYPASS_MASK: u32 =
    DESYNC_MARK | OVPN_OUTER_MARK | WG_OUTER_MARK | OVPN_MARK | WG_MARK | VPN_BYPASS_MARK;

#[derive(Deserialize)]
pub(crate) struct Link {
    pub ifindex: i32,
    pub ifalias: Option<String>,
    #[serde(default)]
    pub flags: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OwnedLink {
    pub ifindex: i32,
    #[serde(default)]
    pub alias: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct KillSwitchConfig {
    pub interface: Option<String>,
    pub outer_mark: u32,
    #[serde(default)]
    pub allow_dns_ips: Vec<IpAddr>,
    #[serde(default)]
    pub allow_dns_ports: Vec<u16>,
    #[serde(default)]
    pub allow_plain_dns: bool,
    #[serde(default)]
    pub owner_uid: Option<u32>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuntimeOwnership {
    #[serde(default)]
    pub links: BTreeMap<String, OwnedLink>,
    #[serde(default)]
    pub kill_switch: Option<KillSwitchConfig>,
    #[serde(default)]
    pub offline_uids: BTreeSet<u32>,
}

fn ownership_path() -> PathBuf {
    Path::new(RUNTIME).join("ownership.json")
}

pub fn load_ownership_from(path: &Path) -> RuntimeOwnership {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        Err(_) => RuntimeOwnership::default(),
    }
}

pub fn save_ownership_to(path: &Path, ownership: &RuntimeOwnership) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec(ownership)?;
    process::atomic_write(path, &bytes, 0o600)
}

pub fn load_ownership() -> RuntimeOwnership {
    load_ownership_from(&ownership_path())
}

fn update_ownership(f: impl FnOnce(&mut RuntimeOwnership)) -> Result<()> {
    let path = ownership_path();
    let mut ownership = load_ownership_from(&path);
    f(&mut ownership);
    save_ownership_to(&path, &ownership)
}

pub(crate) fn record_owned_link(name: &str, ifindex: i32, alias: Option<&str>) -> Result<()> {
    update_ownership(|own| {
        own.links.insert(
            name.to_owned(),
            OwnedLink {
                ifindex,
                alias: alias.map(str::to_owned),
            },
        );
    })
}

pub(crate) fn clear_owned_link(name: &str) {
    let _ = update_ownership(|own| {
        own.links.remove(name);
    });
}

pub(crate) fn owned_link(name: &str) -> Option<OwnedLink> {
    load_ownership().links.remove(name)
}

pub(crate) async fn find_link(name: &str) -> Result<Option<Link>> {
    let output = process::output("ip", &["-j", "link", "show", "dev", name]).await?;
    let error = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() && error.contains("does not exist") {
        return Ok(None);
    }
    ensure!(output.status.success(), "ip link: {error}");
    let links: Vec<Link> = serde_json::from_slice(&output.stdout)?;
    Ok(links.into_iter().next())
}

pub(crate) async fn link_index(name: &str) -> Result<i32> {
    Ok(find_link(name)
        .await?
        .with_context(|| format!("{name} ağ arayüzü bulunamadı"))?
        .ifindex)
}

/// Saf sahiplik doğrulaması: yabancı arayüzlere (ad yeniden kullanımı dahil) asla dokunmaz (K01).
pub fn verify_link_ownership(
    observed_ifindex: i32,
    observed_alias: Option<&str>,
    recorded: Option<&OwnedLink>,
    expected_alias: Option<&str>,
) -> bool {
    if let Some(owned) = recorded {
        if observed_ifindex != owned.ifindex {
            return false;
        }
        if let Some(exp) = expected_alias.or(owned.alias.as_deref()) {
            return observed_alias == Some(exp);
        }
        return true;
    }
    // Kayıtlı ifindex yoksa yalnız doğrulanabilir ifalias eşleşmesinde silmeye izin ver.
    // Alias'ı olmayan arayüzler (ör. spodpi-sb0) kayıtlı ifindex olmadan asla silinmez.
    match expected_alias {
        Some(exp) => observed_alias == Some(exp),
        None => false,
    }
}

pub(crate) async fn remove_owned_link(name: &str, expected_alias: Option<&str>) -> Result<()> {
    let recorded = owned_link(name);
    let Some(link) = find_link(name).await? else {
        clear_owned_link(name);
        return Ok(());
    };
    if !verify_link_ownership(
        link.ifindex,
        link.ifalias.as_deref(),
        recorded.as_ref(),
        expected_alias,
    ) {
        if recorded.is_some() {
            // Eski ifindex artık bu arayüze ait değil; kayıtlı sahipliği temizle ama yabancı arayüze dokunma.
            clear_owned_link(name);
        }
        if expected_alias.is_some() {
            bail!("{name} arayüzü Spodpi'a ait değil (ifindex/takma ad uyuşmuyor)");
        }
        return Ok(());
    }
    process::run("ip", &["link", "delete", "dev", name]).await?;
    clear_owned_link(name);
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
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        return Err(error.context(format!(
            "{interface} dönüş paketleri için kaynak işareti etkinleştirilemedi"
        )));
    }
    Ok(())
}

const KILLSWITCH_TABLE: &str = "spodpi_killswitch";

/// Tek atomik `nft -f -` işlemiyle Kill Switch tablosunu kurar veya değiştirir (K02: sıfır sızıntı penceresi).
pub fn build_killswitch_batch(cfg: &KillSwitchConfig) -> String {
    let mut batch = format!(
        "add table inet {KILLSWITCH_TABLE}\n\
         flush table inet {KILLSWITCH_TABLE}\n\
         add chain inet {KILLSWITCH_TABLE} spodpi_owned\n\
         add chain inet {KILLSWITCH_TABLE} output {{ type filter hook output priority filter; policy accept; }}\n\
         add rule inet {KILLSWITCH_TABLE} output oifname \"lo\" accept\n"
    );
    if let Some(iface) = &cfg.interface {
        let _ = writeln!(
            batch,
            "add rule inet {KILLSWITCH_TABLE} output oifname \"{iface}\" accept"
        );
    }
    if cfg.outer_mark != 0 {
        let _ = writeln!(
            batch,
            "add rule inet {KILLSWITCH_TABLE} output meta mark & {:#x} != 0 accept",
            cfg.outer_mark
        );
    }
    let _ = writeln!(
        batch,
        "add rule inet {KILLSWITCH_TABLE} output meta mark & {VPN_BYPASS_MARK:#x} != 0 accept"
    );
    let v4_dns: Vec<String> = cfg
        .allow_dns_ips
        .iter()
        .filter(|ip| ip.is_ipv4())
        .map(ToString::to_string)
        .collect();
    let v6_dns: Vec<String> = cfg
        .allow_dns_ips
        .iter()
        .filter(|ip| ip.is_ipv6())
        .map(ToString::to_string)
        .collect();
    let dns_ports: Vec<String> = if cfg.allow_dns_ports.is_empty() {
        vec!["443".into(), "853".into()]
    } else {
        let mut ports: BTreeSet<u16> = [443, 853].into_iter().collect();
        ports.extend(cfg.allow_dns_ports.iter().copied().filter(|&p| p != 0));
        ports.into_iter().map(|p| p.to_string()).collect()
    };
    let ports_expr = dns_ports.join(", ");
    if !v4_dns.is_empty() {
        let _ = writeln!(
            batch,
            "add rule inet {KILLSWITCH_TABLE} output ip daddr {{ {} }} tcp dport {{ {ports_expr} }} accept",
            v4_dns.join(", ")
        );
    }
    if !v6_dns.is_empty() {
        let _ = writeln!(
            batch,
            "add rule inet {KILLSWITCH_TABLE} output ip6 daddr {{ {} }} tcp dport {{ {ports_expr} }} accept",
            v6_dns.join(", ")
        );
    }
    if cfg.allow_plain_dns {
        batch.push_str(&format!(
            "add rule inet {KILLSWITCH_TABLE} output udp dport 53 accept\n\
             add rule inet {KILLSWITCH_TABLE} output tcp dport 53 accept\n"
        ));
    }
    batch.push_str(&format!(
        "add rule inet {KILLSWITCH_TABLE} output ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255/32 }} accept\n\
         add rule inet {KILLSWITCH_TABLE} output ip6 daddr {{ ::1/128, fc00::/7, fe80::/10, ff00::/8 }} accept\n\
         add rule inet {KILLSWITCH_TABLE} output drop\n"
    ));
    batch
}

pub async fn install_killswitch_atomic(cfg: &KillSwitchConfig) -> Result<()> {
    let batch = build_killswitch_batch(cfg);
    process::nft_batch(&batch).await?;
    let _ = update_ownership(|own| {
        own.kill_switch = Some(cfg.clone());
    });
    Ok(())
}

pub async fn cleanup_killswitch() -> Result<()> {
    let res = crate::engines::remove_table(KILLSWITCH_TABLE).await;
    if res.is_ok() {
        let _ = update_ownership(|own| {
            own.kill_switch = None;
        });
    }
    res
}

pub async fn killswitch_table_exists() -> bool {
    if process::tool("nft").is_err() {
        return false;
    }
    process::output(
        "nft",
        &["list", "chain", "inet", KILLSWITCH_TABLE, "spodpi_owned"],
    )
    .await
    .is_ok_and(|out| out.status.success())
}

const IPV6_BLOCK_TABLE: &str = "spodpi_ipv6_block";

/// IPv6 engeli: dış VPN taşıyıcılarını (OUTER_VPN_MARKS), açık bypass işaretini ve opsiyonel muaf IPv6 uç noktalarını korur (Y09).
#[cfg(test)]
pub fn build_ipv6_block_batch() -> String {
    build_ipv6_block_batch_with_exempt(&[])
}

pub fn build_ipv6_block_batch_with_exempt(exempt_v6: &[IpAddr]) -> String {
    let mut batch = format!(
        "add table inet {IPV6_BLOCK_TABLE}\n\
         flush table inet {IPV6_BLOCK_TABLE}\n\
         add chain inet {IPV6_BLOCK_TABLE} spodpi_owned\n\
         add chain inet {IPV6_BLOCK_TABLE} output {{ type filter hook output priority filter - 5; policy accept; }}\n\
         add rule inet {IPV6_BLOCK_TABLE} output oifname {{ \"lo\", \"spodpi-ovpn\", \"spodpi-wg\", \"{SINGBOX_TUN_IFACE}\" }} accept\n\
         add rule inet {IPV6_BLOCK_TABLE} output meta mark & {OUTER_VPN_MARKS:#x} != 0 accept\n\
         add rule inet {IPV6_BLOCK_TABLE} output meta mark & {VPN_BYPASS_MARK:#x} != 0 accept\n\
         add rule inet {IPV6_BLOCK_TABLE} output ip6 daddr {{ ::1/128, fe80::/10 }} accept\n"
    );
    let v6_addrs: Vec<String> = exempt_v6
        .iter()
        .filter(|ip| ip.is_ipv6())
        .map(ToString::to_string)
        .collect();
    if !v6_addrs.is_empty() {
        let _ = writeln!(
            batch,
            "add rule inet {IPV6_BLOCK_TABLE} output ip6 daddr {{ {} }} accept",
            v6_addrs.join(", ")
        );
    }
    let _ = writeln!(
        batch,
        "add rule inet {IPV6_BLOCK_TABLE} output meta nfproto ipv6 reject with icmpv6 admin-prohibited"
    );
    batch
}

pub async fn install_ipv6_block_with_exempt(exempt_v6: &[IpAddr]) -> Result<()> {
    process::nft_batch(&build_ipv6_block_batch_with_exempt(exempt_v6)).await
}

pub async fn cleanup_ipv6_block() -> Result<()> {
    crate::engines::remove_table(IPV6_BLOCK_TABLE).await
}

/// IPv6-only sistem VPN'de IPv4 sızıntısını önleyen simetrik koruma kuralları (Y09).
pub(crate) fn ipv4_guard_rules(table: &str, outer_mark: u32) -> String {
    format!(
        "add chain inet {table} ipv4_guard {{ type filter hook output priority filter; policy accept; }}\n\
         add rule inet {table} ipv4_guard oifname != \"lo\" meta mark & {outer_mark:#x} == 0 ip daddr @bypass_dyn4 accept\n\
         add rule inet {table} ipv4_guard oifname != \"lo\" meta mark & {outer_mark:#x} == 0 ip daddr != @bypass4 drop\n"
    )
}

const CGROUP_TABLE: &str = "spodpi_cgroup";
const OFFLINE_CGROUP_TABLE: &str = "spodpi_offline_cgroup";

/// Gerçek systemd cgroupv2 hiyerarşisini doğrulayıp tam yol ve `level` değerini türetir (Y03).
pub fn resolve_cgroup_slice_path(
    cgroup_root: &Path,
    uid: u32,
    slice_name: &str,
) -> Result<(String, usize)> {
    ensure!(
        !slice_name.is_empty()
            && slice_name.ends_with(".slice")
            && slice_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            && !slice_name.contains(".."),
        "Geçersiz cgroup slice adı: {slice_name}"
    );
    let candidates = [
        format!("user.slice/user-{uid}.slice/user@{uid}.service/spodpi.slice/{slice_name}"),
        format!("user.slice/user-{uid}.slice/user@{uid}.service/{slice_name}"),
    ];
    for rel in candidates {
        let full = cgroup_root.join(&rel);
        if full.is_dir() {
            let level = rel.split('/').count();
            return Ok((rel, level));
        }
    }
    bail!(
        "Cgroup2 slice bulunamadı (UID {uid}, {slice_name}). Kullanıcı systemd oturumunda slice başlatılmamış olabilir."
    );
}

pub fn build_cgroup_routing_batch(
    cgroup_path: &str,
    level: usize,
    mark: u32,
    outer_mark: u32,
    enabled: (bool, bool),
) -> String {
    let mut batch = format!(
        "add table inet {CGROUP_TABLE}\n\
         flush table inet {CGROUP_TABLE}\n\
         add chain inet {CGROUP_TABLE} spodpi_owned\n\
         add chain inet {CGROUP_TABLE} output {{ type route hook output priority mangle - 15; policy accept; }}\n\
         add rule inet {CGROUP_TABLE} output oifname \"lo\" accept\n\
         add rule inet {CGROUP_TABLE} output meta mark & {VPN_BYPASS_MARK:#x} != 0 accept\n\
         add rule inet {CGROUP_TABLE} output ct mark & {VPN_BYPASS_MARK:#x} != 0 accept\n\
         add rule inet {CGROUP_TABLE} output ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255/32 }} accept\n\
         add rule inet {CGROUP_TABLE} output ip6 daddr {{ ::1/128, fc00::/7, fe80::/10, ff00::/8 }} accept\n\
         add rule inet {CGROUP_TABLE} output meta mark & {outer_mark:#x} == 0 ct direction original socket cgroupv2 level {level} \"{cgroup_path}\" ct mark set ct mark | {mark:#x}\n\
         add rule inet {CGROUP_TABLE} output meta mark & {outer_mark:#x} == 0 ct direction original ct mark & {mark:#x} != 0 meta mark set meta mark | {mark:#x}\n"
    );
    // Tek aileli VPN'de (ör. yalnız IPv4 OpenVPN/WireGuard) cgroup2 uygulamasının diğer aileden sızmasını önle.
    if !enabled.1 || !enabled.0 {
        batch.push_str(&format!(
            "add chain inet {CGROUP_TABLE} leak_guard {{ type filter hook output priority filter - 5; policy accept; }}\n\
             add rule inet {CGROUP_TABLE} leak_guard oifname \"lo\" accept\n\
             add rule inet {CGROUP_TABLE} leak_guard meta mark & {outer_mark:#x} != 0 accept\n\
             add rule inet {CGROUP_TABLE} leak_guard meta mark & {VPN_BYPASS_MARK:#x} != 0 accept\n"
        ));
        if !enabled.1 {
            batch.push_str(&format!(
                "add rule inet {CGROUP_TABLE} leak_guard ip6 daddr {{ ::1/128, fc00::/7, fe80::/10, ff00::/8 }} accept\n\
                 add rule inet {CGROUP_TABLE} leak_guard socket cgroupv2 level {level} \"{cgroup_path}\" meta nfproto ipv6 reject with icmpv6 admin-prohibited\n"
            ));
        }
        if !enabled.0 {
            batch.push_str(&format!(
                "add rule inet {CGROUP_TABLE} leak_guard ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255/32 }} accept\n\
                 add rule inet {CGROUP_TABLE} leak_guard socket cgroupv2 level {level} \"{cgroup_path}\" meta nfproto ipv4 reject with icmp admin-prohibited\n"
            ));
        }
    }
    batch
}

pub async fn install_cgroup_routing(
    uid: u32,
    mark: u32,
    outer_mark: u32,
    enabled: (bool, bool),
) -> Result<()> {
    let (cgroup_path, level) =
        resolve_cgroup_slice_path(Path::new("/sys/fs/cgroup"), uid, "spodpi-app.slice")?;
    let batch = build_cgroup_routing_batch(&cgroup_path, level, mark, outer_mark, enabled);
    process::nft_batch(&batch).await
}

pub async fn cleanup_cgroup_routing() -> Result<()> {
    crate::engines::remove_table(CGROUP_TABLE).await
}

/// Çok kullanıcılı çevrimdışı cgroup güvenlik duvarı kural kümesi (Y03).
pub fn build_offline_cgroup_batch(entries: &[(String, usize)]) -> String {
    let mut batch = format!(
        "add table inet {OFFLINE_CGROUP_TABLE}\n\
         flush table inet {OFFLINE_CGROUP_TABLE}\n\
         add chain inet {OFFLINE_CGROUP_TABLE} spodpi_owned\n\
         add chain inet {OFFLINE_CGROUP_TABLE} output {{ type filter hook output priority filter - 10; policy accept; }}\n\
         add rule inet {OFFLINE_CGROUP_TABLE} output oifname \"lo\" accept\n"
    );
    for (cgroup_path, level) in entries {
        let _ = writeln!(
            batch,
            "add rule inet {OFFLINE_CGROUP_TABLE} output socket cgroupv2 level {level} \"{cgroup_path}\" reject"
        );
    }
    batch
}

pub fn cgroup_has_live_procs(cgroup_root: &Path, rel_path: &str) -> bool {
    let base = cgroup_root.join(rel_path);
    if !base.is_dir() {
        return false;
    }
    let mut stack = vec![base];
    while let Some(dir) = stack.pop() {
        if let Ok(procs) = fs::read_to_string(dir.join("cgroup.procs"))
            && procs.lines().any(|l| !l.trim().is_empty())
        {
            return true;
        }
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                if let Ok(ft) = entry.file_type()
                    && ft.is_dir()
                {
                    stack.push(entry.path());
                }
            }
        }
    }
    false
}

/// Bir UID için çevrimdışı kural eklerken diğer UID'lerin kurallarını korur (Y03).
pub async fn install_offline_cgroup_block(uid: u32) -> Result<()> {
    let cgroup_root = Path::new("/sys/fs/cgroup");
    let target = resolve_cgroup_slice_path(cgroup_root, uid, "spodpi-offline.slice")?;
    let mut ownership = load_ownership();
    ownership.offline_uids.insert(uid);

    let mut entries = Vec::new();
    let mut active_uids = BTreeSet::new();
    for &tracked_uid in &ownership.offline_uids {
        if tracked_uid == uid {
            entries.push(target.clone());
            active_uids.insert(tracked_uid);
        } else if let Ok(resolved) =
            resolve_cgroup_slice_path(cgroup_root, tracked_uid, "spodpi-offline.slice")
        {
            entries.push(resolved);
            active_uids.insert(tracked_uid);
        }
    }
    let batch = build_offline_cgroup_batch(&entries);
    process::nft_batch(&batch).await?;
    ownership.offline_uids = active_uids;
    let _ = save_ownership_to(&ownership_path(), &ownership);
    Ok(())
}

/// Çevrimdışı slice'larda canlı süreç kalmayan UID kurallarını temizler; hiç canlı UID kalmadıysa tabloyu kaldırır (Y03).
pub async fn reconcile_offline_cgroup_blocks() -> Result<()> {
    let cgroup_root = Path::new("/sys/fs/cgroup");
    let mut ownership = load_ownership();

    // Daemon yeniden başlangıcında /sys/fs/cgroup/user.slice altındaki canlı spodpi-offline.slice'ları keşfet.
    if let Ok(user_slices) = fs::read_dir(cgroup_root.join("user.slice")) {
        for entry in user_slices.flatten() {
            let name = entry.file_name();
            if let Some(uid_str) = name
                .to_str()
                .and_then(|s| s.strip_prefix("user-"))
                .and_then(|s| s.strip_suffix(".slice"))
                && let Ok(uid) = uid_str.parse::<u32>()
                && let Ok((rel, _)) =
                    resolve_cgroup_slice_path(cgroup_root, uid, "spodpi-offline.slice")
                && cgroup_has_live_procs(cgroup_root, &rel)
            {
                ownership.offline_uids.insert(uid);
            }
        }
    }

    let mut live_entries = Vec::new();
    let mut live_uids = BTreeSet::new();
    for &uid in &ownership.offline_uids {
        if let Ok((rel, level)) =
            resolve_cgroup_slice_path(cgroup_root, uid, "spodpi-offline.slice")
            && cgroup_has_live_procs(cgroup_root, &rel)
        {
            live_entries.push((rel, level));
            live_uids.insert(uid);
        }
    }

    if live_entries.is_empty() {
        let res = crate::engines::remove_table(OFFLINE_CGROUP_TABLE).await;
        if res.is_ok() {
            ownership.offline_uids.clear();
            let _ = save_ownership_to(&ownership_path(), &ownership);
        }
        return res;
    }

    let batch = build_offline_cgroup_batch(&live_entries);
    process::nft_batch(&batch).await?;
    ownership.offline_uids = live_uids;
    let _ = save_ownership_to(&ownership_path(), &ownership);
    Ok(())
}

pub async fn cleanup_offline_cgroup_block() -> Result<()> {
    let res = crate::engines::remove_table(OFFLINE_CGROUP_TABLE).await;
    if res.is_ok() {
        let _ = update_ownership(|own| {
            own.offline_uids.clear();
        });
    }
    res
}

/// Ortak yönlendirilebilir IP denetimi: ön çözümleme ve canlı DNS için tek kaynak (Y06).
pub(crate) fn is_routable_ip(ip: IpAddr) -> bool {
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

pub(crate) fn ip_eligible_for_target(
    ip: IpAddr,
    enabled: (bool, bool),
    excluded: &BTreeSet<IpAddr>,
    allowed: Option<&[ipnet::IpNet]>,
) -> bool {
    let family_ok = match ip {
        IpAddr::V4(_) => enabled.0,
        IpAddr::V6(_) => enabled.1,
    };
    if !family_ok || excluded.contains(&ip) || !is_routable_ip(ip) {
        return false;
    }
    if let Some(allowed_nets) = allowed
        && !allowed_nets.iter().any(|net| net.contains(&ip))
    {
        return false;
    }
    true
}

/// Bypass filtresi: VPN AllowedIPs kısıtına bağlı değildir (O05, O06).
pub(crate) fn ip_eligible_for_bypass(ip: IpAddr, excluded: &BTreeSet<IpAddr>) -> bool {
    !excluded.contains(&ip) && is_routable_ip(ip)
}

/// Statik IP/CIDR hedeflerini genişletmeden nftables interval kümelerine hazırlar (Y01).
pub(crate) fn render_static_cidr_sets(
    ips: &[IpOrCidr],
    enabled: (bool, bool),
    excluded: &BTreeSet<IpAddr>,
    allowed: Option<&[ipnet::IpNet]>,
) -> (Vec<String>, Vec<String>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for target in ips {
        let base = target.base_ip();
        if let Some(host_ip) = target.host_ip() {
            if !ip_eligible_for_target(host_ip, enabled, excluded, allowed) {
                continue;
            }
        } else {
            let family_ok = match target {
                IpOrCidr::V4 { .. } => enabled.0,
                IpOrCidr::V6 { .. } => enabled.1,
            };
            if !family_ok || !is_routable_ip(base) {
                continue;
            }
            if let Some(allowed_nets) = allowed {
                let net: ipnet::IpNet = match *target {
                    IpOrCidr::V4 { addr, prefix } => {
                        ipnet::Ipv4Net::new(addr, prefix).map(Into::into)
                    }
                    IpOrCidr::V6 { addr, prefix } => {
                        ipnet::Ipv6Net::new(addr, prefix).map(Into::into)
                    }
                }
                .expect("validated IpOrCidr");
                if !allowed_nets.iter().any(|a| a.contains(&net)) {
                    continue;
                }
            }
        }
        match target {
            IpOrCidr::V4 { .. } => v4.push(target.to_nft_element()),
            IpOrCidr::V6 { .. } => v6.push(target.to_nft_element()),
        }
    }
    (v4, v6)
}

/// Alan -> IP -> son kullanma zamanı izleyicisi: ortak IP'lerin süresini asla kısaltmaz (Y07).
#[derive(Default, Debug)]
pub struct IpExpiryTracker {
    by_domain: BTreeMap<String, BTreeMap<IpAddr, Instant>>,
}

impl IpExpiryTracker {
    pub fn record(&mut self, domain: &str, ip: IpAddr, expiry: Instant) -> Instant {
        let entry = self
            .by_domain
            .entry(domain.to_ascii_lowercase())
            .or_default()
            .entry(ip)
            .and_modify(|prev| *prev = (*prev).max(expiry))
            .or_insert(expiry);
        let _ = *entry;
        self.effective_expiry(ip).unwrap_or(expiry)
    }

    pub fn effective_expiry(&self, ip: IpAddr) -> Option<Instant> {
        self.by_domain
            .values()
            .filter_map(|m| m.get(&ip).copied())
            .max()
    }

    pub fn prune_expired(&mut self, now: Instant) {
        self.by_domain.retain(|_, ips| {
            ips.retain(|_, exp| *exp > now);
            !ips.is_empty()
        });
    }

    pub fn contains_ip(&self, ip: IpAddr, now: Instant) -> bool {
        self.effective_expiry(ip).is_some_and(|exp| exp > now)
    }

    pub fn snapshot(&self, now: Instant) -> BTreeMap<IpAddr, Instant> {
        let mut out = BTreeMap::new();
        for ips in self.by_domain.values() {
            for (&ip, &exp) in ips {
                if exp > now {
                    out.entry(ip)
                        .and_modify(|prev: &mut Instant| *prev = (*prev).max(exp))
                        .or_insert(exp);
                }
            }
        }
        out
    }
}

pub(crate) fn clamp_ttl_secs(ttl: u32) -> u64 {
    u64::from(ttl).clamp(30, 3600)
}

pub(crate) fn refresh_interval(addresses: &BTreeMap<IpAddr, Instant>) -> Duration {
    addresses
        .values()
        .min()
        .map(|expiry| expiry.saturating_duration_since(Instant::now()))
        .unwrap_or_default()
        .clamp(Duration::from_secs(20), Duration::from_secs(60))
}

pub(crate) fn elements(table: &str, addresses: &BTreeMap<IpAddr, Instant>) -> String {
    elements_in(table, "targets4", "targets6", addresses)
}

pub(crate) fn elements_in(
    table: &str,
    set4: &str,
    set6: &str,
    addresses: &BTreeMap<IpAddr, Instant>,
) -> String {
    let now = Instant::now();
    let mut batch = String::new();
    for (ip, expiry) in addresses {
        let set = if ip.is_ipv4() { set4 } else { set6 };
        let secs = expiry
            .saturating_duration_since(now)
            .as_secs()
            .clamp(30, 3600);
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

pub(crate) fn delete_elements_in(table: &str, set4: &str, set6: &str, ips: &[IpAddr]) -> String {
    let mut batch = String::new();
    for ip in ips {
        let set = if ip.is_ipv4() { set4 } else { set6 };
        writeln!(batch, "add element inet {table} {set} {{ {ip} }}").unwrap();
        writeln!(batch, "delete element inet {table} {set} {{ {ip} }}").unwrap();
    }
    batch
}

/// Okuma veya yazma hatasında `NotFound` dışındaki IO hatalarını saklamadan bildirir.
pub(crate) fn remove_file_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_fwmark_and_ctmark_bits_are_strictly_disjoint() {
        let bits = [
            WG_OUTER_MARK,
            OVPN_OUTER_MARK,
            OVPN_MARK,
            WG_MARK,
            HOST_SYN_MARK,
            VPN_BYPASS_MARK,
            QUIC_TTL1_MARK,
            QUIC_TAG_MARK,
            PROBE_SYN_MARK,
            DESYNC_MARK,
        ];
        let mut combined = 0u32;
        for bit in bits {
            assert_eq!(bit.count_ones(), 1, "mark {bit:#x} must be a single bit");
            assert_eq!(combined & bit, 0, "overlapping mark bit {bit:#x}");
            combined |= bit;
        }
        assert_ne!(PROBE_SYN_MARK, VPN_BYPASS_MARK);
        assert_ne!(BYPASS_MASK & VPN_BYPASS_MARK, 0);
        assert_eq!(
            BYPASS_MASK,
            DESYNC_MARK | OVPN_OUTER_MARK | WG_OUTER_MARK | OVPN_MARK | WG_MARK | VPN_BYPASS_MARK
        );
    }

    #[test]
    fn ownership_verification_rejects_reused_link_names_and_unrecorded_tun() {
        let owned = OwnedLink {
            ifindex: 42,
            alias: Some("spodpi-wg".into()),
        };
        assert!(verify_link_ownership(
            42,
            Some("spodpi-wg"),
            Some(&owned),
            Some("spodpi-wg")
        ));
        // Reused link name with different ifindex must NOT be touched (K01)
        assert!(!verify_link_ownership(
            99,
            Some("spodpi-wg"),
            Some(&owned),
            Some("spodpi-wg")
        ));
        assert!(!verify_link_ownership(
            42,
            Some("foreign"),
            Some(&owned),
            Some("spodpi-wg")
        ));

        // sing-box TUN without alias: only removable with matching recorded ifindex
        let sb_owned = OwnedLink {
            ifindex: 77,
            alias: None,
        };
        assert!(verify_link_ownership(77, None, Some(&sb_owned), None));
        assert!(!verify_link_ownership(78, None, Some(&sb_owned), None));
        assert!(!verify_link_ownership(77, None, None, None));
    }

    #[test]
    fn killswitch_batch_is_single_atomic_transaction_and_preserves_narrow_allowlist() {
        let cfg = KillSwitchConfig {
            interface: Some("spodpi-wg".into()),
            outer_mark: WG_OUTER_MARK,
            allow_dns_ips: vec![
                "1.1.1.1".parse().unwrap(),
                "2606:4700:4700::1111".parse().unwrap(),
            ],
            allow_dns_ports: Vec::new(),
            allow_plain_dns: false,
            owner_uid: Some(1000),
        };
        let batch = build_killswitch_batch(&cfg);
        assert!(
            batch.starts_with(
                "add table inet spodpi_killswitch\nflush table inet spodpi_killswitch\n"
            )
        );
        assert!(!batch.contains("delete table"));
        assert!(batch.contains("oifname \"spodpi-wg\" accept"));
        assert!(batch.contains(&format!("meta mark & {WG_OUTER_MARK:#x} != 0 accept")));
        assert!(batch.contains(&format!("meta mark & {VPN_BYPASS_MARK:#x} != 0 accept")));
        assert!(batch.contains("ip daddr { 1.1.1.1 } tcp dport { 443, 853 } accept"));
        assert!(batch.contains("ip6 daddr { 2606:4700:4700::1111 } tcp dport { 443, 853 } accept"));
        assert!(batch.trim_end().ends_with("output drop"));
    }

    #[test]
    fn ipv6_block_uses_real_singbox_tun_and_exempts_outer_vpn_and_bypass() {
        let batch = build_ipv6_block_batch();
        assert!(batch.contains(SINGBOX_TUN_IFACE));
        assert!(!batch.contains("spodpi-tun"));
        assert!(batch.contains(&format!("meta mark & {OUTER_VPN_MARKS:#x} != 0 accept")));
        assert!(batch.contains(&format!("meta mark & {VPN_BYPASS_MARK:#x} != 0 accept")));

        // Custom DNS ports + transition plain DNS in Kill Switch
        let ks_custom = KillSwitchConfig {
            interface: None,
            outer_mark: OVPN_OUTER_MARK,
            allow_dns_ips: vec!["9.9.9.9".parse().unwrap()],
            allow_dns_ports: vec![8853],
            allow_plain_dns: true,
            owner_uid: Some(1000),
        };
        let ks_batch = build_killswitch_batch(&ks_custom);
        assert!(ks_batch.contains("ip daddr { 9.9.9.9 } tcp dport { 443, 853, 8853 } accept"));
        assert!(ks_batch.contains("udp dport 53 accept"));
        assert!(ks_batch.contains("tcp dport 53 accept"));

        // Exempt IPv6 sing-box server in ipv6_block
        let exempt_v6: IpAddr = "2001:db8::42".parse().unwrap();
        let sb_v6_batch = build_ipv6_block_batch_with_exempt(&[exempt_v6]);
        assert!(sb_v6_batch.contains("ip6 daddr { 2001:db8::42 } accept"));

        // Single-family IPv4-only VPN marks @bypass_dyn6 with VPN_BYPASS_MARK
        let wg_v4_only = crate::network::wireguard::build_system_nft_batch(
            (true, false),
            "203.0.113.10".parse().unwrap(),
        );
        assert!(wg_v4_only.contains(&format!(
            "ip6 daddr @bypass_dyn6 ct mark set (ct mark & {:#x}) | {VPN_BYPASS_MARK:#x}",
            !WG_MARK
        )));
    }

    #[test]
    fn cgroup_slice_derives_exact_level_5_and_multi_uid_offline_rules_preserve_all_uids() {
        let root = tempfile::tempdir().unwrap();
        let slice_1000 = root
            .path()
            .join("user.slice/user-1000.slice/user@1000.service/spodpi.slice/spodpi-app.slice");
        fs::create_dir_all(&slice_1000).unwrap();
        let (path, level) =
            resolve_cgroup_slice_path(root.path(), 1000, "spodpi-app.slice").unwrap();
        assert_eq!(level, 5);
        assert_eq!(
            path,
            "user.slice/user-1000.slice/user@1000.service/spodpi.slice/spodpi-app.slice"
        );
        let route_batch =
            build_cgroup_routing_batch(&path, level, WG_MARK, WG_OUTER_MARK, (true, false));
        assert!(route_batch.contains("socket cgroupv2 level 5"));
        assert!(route_batch.contains(&format!("meta mark & {VPN_BYPASS_MARK:#x} != 0 accept")));
        assert!(route_batch.contains("leak_guard"));
        assert!(route_batch.contains("meta nfproto ipv6 reject with icmpv6 admin-prohibited"));

        let dual_batch =
            build_cgroup_routing_batch(&path, level, WG_MARK, WG_OUTER_MARK, (true, true));
        assert!(!dual_batch.contains("leak_guard"));

        // Missing slice must error instead of silently succeeding
        assert!(resolve_cgroup_slice_path(root.path(), 1001, "spodpi-app.slice").is_err());

        // Multi-UID offline rules include both UIDs atomically
        let offline = build_offline_cgroup_batch(&[
            (
                "user.slice/user-1000.slice/user@1000.service/spodpi.slice/spodpi-offline.slice"
                    .into(),
                5,
            ),
            (
                "user.slice/user-1001.slice/user@1001.service/spodpi.slice/spodpi-offline.slice"
                    .into(),
                5,
            ),
        ]);
        assert!(offline.contains("user-1000.slice"));
        assert!(offline.contains("user-1001.slice"));
        assert!(offline.contains("level 5"));
        assert!(!offline.contains("delete table"));
    }

    #[test]
    fn ip_expiry_tracker_never_shortens_shared_ip_and_aligns_ttl() {
        let now = Instant::now();
        let ip: IpAddr = "104.17.148.22".parse().unwrap();
        let mut tracker = IpExpiryTracker::default();
        let long = now + Duration::from_secs(900);
        let short = now + Duration::from_secs(60);
        tracker.record("a.example.com", ip, long);
        let eff = tracker.record("b.example.com", ip, short);
        assert_eq!(eff, long);

        let snap = tracker.snapshot(now);
        let rules = elements("fixture", &snap);
        assert!(
            rules.contains("104.17.148.22 timeout 900s")
                || rules.contains("104.17.148.22 timeout 899s")
        );
        assert!(!rules.contains("flush"));
    }

    #[test]
    fn static_cidr_rendering_preserves_prefixes_without_expanding() {
        let ips: Vec<IpOrCidr> = vec![
            "162.159.128.0/24".parse().unwrap(),
            "2001:db8::/48".parse().unwrap(),
            "192.168.1.0/24".parse().unwrap(), // private -> skipped
        ];
        let (v4, v6) = render_static_cidr_sets(&ips, (true, true), &BTreeSet::new(), None);
        assert_eq!(v4, vec!["162.159.128.0/24"]);
        assert_eq!(v6, vec!["2001:db8::/48"]);
    }
}
