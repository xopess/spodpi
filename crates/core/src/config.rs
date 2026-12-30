use crate::{domain::Domain, profiles::Catalog, singbox_uri::parse_share_uri};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
pub const MAX_DOMAINS: usize = 128;
pub const MAX_HYBRID_DOMAINS: usize = 128;
pub const MAX_BYPASS_DOMAINS: usize = 128;
pub const MAX_SERVICE_IPS: usize = 256;
pub const MAX_TOTAL_TARGETS: usize = 256;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineKind {
    #[default]
    Zapret,
    ByeDpi,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficMode {
    #[default]
    Legacy,
    Split,
    System,
}

impl TrafficMode {
    pub fn label_tr(self) -> &'static str {
        match self {
            Self::Legacy => "Klasik (Seçili Alanlar)",
            Self::Split => "Bölünmüş Tünel",
            Self::System => "Tüm Sistem",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DpiPlan {
    Legacy(EngineKind),
    Split { services: bool, applications: bool },
    System,
    DnsOnly,
    TunnelOnly,
}

impl DpiPlan {
    pub fn starts_dpi_engine(self) -> bool {
        match self {
            Self::Legacy(_) | Self::System => true,
            Self::Split {
                services,
                applications,
            } => services || applications,
            Self::DnsOnly | Self::TunnelOnly => false,
        }
    }

    pub fn starts_nfqws(self) -> bool {
        matches!(
            self,
            Self::Legacy(EngineKind::Zapret) | Self::Split { services: true, .. } | Self::System
        )
    }

    pub fn starts_byedpi(self) -> bool {
        matches!(
            self,
            Self::Legacy(EngineKind::ByeDpi)
                | Self::Split {
                    applications: true,
                    ..
                }
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum IpOrCidr {
    V4 { addr: Ipv4Addr, prefix: u8 },
    V6 { addr: Ipv6Addr, prefix: u8 },
}

impl IpOrCidr {
    pub fn is_host(self) -> bool {
        match self {
            Self::V4 { prefix, .. } => prefix == 32,
            Self::V6 { prefix, .. } => prefix == 128,
        }
    }

    pub fn is_v4(self) -> bool {
        matches!(self, Self::V4 { .. })
    }

    pub fn is_v6(self) -> bool {
        matches!(self, Self::V6 { .. })
    }

    pub fn host_ip(self) -> Option<IpAddr> {
        match self {
            Self::V4 { addr, prefix: 32 } => Some(IpAddr::V4(addr)),
            Self::V6 { addr, prefix: 128 } => Some(IpAddr::V6(addr)),
            _ => None,
        }
    }

    pub fn base_ip(self) -> IpAddr {
        match self {
            Self::V4 { addr, .. } => IpAddr::V4(addr),
            Self::V6 { addr, .. } => IpAddr::V6(addr),
        }
    }

    pub fn prefix_len(self) -> u8 {
        match self {
            Self::V4 { prefix, .. } | Self::V6 { prefix, .. } => prefix,
        }
    }

    pub fn to_nft_element(self) -> String {
        match self {
            Self::V4 { addr, prefix: 32 } => addr.to_string(),
            Self::V4 { addr, prefix } => format!("{addr}/{prefix}"),
            Self::V6 { addr, prefix: 128 } => addr.to_string(),
            Self::V6 { addr, prefix } => format!("{addr}/{prefix}"),
        }
    }
}

impl fmt::Display for IpOrCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_nft_element())
    }
}

impl FromStr for IpOrCidr {
    type Err = ProfileError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let s = raw.trim();
        if s.is_empty() || s.len() > 64 || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(ProfileError::InvalidIpTarget(raw.to_owned()));
        }
        if let Some((ip_part, mask_part)) = s.split_once('/') {
            let ip: IpAddr = ip_part
                .parse()
                .map_err(|_| ProfileError::InvalidIpTarget(raw.to_owned()))?;
            let prefix: u8 = mask_part
                .parse()
                .map_err(|_| ProfileError::InvalidIpTarget(raw.to_owned()))?;
            match ip {
                IpAddr::V4(v4) if prefix <= 32 => {
                    let mask = if prefix == 0 {
                        0u32
                    } else {
                        !0u32 << (32 - prefix)
                    };
                    let masked = Ipv4Addr::from(u32::from(v4) & mask);
                    Ok(Self::V4 {
                        addr: masked,
                        prefix,
                    })
                }
                IpAddr::V6(v6) if prefix <= 128 => {
                    let mask = if prefix == 0 {
                        0u128
                    } else {
                        !0u128 << (128 - prefix)
                    };
                    let masked = Ipv6Addr::from(u128::from(v6) & mask);
                    Ok(Self::V6 {
                        addr: masked,
                        prefix,
                    })
                }
                _ => Err(ProfileError::InvalidIpTarget(raw.to_owned())),
            }
        } else {
            let ip: IpAddr = s
                .parse()
                .map_err(|_| ProfileError::InvalidIpTarget(raw.to_owned()))?;
            match ip {
                IpAddr::V4(addr) => Ok(Self::V4 { addr, prefix: 32 }),
                IpAddr::V6(addr) => Ok(Self::V6 { addr, prefix: 128 }),
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RouteScope {
    System,
    Split {
        domains: BTreeSet<Domain>,
        ips: Vec<IpOrCidr>,
    },
    Empty,
}

impl RouteScope {
    pub fn is_system(&self) -> bool {
        matches!(self, Self::System)
    }

    pub fn is_empty(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::Split { domains, ips } => domains.is_empty() && ips.is_empty(),
            Self::System => false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VpnProvider {
    WireGuard,
    OpenVpn,
}

/// Ortak VPN sağlayıcı seçimi: açıkça etkinleştirilen ve hazır olan sağlayıcıyı seçer.
/// İkisi birden etkin ve hazırsa OpenVPN öncelikli (belgelenmiş varsayılan).
pub fn select_vpn_provider(
    wg_enabled: bool,
    ovpn_enabled: bool,
    wg_ready: bool,
    ovpn_ready: bool,
) -> Option<VpnProvider> {
    if ovpn_enabled && ovpn_ready {
        Some(VpnProvider::OpenVpn)
    } else if wg_enabled && wg_ready {
        Some(VpnProvider::WireGuard)
    } else {
        None
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuickMode {
    Dpi,
    Hybrid,
    DnsOnly,
    WireGuard,
    OpenVpn,
    SingBox,
}

impl QuickMode {
    pub fn id(self) -> &'static str {
        match self {
            Self::Dpi => "dpi",
            Self::Hybrid => "hybrid",
            Self::DnsOnly => "dns_only",
            Self::WireGuard => "wireguard",
            Self::OpenVpn => "openvpn",
            Self::SingBox => "singbox",
        }
    }

    pub fn label_tr(self) -> &'static str {
        match self {
            Self::Dpi => "DPI Aşımı",
            Self::Hybrid => "Hibrit (DPI + VPN)",
            Self::DnsOnly => "Sadece DNS",
            Self::WireGuard => "WireGuard VPN",
            Self::OpenVpn => "OpenVPN",
            Self::SingBox => "sing-box Proxy",
        }
    }

    pub fn parse_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dpi" => Some(Self::Dpi),
            "hybrid" | "hibrit" => Some(Self::Hybrid),
            "dns" | "dns_only" | "dns-only" => Some(Self::DnsOnly),
            "wg" | "wireguard" => Some(Self::WireGuard),
            "ovpn" | "openvpn" => Some(Self::OpenVpn),
            "singbox" | "sing-box" | "proxy" | "vless" => Some(Self::SingBox),
            _ => None,
        }
    }

    pub fn available_modes(
        dns_mode: DnsMode,
        wg_enabled: bool,
        ovpn_enabled: bool,
        singbox_enabled: bool,
        wg_ready: bool,
        ovpn_ready: bool,
        singbox_uri_valid: bool,
    ) -> Vec<Self> {
        let mut modes = vec![Self::Dpi];
        if select_vpn_provider(wg_enabled, ovpn_enabled, wg_ready, ovpn_ready).is_some() {
            modes.push(Self::Hybrid);
        }
        if dns_mode != DnsMode::Off {
            modes.push(Self::DnsOnly);
        }
        if wg_enabled && wg_ready {
            modes.push(Self::WireGuard);
        }
        if ovpn_enabled && ovpn_ready {
            modes.push(Self::OpenVpn);
        }
        if singbox_enabled && singbox_uri_valid {
            modes.push(Self::SingBox);
        }
        modes
    }

    pub fn from_profile(profile: &Profile) -> Self {
        if profile.dns_only {
            Self::DnsOnly
        } else if profile.hybrid_vpn {
            Self::Hybrid
        } else if profile.wireguard {
            Self::WireGuard
        } else if profile.openvpn {
            Self::OpenVpn
        } else if profile.singbox_enabled {
            Self::SingBox
        } else {
            Self::Dpi
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ProbeTarget {
    Domain(Domain),
    Ip(IpAddr),
}

impl ProbeTarget {
    pub fn display_host(&self) -> String {
        match self {
            Self::Domain(d) => d.as_str().to_owned(),
            Self::Ip(ip) => ip.to_string(),
        }
    }

    pub fn https_url(&self) -> String {
        match self {
            Self::Domain(d) => format!("https://{}/", d.as_str()),
            Self::Ip(IpAddr::V4(v4)) => format!("https://{v4}/"),
            Self::Ip(IpAddr::V6(v6)) => format!("https://[{v6}]/"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    #[default]
    Split,
    Disorder,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DpiMethod {
    MultisplitSni,
    MultidisorderMidsld,
    FakeMultisplitBadseq,
    FakeMultidisorderBadseq,
    FakeMultisplitMd5sig,
    FakeMultidisorderMd5sig,
    FakeAutottlMultisplit,
    FakeAutottlMultidisorder,
    FakedsplitBadseq,
    FakeddisorderBadseqMd5,
    HostfakesplitCloudflare,
    SeqovlMultisplit,
    Ttl4FakeMultisplit,
    WssizeMultidisorder,
    DatanoackFakeDisorder,
}

impl DpiMethod {
    pub const ALL: [Self; 15] = [
        Self::MultisplitSni,
        Self::MultidisorderMidsld,
        Self::FakeMultisplitBadseq,
        Self::FakeMultidisorderBadseq,
        Self::FakeMultisplitMd5sig,
        Self::FakeMultidisorderMd5sig,
        Self::FakeAutottlMultisplit,
        Self::FakeAutottlMultidisorder,
        Self::FakedsplitBadseq,
        Self::FakeddisorderBadseqMd5,
        Self::HostfakesplitCloudflare,
        Self::SeqovlMultisplit,
        Self::Ttl4FakeMultisplit,
        Self::WssizeMultidisorder,
        Self::DatanoackFakeDisorder,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::MultisplitSni => "Çoklu Bölme · SNI Uzantısı (MultiSplit + SNI)",
            Self::MultidisorderMidsld => "Çoklu Sıra Değiştirme · Alan Ortası (MultiDisorder)",
            Self::FakeMultisplitBadseq => "Sahte Paket + Çoklu Bölme (BadSeq + RndSNI)",
            Self::FakeMultidisorderBadseq => "Sahte Paket + Sıra Değiştirme (BadSeq + RndSNI)",
            Self::FakeMultisplitMd5sig => "Sahte Paket + Çoklu Bölme (MD5 İmza)",
            Self::FakeMultidisorderMd5sig => "Sahte Paket + Sıra Değiştirme (MD5 İmza)",
            Self::FakeAutottlMultisplit => "Otomatik TTL Sahte Paket + Bölme (AutoTTL)",
            Self::FakeAutottlMultidisorder => "Otomatik TTL + Zaman Damgalı Sıra Değiştirme (TS)",
            Self::FakedsplitBadseq => "Sahte Kaydırmalı Bölme (FakedSplit + BadSeq)",
            Self::FakeddisorderBadseqMd5 => "Sahte Kaydırmalı Sıra Değiştirme (FakedDisorder)",
            Self::HostfakesplitCloudflare => "Sahte Host Bölme (HostFakeSplit · Cloudflare)",
            Self::SeqovlMultisplit => "TCP Dizi Örtüşmeli Bölme (SeqOvl)",
            Self::Ttl4FakeMultisplit => "Düşük TTL (TTL=4) Sahte Paket + Bölme",
            Self::WssizeMultidisorder => "TCP Pencere Küçültme (WSSize) + Sıra Değiştirme",
            Self::DatanoackFakeDisorder => "Tam Kapsamlı Agresif (DataNoAck + PadEncap)",
        }
    }

    pub fn fallback_strategy(self) -> Strategy {
        match self {
            Self::MultisplitSni
            | Self::FakeMultisplitBadseq
            | Self::FakeMultisplitMd5sig
            | Self::FakeAutottlMultisplit
            | Self::FakedsplitBadseq
            | Self::HostfakesplitCloudflare
            | Self::SeqovlMultisplit
            | Self::Ttl4FakeMultisplit => Strategy::Split,
            Self::MultidisorderMidsld
            | Self::FakeMultidisorderBadseq
            | Self::FakeMultidisorderMd5sig
            | Self::FakeAutottlMultidisorder
            | Self::FakeddisorderBadseqMd5
            | Self::WssizeMultidisorder
            | Self::DatanoackFakeDisorder => Strategy::Disorder,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuicMode {
    #[default]
    Block,
    Desync,
    Off,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsMode {
    #[default]
    Off,
    Doh,
    Dot,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsProvider {
    #[default]
    Cloudflare,
    Quad9,
    Google,
    AdGuard,
    Custom,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsBlockCategories {
    pub ads: bool,
    pub trackers: bool,
    pub malware: bool,
    pub social: bool,
}

impl Default for DnsBlockCategories {
    fn default() -> Self {
        Self {
            ads: true,
            trackers: true,
            malware: true,
            social: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HybridVpnScope {
    /// VPN yalnızca VPN sekmesindeki Hibrit VPN alan adlarını ve doğrudan VPN uygulamalarını yönlendirir.
    #[default]
    HybridProfile,
    /// VPN, Bölünmüş tünelleme (Siteler ve Uygulamalar) listesindeki seçili hedefleri yönlendirir.
    SplitTunnel,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Profile {
    pub engine: EngineKind,
    pub traffic_mode: TrafficMode,
    pub applications: bool,
    pub cgroup_tunnel: bool,
    pub lan_proxy: bool,
    pub http_proxy: bool,
    pub strategy: Strategy,
    pub dpi_method: Option<DpiMethod>,
    pub custom_dpi_args: String,
    pub quic_mode: QuicMode,
    pub isp: String,
    pub services: BTreeSet<String>,
    pub service_overrides: BTreeMap<String, BTreeSet<Domain>>,
    pub custom_services: BTreeMap<String, BTreeSet<Domain>>,
    pub service_ips: BTreeMap<String, BTreeSet<String>>,
    pub hidden_services: BTreeSet<String>,
    pub domains: BTreeSet<Domain>,
    pub hybrid_vpn: bool,
    pub hybrid_vpn_scope: HybridVpnScope,
    pub hybrid_vpn_domains: BTreeSet<Domain>,
    pub vpn_bypass_domains: BTreeSet<Domain>,
    pub vpn_bypass_tr: bool,
    pub dns: DnsMode,
    pub dns_provider: DnsProvider,
    pub custom_dns: String,
    pub dns_adblock: bool,
    pub dns_categories: DnsBlockCategories,
    pub dns_whitelist: BTreeSet<Domain>,
    pub dns_blacklist: BTreeSet<Domain>,
    pub dns_blocklist_urls: Vec<String>,
    pub custom_dns_records: BTreeMap<Domain, String>,
    pub dns_only: bool,
    pub wireguard: bool,
    pub openvpn: bool,
    pub vpn_failover: bool,
    pub kill_switch: bool,
    pub block_ipv6_on_vpn: bool,
    pub auto_reconnect: bool,
    pub singbox_enabled: bool,
    pub singbox_tun: bool,
    pub singbox_uri: String,
    pub custom_mtu: Option<u16>,
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            engine: EngineKind::default(),
            traffic_mode: TrafficMode::Legacy,
            applications: false,
            cgroup_tunnel: false,
            lan_proxy: false,
            http_proxy: false,
            strategy: Strategy::default(),
            dpi_method: None,
            custom_dpi_args: String::new(),
            quic_mode: QuicMode::default(),
            isp: "other".into(),
            services: ["discord".into(), "roblox".into()].into(),
            service_overrides: BTreeMap::new(),
            custom_services: BTreeMap::new(),
            service_ips: BTreeMap::new(),
            hidden_services: BTreeSet::new(),
            domains: BTreeSet::new(),
            hybrid_vpn: false,
            hybrid_vpn_scope: HybridVpnScope::HybridProfile,
            hybrid_vpn_domains: BTreeSet::new(),
            vpn_bypass_domains: BTreeSet::new(),
            vpn_bypass_tr: false,
            dns: DnsMode::Off,
            dns_provider: DnsProvider::default(),
            custom_dns: String::new(),
            dns_adblock: false,
            dns_categories: DnsBlockCategories::default(),
            dns_whitelist: BTreeSet::new(),
            dns_blacklist: BTreeSet::new(),
            dns_blocklist_urls: Vec::new(),
            custom_dns_records: BTreeMap::new(),
            dns_only: false,
            wireguard: false,
            openvpn: false,
            vpn_failover: false,
            kill_switch: false,
            block_ipv6_on_vpn: false,
            auto_reconnect: false,
            singbox_enabled: false,
            singbox_tun: false,
            singbox_uri: String::new(),
            custom_mtu: None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ProfileError {
    #[error("En az bir servis veya alan adı seçin")]
    Empty,
    #[error("WireGuard ve OpenVPN aynı anda etkinleştirilemez")]
    ConflictingTunnels,
    #[error("Sadece DNS modu için DoH veya DoT seçin")]
    DnsRequired,
    #[error("Seçilen servis veya internet sağlayıcısı bulunamadı")]
    UnknownProfile,
    #[error("Çok fazla alan adı veya hedef seçildi")]
    TooManyDomains,
    #[error("İstek izin verilen boyutu aşıyor")]
    TooLarge,
    #[error("Geçersiz IP veya CIDR hedefi: {0}")]
    InvalidIpTarget(String),
    #[error("Geçersiz sing-box bağlantısı: {0}")]
    InvalidSingboxUri(String),
    #[error("HTTP proxy için etkin bir SOCKS5 sağlayıcısı (ByeDPI veya sing-box proxy) gerekli")]
    HttpProxyRequiresSocks,
    #[error("Desteklenmeyen yapılandırma birleşimi: {0}")]
    UnsupportedCombination(String),
    #[error("Geçersiz profil: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Geçersiz TOML profili: {0}")]
    Toml(#[from] toml::de::Error),
}

impl Profile {
    pub fn from_toml(config: &str) -> Result<Self, ProfileError> {
        if config.len() > MAX_REQUEST_BYTES {
            return Err(ProfileError::TooLarge);
        }
        Ok(toml::from_str(config)?)
    }

    pub fn from_request(json: &str) -> Result<Self, ProfileError> {
        if json.len() > MAX_REQUEST_BYTES {
            return Err(ProfileError::TooLarge);
        }
        Ok(serde_json::from_str(json)?)
    }

    pub fn selected_domains(&self, catalog: &Catalog) -> Result<BTreeSet<Domain>, ProfileError> {
        if !catalog.isps.contains_key(&self.isp) {
            return Err(ProfileError::UnknownProfile);
        }
        let mut domains = self.domains.clone();
        for id in &self.services {
            if self.hidden_services.contains(id) {
                continue;
            }
            if let Some(overridden) = self.service_overrides.get(id) {
                domains.extend(overridden.iter().cloned());
            } else if let Some(custom) = self.custom_services.get(id) {
                domains.extend(custom.iter().cloned());
            } else {
                domains.extend(
                    catalog
                        .services
                        .get(id)
                        .ok_or(ProfileError::UnknownProfile)?
                        .domains
                        .iter()
                        .cloned(),
                );
            }
        }
        if domains.is_empty() {
            return Err(ProfileError::Empty);
        }
        if domains.len() > MAX_DOMAINS {
            return Err(ProfileError::TooManyDomains);
        }
        Ok(domains)
    }

    pub fn selected_ips(&self) -> Vec<String> {
        let mut ips = BTreeSet::new();
        for id in &self.services {
            if self.hidden_services.contains(id) {
                continue;
            }
            if let Some(list) = self.service_ips.get(id) {
                for entry in list {
                    let trimmed = entry.trim();
                    if !trimmed.is_empty() {
                        ips.insert(trimmed.to_owned());
                    }
                }
            }
        }
        ips.into_iter().collect()
    }

    pub fn selected_ip_targets(&self) -> Result<Vec<IpOrCidr>, ProfileError> {
        let mut out = BTreeSet::new();
        for id in &self.services {
            if self.hidden_services.contains(id) {
                continue;
            }
            if let Some(list) = self.service_ips.get(id) {
                for entry in list {
                    let trimmed = entry.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let parsed: IpOrCidr = trimmed.parse()?;
                    out.insert(parsed);
                    if out.len() > MAX_SERVICE_IPS {
                        return Err(ProfileError::TooManyDomains);
                    }
                }
            }
        }
        Ok(out.into_iter().collect())
    }

    pub fn selected_ip_addrs(&self) -> Vec<std::net::IpAddr> {
        self.selected_ip_targets()
            .unwrap_or_default()
            .into_iter()
            .filter_map(IpOrCidr::host_ip)
            .collect()
    }

    pub fn probe_targets(&self, catalog: &Catalog) -> Vec<ProbeTarget> {
        let mut targets = BTreeSet::new();
        for id in &self.services {
            if self.hidden_services.contains(id) {
                continue;
            }
            if let Some(overridden) = self.service_overrides.get(id) {
                if let Some(first) = overridden.iter().next() {
                    targets.insert(ProbeTarget::Domain(first.clone()));
                }
            } else if let Some(custom) = self.custom_services.get(id) {
                if let Some(first) = custom.iter().next() {
                    targets.insert(ProbeTarget::Domain(first.clone()));
                } else if let Some(ips) = self.service_ips.get(id) {
                    for raw in ips {
                        if let Ok(parsed) = raw.parse::<IpOrCidr>()
                            && let Some(ip) = parsed.host_ip()
                        {
                            targets.insert(ProbeTarget::Ip(ip));
                            break;
                        }
                    }
                }
            } else if let Some(service) = catalog.services.get(id) {
                if !service.probes.is_empty() {
                    for probe in service.probes.iter().take(2) {
                        targets.insert(ProbeTarget::Domain(probe.clone()));
                    }
                } else if let Some(first) = service.domains.iter().next() {
                    targets.insert(ProbeTarget::Domain(first.clone()));
                }
            }
        }
        if targets.is_empty() {
            for domain in self.domains.iter().take(6) {
                targets.insert(ProbeTarget::Domain(domain.clone()));
            }
        }
        if targets.is_empty()
            && let Ok(ips) = self.selected_ip_targets()
        {
            for ip in ips.into_iter().filter_map(IpOrCidr::host_ip).take(4) {
                targets.insert(ProbeTarget::Ip(ip));
            }
        }
        targets.into_iter().take(12).collect()
    }

    /// Bölünmüş tünelleme listesinde en az bir servis, alan adı veya IP hedefi olup olmadığını döndürür.
    pub fn has_split_targets(&self) -> bool {
        !self.services.is_empty()
            || !self.domains.is_empty()
            || self.service_ips.values().any(|ips| !ips.is_empty())
    }

    /// Hibrit modda VPN yönlendirmesinin Bölünmüş tünelleme listesini kullanıp kullanmayacağını döndürür.
    pub fn uses_split_for_hybrid_vpn(&self) -> bool {
        self.hybrid_vpn
            && self.traffic_mode == TrafficMode::Split
            && self.hybrid_vpn_scope == HybridVpnScope::SplitTunnel
    }

    /// Hibrit modda açıkça seçilmiş VPN sağlayıcısını döndürür.
    /// Eski/belirsiz kayıtlar (wireguard=false, openvpn=false) için None döner.
    pub fn hybrid_provider(&self) -> Option<VpnProvider> {
        if !self.hybrid_vpn {
            return None;
        }
        match (self.wireguard, self.openvpn) {
            (true, false) => Some(VpnProvider::WireGuard),
            (false, true) => Some(VpnProvider::OpenVpn),
            _ => None,
        }
    }

    pub fn effective_vpn_bypass_domains(&self) -> BTreeSet<Domain> {
        let mut out = self.vpn_bypass_domains.clone();
        if self.vpn_bypass_tr {
            for raw in [
                "turkiye.gov.tr",
                "edevlet.gov.tr",
                "gib.gov.tr",
                "enabiz.gov.tr",
                "mhrs.gov.tr",
                "ptt.gov.tr",
                "ziraatbank.com.tr",
                "isbank.com.tr",
                "garantibbva.com.tr",
                "yapikredi.com.tr",
                "akbank.com",
                "qnb.com.tr",
                "halkbank.com.tr",
                "vakifbank.com.tr",
                "denizbank.com",
                "enpara.com",
                "papara.com",
                "trendyol.com",
                "hepsiburada.com",
                "sahibinden.com",
                "yemeksepeti.com",
                "getir.com",
                "n11.com",
                "turkcell.com.tr",
                "vodafone.com.tr",
                "turktelekom.com.tr",
            ] {
                if let Ok(domain) = raw.parse::<Domain>() {
                    out.insert(domain);
                }
            }
        }
        out
    }

    /// Çakışan bağlantı modlarını güvenli ve deterministik şekilde temizler.
    pub fn normalize(&mut self) {
        if self.dns_only {
            self.wireguard = false;
            self.openvpn = false;
            self.hybrid_vpn = false;
            self.singbox_enabled = false;
            if self.dns == DnsMode::Off {
                self.dns = if self.dns_provider == DnsProvider::Custom
                    && self.custom_dns.trim().starts_with("https://")
                {
                    DnsMode::Doh
                } else {
                    DnsMode::Dot
                };
            }
            return;
        }
        if self.hybrid_vpn {
            self.singbox_enabled = false;
            // Tek bir sağlayıcı işaretliyse koru; ikisi birden işaretliyse belirsizliği temizle.
            if self.wireguard && self.openvpn {
                self.wireguard = false;
                self.openvpn = false;
            }
            return;
        }
        if self.wireguard && self.openvpn {
            self.openvpn = false;
        }
        let singbox_ready = self.singbox_enabled && !self.singbox_uri.trim().is_empty();
        if singbox_ready && self.singbox_tun {
            self.wireguard = false;
            self.openvpn = false;
        } else if (self.wireguard || self.openvpn)
            && self.kill_switch
            && self.traffic_mode == TrafficMode::System
        {
            // Sistem VPN + Kill Switch açıkken sing-box dış çıkışı engelleneceğinden kapatılır.
            self.singbox_enabled = false;
        }
    }

    pub fn validate_target_limits(
        &self,
        domains: &BTreeSet<Domain>,
        ips: &[IpOrCidr],
    ) -> Result<(), ProfileError> {
        if domains.len() > MAX_DOMAINS
            || self.hybrid_vpn_domains.len() > MAX_HYBRID_DOMAINS
            || self.vpn_bypass_domains.len() > MAX_BYPASS_DOMAINS
            || ips.len() > MAX_SERVICE_IPS
        {
            return Err(ProfileError::TooManyDomains);
        }
        let bypass_active = (self.singbox_enabled && self.singbox_tun)
            || ((self.wireguard || self.openvpn)
                && self.traffic_mode == TrafficMode::System
                && !self.hybrid_vpn);
        let bypass_count = if bypass_active {
            self.effective_vpn_bypass_domains().len()
        } else {
            self.vpn_bypass_domains.len()
        };
        let combined = domains.len() + self.hybrid_vpn_domains.len() + bypass_count + ips.len();
        if combined > MAX_TOTAL_TARGETS {
            return Err(ProfileError::TooManyDomains);
        }
        Ok(())
    }

    pub fn route_scope(&self, catalog: &Catalog) -> Result<RouteScope, ProfileError> {
        if self.traffic_mode == TrafficMode::System {
            return Ok(RouteScope::System);
        }
        let domains = match self.selected_domains(catalog) {
            Ok(d) => d,
            Err(ProfileError::Empty) => BTreeSet::new(),
            Err(err) => return Err(err),
        };
        let ips = self.selected_ip_targets()?;
        if domains.is_empty() && ips.is_empty() {
            Ok(RouteScope::Empty)
        } else {
            Ok(RouteScope::Split { domains, ips })
        }
    }

    pub fn activation(
        &self,
        catalog: &Catalog,
    ) -> Result<(DpiPlan, BTreeSet<Domain>), ProfileError> {
        if self.wireguard && self.openvpn {
            return Err(ProfileError::ConflictingTunnels);
        }
        if !catalog.isps.contains_key(&self.isp) {
            return Err(ProfileError::UnknownProfile);
        }
        let selected_ips = self.selected_ip_targets()?;

        if self.dns_only {
            if self.wireguard || self.openvpn {
                return Err(ProfileError::ConflictingTunnels);
            }
            if self.dns == DnsMode::Off {
                return Err(ProfileError::DnsRequired);
            }
            if self.http_proxy {
                return Err(ProfileError::HttpProxyRequiresSocks);
            }
            let needs_domains = self.traffic_mode != TrafficMode::System;
            let domains = match self.selected_domains(catalog) {
                Err(ProfileError::Empty) if !needs_domains => BTreeSet::new(),
                result => result?,
            };
            self.validate_target_limits(&domains, &selected_ips)?;
            return Ok((DpiPlan::DnsOnly, domains));
        }

        if self.singbox_enabled
            && let Err(err) = parse_share_uri(&self.singbox_uri)
        {
            return Err(ProfileError::InvalidSingboxUri(err.to_string()));
        }

        if self.hybrid_vpn {
            if self.uses_split_for_hybrid_vpn() {
                let domains = match self.selected_domains(catalog) {
                    Err(ProfileError::Empty) if !selected_ips.is_empty() || self.cgroup_tunnel => {
                        BTreeSet::new()
                    }
                    result => result?,
                };
                self.validate_target_limits(&domains, &selected_ips)?;
                if domains.is_empty() && selected_ips.is_empty() && !self.cgroup_tunnel {
                    return Err(ProfileError::Empty);
                }
                if domains.is_empty() && !selected_ips.is_empty() && self.dns != DnsMode::Off {
                    return Err(ProfileError::UnsupportedCombination(
                        "Bölünmüş modda şifreli DNS için en az bir alan adı seçin".into(),
                    ));
                }
                // Seçili bölünmüş hedefler VPN'den geçer; kalan trafik için DPI aşımı çalışır.
                // Proxy uygulaması açıksa ByeDPI de başlatılır (boş hedef listesiyle Zapret başlatılmaz).
                let plan = if self.applications {
                    DpiPlan::Split {
                        services: false,
                        applications: true,
                    }
                } else {
                    DpiPlan::System
                };
                if self.http_proxy && !plan.starts_byedpi() {
                    return Err(ProfileError::HttpProxyRequiresSocks);
                }
                return Ok((plan, domains));
            }
            if self.hybrid_vpn_domains.is_empty() && !self.cgroup_tunnel {
                return Err(ProfileError::Empty);
            }
            let domains = match self.selected_domains(catalog) {
                Err(ProfileError::Empty)
                    if self.traffic_mode == TrafficMode::System
                        || !selected_ips.is_empty()
                        || self.applications
                        || self.cgroup_tunnel =>
                {
                    BTreeSet::new()
                }
                result => result?,
            };
            self.validate_target_limits(&domains, &selected_ips)?;
            if self.traffic_mode == TrafficMode::Split
                && domains.is_empty()
                && !selected_ips.is_empty()
                && self.dns != DnsMode::Off
                && self.hybrid_vpn_domains.is_empty()
            {
                return Err(ProfileError::UnsupportedCombination(
                    "Bölünmüş modda şifreli DNS için en az bir alan adı seçin".into(),
                ));
            }
            let has_dpi_services = !domains.is_empty() || !selected_ips.is_empty();
            let plan = match self.traffic_mode {
                TrafficMode::Legacy | TrafficMode::Split
                    if !has_dpi_services && !self.applications && self.cgroup_tunnel =>
                {
                    DpiPlan::TunnelOnly
                }
                TrafficMode::Legacy => DpiPlan::Legacy(self.engine),
                TrafficMode::Split => DpiPlan::Split {
                    services: has_dpi_services,
                    applications: self.applications,
                },
                TrafficMode::System => DpiPlan::System,
            };
            if self.http_proxy && !plan.starts_byedpi() {
                return Err(ProfileError::HttpProxyRequiresSocks);
            }
            return Ok((plan, domains));
        }

        let singbox_ready = self.singbox_enabled;
        if singbox_ready && self.singbox_tun {
            if self.http_proxy {
                return Err(ProfileError::HttpProxyRequiresSocks);
            }
            let domains = match self.selected_domains(catalog) {
                Err(ProfileError::Empty) => BTreeSet::new(),
                result => result?,
            };
            self.validate_target_limits(&domains, &selected_ips)?;
            return Ok((DpiPlan::TunnelOnly, domains));
        }

        let is_system_vpn =
            (self.wireguard || self.openvpn) && self.traffic_mode == TrafficMode::System;
        if is_system_vpn {
            let domains = match self.selected_domains(catalog) {
                Err(ProfileError::Empty) => BTreeSet::new(),
                result => result?,
            };
            self.validate_target_limits(&domains, &selected_ips)?;
            if self.http_proxy && !singbox_ready {
                return Err(ProfileError::HttpProxyRequiresSocks);
            }
            return Ok((DpiPlan::TunnelOnly, domains));
        }

        let has_service_ips = !selected_ips.is_empty();
        let is_split_vpn =
            (self.wireguard || self.openvpn) && self.traffic_mode != TrafficMode::System;

        let needs_domains = if is_split_vpn {
            !has_service_ips && !self.cgroup_tunnel
        } else {
            !singbox_ready
                && !has_service_ips
                && (self.traffic_mode == TrafficMode::Legacy
                    || (self.traffic_mode == TrafficMode::Split
                        && (!self.applications || self.dns != DnsMode::Off)))
        };

        let domains = match self.selected_domains(catalog) {
            Err(ProfileError::Empty) if !needs_domains => BTreeSet::new(),
            result => result?,
        };
        self.validate_target_limits(&domains, &selected_ips)?;

        if self.traffic_mode == TrafficMode::Split
            && domains.is_empty()
            && has_service_ips
            && self.dns != DnsMode::Off
        {
            return Err(ProfileError::UnsupportedCombination(
                "Yalnız IP/CIDR hedefleriyle bölünmüş şifreli DNS kullanılamaz; en az bir alan adı seçin veya DNS'i kapatın".into(),
            ));
        }

        let plan = if (singbox_ready || (is_split_vpn && self.cgroup_tunnel))
            && domains.is_empty()
            && !has_service_ips
            && !self.applications
        {
            DpiPlan::TunnelOnly
        } else {
            match self.traffic_mode {
                TrafficMode::Legacy => DpiPlan::Legacy(self.engine),
                TrafficMode::Split => DpiPlan::Split {
                    services: !domains.is_empty() || has_service_ips,
                    applications: self.applications,
                },
                TrafficMode::System => DpiPlan::System,
            }
        };

        let has_socks_provider = (singbox_ready && !self.singbox_tun) || plan.starts_byedpi();
        if self.http_proxy && !has_socks_provider {
            return Err(ProfileError::HttpProxyRequiresSocks);
        }

        Ok((plan, domains))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DnsMode, DpiMethod, DpiPlan, MAX_REQUEST_BYTES, Profile, ProfileError, TrafficMode,
    };
    use crate::profiles::Catalog;

    #[test]
    fn scope_choices_are_accepted_over_ipc() {
        assert!(Profile::from_request(r#"{"traffic_mode":"system","services":[]}"#).is_ok());
        assert!(
            Profile::from_request(r#"{"traffic_mode":"split","services":[],"applications":true}"#)
                .is_ok()
        );
        assert!(
            Profile::from_request(
                r#"{"traffic_mode":"system","dpi_method":"fake_multidisorder_badseq","openvpn":true,"services":[]}"#
            )
            .is_ok()
        );
    }

    #[test]
    fn split_never_falls_back_to_system_scope() {
        let catalog = Catalog::built_in();
        let mut profile = Profile {
            traffic_mode: TrafficMode::Split,
            ..Profile::default()
        };
        assert_eq!(
            profile.activation(&catalog).unwrap().0,
            DpiPlan::Split {
                services: true,
                applications: false
            }
        );
        profile.applications = true;
        assert_eq!(
            profile.activation(&catalog).unwrap().0,
            DpiPlan::Split {
                services: true,
                applications: true
            }
        );
        profile.services.clear();
        assert_eq!(
            profile.activation(&catalog).unwrap(),
            (
                DpiPlan::Split {
                    services: false,
                    applications: true
                },
                Default::default()
            )
        );
        profile.applications = false;
        assert!(matches!(
            profile.activation(&catalog),
            Err(ProfileError::Empty)
        ));
        profile.dns = DnsMode::Dot;
        assert!(matches!(
            profile.activation(&catalog),
            Err(ProfileError::Empty)
        ));
        profile.traffic_mode = TrafficMode::System;
        assert_eq!(profile.activation(&catalog).unwrap().0, DpiPlan::System);
        profile.openvpn = true;
        assert_eq!(profile.activation(&catalog).unwrap().0, DpiPlan::TunnelOnly);
        profile.wireguard = true;
        assert!(matches!(
            profile.activation(&catalog),
            Err(ProfileError::ConflictingTunnels)
        ));
        profile.openvpn = false;
        assert_eq!(profile.activation(&catalog).unwrap().0, DpiPlan::TunnelOnly);
        profile.traffic_mode = TrafficMode::Split;
        assert!(matches!(
            profile.activation(&catalog),
            Err(ProfileError::Empty)
        ));
        assert_eq!(DpiMethod::ALL.len(), 15);
    }

    #[test]
    fn normalize_resolves_conflicting_connection_modes() {
        let mut p = Profile {
            wireguard: true,
            openvpn: true,
            hybrid_vpn: true,
            singbox_enabled: true,
            ..Profile::default()
        };
        p.normalize();
        assert!(p.hybrid_vpn && !p.wireguard && !p.openvpn && !p.singbox_enabled);

        let mut p = Profile {
            dns_only: true,
            wireguard: true,
            singbox_enabled: true,
            ..Profile::default()
        };
        p.normalize();
        assert!(!p.wireguard && !p.singbox_enabled);
        assert_ne!(p.dns, DnsMode::Off);

        let mut p = Profile {
            wireguard: true,
            openvpn: true,
            ..Profile::default()
        };
        p.normalize();
        assert!(p.wireguard && !p.openvpn);

        let mut p = Profile {
            singbox_enabled: true,
            singbox_tun: true,
            singbox_uri: "vless://550e8400-e29b-41d4-a716-446655440000@example.com:443".into(),
            wireguard: true,
            ..Profile::default()
        };
        p.normalize();
        assert!(!p.wireguard && p.singbox_enabled);
    }

    #[test]
    fn singbox_tun_and_system_vpn_never_start_dpi_engine() {
        let catalog = Catalog::built_in();
        let mut p = Profile {
            singbox_enabled: true,
            singbox_tun: true,
            singbox_uri: "vless://550e8400-e29b-41d4-a716-446655440000@example.com:443".into(),
            traffic_mode: TrafficMode::System,
            ..Profile::default()
        };
        let plan_sb = p.activation(&catalog).unwrap().0;
        assert_eq!(plan_sb, DpiPlan::TunnelOnly);
        assert!(!plan_sb.starts_dpi_engine());
        p.singbox_enabled = false;
        p.wireguard = true;
        let plan_wg = p.activation(&catalog).unwrap().0;
        assert_eq!(plan_wg, DpiPlan::TunnelOnly);
        assert!(!plan_wg.starts_dpi_engine());
    }

    #[test]
    fn hybrid_requires_domains_and_bypass_list_is_merged() {
        let catalog = Catalog::built_in();
        let mut p = Profile {
            hybrid_vpn: true,
            ..Profile::default()
        };
        assert!(p.activation(&catalog).is_err());
        // Doğrudan Cgroup2 uygulaması seçiliyken alan adı olmadan da Hibrit VPN etkinleşebilmeli
        p.cgroup_tunnel = true;
        let (hybrid_default_plan, _) = p.activation(&catalog).unwrap();
        assert_eq!(
            hybrid_default_plan,
            DpiPlan::Legacy(super::EngineKind::Zapret)
        );
        // Hiç DPI servisi/alanı olmayan Hibrit Split + Cgroup2 TunnelOnly üretmeli (ActiveEngines::start reddetmesin)
        let mut hybrid_cgroup_only = Profile {
            hybrid_vpn: true,
            traffic_mode: TrafficMode::Split,
            cgroup_tunnel: true,
            ..Profile::default()
        };
        hybrid_cgroup_only.services.clear();
        assert_eq!(
            hybrid_cgroup_only.activation(&catalog).unwrap().0,
            DpiPlan::TunnelOnly
        );
        p.cgroup_tunnel = false;
        p.hybrid_vpn_domains.insert("openai.com".parse().unwrap());
        assert!(p.activation(&catalog).is_ok());

        // Bölünmüş VPN modunda doğrudan uygulama (Cgroup2) tek başına yeterli olmalı ve TunnelOnly üretmeli
        let mut split_cgroup_vpn = Profile {
            traffic_mode: TrafficMode::Split,
            wireguard: true,
            cgroup_tunnel: true,
            ..Profile::default()
        };
        split_cgroup_vpn.services.clear();
        assert_eq!(
            split_cgroup_vpn.activation(&catalog).unwrap().0,
            DpiPlan::TunnelOnly
        );

        p.vpn_bypass_domains
            .insert("example.com.tr".parse().unwrap());
        p.vpn_bypass_tr = true;
        let bypass = p.effective_vpn_bypass_domains();
        assert!(bypass.contains(&"example.com.tr".parse().unwrap()));
        assert!(bypass.contains(&"turkiye.gov.tr".parse().unwrap()));
    }

    #[test]
    fn service_ips_alone_are_enough_for_split_activation() {
        let catalog = Catalog::built_in();
        let mut p = Profile {
            traffic_mode: TrafficMode::Split,
            ..Profile::default()
        };
        p.services.clear();
        p.services.insert("benim".into());
        p.custom_services.insert("benim".into(), Default::default());
        p.service_ips
            .insert("benim".into(), ["162.159.128.0/24".to_owned()].into());
        let (plan, _) = p.activation(&catalog).unwrap();
        assert!(matches!(plan, DpiPlan::Split { services: true, .. }));
        assert_eq!(p.selected_ips(), vec!["162.159.128.0/24".to_owned()]);
    }

    #[test]
    fn empty_and_unknown_profiles_cannot_activate() {
        let catalog = Catalog::built_in();
        let mut profile = Profile::default();
        profile.services.clear();
        assert!(matches!(
            profile.selected_domains(&catalog),
            Err(ProfileError::Empty)
        ));
        profile.services.insert("unknown".into());
        assert!(matches!(
            profile.selected_domains(&catalog),
            Err(ProfileError::UnknownProfile)
        ));
    }

    #[test]
    fn ipc_rejects_bad_and_overlong_messages_and_oversized_hostlists() {
        for request in [
            "",
            "[",
            r#"{"domains":["a.com\nb.com"]}"#,
            r#"{"wireguard":"true"}"#,
            r#"{"unknown":0}"#,
        ] {
            assert!(matches!(
                Profile::from_request(request),
                Err(ProfileError::Json(_))
            ));
        }
        assert!(matches!(
            Profile::from_request(&" ".repeat(MAX_REQUEST_BYTES + 1)),
            Err(ProfileError::TooLarge)
        ));
        let domains = (0..129)
            .map(|index| format!("host-{index}.example").parse().unwrap())
            .collect();
        let profile = Profile {
            domains,
            services: Default::default(),
            ..Profile::default()
        };
        assert!(matches!(
            profile.selected_domains(&Catalog::built_in()),
            Err(ProfileError::TooManyDomains)
        ));
    }

    #[test]
    fn toml_rejects_bad_and_overlong_messages() {
        for config in [
            "domains = [",
            "engine = 'unknown'",
            "domains = ['bad;name.example']",
            "surprise = true",
        ] {
            assert!(matches!(
                Profile::from_toml(config),
                Err(ProfileError::Toml(_))
            ));
        }
        let huge = format!("#{}", " ".repeat(MAX_REQUEST_BYTES));
        assert!(matches!(
            Profile::from_toml(&huge),
            Err(ProfileError::TooLarge)
        ));
    }

    #[test]
    fn ip_only_split_preserves_split_scope_and_rejects_invalid_or_split_dns() {
        let catalog = Catalog::built_in();
        let mut p = Profile {
            traffic_mode: TrafficMode::Split,
            wireguard: true,
            ..Profile::default()
        };
        p.services.clear();
        p.services.insert("ipsvc".into());
        p.custom_services.insert("ipsvc".into(), Default::default());
        p.service_ips.insert(
            "ipsvc".into(),
            [
                "162.159.128.0/24".into(),
                "2001:db8::/48".into(),
                "198.51.100.7".into(),
            ]
            .into(),
        );
        let scope = p.route_scope(&catalog).unwrap();
        assert!(!scope.is_system());
        match scope {
            super::RouteScope::Split { domains, ips } => {
                assert!(domains.is_empty());
                assert_eq!(ips.len(), 3);
            }
            other => panic!("expected Split scope, got {other:?}"),
        }
        assert!(p.activation(&catalog).is_ok());

        // Split IP-only + encrypted DNS must not expand to system DNS
        p.dns = DnsMode::Dot;
        assert!(matches!(
            p.activation(&catalog),
            Err(ProfileError::UnsupportedCombination(_))
        ));

        // Invalid IP text must be rejected
        p.dns = DnsMode::Off;
        p.service_ips
            .insert("ipsvc".into(), ["not-an-ip/99".into()].into());
        assert!(matches!(
            p.activation(&catalog),
            Err(ProfileError::InvalidIpTarget(_))
        ));

        // Hidden service IPs must not leak into targets
        p.hidden_services.insert("ipsvc".into());
        assert!(p.selected_ip_targets().unwrap().is_empty());
    }

    #[test]
    fn hybrid_provider_selection_and_singbox_http_proxy_preflight() {
        let catalog = Catalog::built_in();
        let mut p = Profile {
            hybrid_vpn: true,
            wireguard: true,
            ..Profile::default()
        };
        p.hybrid_vpn_domains.insert("openai.com".parse().unwrap());
        p.normalize();
        assert_eq!(p.hybrid_provider(), Some(super::VpnProvider::WireGuard));

        // Empty or invalid singbox URI must fail activation (Y20)
        let mut sb = Profile {
            singbox_enabled: true,
            singbox_uri: String::new(),
            ..Profile::default()
        };
        assert!(matches!(
            sb.activation(&catalog),
            Err(ProfileError::InvalidSingboxUri(_))
        ));
        sb.singbox_uri = "vless://id@example.com:443".into();
        assert!(matches!(
            sb.activation(&catalog),
            Err(ProfileError::InvalidSingboxUri(_))
        ));

        // http_proxy without SOCKS provider must fail (Y20)
        let hp = Profile {
            traffic_mode: TrafficMode::Split,
            http_proxy: true,
            applications: false,
            ..Profile::default()
        };
        assert!(matches!(
            hp.activation(&catalog),
            Err(ProfileError::HttpProxyRequiresSocks)
        ));

        // Split VPN + singbox proxy must not allow empty VPN split scope (Y01)
        let mut split_vpn_sb = Profile {
            traffic_mode: TrafficMode::Split,
            wireguard: true,
            singbox_enabled: true,
            singbox_uri: "vless://550e8400-e29b-41d4-a716-446655440000@example.com:443".into(),
            ..Profile::default()
        };
        split_vpn_sb.services.clear();
        assert!(matches!(
            split_vpn_sb.activation(&catalog),
            Err(ProfileError::Empty)
        ));
    }

    #[test]
    fn combined_target_limits_and_turkish_labels() {
        let catalog = Catalog::built_in();
        let mut p = Profile {
            traffic_mode: TrafficMode::Split,
            ..Profile::default()
        };
        p.services.clear();
        for i in 0..100 {
            p.domains
                .insert(format!("d{i}.example.com").parse().unwrap());
            p.hybrid_vpn_domains
                .insert(format!("h{i}.example.com").parse().unwrap());
            p.vpn_bypass_domains
                .insert(format!("b{i}.example.com").parse().unwrap());
        }
        assert!(matches!(
            p.activation(&catalog),
            Err(ProfileError::TooManyDomains)
        ));
        assert_eq!(TrafficMode::Split.label_tr(), "Bölünmüş Tünel");
        assert_eq!(
            crate::ipc::DnsEnvironment::ResolvedStub.label_tr(),
            "systemd-resolved (yerel önbellek)"
        );
        assert_eq!(
            "bad domain"
                .parse::<crate::domain::Domain>()
                .unwrap_err()
                .to_string(),
            "Geçersiz alan adı"
        );
    }

    #[test]
    fn hybrid_split_tunnel_scope_routes_split_targets_with_dpi_and_rejects_empty() {
        let catalog = Catalog::built_in();
        let mut p = Profile {
            traffic_mode: TrafficMode::Split,
            hybrid_vpn: true,
            hybrid_vpn_scope: super::HybridVpnScope::SplitTunnel,
            openvpn: true,
            ..Profile::default()
        };
        p.services.clear();
        p.domains.clear();
        p.hybrid_vpn_domains.clear();

        // Empty split targets must be rejected even if hybrid_vpn_scope is SplitTunnel.
        assert!(matches!(p.activation(&catalog), Err(ProfileError::Empty)));

        // Adding a split domain makes SplitTunnel hybrid mode valid without hybrid_vpn_domains.
        p.domains.insert("discord.com".parse().unwrap());
        assert!(p.uses_split_for_hybrid_vpn());
        let (plan, domains) = p.activation(&catalog).expect("valid split-tunnel hybrid");
        assert_eq!(plan, DpiPlan::System);
        assert!(domains.contains(&"discord.com".parse().unwrap()));

        // When traffic_mode is System, uses_split_for_hybrid_vpn is false.
        p.traffic_mode = TrafficMode::System;
        assert!(!p.uses_split_for_hybrid_vpn());
    }

    #[test]
    fn conflict_regression_checks_normalize_hybrid_system_and_bypass_limits() {
        let catalog = Catalog::built_in();

        // 1. dns_only + Custom DoH URL must normalize to Doh, not Dot
        let mut doh_only = Profile {
            dns_only: true,
            dns: DnsMode::Off,
            dns_provider: super::DnsProvider::Custom,
            custom_dns: "https://dns.example.com/dns-query".into(),
            ..Profile::default()
        };
        doh_only.normalize();
        assert_eq!(doh_only.dns, DnsMode::Doh);

        // 2. Split VPN + kill_switch must NOT clear singbox_enabled
        let mut split_ks = Profile {
            traffic_mode: TrafficMode::Split,
            wireguard: true,
            kill_switch: true,
            singbox_enabled: true,
            singbox_tun: false,
            singbox_uri: "vless://550e8400-e29b-41d4-a716-446655440000@example.com:443".into(),
            ..Profile::default()
        };
        split_ks.normalize();
        assert!(split_ks.singbox_enabled);

        // 3. Hybrid + System + empty services/domains must succeed with DpiPlan::System
        let mut hyb_sys = Profile {
            traffic_mode: TrafficMode::System,
            hybrid_vpn: true,
            openvpn: true,
            ..Profile::default()
        };
        hyb_sys.services.clear();
        hyb_sys.domains.clear();
        hyb_sys
            .hybrid_vpn_domains
            .insert("openai.com".parse().unwrap());
        let (plan, domains) = hyb_sys
            .activation(&catalog)
            .expect("hybrid system with empty split list must activate");
        assert_eq!(plan, DpiPlan::System);
        assert!(domains.is_empty());

        // 4. Hybrid + SplitTunnel + applications + cgroup_tunnel + empty targets must NOT start Zapret with services=true
        let mut hyb_app = Profile {
            traffic_mode: TrafficMode::Split,
            hybrid_vpn: true,
            hybrid_vpn_scope: super::HybridVpnScope::SplitTunnel,
            openvpn: true,
            applications: true,
            cgroup_tunnel: true,
            ..Profile::default()
        };
        hyb_app.services.clear();
        hyb_app.domains.clear();
        let (plan, _) = hyb_app.activation(&catalog).unwrap();
        assert_eq!(
            plan,
            DpiPlan::Split {
                services: false,
                applications: true,
            }
        );

        // 5. Hidden vpn_bypass_tr (26 domains) in Split DPI mode must not eat into MAX_TOTAL_TARGETS (256)
        let mut bypass_inactive = Profile {
            traffic_mode: TrafficMode::Split,
            vpn_bypass_tr: true,
            ..Profile::default()
        };
        bypass_inactive.services.clear();
        let mut doms = std::collections::BTreeSet::new();
        for i in 0..120 {
            doms.insert(format!("s{i}.example.com").parse().unwrap());
        }
        for i in 0..120 {
            bypass_inactive
                .hybrid_vpn_domains
                .insert(format!("h{i}.example.com").parse().unwrap());
        }
        assert!(bypass_inactive.validate_target_limits(&doms, &[]).is_ok());
    }
}
