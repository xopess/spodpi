use crate::config::{DpiMethod, Strategy, TrafficMode};
use serde::{Deserialize, Serialize};

pub const BUS_NAME: &str = "io.github.spodpi.Spodpi";
pub const OBJECT_PATH: &str = "/io/github/spodpi/Linux";
pub const INTERFACE: &str = "io.github.spodpi.Spodpi1";
pub const PROTOCOL_VERSION: u32 = 1;
pub const MANAGE_ACTION: &str = "io.github.spodpi.Spodpi.manage";

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsEnvironment {
    #[default]
    Unknown,
    ResolvedStub,
    ResolvedNssOnly,
    ResolvedBypassed,
    NetworkManagerOnly,
    PlainResolvConf,
}

impl DnsEnvironment {
    pub fn label_tr(self) -> &'static str {
        match self {
            Self::Unknown => "Bilinmiyor",
            Self::ResolvedStub => "systemd-resolved (yerel önbellek)",
            Self::ResolvedNssOnly => "systemd-resolved (NSS)",
            Self::ResolvedBypassed => "systemd-resolved devre dışı bırakılmış",
            Self::NetworkManagerOnly => "NetworkManager",
            Self::PlainResolvConf => "Doğrudan resolv.conf",
        }
    }

    pub fn detect(
        resolved: bool,
        network_manager: bool,
        resolv_conf: &str,
        nsswitch: &str,
    ) -> Self {
        if !resolved {
            return if network_manager {
                Self::NetworkManagerOnly
            } else {
                Self::PlainResolvConf
            };
        }
        let mut nameservers = resolv_conf
            .lines()
            .filter_map(|line| {
                let mut fields = line.split('#').next()?.split_whitespace();
                (fields.next()? == "nameserver")
                    .then(|| fields.next())
                    .flatten()
            })
            .peekable();
        if nameservers.peek().is_some() && nameservers.all(|address| address == "127.0.0.53") {
            return Self::ResolvedStub;
        }
        let first_resolver = nsswitch
            .lines()
            .find_map(|line| {
                let (database, services) = line.split('#').next()?.split_once(':')?;
                (database.trim() == "hosts").then_some(services)
            })
            .and_then(|services| {
                services
                    .split_whitespace()
                    .find(|entry| matches!(*entry, "resolve" | "dns"))
            });
        if first_resolver == Some("resolve") {
            Self::ResolvedNssOnly
        } else {
            Self::ResolvedBypassed
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Status {
    pub active: bool,
    #[serde(default)]
    pub active_dpi_method: Option<DpiMethod>,
    #[serde(default)]
    pub activating: bool,
    #[serde(default)]
    pub traffic_mode: Option<TrafficMode>,
    #[serde(default)]
    pub proxy_port: Option<u16>,
    #[serde(default)]
    pub http_proxy_port: Option<u16>,
    #[serde(default)]
    pub singbox_active: bool,
    #[serde(default)]
    pub hybrid_vpn_active: bool,
    #[serde(default)]
    pub cgroup_active: bool,
    pub can_stop: bool,
    pub autostart: bool,
    #[serde(default)]
    pub boot_autostart: Option<bool>,
    pub testing: bool,
    pub tested: usize,
    pub candidate_count: usize,
    pub recommendation: Option<Strategy>,
    #[serde(default)]
    pub recommended_method: Option<DpiMethod>,
    pub dns_active: bool,
    #[serde(default)]
    pub dns_only_active: bool,
    #[serde(default)]
    pub dns_environment: DnsEnvironment,
    pub wireguard_active: bool,
    #[serde(default)]
    pub wireguard_imported: bool,
    #[serde(default)]
    pub wireguard_profiles: Vec<WireguardProfileInfo>,
    #[serde(default)]
    pub openvpn_active: bool,
    #[serde(default)]
    pub openvpn_profile: Option<String>,
    #[serde(default)]
    pub openvpn_has_auth: bool,
    #[serde(default)]
    pub openvpn_profiles: Vec<OpenvpnProfileInfo>,
    #[serde(default)]
    pub connected_server: Option<String>,
    #[serde(default)]
    pub connected_since_unix: Option<u64>,
    #[serde(default)]
    pub kill_switch_active: bool,
    #[serde(default)]
    pub dpi_active: bool,
    #[serde(default)]
    pub lan_proxy_addresses: Vec<String>,
    #[serde(default)]
    pub rx_bytes: u64,
    #[serde(default)]
    pub tx_bytes: u64,
    #[serde(default)]
    pub blocked_dns_queries: u64,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct WireguardProfileInfo {
    pub id: String,
    pub name: String,
    pub server: String,
    pub selected: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct OpenvpnProfileInfo {
    pub id: String,
    pub name: String,
    pub server: String,
    pub has_auth: bool,
    pub selected: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardConfigRequest {
    pub name: String,
    pub config: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenvpnConfigRequest {
    pub name: String,
    pub config: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogEntry {
    pub time_unix: u64,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsQueryLogEntry {
    pub time_unix: u64,
    pub domain: String,
    pub blocked: bool,
    pub latency_ms: u32,
    pub mode: String,
}

#[cfg(test)]
mod tests {
    use super::DnsEnvironment as Dns;

    #[test]
    fn foreign_resolv_conf_can_use_the_resolved_stub_or_bypass_it() {
        assert_eq!(
            Dns::detect(
                true,
                true,
                "# Generated by NetworkManager\nnameserver 127.0.0.53\n",
                ""
            ),
            Dns::ResolvedStub
        );
        assert_eq!(
            Dns::detect(true, true, "nameserver 192.0.2.53\n", "hosts: files dns"),
            Dns::ResolvedBypassed
        );
        assert_eq!(
            Dns::detect(
                true,
                true,
                "nameserver 127.0.0.53\nnameserver 192.0.2.53\n",
                "hosts: files resolve [!UNAVAIL=return] dns"
            ),
            Dns::ResolvedNssOnly
        );
        assert_eq!(
            Dns::detect(
                true,
                true,
                "nameserver 192.0.2.53\n",
                "hosts: files dns resolve"
            ),
            Dns::ResolvedBypassed
        );
    }

    #[test]
    fn unavailable_resolved_distinguishes_network_manager_and_plain_file() {
        assert_eq!(
            Dns::detect(false, true, "nameserver 192.0.2.53", ""),
            Dns::NetworkManagerOnly
        );
        assert_eq!(
            Dns::detect(false, false, "nameserver 192.0.2.53", ""),
            Dns::PlainResolvConf
        );
    }
}
