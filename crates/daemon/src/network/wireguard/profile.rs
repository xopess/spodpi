use crate::process::{self, STATE};
use anyhow::{Context, Result, bail, ensure};
use base64::prelude::{BASE64_STANDARD, Engine};
use ipnet::IpNet;
use spodpi_core::domain::Domain;
use std::{
    collections::BTreeMap, fs, net::SocketAddr, os::unix::fs::PermissionsExt, path::Path,
    process::Stdio, time::Duration,
};
use tokio::{io::AsyncWriteExt, time::timeout};

const PATH: &str = "wireguard.conf";
pub(super) const LIMIT: usize = 64 * 1024;

pub(super) struct Profile {
    pub addresses: Vec<IpNet>,
    pub allowed: Vec<IpNet>,
    pub mtu: Option<u16>,
    host: String,
    port: u16,
    // Only validated WireGuard fields are sent to wg via its standard input.
    settings: String,
}

fn key(value: &str) -> Result<&str> {
    ensure!(
        BASE64_STANDARD
            .decode(value)
            .is_ok_and(|key| key.len() == 32 && key.iter().any(|&b| b != 0)),
        "WireGuard anahtarı geçersiz"
    );
    Ok(value)
}

fn networks(value: &str) -> Result<Vec<IpNet>> {
    value
        .split(',')
        .map(|part| {
            part.trim()
                .parse()
                .context("WireGuard CIDR adresi geçersiz")
        })
        .collect()
}

impl Profile {
    pub fn parse(raw: &str) -> Result<Self> {
        ensure!(
            raw.len() <= LIMIT,
            "WireGuard profili 64 KiB sınırını aşıyor"
        );
        let mut section = "";
        let mut fields = BTreeMap::new();
        for line in raw.lines() {
            let line = line.split('#').next().unwrap_or_default().trim();
            if line.is_empty() {
                continue;
            }
            match line {
                "[Interface]" if section.is_empty() => {
                    section = "interface";
                    continue;
                }
                "[Peer]" if section == "interface" => {
                    section = "peer";
                    continue;
                }
                _ if line.starts_with('[') => {
                    bail!("Bir Interface ve bir Peer bölümü içeren WireGuard profili seçin")
                }
                _ => (),
            }
            let (name, value) = line
                .split_once('=')
                .context("WireGuard profil satırı geçersiz")?;
            let (name, value) = (name.trim(), value.trim());
            match (section, name) {
                ("interface", "DNS") => continue, // DNS is managed separately by Spodpi.
                ("interface", "Address" | "PrivateKey" | "MTU" | "ListenPort")
                | (
                    "peer",
                    "PublicKey"
                    | "PresharedKey"
                    | "Endpoint"
                    | "AllowedIPs"
                    | "PersistentKeepalive",
                ) => (),
                _ => bail!("WireGuard profilinde desteklenmeyen yönerge var"),
            }
            ensure!(
                !value.is_empty() && !value.chars().any(char::is_control),
                "Boş veya geçersiz WireGuard alanı"
            );
            if matches!(name, "Address" | "AllowedIPs") {
                fields
                    .entry(name)
                    .and_modify(|old: &mut String| {
                        old.push(',');
                        old.push_str(value);
                    })
                    .or_insert_with(|| value.to_owned());
            } else {
                ensure!(
                    fields.insert(name, value.to_owned()).is_none(),
                    "WireGuard alanı birden fazla kez tanımlandı"
                );
            }
        }
        let required = |name| {
            fields
                .get(name)
                .map(String::as_str)
                .with_context(|| format!("WireGuard alanı eksik: {name}"))
        };
        let endpoint = required("Endpoint")?;
        let (host, port) = if let Ok(address) = endpoint.parse::<SocketAddr>() {
            (address.ip().to_string(), address.port())
        } else {
            let (host, port) = endpoint
                .rsplit_once(':')
                .context("WireGuard uç nokta portu eksik")?;
            (
                host.parse::<Domain>()
                    .context("WireGuard uç nokta adı geçersiz")?
                    .to_string(),
                port.parse().context("WireGuard uç nokta portu geçersiz")?,
            )
        };
        ensure!(port != 0, "WireGuard uç nokta portu geçersiz");
        let addresses = networks(required("Address")?)?;
        let allowed = networks(required("AllowedIPs")?)?;
        let number = |name| {
            fields
                .get(name)
                .map(|s| {
                    s.parse::<u16>()
                        .with_context(|| format!("WireGuard {name} değeri geçersiz"))
                })
                .transpose()
        };
        let mtu = number("MTU")?;
        ensure!(mtu.is_none_or(|m| m >= 68), "WireGuard MTU değeri geçersiz");
        let mut settings = format!(
            "[Interface]\nPrivateKey={}\nFwMark={}\n",
            key(required("PrivateKey")?)?,
            crate::network::WG_OUTER_MARK
        );
        use std::fmt::Write;
        if let Some(listen) = number("ListenPort")? {
            writeln!(settings, "ListenPort={listen}")?;
        }
        writeln!(
            settings,
            "[Peer]\nPublicKey={}\nAllowedIPs={}",
            key(required("PublicKey")?)?,
            allowed
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        )?;
        if let Some(psk) = fields.get("PresharedKey") {
            writeln!(settings, "PresharedKey={}", key(psk)?)?;
        }
        if let Some(interval) = number("PersistentKeepalive")? {
            writeln!(settings, "PersistentKeepalive={interval}")?;
        }
        Ok(Self {
            addresses,
            allowed,
            mtu,
            host,
            port,
            settings,
        })
    }

    pub fn server(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    pub async fn endpoint(&self) -> Result<SocketAddr> {
        timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((self.host.as_str(), self.port)),
        )
        .await
        .context("WireGuard uç noktası zaman aşımı")??
        .next()
        .context("WireGuard uç noktası çözülemedi")
    }

    pub async fn configure(&self, interface: &str, endpoint: SocketAddr) -> Result<()> {
        let mut child = process::command(process::tool("wg")?)
            .args(["setconf", interface, "/dev/stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        timeout(Duration::from_secs(5), async {
            let mut input = child.stdin.take().context("wg stdin")?;
            input.write_all(self.settings.as_bytes()).await?;
            input
                .write_all(format!("Endpoint={endpoint}\n").as_bytes())
                .await?;
            drop(input);
            ensure!(
                child.wait().await?.success(),
                "WireGuard eş yapılandırması uygulanamadı"
            );
            Ok(())
        })
        .await
        .context("WireGuard yapılandırma zaman aşımı")?
    }
}

pub fn imported() -> bool {
    Path::new(STATE).join(PATH).is_file()
}

pub fn save(raw: &str) -> Result<()> {
    Profile::parse(raw)?;
    process::atomic_write(&Path::new(STATE).join(PATH), raw.as_bytes(), 0o600)
}

pub fn remove() -> Result<()> {
    let path = Path::new(STATE).join(PATH);
    if path.try_exists()? {
        fs::remove_file(path)?;
    }
    Ok(())
}

pub(super) fn load() -> Result<Option<Profile>> {
    let path = Path::new(STATE).join(PATH);
    if !path.try_exists()? {
        return Ok(None);
    }
    process::ensure_root_file(&path)?;
    let meta = fs::metadata(&path)?;
    ensure!(
        meta.permissions().mode() & 0o077 == 0 && meta.len() <= LIMIT as u64,
        "Kayıtlı WireGuard profilinin izinleri veya boyutu geçersiz"
    );
    Ok(Some(Profile::parse(&fs::read_to_string(path)?)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> String {
        format!(
            "[Interface]\nAddress=10.2.0.2/32,fd00::2/128\nPrivateKey={}\nDNS=1.1.1.1\n[Peer]\nPublicKey={}\nEndpoint=vpn.example:51820\nAllowedIPs=10.0.0.0/8,::/0\n",
            BASE64_STANDARD.encode([1; 32]),
            BASE64_STANDARD.encode([2; 32])
        )
    }
    #[test]
    fn parses_peer_without_expanding_routes_or_applying_dns() {
        let profile = Profile::parse(&fixture()).unwrap();
        assert_eq!(profile.addresses.len(), 2);
        assert_eq!(profile.allowed[0].prefix_len(), 8);
        assert_eq!(profile.host, "vpn.example");
        assert!(!profile.settings.contains("DNS"));
    }
    #[test]
    fn rejects_hooks_extra_peers_and_invalid_keys() {
        for text in [
            fixture().replace("[Peer]", "PostUp=id\n[Peer]"),
            fixture() + "[Peer]\n",
            fixture().replace("PrivateKey=", "PrivateKey=broken"),
        ] {
            assert!(Profile::parse(&text).is_err());
        }
    }
}
