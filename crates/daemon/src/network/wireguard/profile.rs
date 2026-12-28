use crate::process::{self, STATE};
use anyhow::{Context, Result, bail, ensure};
use base64::prelude::{BASE64_STANDARD, Engine};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use spodpi_core::{domain::Domain, ipc::WireguardProfileInfo};
use std::{
    collections::BTreeMap,
    fs,
    io::ErrorKind,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{io::AsyncWriteExt, time::timeout};

const LEGACY_PATH: &str = "wireguard.conf";
const DIR_NAME: &str = "wireguard";
const INDEX_NAME: &str = "index.json";
const MAX_PROFILES: usize = 64;
pub(super) const LIMIT: usize = 64 * 1024;

pub const AWG_FIELDS: [&str; 9] = ["Jc", "Jmin", "Jmax", "S1", "S2", "H1", "H2", "H3", "H4"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WgTransport {
    WireGuard,
    AmneziaWG,
}

impl WgTransport {
    pub fn link_type(self) -> &'static str {
        match self {
            Self::WireGuard => "wireguard",
            Self::AmneziaWG => "amneziawg",
        }
    }

    pub fn tool_name(self) -> &'static str {
        match self {
            Self::WireGuard => "wg",
            Self::AmneziaWG => "awg",
        }
    }
}

#[derive(Debug)]
pub enum StoreLoad<T> {
    Found(T),
    NotFound,
    Corrupt(anyhow::Error),
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireguardStore {
    #[serde(default)]
    selected: Option<String>,
    #[serde(default)]
    profiles: Vec<StoredWireguard>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredWireguard {
    id: String,
    name: String,
    server: String,
}

pub(super) struct Profile {
    pub addresses: Vec<IpNet>,
    pub allowed: Vec<IpNet>,
    pub mtu: Option<u16>,
    pub transport: WgTransport,
    host: String,
    port: u16,
    // Only validated WireGuard/AmneziaWG fields are sent via standard input.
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
                | ("interface", "Jc" | "Jmin" | "Jmax" | "S1" | "S2" | "H1" | "H2" | "H3" | "H4")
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
        // Tek bir taşıyıcı türü (WireGuard vs AmneziaWG) 9 AWG alanının tamamından belirlenir (O04).
        let mut has_awg = false;
        let mut jmin_val = None;
        let mut jmax_val = None;
        for awg_field in AWG_FIELDS {
            if let Some(val) = fields.get(awg_field) {
                let parsed: u32 = val
                    .parse()
                    .with_context(|| format!("AmneziaWG {awg_field} değeri geçersiz"))?;
                if awg_field == "Jmin" {
                    jmin_val = Some(parsed);
                } else if awg_field == "Jmax" {
                    jmax_val = Some(parsed);
                }
                has_awg = true;
                writeln!(settings, "{awg_field}={parsed}")?;
            }
        }
        if let (Some(jmin), Some(jmax)) = (jmin_val, jmax_val) {
            ensure!(
                jmin <= jmax,
                "AmneziaWG Jmin ({jmin}) değeri Jmax ({jmax}) değerinden büyük olamaz"
            );
        }
        let transport = if has_awg {
            WgTransport::AmneziaWG
        } else {
            WgTransport::WireGuard
        };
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
            transport,
            host,
            port,
            settings,
        })
    }

    pub fn server(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    pub fn transport(&self) -> WgTransport {
        self.transport
    }

    pub fn preflight_tool(&self) -> Result<PathBuf> {
        let name = self.transport.tool_name();
        process::tool(name).with_context(|| match self.transport {
            WgTransport::AmneziaWG => {
                "AmneziaWG profili için sistemde 'awg' aracı ve 'amneziawg' çekirdek modülü gereklidir (standart WireGuard'a sessiz düşüş yapılmaz)".to_owned()
            }
            WgTransport::WireGuard => "WireGuard için sistemde 'wg' aracı gereklidir".to_owned(),
        })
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
        let bin = self.preflight_tool()?;
        let mut child = process::command(bin)
            .args(["setconf", interface, "/dev/stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        timeout(Duration::from_secs(5), async {
            let mut input = child.stdin.take().context("wg/awg stdin")?;
            input.write_all(self.settings.as_bytes()).await?;
            input
                .write_all(format!("Endpoint={endpoint}\n").as_bytes())
                .await?;
            drop(input);
            let output = child.wait_with_output().await?;
            ensure!(
                output.status.success(),
                "{} eş yapılandırması uygulanamadı: {}",
                self.transport.tool_name(),
                String::from_utf8_lossy(&output.stderr).trim()
            );
            Ok(())
        })
        .await
        .context("WireGuard yapılandırma zaman aşımı")?
    }
}

fn store_dir_in(state_root: &Path) -> PathBuf {
    state_root.join(DIR_NAME)
}

fn index_path_in(state_root: &Path) -> PathBuf {
    store_dir_in(state_root).join(INDEX_NAME)
}

fn legacy_path_in(state_root: &Path) -> PathBuf {
    state_root.join(LEGACY_PATH)
}

fn profile_path_in(state_root: &Path, id: &str) -> Result<PathBuf> {
    validate_id(id)?;
    Ok(store_dir_in(state_root).join(format!("{id}.conf")))
}

fn ensure_store_dir_in(state_root: &Path) -> Result<()> {
    let dir = store_dir_in(state_root);
    if !dir.exists() {
        fs::create_dir_all(&dir)?;
    }
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

pub(crate) fn validate_id(id: &str) -> Result<()> {
    ensure!(
        !id.is_empty()
            && id.len() <= 64
            && id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')),
        "Geçersiz WireGuard profil kimliği"
    );
    Ok(())
}

fn sanitize_profile_name(raw: &str) -> Result<String> {
    let base = Path::new(raw.trim())
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("")
        .trim();
    let name = if base.is_empty() {
        "wireguard.conf"
    } else {
        base
    };
    ensure!(
        name.len() <= 96 && !name.chars().any(char::is_control),
        "Geçersiz WireGuard profil adı"
    );
    Ok(name.to_owned())
}

fn make_id(name: &str, existing: &[StoredWireguard]) -> String {
    let stem = name.strip_suffix(".conf").unwrap_or(name);
    let mut base: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    while base.contains("--") {
        base = base.replace("--", "-");
    }
    let base = base.trim_matches('-');
    let base = if base.is_empty() {
        "wg-profile"
    } else {
        &base[..base.len().min(48)]
    };
    if !existing.iter().any(|p| p.id == base) {
        return base.to_owned();
    }
    for n in 2..=999 {
        let candidate = format!("{base}-{n}");
        if !existing.iter().any(|p| p.id == candidate) {
            return candidate;
        }
    }
    format!("{base}-{}", existing.len() + 1)
}

/// Bulunamadı ile bozuk/okunamayan indeks durumunu kesin biçimde ayırır (Y04, Y22).
fn read_store_from_disk_in(state_root: &Path) -> StoreLoad<WireguardStore> {
    let path = index_path_in(state_root);
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(err) if err.kind() == ErrorKind::NotFound => return StoreLoad::NotFound,
        Err(err) => {
            return StoreLoad::Corrupt(
                anyhow::Error::from(err).context("WireGuard indeks dosyası okunamadı"),
            );
        }
    };
    let store: WireguardStore = match serde_json::from_slice(&bytes) {
        Ok(s) => s,
        Err(err) => {
            return StoreLoad::Corrupt(
                anyhow::Error::from(err).context("WireGuard indeks dosyası (index.json) bozuk"),
            );
        }
    };
    // Yol oluşturmadan önce tüm kimlikleri doğrula (Y22)
    if let Some(sel) = &store.selected
        && let Err(err) = validate_id(sel)
    {
        return StoreLoad::Corrupt(err);
    }
    for entry in &store.profiles {
        if let Err(err) = validate_id(&entry.id) {
            return StoreLoad::Corrupt(err);
        }
    }
    StoreLoad::Found(store)
}

fn write_store_in(state_root: &Path, store: &WireguardStore) -> Result<()> {
    ensure_store_dir_in(state_root)?;
    let bytes = serde_json::to_vec(store)?;
    process::atomic_write(&index_path_in(state_root), &bytes, 0o600)
}

/// Liste, yükleme ve dışa aktarma için ortak seçili profil çözümlemesi (Y22).
fn normalize_selection_in(state_root: &Path, store: &mut WireguardStore) {
    store
        .profiles
        .retain(|entry| profile_path_in(state_root, &entry.id).is_ok_and(|p| p.is_file()));
    if store
        .selected
        .as_deref()
        .is_none_or(|sel| !store.profiles.iter().any(|p| p.id == sel))
    {
        store.selected = store.profiles.first().map(|p| p.id.clone());
    }
}

fn read_or_migrate_store_in(state_root: &Path, migrate_disk: bool) -> Result<WireguardStore> {
    match read_store_from_disk_in(state_root) {
        StoreLoad::Found(mut store) => {
            normalize_selection_in(state_root, &mut store);
            return Ok(store);
        }
        StoreLoad::Corrupt(err) => {
            // Bozuk indeks asla boş depo gibi değerlendirilmez veya ezilmez (Y04, Y22)!
            return Err(err);
        }
        StoreLoad::NotFound => {}
    }

    let legacy = legacy_path_in(state_root);
    if legacy.is_file() {
        let raw = fs::read_to_string(&legacy).context("Eski WireGuard profili okunamadı")?;
        ensure!(!raw.trim().is_empty(), "Eski WireGuard profili boş");
        let server = Profile::parse(&raw).map(|p| p.server()).unwrap_or_default();
        let entry = StoredWireguard {
            id: "legacy".to_owned(),
            name: LEGACY_PATH.to_owned(),
            server,
        };
        let store = WireguardStore {
            selected: Some(entry.id.clone()),
            profiles: vec![entry],
        };
        if migrate_disk {
            ensure_store_dir_in(state_root)?;
            let target = profile_path_in(state_root, "legacy")?;
            process::atomic_write(&target, raw.as_bytes(), 0o600)?;
            // Kopyanın doğruluğunu kontrol et, sonra indeksi atomik yaz, en son eski dosyayı sil (Y22).
            let copied = fs::read(&target).context("Taşınan WireGuard profili doğrulanamadı")?;
            ensure!(
                copied == raw.as_bytes(),
                "Taşınan WireGuard profili doğrulaması uyuşmuyor"
            );
            write_store_in(state_root, &store)?;
            let _ = fs::remove_file(&legacy);
        }
        return Ok(store);
    }
    Ok(WireguardStore::default())
}

pub fn store_list_strict() -> Result<Vec<WireguardProfileInfo>> {
    store_list_strict_in(Path::new(STATE))
}

fn store_list_strict_in(state_root: &Path) -> Result<Vec<WireguardProfileInfo>> {
    let store = read_or_migrate_store_in(state_root, false)?;
    Ok(store
        .profiles
        .into_iter()
        .map(|entry| WireguardProfileInfo {
            selected: store.selected.as_deref() == Some(entry.id.as_str()),
            id: entry.id,
            name: entry.name,
            server: entry.server,
        })
        .collect())
}

pub fn list() -> Vec<WireguardProfileInfo> {
    store_list_strict().unwrap_or_default()
}

pub fn has_legacy_etc_profile() -> bool {
    let etc = Path::new(process::ETC);
    etc.join("wireguard.toml").is_file() && etc.join("wireguard.key").is_file()
}

pub fn save_named(name: &str, raw: &str) -> Result<String> {
    save_named_in(Path::new(STATE), name, raw)
}

fn save_named_in(state_root: &Path, name: &str, raw: &str) -> Result<String> {
    let name = sanitize_profile_name(name)?;
    let parsed = Profile::parse(raw)?;
    let server = parsed.server();
    let mut store = read_or_migrate_store_in(state_root, true)?;
    ensure_store_dir_in(state_root)?;
    let id = if let Some(existing) = store.profiles.iter_mut().find(|p| p.name == name) {
        existing.server = server;
        existing.id.clone()
    } else {
        ensure!(
            store.profiles.len() < MAX_PROFILES,
            "En fazla {MAX_PROFILES} WireGuard profili kaydedilebilir"
        );
        let id = make_id(&name, &store.profiles);
        store.profiles.push(StoredWireguard {
            id: id.clone(),
            name,
            server,
        });
        id
    };
    let target = profile_path_in(state_root, &id)?;
    process::atomic_write(&target, raw.as_bytes(), 0o600)?;
    store.selected = Some(id.clone());
    write_store_in(state_root, &store)?;
    Ok(id)
}

pub fn save(raw: &str) -> Result<()> {
    save_named(LEGACY_PATH, raw)?;
    Ok(())
}

pub fn select(id: &str) -> Result<()> {
    select_in(Path::new(STATE), id)
}

fn select_in(state_root: &Path, id: &str) -> Result<()> {
    validate_id(id)?;
    let mut store = read_or_migrate_store_in(state_root, true)?;
    ensure!(
        store.profiles.iter().any(|p| p.id == id),
        "Seçilen WireGuard profili bulunamadı"
    );
    store.selected = Some(id.to_owned());
    write_store_in(state_root, &store)
}

pub fn remove_by_id(id: &str) -> Result<()> {
    remove_by_id_in(Path::new(STATE), id)
}

fn remove_by_id_in(state_root: &Path, id: &str) -> Result<()> {
    validate_id(id)?;
    let mut store = read_or_migrate_store_in(state_root, true)?;
    let before = store.profiles.len();
    store.profiles.retain(|p| p.id != id);
    ensure!(
        store.profiles.len() != before,
        "Silinecek WireGuard profili bulunamadı"
    );
    if store.selected.as_deref() == Some(id) {
        store.selected = store.profiles.first().map(|p| p.id.clone());
    }
    // Önce indeksi güncelle, sonra profil dosyasını sil (yarım yazma koruması — Y22).
    write_store_in(state_root, &store)?;
    let path = profile_path_in(state_root, id)?;
    if let Err(error) = fs::remove_file(&path)
        && error.kind() != ErrorKind::NotFound
    {
        return Err(error.into());
    }
    Ok(())
}

pub fn remove() -> Result<()> {
    let store = read_or_migrate_store_in(Path::new(STATE), false)?;
    if let Some(selected) = store.selected {
        return remove_by_id(&selected);
    }
    let path = legacy_path_in(Path::new(STATE));
    if path.try_exists()? {
        fs::remove_file(path)?;
    }
    Ok(())
}

pub fn export_selected_raw() -> Result<String> {
    export_selected_raw_in(Path::new(STATE), true)
}

fn export_selected_raw_in(state_root: &Path, require_root: bool) -> Result<String> {
    let store = read_or_migrate_store_in(state_root, false)?;
    if let Some(selected) = store.selected {
        let path = profile_path_in(state_root, &selected)?;
        if path.try_exists()? {
            if require_root {
                process::ensure_root_file(&path)?;
            }
            return Ok(fs::read_to_string(path)?);
        }
    }
    let path = legacy_path_in(state_root);
    ensure!(path.try_exists()?, "Kayıtlı WireGuard profili bulunamadı");
    if require_root {
        process::ensure_root_file(&path)?;
    }
    Ok(fs::read_to_string(path)?)
}

pub(super) fn load() -> Result<Option<Profile>> {
    load_in(Path::new(STATE), true)
}

fn load_in(state_root: &Path, require_root: bool) -> Result<Option<Profile>> {
    let store = read_or_migrate_store_in(state_root, false)?;
    if let Some(selected) = store.selected {
        let path = profile_path_in(state_root, &selected)?;
        if path.try_exists()? {
            if require_root {
                process::ensure_root_file(&path)?;
            }
            let meta = fs::metadata(&path)?;
            ensure!(
                meta.permissions().mode() & 0o077 == 0 && meta.len() <= LIMIT as u64,
                "Kayıtlı WireGuard profilinin izinleri veya boyutu geçersiz"
            );
            return Ok(Some(Profile::parse(&fs::read_to_string(path)?)?));
        }
    }
    let path = legacy_path_in(state_root);
    if !path.try_exists()? {
        return Ok(None);
    }
    if require_root {
        process::ensure_root_file(&path)?;
    }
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
        assert_eq!(profile.transport(), WgTransport::WireGuard);
        assert!(!profile.settings.contains("DNS"));
    }

    #[test]
    fn detects_amneziawg_transport_from_every_single_awg_field() {
        for field in AWG_FIELDS {
            let text = fixture().replace("[Peer]", &format!("{field}=42\n[Peer]"));
            let parsed = Profile::parse(&text).unwrap();
            assert_eq!(
                parsed.transport(),
                WgTransport::AmneziaWG,
                "field {field} must select AmneziaWG transport"
            );
            assert_eq!(parsed.transport().tool_name(), "awg");
            assert_eq!(parsed.transport().link_type(), "amneziawg");
        }
        // Invalid Jmin > Jmax must be rejected
        let bad = fixture().replace("[Peer]", "Jmin=100\nJmax=50\n[Peer]");
        assert!(Profile::parse(&bad).is_err());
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

    #[test]
    fn store_distinguishes_corrupt_from_missing_validates_ids_and_unifies_selection() {
        let dir = tempfile::tempdir().unwrap();
        // Empty -> NotFound -> Ok(empty)
        assert!(store_list_strict_in(dir.path()).unwrap().is_empty());

        // Save two profiles
        let id1 = save_named_in(dir.path(), "server-a.conf", &fixture()).unwrap();
        let id2 = save_named_in(dir.path(), "server-b.conf", &fixture()).unwrap();
        assert_eq!(store_list_strict_in(dir.path()).unwrap().len(), 2);

        // Delete selected profile file directly -> list, load, export all fall back cleanly to id1
        fs::remove_file(profile_path_in(dir.path(), &id2).unwrap()).unwrap();
        let list = store_list_strict_in(dir.path()).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, id1);
        assert!(list[0].selected);
        assert!(load_in(dir.path(), false).unwrap().is_some());
        assert!(export_selected_raw_in(dir.path(), false).is_ok());

        // Corrupt index.json must error (NOT appear empty, NOT be overwritten on save!)
        fs::write(index_path_in(dir.path()), b"{corrupt").unwrap();
        assert!(store_list_strict_in(dir.path()).is_err());
        assert!(save_named_in(dir.path(), "server-c.conf", &fixture()).is_err());
        assert_eq!(fs::read(index_path_in(dir.path())).unwrap(), b"{corrupt");

        // Path-traversal ID in index.json must be rejected as corrupt
        fs::write(
            index_path_in(dir.path()),
            br#"{"selected":"../etc","profiles":[{"id":"../etc","name":"x","server":"a:1"}]}"#,
        )
        .unwrap();
        assert!(store_list_strict_in(dir.path()).is_err());
    }
}
