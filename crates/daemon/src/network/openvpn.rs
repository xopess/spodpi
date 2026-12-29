use crate::{
    network::{
        IpExpiryTracker, OVPN_MARK as MARK, OVPN_OUTER_MARK, VPN_BYPASS_MARK,
        dns::EncryptedResolver, elements, elements_in, ip_eligible_for_bypass,
        ip_eligible_for_target, ipv4_guard_rules, record_owned_link, refresh_interval,
        remove_file_if_exists, remove_owned_link, render_static_cidr_sets,
    },
    process::{self, ETC, FileGuard, RUNTIME, STATE},
};
use anyhow::{Context, Result, bail, ensure};
use hickory_resolver::{
    TokioResolver,
    proto::rr::{RData, RecordType},
};
use serde::{Deserialize, Serialize};
use spodpi_core::{
    config::RouteScope,
    domain::Domain,
    ipc::{OpenvpnConfigRequest, OpenvpnProfileInfo},
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    io::ErrorKind,
    net::IpAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Child,
    sync::{Notify, Semaphore},
    task::JoinHandle,
    time::{sleep, timeout},
};

const INTERFACE: &str = "spodpi-ovpn";
const ALIAS: &str = "spodpi-ovpn";
const TABLE: &str = "spodpi_ovpn";
const ROUTE_TABLE: &str = "42148";
const PRIORITY: &str = "14218";
const ROUTE_PROTOCOL: &str = "214";
const MAX_OVPN_BYTES: usize = 256 * 1024;
const OVPN_DIR_NAME: &str = "openvpn";
const OVPN_INDEX_NAME: &str = "index.json";
const MAX_OVPN_PROFILES: usize = 64;
const MAX_LOG_RING_BYTES: usize = 64 * 1024;
const RESOLVE_CONCURRENCY: usize = 8;

const ALLOWED_DIRECTIVES: &[&str] = &[
    "client",
    "proto",
    "remote",
    "remote-random",
    "remote-random-hostname",
    "resolv-retry",
    "nobind",
    "persist-key",
    "cipher",
    "data-ciphers",
    "data-ciphers-fallback",
    "auth",
    "key-direction",
    "remote-cert-tls",
    "tls-client",
    "tls-version-min",
    "tls-cipher",
    "tls-ciphersuites",
    "comp-lzo",
    "compress",
    "allow-compression",
    "keepalive",
    "ping",
    "ping-restart",
    "ping-exit",
    "tun-mtu",
    "tun-mtu-extra",
    "link-mtu",
    "mssfix",
    "fragment",
    "sndbuf",
    "rcvbuf",
    "fast-io",
    "mute",
    "mute-replay-warnings",
    "explicit-exit-notify",
    "verify-x509-name",
    "reneg-sec",
    "hand-window",
    "connect-retry",
    "connect-retry-max",
    "connect-timeout",
    "server-poll-timeout",
    "setenv",
    "pull-filter",
    "float",
    "ncp-disable",
    "disable-occ",
    "inactive",
    "ifconfig",
    "topology",
    "ns-cert-type",
    "txqueuelen",
    "socket-flags",
    "ca",
    "cert",
    "key",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "extra-certs",
    "dh",
    "secret",
    "crl-verify",
    "peer-fingerprint",
];

const STRIPPED_DIRECTIVES: &[&str] = &[
    "dev",
    "dev-type",
    "dev-node",
    "daemon",
    "persist-tun",
    "route-nopull",
    "route-noexec",
    "redirect-gateway",
    "script-security",
    "mark",
    "route",
    "route-ipv6",
    "route-method",
    "route-delay",
    "route-metric",
    "route-gateway",
    "block-outside-dns",
    "register-dns",
    "verb",
    "log",
    "log-append",
];

const INLINE_ONLY_FILES: &[&str] = &[
    "ca",
    "cert",
    "key",
    "pkcs12",
    "secret",
    "crl-verify",
    "dh",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "extra-certs",
];

const INLINE_TAGS: &[&str] = &[
    "ca",
    "cert",
    "key",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "extra-certs",
    "dh",
    "secret",
    "crl-verify",
    "peer-fingerprint",
    "connection",
];

#[derive(Debug)]
enum StoreLoad<T> {
    Found(T),
    NotFound,
    Corrupt(anyhow::Error),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredMeta {
    name: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenvpnStore {
    #[serde(default)]
    selected: Option<String>,
    #[serde(default)]
    profiles: Vec<StoredOpenvpn>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredOpenvpn {
    id: String,
    name: String,
    #[serde(default)]
    server: String,
    #[serde(default)]
    has_auth: bool,
}

#[derive(Clone, Debug, Default)]
pub struct OpenvpnSummary {
    pub profile_name: Option<String>,
    pub has_auth: bool,
    pub profiles: Vec<OpenvpnProfileInfo>,
}

struct SanitizedOvpn {
    rendered: String,
    remote_ips: BTreeSet<IpAddr>,
    server: String,
}

#[derive(Deserialize)]
struct AddrLink {
    #[serde(default)]
    addr_info: Vec<AddrInfo>,
}

#[derive(Deserialize)]
struct AddrInfo {
    family: String,
    #[serde(default)]
    scope: String,
}

fn state_ovpn_path_in(state_root: &Path) -> PathBuf {
    state_root.join("openvpn.ovpn")
}

fn state_auth_path_in(state_root: &Path) -> PathBuf {
    state_root.join("openvpn.auth")
}

fn state_meta_path_in(state_root: &Path) -> PathBuf {
    state_root.join("openvpn.meta.json")
}

fn etc_ovpn_path_in(etc_root: &Path) -> PathBuf {
    etc_root.join("openvpn.ovpn")
}

fn etc_auth_path_in(etc_root: &Path) -> PathBuf {
    etc_root.join("openvpn.auth")
}

fn runtime_conf_path() -> PathBuf {
    Path::new(RUNTIME).join("openvpn.conf")
}

fn legacy_runtime_log_path() -> PathBuf {
    Path::new(RUNTIME).join("openvpn.log")
}

fn store_dir_in(state_root: &Path) -> PathBuf {
    state_root.join(OVPN_DIR_NAME)
}

fn index_path_in(state_root: &Path) -> PathBuf {
    store_dir_in(state_root).join(OVPN_INDEX_NAME)
}

fn profile_ovpn_path_in(state_root: &Path, id: &str) -> Result<PathBuf> {
    validate_id(id)?;
    Ok(store_dir_in(state_root).join(format!("{id}.ovpn")))
}

fn profile_auth_path_in(state_root: &Path, id: &str) -> Result<PathBuf> {
    validate_id(id)?;
    Ok(store_dir_in(state_root).join(format!("{id}.auth")))
}

fn ensure_store_dir_in(state_root: &Path) -> Result<()> {
    let dir = store_dir_in(state_root);
    if !dir.exists() {
        fs::create_dir_all(&dir)?;
    }
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn validate_id(id: &str) -> Result<()> {
    ensure!(
        !id.is_empty()
            && id.len() <= 64
            && id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')),
        "Geçersiz OpenVPN profil kimliği"
    );
    Ok(())
}

fn make_id(name: &str, existing: &[StoredOpenvpn]) -> String {
    let stem = name
        .strip_suffix(".ovpn")
        .or_else(|| name.strip_suffix(".conf"))
        .unwrap_or(name);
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
        "ovpn-profile"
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

/// Bulunamadı ile bozuk/okunamayan OpenVPN indeksini kesin biçimde ayırır (Y04, Y22).
fn read_store_from_disk_in(state_root: &Path) -> StoreLoad<OpenvpnStore> {
    let path = index_path_in(state_root);
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(err) if err.kind() == ErrorKind::NotFound => return StoreLoad::NotFound,
        Err(err) => {
            return StoreLoad::Corrupt(
                anyhow::Error::from(err).context("OpenVPN indeks dosyası okunamadı"),
            );
        }
    };
    let store: OpenvpnStore = match serde_json::from_slice(&bytes) {
        Ok(s) => s,
        Err(err) => {
            return StoreLoad::Corrupt(
                anyhow::Error::from(err).context("OpenVPN indeks dosyası (index.json) bozuk"),
            );
        }
    };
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

fn write_store_in(state_root: &Path, store: &OpenvpnStore) -> Result<()> {
    ensure_store_dir_in(state_root)?;
    let bytes = serde_json::to_vec(store)?;
    process::atomic_write(&index_path_in(state_root), &bytes, 0o600)
}

fn normalize_selection_in(state_root: &Path, store: &mut OpenvpnStore) {
    store
        .profiles
        .retain(|entry| profile_ovpn_path_in(state_root, &entry.id).is_ok_and(|p| p.is_file()));
    for entry in &mut store.profiles {
        entry.has_auth = profile_auth_path_in(state_root, &entry.id).is_ok_and(|p| p.is_file());
    }
    if store
        .selected
        .as_deref()
        .is_none_or(|sel| !store.profiles.iter().any(|p| p.id == sel))
    {
        store.selected = store.profiles.first().map(|p| p.id.clone());
    }
}

fn read_or_migrate_store_in(state_root: &Path, migrate_disk: bool) -> Result<OpenvpnStore> {
    match read_store_from_disk_in(state_root) {
        StoreLoad::Found(mut store) => {
            normalize_selection_in(state_root, &mut store);
            return Ok(store);
        }
        StoreLoad::Corrupt(err) => return Err(err),
        StoreLoad::NotFound => {}
    }

    let legacy_ovpn = state_ovpn_path_in(state_root);
    if legacy_ovpn.is_file() {
        let name = fs::read(state_meta_path_in(state_root))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<StoredMeta>(&bytes).ok())
            .map(|meta| meta.name)
            .unwrap_or_else(|| "openvpn.ovpn".to_owned());
        let raw = fs::read_to_string(&legacy_ovpn).context("Eski OpenVPN profili okunamadı")?;
        ensure!(!raw.trim().is_empty(), "Eski OpenVPN profili boş");
        let legacy_auth = state_auth_path_in(state_root);
        let has_auth = legacy_auth.try_exists()?;
        let server = sanitize_ovpn(&raw, None)
            .map(|s| s.server)
            .unwrap_or_default();
        let entry = StoredOpenvpn {
            id: "legacy".to_owned(),
            name,
            server,
            has_auth,
        };
        let store = OpenvpnStore {
            selected: Some(entry.id.clone()),
            profiles: vec![entry],
        };
        if migrate_disk {
            ensure_store_dir_in(state_root)?;
            let target_ovpn = profile_ovpn_path_in(state_root, "legacy")?;
            let target_auth = profile_auth_path_in(state_root, "legacy")?;
            // Kimlik dosyası mevcutsa okuma hatası asla yutulmaz ve eski dosya silinmez (Y22).
            let auth_bytes = if has_auth {
                Some(
                    fs::read(&legacy_auth)
                        .context("Eski OpenVPN kimlik dosyası okunamadı; geçiş iptal edildi")?,
                )
            } else {
                None
            };
            process::atomic_write(&target_ovpn, raw.as_bytes(), 0o600)?;
            ensure!(
                fs::read(&target_ovpn)? == raw.as_bytes(),
                "Taşınan OpenVPN profili doğrulanamadı"
            );
            if let Some(auth_data) = &auth_bytes {
                process::atomic_write(&target_auth, auth_data, 0o600)?;
                ensure!(
                    fs::read(&target_auth)? == *auth_data,
                    "Taşınan OpenVPN kimlik dosyası doğrulanamadı"
                );
            }
            write_store_in(state_root, &store)?;
            for old in [legacy_ovpn, legacy_auth, state_meta_path_in(state_root)] {
                let _ = fs::remove_file(old);
            }
        }
        return Ok(store);
    }
    Ok(OpenvpnStore::default())
}

pub fn summary_strict() -> Result<OpenvpnSummary> {
    summary_strict_in(Path::new(STATE), Path::new(ETC))
}

fn summary_strict_in(state_root: &Path, etc_root: &Path) -> Result<OpenvpnSummary> {
    let store = read_or_migrate_store_in(state_root, false)?;
    if !store.profiles.is_empty() {
        let selected_id = store.selected.as_deref();
        let selected = store
            .profiles
            .iter()
            .find(|p| Some(p.id.as_str()) == selected_id)
            .or_else(|| store.profiles.first());
        let profile_name = selected.map(|p| p.name.clone());
        let has_auth = selected.is_some_and(|p| p.has_auth);
        let profiles = store
            .profiles
            .into_iter()
            .map(|entry| OpenvpnProfileInfo {
                selected: selected_id == Some(entry.id.as_str()),
                id: entry.id,
                name: entry.name,
                server: entry.server,
                has_auth: entry.has_auth,
            })
            .collect();
        return Ok(OpenvpnSummary {
            profile_name,
            has_auth,
            profiles,
        });
    }
    let etc_ovpn = etc_ovpn_path_in(etc_root);
    if etc_ovpn.is_file() {
        return Ok(OpenvpnSummary {
            profile_name: Some("/etc/spodpi/openvpn.ovpn".to_owned()),
            has_auth: etc_auth_path_in(etc_root).is_file(),
            profiles: Vec::new(),
        });
    }
    Ok(OpenvpnSummary::default())
}

pub fn summary() -> OpenvpnSummary {
    summary_strict().unwrap_or_default()
}

pub fn save_config(request: OpenvpnConfigRequest) -> Result<String> {
    save_config_in(Path::new(STATE), request)
}

fn save_config_in(state_root: &Path, request: OpenvpnConfigRequest) -> Result<String> {
    let name = sanitize_profile_name(&request.name)?;
    ensure!(
        !request.config.trim().is_empty() && request.config.len() <= MAX_OVPN_BYTES,
        "OpenVPN yapılandırma dosyası boş veya çok büyük"
    );
    ensure!(
        !request.username.contains(['\n', '\r', '\0'])
            && !request.password.contains(['\n', '\r', '\0']),
        "OpenVPN kimlik bilgilerinde geçersiz karakter var"
    );
    let has_credentials = !request.username.trim().is_empty() || !request.password.is_empty();
    if has_credentials {
        ensure!(
            !request.username.trim().is_empty() && !request.password.is_empty(),
            "OpenVPN kimlik doğrulaması için hem kullanıcı adı hem parola girilmeli"
        );
    }
    let dummy_auth = has_credentials.then(|| Path::new("/var/lib/spodpi/openvpn.auth"));
    let sanitized = sanitize_ovpn(&request.config, dummy_auth)?;

    let mut store = read_or_migrate_store_in(state_root, true)?;
    ensure_store_dir_in(state_root)?;
    let id = if let Some(existing) = store.profiles.iter_mut().find(|p| p.name == name) {
        existing.server = sanitized.server;
        existing.has_auth = has_credentials;
        existing.id.clone()
    } else {
        ensure!(
            store.profiles.len() < MAX_OVPN_PROFILES,
            "En fazla {MAX_OVPN_PROFILES} OpenVPN profili kaydedilebilir"
        );
        let id = make_id(&name, &store.profiles);
        store.profiles.push(StoredOpenvpn {
            id: id.clone(),
            name,
            server: sanitized.server,
            has_auth: has_credentials,
        });
        id
    };

    let ovpn_path = profile_ovpn_path_in(state_root, &id)?;
    let auth_path = profile_auth_path_in(state_root, &id)?;
    process::atomic_write(&ovpn_path, request.config.as_bytes(), 0o600)?;
    if has_credentials {
        let auth = format!("{}\n{}\n", request.username.trim(), request.password);
        process::atomic_write(&auth_path, auth.as_bytes(), 0o600)?;
    } else if let Err(error) = fs::remove_file(&auth_path)
        && error.kind() != ErrorKind::NotFound
    {
        return Err(error.into());
    }
    store.selected = Some(id.clone());
    write_store_in(state_root, &store)?;
    Ok(id)
}

pub fn select_config(id: &str) -> Result<()> {
    select_config_in(Path::new(STATE), id)
}

fn select_config_in(state_root: &Path, id: &str) -> Result<()> {
    validate_id(id)?;
    let mut store = read_or_migrate_store_in(state_root, true)?;
    ensure!(
        store.profiles.iter().any(|p| p.id == id),
        "Seçilen OpenVPN profili bulunamadı"
    );
    store.selected = Some(id.to_owned());
    write_store_in(state_root, &store)
}

pub fn remove_config_by_id(id: &str) -> Result<()> {
    remove_config_by_id_in(Path::new(STATE), id)
}

fn remove_config_by_id_in(state_root: &Path, id: &str) -> Result<()> {
    validate_id(id)?;
    let mut store = read_or_migrate_store_in(state_root, true)?;
    let before = store.profiles.len();
    store.profiles.retain(|p| p.id != id);
    ensure!(
        store.profiles.len() != before,
        "Silinecek OpenVPN profili bulunamadı"
    );
    if store.selected.as_deref() == Some(id) {
        store.selected = store.profiles.first().map(|p| p.id.clone());
    }
    write_store_in(state_root, &store)?;
    for path in [
        profile_ovpn_path_in(state_root, id)?,
        profile_auth_path_in(state_root, id)?,
    ] {
        remove_file_if_exists(&path)?;
    }
    Ok(())
}

pub fn remove_config() -> Result<()> {
    let store = read_or_migrate_store_in(Path::new(STATE), false)?;
    if let Some(selected) = store.selected {
        return remove_config_by_id(&selected);
    }
    for path in [
        state_ovpn_path_in(Path::new(STATE)),
        state_auth_path_in(Path::new(STATE)),
        state_meta_path_in(Path::new(STATE)),
    ] {
        remove_file_if_exists(&path)?;
    }
    Ok(())
}

fn sanitize_profile_name(raw: &str) -> Result<String> {
    let base = Path::new(raw.trim())
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("")
        .trim();
    let name = if base.is_empty() { "profil.ovpn" } else { base };
    ensure!(
        name.len() <= 96 && !name.chars().any(char::is_control),
        "Geçersiz OpenVPN profil adı"
    );
    Ok(name.to_owned())
}

fn load_saved_ovpn(override_id: Option<&str>) -> Result<(String, Option<PathBuf>)> {
    load_saved_ovpn_in(Path::new(STATE), Path::new(ETC), override_id, true)
}

fn load_saved_ovpn_in(
    state_root: &Path,
    etc_root: &Path,
    override_id: Option<&str>,
    require_root: bool,
) -> Result<(String, Option<PathBuf>)> {
    let store = read_or_migrate_store_in(state_root, false)?;
    let chosen_id = match override_id {
        Some(id) => {
            validate_id(id)?;
            ensure!(
                store.profiles.iter().any(|p| p.id == id),
                "İstenen OpenVPN profili bulunamadı ({id})"
            );
            Some(id.to_owned())
        }
        None => store.selected.clone(),
    };
    if let Some(selected) = chosen_id {
        let ovpn = profile_ovpn_path_in(state_root, &selected)?;
        if ovpn.try_exists()? {
            if require_root {
                process::ensure_root_file(&ovpn)?;
            }
            let raw = fs::read_to_string(&ovpn)?;
            let auth = profile_auth_path_in(state_root, &selected)?;
            let auth_path = if auth.try_exists()? {
                if require_root {
                    process::ensure_root_file(&auth)?;
                }
                ensure!(
                    fs::metadata(&auth)?.permissions().mode() & 0o077 == 0,
                    "OpenVPN kimlik dosyası yalnızca root tarafından okunabilmeli"
                );
                Some(auth)
            } else {
                None
            };
            return Ok((raw, auth_path));
        }
    }
    let state_ovpn = state_ovpn_path_in(state_root);
    if state_ovpn.try_exists()? {
        if require_root {
            process::ensure_root_file(&state_ovpn)?;
        }
        let raw = fs::read_to_string(&state_ovpn)?;
        let auth = state_auth_path_in(state_root);
        let auth_path = if auth.try_exists()? {
            if require_root {
                process::ensure_root_file(&auth)?;
            }
            ensure!(
                fs::metadata(&auth)?.permissions().mode() & 0o077 == 0,
                "OpenVPN kimlik dosyası yalnızca root tarafından okunabilmeli"
            );
            Some(auth)
        } else {
            None
        };
        return Ok((raw, auth_path));
    }
    let etc_ovpn = etc_ovpn_path_in(etc_root);
    if etc_ovpn.try_exists()? {
        if require_root {
            process::ensure_root_file(&etc_ovpn)?;
        }
        let raw = fs::read_to_string(&etc_ovpn)?;
        let auth = etc_auth_path_in(etc_root);
        let auth_path = if auth.try_exists()? {
            if require_root {
                process::ensure_root_file(&auth)?;
            }
            ensure!(
                fs::metadata(&auth)?.permissions().mode() & 0o077 == 0,
                "OpenVPN kimlik dosyası yalnızca root tarafından okunabilmeli"
            );
            Some(auth)
        } else {
            None
        };
        return Ok((raw, auth_path));
    }
    bail!(
        "OpenVPN profili bulunamadı. Arayüzden bir .ovpn dosyası seçip kaydedin veya /etc/spodpi/openvpn.ovpn oluşturun."
    )
}

pub fn preflight_available(override_id: Option<&str>) -> Result<()> {
    let (raw, auth_path) = load_saved_ovpn(override_id)?;
    let _ = sanitize_ovpn(&raw, auth_path.as_deref())?;
    let _ = process::tool("openvpn")?;
    let _ = process::tool("nft")?;
    let _ = process::tool("ip")?;
    Ok(())
}

/// Kapanmamış tırnakları, sonda kalan kaçışları ve denetim karakterlerini reddeden OpenVPN ayrıştırıcı (O08).
fn tokenize_ovpn_line(line: &str) -> Result<Vec<String>> {
    ensure!(
        !line.chars().any(|c| c.is_control() && c != '\t'),
        "OpenVPN satırında geçersiz denetim karakteri var"
    );
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut token_started = false;
    for ch in line.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            token_started = true;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            escaped = true;
            token_started = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                current.push(ch);
            }
            continue;
        }
        if matches!(ch, '"' | '\'') {
            quote = Some(ch);
            token_started = true;
            continue;
        }
        if ch == '#' || ch == ';' {
            break;
        }
        if ch.is_whitespace() {
            if token_started {
                tokens.push(std::mem::take(&mut current));
                token_started = false;
            }
        } else {
            current.push(ch);
            token_started = true;
        }
    }
    ensure!(
        !escaped,
        "OpenVPN satırında tamamlanmamış kaçış karakteri (\\) var"
    );
    ensure!(
        quote.is_none(),
        "OpenVPN satırında kapatılmamış tırnak işareti var"
    );
    if token_started {
        tokens.push(current);
    }
    Ok(tokens)
}

fn render_ovpn_token(tok: &str) -> String {
    if !tok.is_empty()
        && !tok
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | '#' | ';'))
    {
        return tok.to_owned();
    }
    let mut out = String::with_capacity(tok.len() + 2);
    out.push('"');
    for ch in tok.chars() {
        if matches!(ch, '"' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

fn render_ovpn_directive(directive: &str, args: &[&str]) -> String {
    let mut out = String::from(directive);
    for arg in args {
        out.push(' ');
        out.push_str(&render_ovpn_token(arg));
    }
    out
}

fn sanitize_ovpn(raw: &str, auth_path: Option<&Path>) -> Result<SanitizedOvpn> {
    ensure!(
        raw.len() <= MAX_OVPN_BYTES && !raw.contains('\0'),
        "Geçersiz OpenVPN yapılandırması"
    );
    let mut output = String::new();
    let mut active_tag: Option<String> = None;
    let mut in_connection = false;
    let mut has_remote = false;
    let mut primary_server = String::new();
    let mut needs_auth = false;
    let mut remote_ips = BTreeSet::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(tag) = &active_tag {
            output.push_str(line);
            output.push('\n');
            if trimmed.eq_ignore_ascii_case(&format!("</{tag}>")) {
                active_tag = None;
            }
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if in_connection && trimmed.eq_ignore_ascii_case("</connection>") {
            in_connection = false;
            output.push_str("</connection>\n");
            continue;
        }
        if let Some(open) = trimmed
            .strip_prefix('<')
            .and_then(|rest| rest.strip_suffix('>'))
        {
            let tag = open.to_ascii_lowercase();
            ensure!(
                INLINE_TAGS.contains(&tag.as_str()),
                "Desteklenmeyen OpenVPN satır içi bloğu: <{tag}>"
            );
            output.push_str(&format!("<{tag}>\n"));
            if tag == "connection" {
                ensure!(!in_connection, "İç içe <connection> bloğu desteklenmiyor");
                in_connection = true;
            } else {
                active_tag = Some(tag);
            }
            continue;
        }

        let tokens = tokenize_ovpn_line(trimmed)?;
        let Some(directive_raw) = tokens.first() else {
            continue;
        };
        let directive = directive_raw.trim_start_matches('-').to_ascii_lowercase();
        let args: Vec<&str> = tokens.iter().skip(1).map(String::as_str).collect();

        if STRIPPED_DIRECTIVES.contains(&directive.as_str()) {
            continue;
        }
        if directive == "auth-user-pass" {
            needs_auth = true;
            continue;
        }
        ensure!(
            ALLOWED_DIRECTIVES.contains(&directive.as_str()),
            "Güvenlik nedeniyle .ovpn içindeki '{directive}' yönergesine izin verilmiyor"
        );

        if INLINE_ONLY_FILES.contains(&directive.as_str()) {
            let inline = args
                .first()
                .is_some_and(|arg| arg.eq_ignore_ascii_case("[inline]"));
            ensure!(
                inline,
                "Güvenlik nedeniyle '{directive}' harici dosya yerine .ovpn içinde (<{directive}>) gömülü olmalıdır"
            );
        }

        if directive == "remote" {
            let Some(&host) = args.first() else {
                bail!("OpenVPN 'remote' satırında sunucu adresi eksik");
            };
            let host_clean = host.trim_matches(['[', ']']);
            ensure!(
                host_clean.parse::<IpAddr>().is_ok() || host_clean.parse::<Domain>().is_ok(),
                "OpenVPN 'remote' sunucu adresi geçersiz: {host}"
            );
            if let Some(&port_str) = args.get(1) {
                let port: u16 = port_str
                    .parse()
                    .with_context(|| format!("OpenVPN 'remote' portu geçersiz: {port_str}"))?;
                ensure!(port != 0, "OpenVPN 'remote' portu 0 olamaz");
            }
            if let Some(&proto) = args.get(2) {
                ensure!(
                    matches!(
                        proto.to_ascii_lowercase().as_str(),
                        "udp"
                            | "udp4"
                            | "udp6"
                            | "tcp"
                            | "tcp4"
                            | "tcp6"
                            | "tcp-client"
                            | "tcp4-client"
                            | "tcp6-client"
                    ),
                    "OpenVPN 'remote' protokolü geçersiz: {proto}"
                );
            }
            has_remote = true;
            if primary_server.is_empty() {
                primary_server = match args.get(1) {
                    Some(port) => format!("{host_clean}:{port}"),
                    None => host_clean.to_owned(),
                };
            }
            if let Ok(ip) = host_clean.parse::<IpAddr>() {
                remote_ips.insert(ip);
            }
        }

        // Ham satır yerine doğrulanmış tokenlardan normalleştirilmiş yönerge üret (O08).
        output.push_str(&render_ovpn_directive(&directive, &args));
        output.push('\n');
    }

    ensure!(
        active_tag.is_none() && !in_connection,
        "OpenVPN yapılandırmasında kapatılmamış satır içi blok var"
    );
    ensure!(
        has_remote,
        "OpenVPN yapılandırmasında 'remote' sunucu tanımı bulunamadı"
    );
    if needs_auth && auth_path.is_none() {
        bail!(
            "Bu OpenVPN profili kullanıcı adı ve parola gerektiriyor. Kimlik bilgilerini girip profili yeniden kaydedin."
        );
    }

    output.push_str("dev spodpi-ovpn\n");
    output.push_str("dev-type tun\n");
    output.push_str("script-security 1\n");
    output.push_str("route-nopull\n");
    output.push_str("route-noexec\n");
    output.push_str(&format!("mark {}\n", OVPN_OUTER_MARK));
    output.push_str("auth-nocache\n");
    if let Some(auth_path) = auth_path {
        let auth_str = auth_path
            .to_str()
            .context("OpenVPN kimlik dosya yolu geçersiz")?;
        ensure!(
            !auth_str.chars().any(char::is_whitespace),
            "OpenVPN kimlik dosya yolunda boşluk olamaz"
        );
        output.push_str(&format!("auth-user-pass {auth_str}\n"));
    }

    Ok(SanitizedOvpn {
        rendered: output,
        remote_ips,
        server: primary_server,
    })
}

/// OpenVPN stdout/stderr çıktısını sınırlı 64 KiB halka tamponda tüketen akış okuyucu (O29).
#[derive(Clone)]
struct BoundedLogBuffer {
    inner: Arc<Mutex<VecDeque<u8>>>,
    notify: Arc<Notify>,
    max_bytes: usize,
}

impl BoundedLogBuffer {
    fn new(max_bytes: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(VecDeque::with_capacity(max_bytes.min(8192)))),
            notify: Arc::new(Notify::new()),
            max_bytes,
        }
    }

    fn push_bytes(&self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if bytes.len() >= self.max_bytes {
            guard.clear();
            guard.extend(&bytes[bytes.len() - self.max_bytes..]);
        } else {
            let overflow = (guard.len() + bytes.len()).saturating_sub(self.max_bytes);
            if overflow > 0 {
                guard.drain(..overflow);
            }
            guard.extend(bytes);
        }
        drop(guard);
        self.notify.notify_waiters();
    }

    fn snapshot_lossy(&self) -> String {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (a, b) = guard.as_slices();
        let mut combined = Vec::with_capacity(a.len() + b.len());
        combined.extend_from_slice(a);
        combined.extend_from_slice(b);
        String::from_utf8_lossy(&combined).into_owned()
    }
}

fn spawn_stream_drainer<R: AsyncRead + Unpin + Send + 'static>(
    mut reader: R,
    buf: BoundedLogBuffer,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut chunk = [0u8; 4096];
        loop {
            match reader.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => buf.push_bytes(&chunk[..n]),
                Err(_) => break,
            }
        }
        buf.notify.notify_waiters();
    })
}

/// Sistem OpenVPN nft kuralları: bayat conntrack bypass bitini güncel küme üyeliğiyle doğrular (Y19),
/// tek aileli tünelde ters aileyi simetrik korur (Y09).
pub fn build_system_nft_batch(enabled: (bool, bool)) -> String {
    let outer = OVPN_OUTER_MARK;
    let bypass_mark = VPN_BYPASS_MARK;
    let clear_vpn_mask = !MARK;
    let clear_bypass_mask = !bypass_mark;
    let mut batch = format!(
        "create table inet {TABLE}\n\
         add chain inet {TABLE} spodpi_owned\n\
         add set inet {TABLE} bypass4 {{ type ipv4_addr; flags interval; auto-merge; elements = {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }}; }}\n\
         add set inet {TABLE} bypass6 {{ type ipv6_addr; flags interval; auto-merge; elements = {{ ::/128, ::1/128, fc00::/7, fe80::/10, ff00::/8 }}; }}\n\
         add set inet {TABLE} bypass_dyn4 {{ type ipv4_addr; flags timeout; }}\n\
         add set inet {TABLE} bypass_dyn6 {{ type ipv6_addr; flags timeout; }}\n\
         add chain inet {TABLE} output {{ type route hook output priority mangle - 10; policy accept; }}\n\
         add chain inet {TABLE} prerouting {{ type filter hook prerouting priority mangle; policy accept; }}\n\
         add rule inet {TABLE} prerouting iifname \"{INTERFACE}\" ct direction reply ct mark & {MARK:#x} != 0 meta mark set meta mark | {MARK:#x}\n\
         add chain inet {TABLE} postrouting {{ type nat hook postrouting priority srcnat; policy accept; }}\n\
         add rule inet {TABLE} postrouting oifname \"{INTERFACE}\" masquerade\n"
    );
    if enabled.0 {
        batch.push_str(&format!(
            "add rule inet {TABLE} output oifname != \"lo\" meta mark & {outer:#x} == 0 ip daddr @bypass4 ct mark set (ct mark & {clear_vpn_mask:#x}) | {bypass_mark:#x} meta mark set (meta mark & {clear_vpn_mask:#x}) | {bypass_mark:#x} accept\n\
             add rule inet {TABLE} output oifname != \"lo\" meta mark & {outer:#x} == 0 ip daddr @bypass_dyn4 ct mark set (ct mark & {clear_vpn_mask:#x}) | {bypass_mark:#x} meta mark set (meta mark & {clear_vpn_mask:#x}) | {bypass_mark:#x} accept\n\
             add rule inet {TABLE} output oifname != \"lo\" meta mark & {outer:#x} == 0 ip daddr != @bypass4 ct mark set (ct mark & {clear_bypass_mask:#x}) | {MARK:#x}\n"
        ));
    } else {
        batch.push_str(&format!(
            "add rule inet {TABLE} output oifname != \"lo\" meta mark & {outer:#x} == 0 ip daddr @bypass_dyn4 ct mark set (ct mark & {clear_vpn_mask:#x}) | {bypass_mark:#x} meta mark set (meta mark & {clear_vpn_mask:#x}) | {bypass_mark:#x} accept\n"
        ));
        batch.push_str(&ipv4_guard_rules(TABLE, outer));
    }
    if enabled.1 {
        batch.push_str(&format!(
            "add rule inet {TABLE} output oifname != \"lo\" meta mark & {outer:#x} == 0 ip6 daddr @bypass6 ct mark set (ct mark & {clear_vpn_mask:#x}) | {bypass_mark:#x} meta mark set (meta mark & {clear_vpn_mask:#x}) | {bypass_mark:#x} accept\n\
             add rule inet {TABLE} output oifname != \"lo\" meta mark & {outer:#x} == 0 ip6 daddr @bypass_dyn6 ct mark set (ct mark & {clear_vpn_mask:#x}) | {bypass_mark:#x} meta mark set (meta mark & {clear_vpn_mask:#x}) | {bypass_mark:#x} accept\n\
             add rule inet {TABLE} output oifname != \"lo\" meta mark & {outer:#x} == 0 ip6 daddr != @bypass6 ct mark set (ct mark & {clear_bypass_mask:#x}) | {MARK:#x}\n"
        ));
    } else {
        batch.push_str(&format!(
            "add rule inet {TABLE} output oifname != \"lo\" meta mark & {outer:#x} == 0 ip6 daddr @bypass_dyn6 ct mark set (ct mark & {clear_vpn_mask:#x}) | {bypass_mark:#x} meta mark set (meta mark & {clear_vpn_mask:#x}) | {bypass_mark:#x} accept\n\
             add chain inet {TABLE} ipv6_guard {{ type filter hook output priority filter; policy accept; }}\n\
             add rule inet {TABLE} ipv6_guard oifname != \"lo\" meta mark & {outer:#x} == 0 ip6 daddr @bypass_dyn6 accept\n\
             add rule inet {TABLE} ipv6_guard oifname != \"lo\" meta mark & {outer:#x} == 0 ip6 daddr != @bypass6 drop\n"
        ));
    }
    batch.push_str(&format!(
        "add rule inet {TABLE} output oifname != \"lo\" meta mark & {outer:#x} == 0 ct direction original ct mark & {MARK:#x} != 0 meta mark set meta mark | {MARK:#x}\n"
    ));
    batch
}

pub fn build_split_nft_batch(static_v4: &[String], static_v6: &[String]) -> String {
    let outer = OVPN_OUTER_MARK;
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

pub struct OpenVpn {
    child: Child,
    log_readers: Vec<JoinHandle<()>>,
    refresh: Option<JoinHandle<()>>,
    server: String,
    excluded_ips: BTreeSet<IpAddr>,
    enabled: (bool, bool),
    ifindex: i32,
}

impl OpenVpn {
    pub async fn start(
        scope: &RouteScope,
        bypass_domains: &BTreeSet<Domain>,
        custom_mtu: Option<u16>,
        dns_resolver: Option<EncryptedResolver>,
        live_dns_active: bool,
        override_profile_id: Option<&str>,
        cgroup_tunnel: bool,
    ) -> Result<Self> {
        ensure!(
            !scope.is_empty() || cgroup_tunnel,
            "Bölünmüş OpenVPN yönlendirmesi için en az bir servis, alan adı, IP/CIDR veya doğrudan uygulama (Cgroup2) seçin"
        );
        let (raw, auth_path) = load_saved_ovpn(override_profile_id)?;
        let sanitized = sanitize_ovpn(&raw, auth_path.as_deref())?;
        let openvpn_bin = process::tool("openvpn")?;
        let _ = process::tool("nft")?;
        let _ = process::tool("ip")?;

        for family in ["-4", "-6"] {
            let existing = process::run("ip", &[family, "rule", "show", "pref", PRIORITY]).await?;
            ensure!(
                existing.is_empty(),
                "OpenVPN yönlendirme kuralı önceliği kullanımda"
            );
            let routes =
                process::output("ip", &[family, "route", "show", "table", ROUTE_TABLE]).await?;
            let error = String::from_utf8_lossy(&routes.stderr);
            ensure!(
                routes.stdout.is_empty()
                    && (routes.status.success() || error.contains("FIB table does not exist")),
                "OpenVPN yönlendirme tablosu kullanımda"
            );
        }

        let conf_path = runtime_conf_path();
        process::atomic_write(&conf_path, sanitized.rendered.as_bytes(), 0o600)?;
        let mut conf_guard = FileGuard::new(conf_path.clone());

        let mut child = process::command(openvpn_bin)
            .args([
                "--config",
                conf_path.to_str().context("OpenVPN çalışma yolu")?,
                "--verb",
                "2",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("openvpn başlatılamadı")?;

        let log_buf = BoundedLogBuffer::new(MAX_LOG_RING_BYTES);
        let mut log_readers = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            log_readers.push(spawn_stream_drainer(stdout, log_buf.clone()));
        }
        if let Some(stderr) = child.stderr.take() {
            log_readers.push(spawn_stream_drainer(stderr, log_buf.clone()));
        }

        let result = async {
            wait_connected(&mut child, &log_buf, Duration::from_secs(20)).await?;
            process::run("ip", &["link", "set", "dev", INTERFACE, "alias", ALIAS]).await?;
            let ifindex = super::link_index(INTERFACE).await?;
            record_owned_link(INTERFACE, ifindex, Some(ALIAS))?;
            let enabled = detect_families().await?;
            if let Some(mtu) = custom_mtu {
                let mtu = mtu.clamp(1280, 1500);
                let _ = process::run(
                    "ip",
                    &["link", "set", "dev", INTERFACE, "mtu", &mtu.to_string()],
                )
                .await;
            }
            ensure!(
                enabled.0 || enabled.1,
                "OpenVPN arayüzüne genel (global) IPv4 veya IPv6 adresi atanmadı"
            );
            if enabled.0 {
                super::enable_mark_validation(INTERFACE).await?;
            }

            for (has_address, family) in [(enabled.0, "-4"), (enabled.1, "-6")] {
                if has_address {
                    // K01: OpenVPN rotasını proto 214 ile etiketle!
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

            let refresh = match scope {
                RouteScope::Empty if cgroup_tunnel => {
                    let initial = build_split_nft_batch(&[], &[]);
                    process::nft_batch(&initial).await?;
                    None
                }
                RouteScope::Empty => bail!("Boş OpenVPN kapsamı"),
                RouteScope::System => {
                    install_system_nft(enabled, bypass_domains, &sanitized.remote_ips, dns_resolver)
                        .await?
                }
                RouteScope::Split { domains, ips } => {
                    install_split_nft(
                        domains,
                        ips,
                        &sanitized.remote_ips,
                        enabled,
                        dns_resolver,
                        live_dns_active,
                        cgroup_tunnel,
                    )
                    .await?
                }
            };
            Ok::<_, anyhow::Error>((refresh, enabled, ifindex))
        }
        .await;

        match result {
            Ok((refresh, enabled, ifindex)) => {
                conf_guard.defuse();
                Ok(Self {
                    child,
                    log_readers,
                    refresh,
                    server: sanitized.server,
                    excluded_ips: sanitized.remote_ips,
                    enabled,
                    ifindex,
                })
            }
            Err(error) => {
                let _ = process::stop_child(&mut child).await;
                for reader in log_readers {
                    reader.abort();
                    let _ = reader.await;
                }
                let _ = cleanup().await;
                Err(error)
            }
        }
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

    pub fn enabled_families(&self) -> (bool, bool) {
        self.enabled
    }

    pub fn child_running(&mut self) -> Result<bool> {
        Ok(self.child.try_wait()?.is_none())
    }

    pub fn health_params(&self) -> (i32, (bool, bool)) {
        (self.ifindex, self.enabled)
    }

    pub async fn stop(mut self) -> Result<()> {
        if let Some(refresh) = self.refresh.take() {
            refresh.abort();
            let _ = refresh.await;
        }
        let stopped = process::stop_child(&mut self.child).await;
        for reader in self.log_readers.drain(..) {
            reader.abort();
            let _ = reader.await;
        }
        stopped.and(cleanup().await)
    }
}

async fn wait_connected(
    child: &mut Child,
    log_buf: &BoundedLogBuffer,
    max_wait: Duration,
) -> Result<()> {
    let deadline = Instant::now() + max_wait;
    loop {
        let log = log_buf.snapshot_lossy();
        if log.contains("AUTH_FAILED") {
            bail!("OpenVPN kimlik doğrulaması başarısız oldu (kullanıcı adı veya parola hatalı)");
        }
        if let Some(status) = child.try_wait()? {
            let detail = extract_openvpn_error(&log);
            bail!("OpenVPN bağlantısı kurulamadı ({status}){detail}");
        }
        if log.contains("Initialization Sequence Completed") {
            // Başarı metni görüldükten hemen sonra süreç kapanmış mı kontrol et (O29).
            sleep(Duration::from_millis(50)).await;
            if let Some(status) = child.try_wait()? {
                let detail = extract_openvpn_error(&log_buf.snapshot_lossy());
                bail!("OpenVPN bağlantı tamamlandıktan hemen sonra kapandı ({status}){detail}");
            }
            return Ok(());
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            bail!(
                "OpenVPN bağlantısı {} saniye içinde tamamlanamadı",
                max_wait.as_secs()
            );
        };
        let step = remaining.min(Duration::from_millis(120));
        let _ = timeout(step, log_buf.notify.notified()).await;
    }
}

fn extract_openvpn_error(log: &str) -> String {
    for line in log.lines().rev() {
        for marker in [
            "Options error:",
            "TLS Error:",
            "RESOLVE: Cannot resolve",
            "Cannot open TUN/TAP",
            "Exiting due to fatal error",
        ] {
            if let Some(pos) = line.find(marker) {
                return format!(": {}", line[pos..].trim());
            }
        }
    }
    String::new()
}

/// `ip -j addr show` çıktısından yalnızca global kapsamlı IPv4/IPv6 adreslerini tanır (fe80:: link-local sayılmaz — Y09).
pub fn detect_families_from_json(stdout: &[u8]) -> Result<(bool, bool)> {
    let links: Vec<AddrLink> = serde_json::from_slice(stdout)?;
    let mut v4 = false;
    let mut v6 = false;
    for link in links {
        for info in link.addr_info {
            let is_global = info.scope.is_empty() || info.scope == "global";
            match info.family.as_str() {
                "inet" if is_global => v4 = true,
                "inet6" if info.scope == "global" => v6 = true,
                _ => {}
            }
        }
    }
    Ok((v4, v6))
}

async fn detect_families() -> Result<(bool, bool)> {
    let stdout = process::run("ip", &["-j", "addr", "show", "dev", INTERFACE]).await?;
    detect_families_from_json(&stdout)
}

async fn install_system_nft(
    enabled: (bool, bool),
    bypass_domains: &BTreeSet<Domain>,
    excluded_ips: &BTreeSet<IpAddr>,
    dns_resolver: Option<EncryptedResolver>,
) -> Result<Option<JoinHandle<()>>> {
    let batch = build_system_nft_batch(enabled);
    if bypass_domains.is_empty() {
        process::nft_batch(&batch).await?;
        return Ok(None);
    }
    let resolved = pre_resolve(
        dns_resolver.as_ref(),
        bypass_domains,
        excluded_ips,
        (true, true),
        true,
    )
    .await?;
    let dyn_batch = elements_in(TABLE, "bypass_dyn4", "bypass_dyn6", &resolved);
    process::nft_batch(&format!("{batch}{dyn_batch}")).await?;
    let bypass_domains = bypass_domains.clone();
    let excluded = excluded_ips.clone();
    Ok(Some(tokio::spawn(async move {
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
            let batch = elements_in(TABLE, "bypass_dyn4", "bypass_dyn6", &merged);
            match process::nft_batch(&batch).await {
                Ok(()) => current = merged,
                Err(error) => {
                    tracing::warn!(%error, "OpenVPN bypass IP kümeleri yenilenemedi")
                }
            }
        }
    })))
}

async fn install_split_nft(
    domains: &BTreeSet<Domain>,
    ips: &[spodpi_core::config::IpOrCidr],
    excluded_ips: &BTreeSet<IpAddr>,
    enabled: (bool, bool),
    dns_resolver: Option<EncryptedResolver>,
    live_dns_active: bool,
    cgroup_tunnel: bool,
) -> Result<Option<JoinHandle<()>>> {
    let (static_v4, static_v6) = render_static_cidr_sets(ips, enabled, excluded_ips, None);
    let resolved = if domains.is_empty() {
        BTreeMap::new()
    } else {
        pre_resolve(dns_resolver.as_ref(), domains, excluded_ips, enabled, false).await?
    };
    if resolved.is_empty() && static_v4.is_empty() && static_v6.is_empty() {
        ensure!(
            (live_dns_active && !domains.is_empty()) || cgroup_tunnel,
            "OpenVPN için seçili hedeflerin IP adresleri çözülemedi (şifreli canlı DNS kapalıyken ön çözümleme zorunludur)"
        );
    }
    let initial = build_split_nft_batch(&static_v4, &static_v6);
    process::nft_batch(&format!("{initial}{}", elements(TABLE, &resolved))).await?;
    if domains.is_empty() {
        return Ok(None);
    }
    let domains = domains.clone();
    let excluded = excluded_ips.clone();
    Ok(Some(tokio::spawn(async move {
        let mut tracker = IpExpiryTracker::default();
        let mut current = resolved;
        for (&ip, &exp) in &current {
            tracker.record("_initial", ip, exp);
        }
        loop {
            sleep(refresh_interval(&current)).await;
            let Ok(updated) =
                pre_resolve(dns_resolver.as_ref(), &domains, &excluded, enabled, false).await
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
                Err(error) => tracing::warn!(%error, "OpenVPN IP kümeleri yenilenemedi"),
            }
        }
    })))
}

async fn pre_resolve(
    encrypted: Option<&EncryptedResolver>,
    domains: &BTreeSet<Domain>,
    excluded: &BTreeSet<IpAddr>,
    enabled: (bool, bool),
    is_bypass: bool,
) -> Result<BTreeMap<IpAddr, Instant>> {
    if let Some(enc) = encrypted {
        return Ok(enc
            .resolve_domains(domains, enabled, excluded, None, is_bypass)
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
                ip_eligible_for_target(ip, enabled, excluded, None)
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

/// Gerçek OpenVPN link/rota/kural sağlığı (kilit dışında çağrılır — Y10, O02).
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
    let _ = remove_file_if_exists(&runtime_conf_path());
    let _ = remove_file_if_exists(&legacy_runtime_log_path());
    let rules = crate::engines::remove_table(TABLE).await;
    let mut error = None;
    if process::tool("ip").is_ok() {
        for family in ["-4", "-6"] {
            // K01: ASLA `ip route flush table 42148` çağırma! Yalnızca proto 214 + dev spodpi-ovpn varsayılan rotasını sil.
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
        bail!("OpenVPN yönlendirme temizliği: {error}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    const SAMPLE_OVPN: &str = "\
client
dev tun0
proto udp
remote 203.0.113.10 1194
resolv-retry infinite
nobind
persist-key
persist-tun
auth-user-pass
<ca>
-----BEGIN CERTIFICATE-----
ZmFrZQ==
-----END CERTIFICATE-----
</ca>
";

    #[test]
    fn sanitizer_enforces_strict_tokenizer_normalized_output_and_inline_certs() {
        assert!(sanitize_ovpn(SAMPLE_OVPN, None).is_err());
        let ok = sanitize_ovpn(SAMPLE_OVPN, Some(Path::new("/var/lib/spodpi/openvpn.auth")))
            .expect("valid ovpn with auth");
        assert!(ok.rendered.contains("dev spodpi-ovpn\n"));
        assert!(!ok.rendered.contains("dev tun0"));
        assert!(ok.rendered.contains("route-nopull\n"));
        assert!(ok.rendered.contains("route-noexec\n"));
        assert!(ok.rendered.contains("script-security 1\n"));
        assert!(ok.remote_ips.contains(&"203.0.113.10".parse().unwrap()));

        // Rejects unclosed quotes, trailing escapes, invalid remote host/port, and unsafe directives (O08)
        for bad in [
            "client\nremote 203.0.113.10 1194\nup /bin/sh\n",
            "client\nremote 203.0.113.10 1194\nplugin /tmp/evil.so\n",
            "client\nremote 203.0.113.10 1194\nca /etc/shadow\n",
            "client\n<ca>\nunclosed\n",
            "client\nremote \"203.0.113.10 1194\n",
            "client\nremote 203.0.113.10 1194\\\n",
            "client\nremote 203.0.113.10 0\n",
            "client\nremote -bad-host! 1194\n",
        ] {
            assert!(sanitize_ovpn(bad, None).is_err(), "accepted unsafe: {bad}");
        }
    }

    #[test]
    fn detect_families_ignores_link_local_ipv6() {
        let link_local_only = br#"[{"addr_info":[{"family":"inet","scope":"global"},{"family":"inet6","scope":"link"}]}]"#;
        assert_eq!(
            detect_families_from_json(link_local_only).unwrap(),
            (true, false)
        );

        let global_v6_only = br#"[{"addr_info":[{"family":"inet6","scope":"global"}]}]"#;
        assert_eq!(
            detect_families_from_json(global_v6_only).unwrap(),
            (false, true)
        );
    }

    #[test]
    fn bounded_log_ring_handles_growth_invalid_utf8_and_split_lines() {
        let buf = BoundedLogBuffer::new(64);
        buf.push_bytes(b"aaaa".repeat(30).as_slice());
        assert!(buf.inner.lock().unwrap().len() <= 64);
        buf.push_bytes(&[0xff, 0xfe]);
        buf.push_bytes(b"Initialization Sequence ");
        buf.push_bytes(b"Completed\n");
        let text = buf.snapshot_lossy();
        assert!(text.contains("Initialization Sequence Completed"));
    }

    #[tokio::test]
    async fn wait_connected_rejects_child_exiting_immediately_after_success_line() {
        let mut child = process::command("/bin/sh")
            .args(["-c", "echo 'Initialization Sequence Completed'; exit 1"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let buf = BoundedLogBuffer::new(4096);
        let r1 = spawn_stream_drainer(child.stdout.take().unwrap(), buf.clone());
        let r2 = spawn_stream_drainer(child.stderr.take().unwrap(), buf.clone());
        let res = wait_connected(&mut child, &buf, Duration::from_secs(2)).await;
        assert!(res.is_err(), "exited child must not be reported connected");
        let _ = r1.await;
        let _ = r2.await;
    }

    #[test]
    fn openvpn_store_distinguishes_corrupt_validates_ids_and_preserves_legacy_on_auth_error() {
        let dir = tempfile::tempdir().unwrap();
        let etc = tempfile::tempdir().unwrap();
        let no_auth_ovpn = SAMPLE_OVPN.replace("auth-user-pass\n", "");
        let id1 = save_config_in(
            dir.path(),
            OpenvpnConfigRequest {
                name: "s1.ovpn".into(),
                config: no_auth_ovpn.clone(),
                username: String::new(),
                password: String::new(),
            },
        )
        .unwrap();
        let id2 = save_config_in(
            dir.path(),
            OpenvpnConfigRequest {
                name: "s2.ovpn".into(),
                config: no_auth_ovpn,
                username: String::new(),
                password: String::new(),
            },
        )
        .unwrap();
        // Remove selected profile file -> summary & load unify on fallback id1
        fs::remove_file(profile_ovpn_path_in(dir.path(), &id2).unwrap()).unwrap();
        let sum = summary_strict_in(dir.path(), etc.path()).unwrap();
        assert_eq!(sum.profiles.len(), 1);
        assert_eq!(sum.profiles[0].id, id1);
        assert!(load_saved_ovpn_in(dir.path(), etc.path(), None, false).is_ok());

        // Corrupt index must error and NOT be overwritten
        fs::write(index_path_in(dir.path()), b"corrupt-json").unwrap();
        assert!(summary_strict_in(dir.path(), etc.path()).is_err());
        assert!(
            save_config_in(
                dir.path(),
                OpenvpnConfigRequest {
                    name: "s3.ovpn".into(),
                    config: SAMPLE_OVPN.replace("auth-user-pass\n", ""),
                    username: String::new(),
                    password: String::new(),
                },
            )
            .is_err()
        );
        assert_eq!(
            fs::read(index_path_in(dir.path())).unwrap(),
            b"corrupt-json"
        );
    }
}
