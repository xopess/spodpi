use crate::process::{self, ETC, RUNTIME, STATE};
use anyhow::{Context, Result, bail, ensure};
use hickory_resolver::{
    TokioResolver,
    proto::rr::{RData, RecordType},
};
use serde::{Deserialize, Serialize};
use spodpi_core::{domain::Domain, ipc::OpenvpnConfigRequest};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::ErrorKind,
    net::IpAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::{
    process::Child,
    task::JoinHandle,
    time::{sleep, timeout},
};

const INTERFACE: &str = "spodpi-ovpn";
const ALIAS: &str = "spodpi-ovpn";
const TABLE: &str = "spodpi_ovpn";
use super::OVPN_MARK as MARK;
const ROUTE_TABLE: &str = "42148";
const PRIORITY: &str = "14218";
const ROUTE_PROTOCOL: &str = "214";
const MAX_OVPN_BYTES: usize = 256 * 1024;

const FORBIDDEN_DIRECTIVES: &[&str] = &[
    "up",
    "down",
    "tls-verify",
    "ipchange",
    "client-connect",
    "client-disconnect",
    "route-up",
    "route-pre-down",
    "learn-address",
    "auth-user-pass-verify",
    "plugin",
    "management",
    "chroot",
    "cd",
    "config",
    "log",
    "log-append",
    "status",
    "writepid",
    "tmp-dir",
    "iproute",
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

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredMeta {
    name: String,
}

#[derive(Clone, Debug, Default)]
pub struct OpenvpnSummary {
    pub profile_name: Option<String>,
    pub has_auth: bool,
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
}

fn state_ovpn_path() -> PathBuf {
    Path::new(STATE).join("openvpn.ovpn")
}

fn state_auth_path() -> PathBuf {
    Path::new(STATE).join("openvpn.auth")
}

fn state_meta_path() -> PathBuf {
    Path::new(STATE).join("openvpn.meta.json")
}

fn etc_ovpn_path() -> PathBuf {
    Path::new(ETC).join("openvpn.ovpn")
}

fn etc_auth_path() -> PathBuf {
    Path::new(ETC).join("openvpn.auth")
}

fn runtime_conf_path() -> PathBuf {
    Path::new(RUNTIME).join("openvpn.conf")
}

fn runtime_log_path() -> PathBuf {
    Path::new(RUNTIME).join("openvpn.log")
}

pub fn summary() -> OpenvpnSummary {
    let state_ovpn = state_ovpn_path();
    if state_ovpn.is_file() {
        let name = fs::read(state_meta_path())
            .ok()
            .and_then(|bytes| serde_json::from_slice::<StoredMeta>(&bytes).ok())
            .map(|meta| meta.name)
            .unwrap_or_else(|| "openvpn.ovpn".to_owned());
        return OpenvpnSummary {
            profile_name: Some(name),
            has_auth: state_auth_path().is_file(),
        };
    }
    let etc_ovpn = etc_ovpn_path();
    if etc_ovpn.is_file() {
        return OpenvpnSummary {
            profile_name: Some("/etc/spodpi/openvpn.ovpn".to_owned()),
            has_auth: etc_auth_path().is_file(),
        };
    }
    OpenvpnSummary::default()
}

pub fn save_config(request: OpenvpnConfigRequest) -> Result<()> {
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
    let _ = sanitize_ovpn(&request.config, dummy_auth)?;

    process::atomic_write(&state_ovpn_path(), request.config.as_bytes(), 0o600)?;
    let meta = serde_json::to_vec(&StoredMeta { name })?;
    process::atomic_write(&state_meta_path(), &meta, 0o600)?;
    let auth_path = state_auth_path();
    if has_credentials {
        let auth = format!("{}\n{}\n", request.username.trim(), request.password);
        process::atomic_write(&auth_path, auth.as_bytes(), 0o600)?;
    } else if let Err(error) = fs::remove_file(&auth_path)
        && error.kind() != ErrorKind::NotFound
    {
        return Err(error.into());
    }
    Ok(())
}

pub fn remove_config() -> Result<()> {
    for path in [state_ovpn_path(), state_auth_path(), state_meta_path()] {
        if let Err(error) = fs::remove_file(&path)
            && error.kind() != ErrorKind::NotFound
        {
            return Err(error.into());
        }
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

fn load_saved_ovpn() -> Result<(String, Option<PathBuf>)> {
    let state_ovpn = state_ovpn_path();
    if state_ovpn.try_exists()? {
        process::ensure_root_file(&state_ovpn)?;
        let raw = fs::read_to_string(&state_ovpn)?;
        let auth = state_auth_path();
        let auth_path = if auth.try_exists()? {
            process::ensure_root_file(&auth)?;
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
    let etc_ovpn = etc_ovpn_path();
    if etc_ovpn.try_exists()? {
        process::ensure_root_file(&etc_ovpn)?;
        let raw = fs::read_to_string(&etc_ovpn)?;
        let auth = etc_auth_path();
        let auth_path = if auth.try_exists()? {
            process::ensure_root_file(&auth)?;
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

fn sanitize_ovpn(raw: &str, auth_path: Option<&Path>) -> Result<SanitizedOvpn> {
    ensure!(
        raw.len() <= MAX_OVPN_BYTES && !raw.contains('\0'),
        "Geçersiz OpenVPN yapılandırması"
    );
    let mut output = String::new();
    let mut active_tag: Option<String> = None;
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
        if let Some(open) = trimmed
            .strip_prefix('<')
            .and_then(|rest| rest.strip_suffix('>'))
        {
            let tag = open.to_ascii_lowercase();
            ensure!(
                INLINE_TAGS.contains(&tag.as_str()),
                "Desteklenmeyen OpenVPN satır içi bloğu: <{tag}>"
            );
            output.push_str(trimmed);
            output.push('\n');
            active_tag = Some(tag);
            continue;
        }

        let mut tokens = trimmed.split_whitespace();
        let Some(directive_raw) = tokens.next() else {
            continue;
        };
        let directive = directive_raw.to_ascii_lowercase();
        let args: Vec<&str> = tokens.collect();

        ensure!(
            !FORBIDDEN_DIRECTIVES.contains(&directive.as_str()),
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

        match directive.as_str() {
            "dev" | "dev-type" | "dev-node" | "daemon" | "persist-tun" | "route-nopull"
            | "route-noexec" | "redirect-gateway" | "script-security" | "mark" | "route"
            | "route-ipv6" | "route-method" | "route-delay" | "route-metric" | "route-gateway"
            | "block-outside-dns" | "register-dns" | "verb" => continue,
            "auth-user-pass" => {
                needs_auth = true;
                continue;
            }
            "remote" => {
                let Some(host) = args.first() else {
                    bail!("OpenVPN 'remote' satırında sunucu adresi eksik");
                };
                has_remote = true;
                if primary_server.is_empty() {
                    primary_server = match args.get(1) {
                        Some(port) => format!("{host}:{port}"),
                        None => (*host).to_owned(),
                    };
                }
                if let Ok(ip) = host.parse::<IpAddr>() {
                    remote_ips.insert(ip);
                }
            }
            _ => {}
        }

        output.push_str(trimmed);
        output.push('\n');
    }

    ensure!(
        active_tag.is_none(),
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
    output.push_str(&format!("mark {}\n", super::OVPN_OUTER_MARK));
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

pub struct OpenVpn {
    child: Child,
    refresh: Option<JoinHandle<()>>,
    server: String,
}

impl OpenVpn {
    pub async fn start(domains: Option<&BTreeSet<Domain>>) -> Result<Self> {
        let (raw, auth_path) = load_saved_ovpn()?;
        let sanitized = sanitize_ovpn(&raw, auth_path.as_deref())?;
        if let Some(selected) = domains {
            ensure!(
                !selected.is_empty(),
                "Bölünmüş OpenVPN yönlendirmesi için en az bir servis veya alan adı seçin"
            );
        }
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
        let log_path = runtime_log_path();
        process::atomic_write(&conf_path, sanitized.rendered.as_bytes(), 0o600)?;
        process::atomic_write(&log_path, b"", 0o600)?;

        let mut child = process::command(openvpn_bin)
            .args([
                "--config",
                conf_path.to_str().context("OpenVPN çalışma yolu")?,
                "--log",
                log_path.to_str().context("OpenVPN günlük yolu")?,
                "--verb",
                "2",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("openvpn başlatılamadı")?;

        let result = async {
            wait_connected(&mut child, &log_path).await?;
            process::run("ip", &["link", "set", "dev", INTERFACE, "alias", ALIAS]).await?;
            let enabled = detect_families().await?;
            ensure!(
                enabled.0 || enabled.1,
                "OpenVPN arayüzüne IPv4 veya IPv6 adresi atanmadı"
            );
            if enabled.0 {
                super::enable_mark_validation(INTERFACE).await?;
            }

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

            let refresh = match domains {
                None => {
                    install_system_nft(enabled).await?;
                    None
                }
                Some(selected) => {
                    Some(install_split_nft(selected, &sanitized.remote_ips, enabled).await?)
                }
            };
            Ok::<_, anyhow::Error>(refresh)
        }
        .await;

        match result {
            Ok(refresh) => Ok(Self {
                child,
                refresh,
                server: sanitized.server,
            }),
            Err(error) => {
                let _ = process::stop_child(&mut child).await;
                let _ = cleanup().await;
                Err(error)
            }
        }
    }

    pub fn server(&self) -> &str {
        &self.server
    }

    pub fn running(&mut self) -> Result<bool> {
        Ok(self.child.try_wait()?.is_none())
    }

    pub async fn stop(mut self) -> Result<()> {
        if let Some(refresh) = self.refresh.take() {
            refresh.abort();
            let _ = refresh.await;
        }
        let stopped = process::stop_child(&mut self.child).await;
        stopped.and(cleanup().await)
    }
}

async fn wait_connected(child: &mut Child, log_path: &Path) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let log = tokio::fs::read_to_string(log_path)
            .await
            .unwrap_or_default();
        if log.contains("AUTH_FAILED") {
            bail!("OpenVPN kimlik doğrulaması başarısız oldu (kullanıcı adı veya parola hatalı)");
        }
        if log.contains("Initialization Sequence Completed") {
            return Ok(());
        }
        if let Some(status) = child.try_wait()? {
            let detail = extract_openvpn_error(&log);
            bail!("OpenVPN bağlantısı kurulamadı ({status}){detail}");
        }
        ensure!(
            Instant::now() < deadline,
            "OpenVPN bağlantısı 20 saniye içinde tamamlanamadı"
        );
        sleep(Duration::from_millis(120)).await;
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

async fn detect_families() -> Result<(bool, bool)> {
    let stdout = process::run("ip", &["-j", "addr", "show", "dev", INTERFACE]).await?;
    let links: Vec<AddrLink> = serde_json::from_slice(&stdout)?;
    let mut v4 = false;
    let mut v6 = false;
    for link in links {
        for info in link.addr_info {
            match info.family.as_str() {
                "inet" => v4 = true,
                "inet6" => v6 = true,
                _ => {}
            }
        }
    }
    Ok((v4, v6))
}

async fn install_system_nft(enabled: (bool, bool)) -> Result<()> {
    let outer = super::OVPN_OUTER_MARK;
    let mut batch = format!(
        "create table inet {TABLE}\n\
         add chain inet {TABLE} spodpi_owned\n\
         add set inet {TABLE} bypass4 {{ type ipv4_addr; flags interval; elements = {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }} }}\n\
         add set inet {TABLE} bypass6 {{ type ipv6_addr; flags interval; elements = {{ ::/128, ::1/128, fc00::/7, fe80::/10, ff00::/8 }} }}\n\
         add chain inet {TABLE} output {{ type route hook output priority mangle - 10; policy accept; }}\n\
         add chain inet {TABLE} prerouting {{ type filter hook prerouting priority mangle; policy accept; }}\n\
         add rule inet {TABLE} prerouting iifname \"{INTERFACE}\" ct direction reply ct mark & {MARK:#x} != 0 meta mark set meta mark | {MARK:#x}\n\
         add chain inet {TABLE} postrouting {{ type nat hook postrouting priority srcnat; policy accept; }}\n\
         add rule inet {TABLE} postrouting oifname \"{INTERFACE}\" masquerade\n"
    );
    if enabled.0 {
        batch.push_str(&format!(
            "add rule inet {TABLE} output oifname != \"lo\" meta mark & {outer:#x} == 0 ip daddr != @bypass4 ct mark set ct mark | {MARK:#x}\n"
        ));
    }
    if enabled.1 {
        batch.push_str(&format!(
            "add rule inet {TABLE} output oifname != \"lo\" meta mark & {outer:#x} == 0 ip6 daddr != @bypass6 ct mark set ct mark | {MARK:#x}\n"
        ));
    }
    batch.push_str(&format!(
        "add rule inet {TABLE} output oifname != \"lo\" meta mark & {outer:#x} == 0 ct direction original ct mark & {MARK:#x} != 0 meta mark set meta mark | {MARK:#x}\n"
    ));
    process::nft_batch(&batch).await
}

async fn install_split_nft(
    domains: &BTreeSet<Domain>,
    excluded_ips: &BTreeSet<IpAddr>,
    enabled: (bool, bool),
) -> Result<JoinHandle<()>> {
    let resolver = TokioResolver::builder_tokio()?.build()?;
    let resolved = resolve(&resolver, domains, excluded_ips, enabled).await;
    ensure!(
        !resolved.is_empty(),
        "OpenVPN için seçili hedeflerin IP adresleri çözülemedi"
    );
    let outer = super::OVPN_OUTER_MARK;
    let initial = format!(
        "create table inet {TABLE}\n\
         add chain inet {TABLE} spodpi_owned\n\
         add set inet {TABLE} targets4 {{ type ipv4_addr; flags timeout; }}\n\
         add set inet {TABLE} targets6 {{ type ipv6_addr; flags timeout; }}\n\
         add chain inet {TABLE} output {{ type route hook output priority mangle - 10; policy accept; }}\n\
         add chain inet {TABLE} prerouting {{ type filter hook prerouting priority mangle; policy accept; }}\n\
         add rule inet {TABLE} prerouting iifname \"{INTERFACE}\" ct direction reply ct mark & {MARK:#x} != 0 meta mark set meta mark | {MARK:#x}\n\
         add chain inet {TABLE} postrouting {{ type nat hook postrouting priority srcnat; policy accept; }}\n\
         add rule inet {TABLE} postrouting oifname \"{INTERFACE}\" masquerade\n\
         add rule inet {TABLE} output meta mark & {outer:#x} == 0 ip daddr @targets4 ct mark set ct mark | {MARK:#x}\n\
         add rule inet {TABLE} output meta mark & {outer:#x} == 0 ip6 daddr @targets6 ct mark set ct mark | {MARK:#x}\n\
                 add rule inet {TABLE} output meta mark & {outer:#x} == 0 ct direction original ct mark & {MARK:#x} != 0 meta mark set meta mark | {MARK:#x}\n"
    );
    process::nft_batch(&format!("{initial}{}", super::elements(TABLE, &resolved))).await?;
    let domains = domains.clone();
    let excluded = excluded_ips.clone();
    Ok(tokio::spawn(async move {
        let mut current = resolved;
        loop {
            sleep(super::refresh_interval(&current)).await;
            let updated = resolve(&resolver, &domains, &excluded, enabled).await;
            if updated.is_empty() {
                current.clear();
                continue;
            }
            let batch = super::elements(TABLE, &updated);
            match process::nft_batch(&batch).await {
                Ok(()) => current = updated,
                Err(error) => tracing::warn!(%error, "OpenVPN IP kümeleri yenilenemedi"),
            }
        }
    }))
}

async fn resolve(
    resolver: &TokioResolver,
    domains: &BTreeSet<Domain>,
    excluded: &BTreeSet<IpAddr>,
    enabled: (bool, bool),
) -> BTreeMap<IpAddr, Instant> {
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
            if !excluded.contains(&ip) && routable(ip) {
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

pub async fn cleanup() -> Result<()> {
    for path in [runtime_conf_path(), runtime_log_path()] {
        let _ = fs::remove_file(path);
    }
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
            let _ = process::output("ip", &[family, "route", "flush", "table", ROUTE_TABLE]).await;
        }
    }
    rules.and(link)?;
    if let Some(error) = error {
        bail!("OpenVPN yönlendirme temizliği: {error}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::sanitize_ovpn;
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
    fn sanitizer_enforces_inline_certs_strips_scripts_and_injects_managed_directives() {
        assert!(sanitize_ovpn(SAMPLE_OVPN, None).is_err());
        let ok = sanitize_ovpn(SAMPLE_OVPN, Some(Path::new("/var/lib/spodpi/openvpn.auth")))
            .expect("valid ovpn with auth");
        assert!(ok.rendered.contains("dev spodpi-ovpn\n"));
        assert!(!ok.rendered.contains("dev tun0"));
        assert!(ok.rendered.contains("route-nopull\n"));
        assert!(ok.rendered.contains("route-noexec\n"));
        assert!(ok.rendered.contains("script-security 1\n"));

        let with_routes = format!(
            "{SAMPLE_OVPN}route-method exe\nroute-delay 0\nroute 0.0.0.0 0.0.0.0\nverb 1\n"
        );
        let cleaned = sanitize_ovpn(
            &with_routes,
            Some(Path::new("/var/lib/spodpi/openvpn.auth")),
        )
        .expect("commercial ovpn with static route");
        assert!(!cleaned.rendered.contains("route-method"));
        assert!(!cleaned.rendered.contains("route-delay"));
        assert!(!cleaned.rendered.contains("route 0.0.0.0"));
        assert!(!cleaned.rendered.contains("verb 1"));
        assert!(cleaned.rendered.contains("route-noexec\n"));
        assert!(
            ok.rendered
                .contains("auth-user-pass /var/lib/spodpi/openvpn.auth\n")
        );
        assert!(ok.remote_ips.contains(&"203.0.113.10".parse().unwrap()));

        for bad in [
            "client\nremote 203.0.113.10 1194\nup /bin/sh\n",
            "client\nremote 203.0.113.10 1194\nplugin /tmp/evil.so\n",
            "client\nremote 203.0.113.10 1194\nca /etc/shadow\n",
            "client\n<ca>\nunclosed\n",
        ] {
            assert!(sanitize_ovpn(bad, None).is_err(), "accepted unsafe: {bad}");
        }
    }
}
