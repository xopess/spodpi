use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use spodpi_core::{
    config::{
        DnsMode, HybridVpnScope, MAX_REQUEST_BYTES, Profile, ProfileError, QuickMode, TrafficMode,
        VpnProvider, select_vpn_provider,
    },
    profiles::Catalog,
    singbox_uri::parse_share_uri,
};
use std::{
    collections::BTreeSet,
    env, fs,
    io::{ErrorKind, Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::SystemTime,
};

pub const MAX_PREFERENCES_FILE_BYTES: usize = 512 * 1024;
#[allow(dead_code)]
pub const MAX_BACKUP_FILE_BYTES: usize = 1024 * 1024;
pub const CGROUP_APP_SLICE: &str = "spodpi-app.slice";
pub const CGROUP_OFFLINE_SLICE: &str = "spodpi-offline.slice";

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preset {
    pub name: String,
    pub profile: Profile,
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccentColor {
    #[default]
    Blue,
    Emerald,
    Amber,
    Purple,
    Mono,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WifiRule {
    pub ssid: String,
    pub action: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessRule {
    pub process_name: String,
    pub action: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SingboxProfile {
    pub name: String,
    pub uri: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleRule {
    pub time_hhmm: String,
    pub action: String,
}

#[allow(dead_code)]
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UsageStats {
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub total_blocked_ads: u64,
    pub total_sessions: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Preferences {
    pub profile: Profile,
    pub theme: Theme,
    #[serde(skip_serializing)]
    #[allow(dead_code)]
    pub accent: AccentColor,
    pub auto_check: bool,
    pub update_interval_hours: u32,
    pub channel: Channel,
    pub apps: Vec<App>,
    pub presets: Vec<Preset>,
    pub wifi_rules: Vec<WifiRule>,
    pub process_rules: Vec<ProcessRule>,
    pub schedule_rules: Vec<ScheduleRule>,
    pub singbox_profiles: Vec<SingboxProfile>,
    pub singbox_subscription_url: String,
    pub desktop_notifications: bool,
    pub openvpn_enabled: bool,
    pub wireguard_enabled: bool,
    pub singbox_enabled: bool,
    #[serde(skip_serializing)]
    #[allow(dead_code)]
    pub stats: UsageStats,
    pub onboarding_done: bool,
}

use spodpi_updater::releases::Channel;

impl Default for Preferences {
    fn default() -> Self {
        Self {
            profile: Profile::default(),
            theme: Theme::System,
            accent: AccentColor::Blue,
            auto_check: true,
            update_interval_hours: 24,
            channel: Channel::Stable,
            apps: Vec::new(),
            presets: Vec::new(),
            wifi_rules: Vec::new(),
            process_rules: Vec::new(),
            schedule_rules: Vec::new(),
            singbox_profiles: Vec::new(),
            singbox_subscription_url: String::new(),
            desktop_notifications: true,
            openvpn_enabled: false,
            wireguard_enabled: false,
            singbox_enabled: false,
            stats: UsageStats::default(),
            onboarding_done: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct App {
    pub name: String,
    pub executable: PathBuf,
    pub arguments: Vec<String>,
    #[serde(default = "selected_by_default")]
    pub selected: bool,
}

fn selected_by_default() -> bool {
    true
}

impl App {
    pub fn resolved_proxy_args(&self, port: u16) -> Vec<String> {
        let proxy = format!("socks5://127.0.0.1:{port}");
        let proxy_remote_dns = format!("socks5h://127.0.0.1:{port}");
        self.arguments
            .iter()
            .map(|arg| {
                arg.replace("{proxy}", &proxy)
                    .replace("{proxy_dns}", &proxy_remote_dns)
            })
            .collect()
    }

    pub fn non_proxy_args(&self) -> Vec<String> {
        self.arguments
            .iter()
            .filter(|arg| !arg.contains("{proxy}") && !arg.contains("{proxy_dns}"))
            .cloned()
            .collect()
    }

    pub fn launch(&self, port: u16) -> Result<()> {
        ensure!(
            self.executable.is_absolute() && self.executable.is_file(),
            "Tam çalıştırılabilir dosya yolu gerekli"
        );
        let proxy_remote_dns = format!("socks5h://127.0.0.1:{port}");
        let arguments = self.resolved_proxy_args(port);
        let mut child = Command::new(&self.executable)
            .args(&arguments)
            .env("ALL_PROXY", &proxy_remote_dns)
            .env("all_proxy", &proxy_remote_dns)
            .spawn()?;
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }

    pub fn launch_cgroup(&self) -> Result<()> {
        ensure_user_slice(CGROUP_APP_SLICE)?;
        self.launch_in_slice_with_runner(CGROUP_APP_SLICE, Path::new("systemd-run"))
    }

    pub fn launch_offline(&self) -> Result<()> {
        ensure_user_slice(CGROUP_OFFLINE_SLICE)?;
        self.launch_in_slice_with_runner(CGROUP_OFFLINE_SLICE, Path::new("systemd-run"))
    }

    fn launch_in_slice_with_runner(&self, slice: &str, runner: &Path) -> Result<()> {
        ensure!(
            self.executable.is_absolute() && self.executable.is_file(),
            "Tam çalıştırılabilir dosya yolu gerekli"
        );
        let exe_str = self.executable.to_str().context("Geçersiz uygulama yolu")?;
        let mut cmd = Command::new(runner);
        cmd.args([
            "--user",
            "--collect",
            &format!("--slice={slice}"),
            "--",
            exe_str,
        ]);
        for arg in self.non_proxy_args() {
            cmd.arg(arg);
        }
        let output = cmd
            .output()
            .with_context(|| format!("{} çalıştırılamadı ({slice})", runner.display()))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            if stderr.is_empty() {
                bail!(
                    "Uygulama {slice} cgroup diliminde başlatılamadı (çıkış kodu: {:?})",
                    output.status.code()
                );
            }
            bail!("Uygulama {slice} cgroup diliminde başlatılamadı: {stderr}");
        }
        Ok(())
    }
}

/// Kullanıcı systemd yöneticisinde hedef cgroup2 dilimini önceden başlatır ve ControlGroup yolunu doğrular.
pub fn ensure_user_slice(slice: &str) -> Result<String> {
    ensure!(
        slice.ends_with(".slice")
            && !slice.is_empty()
            && slice
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "Geçersiz systemd slice adı: {slice}"
    );
    let start_out = Command::new("systemctl")
        .args(["--user", "start", slice])
        .output()
        .context("systemctl --user çalıştırılamadı")?;
    if !start_out.status.success() {
        let stderr = String::from_utf8_lossy(&start_out.stderr).trim().to_owned();
        bail!("Kullanıcı cgroup dilimi ({slice}) başlatılamadı: {stderr}");
    }
    let show_out = Command::new("systemctl")
        .args([
            "--user",
            "show",
            "--property=ControlGroup",
            "--value",
            slice,
        ])
        .output()
        .context("systemctl --user show çalıştırılamadı")?;
    if !show_out.status.success() {
        let stderr = String::from_utf8_lossy(&show_out.stderr).trim().to_owned();
        bail!("Kullanıcı cgroup yolu ({slice}) okunamadı: {stderr}");
    }
    let cg = String::from_utf8_lossy(&show_out.stdout).trim().to_owned();
    ensure!(
        !cg.is_empty() && cg.starts_with('/'),
        "Kullanıcı cgroup dilimi ({slice}) için geçerli ControlGroup yolu bulunamadı"
    );
    Ok(cg)
}

impl Preferences {
    pub fn load() -> Result<Self> {
        Ok(Self::load_with_mtime()?.0)
    }

    pub fn load_with_mtime() -> Result<(Self, Option<SystemTime>)> {
        let path = settings_path()?;
        Self::load_from_path(&path)
    }

    pub fn load_from_path(path: &Path) -> Result<(Self, Option<SystemTime>)> {
        let bytes = match read_bounded_regular_file(path, MAX_PREFERENCES_FILE_BYTES) {
            Ok(bytes) => bytes,
            Err(error) => {
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == ErrorKind::NotFound)
                {
                    return Ok((Self::default(), None));
                }
                return Err(error);
            }
        };
        let mtime = fs::metadata(path).ok().and_then(|m| m.modified().ok());
        let contents =
            String::from_utf8(bytes).context("Ayar dosyası geçerli UTF-8 metni değil")?;
        let mut preferences: Self = toml::from_str(&contents)?;
        preferences.update_interval_hours = preferences.update_interval_hours.clamp(1, 168);
        Ok((preferences, mtime))
    }

    pub fn save(&self) -> Result<()> {
        let path = settings_path()?;
        self.save_to_path(&path)
    }

    pub fn save_to_path(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.exists()
        {
            fs::create_dir_all(parent)?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        let body = toml::to_string_pretty(self)?;
        write_private_atomic(path, body.as_bytes())
    }

    /// Yedek TOML metnini ayrıştırır, boş yedeği reddeder ve ortak sınır doğrulamasından geçirir.
    #[allow(dead_code)]
    pub fn parse_backup_toml(raw: &str, catalog: &Catalog) -> Result<Self> {
        ensure!(
            raw.len() <= MAX_BACKUP_FILE_BYTES,
            "Yedek dosyası izin verilen boyutu aşıyor"
        );
        let value: toml::Value = toml::from_str(raw).context("Yedek TOML sözdizimi geçersiz")?;
        let table = value
            .as_table()
            .context("Yedek dosyası geçerli bir ayar tablosu içermiyor")?;
        ensure!(
            !table.is_empty(),
            "Yedek dosyası boş veya geçerli ayar içermiyor"
        );
        let mut prefs: Self =
            toml::from_str(raw).context("Yedek dosyası Spodpi ayar biçimiyle uyumsuz")?;
        prefs.validate_and_clamp(catalog)?;
        Ok(prefs)
    }

    /// İçe aktarılan veya yüklenen ayarları ortak sınırlar ve profil kurallarına göre doğrular.
    pub fn validate_and_clamp(&mut self, catalog: &Catalog) -> Result<()> {
        self.update_interval_hours = self.update_interval_hours.clamp(1, 168);
        ensure!(self.apps.len() <= 500, "Çok fazla uygulama kaydı var");
        ensure!(self.presets.len() <= 200, "Çok fazla ön ayar kaydı var");
        ensure!(
            self.singbox_profiles.len() <= 500,
            "Çok fazla sing-box profili var"
        );
        ensure!(self.wifi_rules.len() <= 200, "Çok fazla Wi-Fi kuralı var");
        ensure!(
            self.process_rules.len() <= 200,
            "Çok fazla süreç kuralı var"
        );
        ensure!(
            self.schedule_rules.len() <= 200,
            "Çok fazla zamanlayıcı kuralı var"
        );

        validate_profile_bounds(&self.profile, catalog)?;
        for preset in &self.presets {
            validate_profile_bounds(&preset.profile, catalog)
                .with_context(|| format!("'{}' ön ayarı geçersiz", preset.name))?;
        }
        Ok(())
    }

    /// Tekil geriye uyumluluk kuralı: eski `Legacy` kapsamı `Split` kapsamına çevrilir.
    pub fn normalize_legacy_traffic_mode(&mut self) {
        if self.profile.traffic_mode == TrafficMode::Legacy {
            self.profile.traffic_mode = TrafficMode::Split;
        }
    }

    /// GUI, CLI, Tepsi ve otomasyon için ortak etkin daemon profili üretir.
    pub fn effective_profile(&self, wg_ready: bool, ovpn_ready: bool) -> Profile {
        let mut profile = self.profile.clone();
        if profile.traffic_mode == TrafficMode::Legacy {
            profile.traffic_mode = TrafficMode::Split;
        }
        profile.applications = self.apps.iter().any(|a| a.selected);
        if profile.hybrid_vpn {
            match select_vpn_provider(
                self.wireguard_enabled,
                self.openvpn_enabled,
                wg_ready,
                ovpn_ready,
            ) {
                Some(VpnProvider::OpenVpn) => {
                    profile.openvpn = true;
                    profile.wireguard = false;
                }
                Some(VpnProvider::WireGuard) => {
                    profile.wireguard = true;
                    profile.openvpn = false;
                }
                None => {
                    profile.wireguard = false;
                    profile.openvpn = false;
                }
            }
        } else {
            profile.wireguard &= self.wireguard_enabled;
            profile.openvpn &= self.openvpn_enabled;
            profile.singbox_enabled &= self.singbox_enabled;
        }
        profile.normalize();
        profile
    }

    /// GUI kaydırıcı, tepsi menüsü ve CLI için ortak kullanılabilir hızlı mod listesi.
    #[allow(dead_code)]
    pub fn available_quick_modes(&self, wg_ready: bool, ovpn_ready: bool) -> Vec<QuickMode> {
        let singbox_uri_valid = parse_share_uri(&self.profile.singbox_uri).is_ok();
        let mut modes = QuickMode::available_modes(
            self.profile.dns,
            self.wireguard_enabled,
            self.openvpn_enabled,
            self.singbox_enabled,
            wg_ready,
            ovpn_ready,
            singbox_uri_valid,
        );
        let has_hybrid_targets = !self.profile.hybrid_vpn_domains.is_empty()
            || self.profile.cgroup_tunnel
            || (self.profile.traffic_mode == TrafficMode::Split
                && self.profile.has_split_targets());
        if !has_hybrid_targets {
            modes.retain(|m| *m != QuickMode::Hybrid);
        }
        modes
    }

    /// Ortak hızlı mod doğrulaması ve profil güncellemesi.
    /// Ön koşul sağlanmazsa `self` değiştirilmez ve Türkçe hata döner.
    pub fn apply_quick_mode(
        &mut self,
        mode: QuickMode,
        wg_ready: bool,
        ovpn_ready: bool,
    ) -> std::result::Result<(), String> {
        match mode {
            QuickMode::Dpi => {
                self.profile.hybrid_vpn = false;
                self.profile.openvpn = false;
                self.profile.wireguard = false;
                self.profile.dns_only = false;
                self.profile.singbox_enabled = false;
            }
            QuickMode::Hybrid => {
                let Some(provider) = select_vpn_provider(
                    self.wireguard_enabled,
                    self.openvpn_enabled,
                    wg_ready,
                    ovpn_ready,
                ) else {
                    return Err(
                        "Hibrit mod için VPN sekmesinden OpenVPN veya WireGuard tünelini etkinleştirip profil ekleyin."
                            .to_owned(),
                    );
                };
                let is_split = self.profile.traffic_mode == TrafficMode::Split;
                let uses_split_scope =
                    is_split && self.profile.hybrid_vpn_scope == HybridVpnScope::SplitTunnel;
                if uses_split_scope {
                    if !self.profile.has_split_targets() && !self.profile.cgroup_tunnel {
                        if !self.profile.hybrid_vpn_domains.is_empty() {
                            self.profile.hybrid_vpn_scope = HybridVpnScope::HybridProfile;
                        } else {
                            return Err(
                                "Bölünmüş tünellemeye göre Hibrit VPN için Siteler ve Uygulamalar sekmesinden en az bir servis, alan adı veya IP seçin."
                                    .to_owned(),
                            );
                        }
                    }
                } else if self.profile.hybrid_vpn_domains.is_empty() && !self.profile.cgroup_tunnel
                {
                    if is_split && self.profile.has_split_targets() {
                        self.profile.hybrid_vpn_scope = HybridVpnScope::SplitTunnel;
                    } else {
                        return Err(
                            "Hibrit mod için VPN sekmesinden en az bir Hibrit VPN alanı veya doğrudan VPN uygulaması ekleyin."
                                .to_owned(),
                        );
                    }
                }
                self.profile.hybrid_vpn = true;
                self.profile.dns_only = false;
                self.profile.singbox_enabled = false;
                match provider {
                    VpnProvider::OpenVpn => {
                        self.profile.openvpn = true;
                        self.profile.wireguard = false;
                    }
                    VpnProvider::WireGuard => {
                        self.profile.wireguard = true;
                        self.profile.openvpn = false;
                    }
                }
            }
            QuickMode::DnsOnly => {
                if self.profile.dns == DnsMode::Off {
                    return Err(
                        "Sadece DNS modu için önce DNS & AdBlock sekmesinden Şifreli DNS'i açın."
                            .to_owned(),
                    );
                }
                self.profile.hybrid_vpn = false;
                self.profile.openvpn = false;
                self.profile.wireguard = false;
                self.profile.dns_only = true;
                self.profile.singbox_enabled = false;
            }
            QuickMode::WireGuard => {
                if !self.wireguard_enabled {
                    return Err(
                        "WireGuard tüneli kapalı. Önce VPN sekmesinden etkinleştirin.".to_owned(),
                    );
                }
                if !wg_ready {
                    return Err(
                        "WireGuard için VPN sekmesinden bir .conf profili ekleyin.".to_owned()
                    );
                }
                self.profile.hybrid_vpn = false;
                self.profile.openvpn = false;
                self.profile.wireguard = true;
                self.profile.dns_only = false;
                self.profile.singbox_enabled = false;
            }
            QuickMode::OpenVpn => {
                if !self.openvpn_enabled {
                    return Err(
                        "OpenVPN tüneli kapalı. Önce VPN sekmesinden etkinleştirin.".to_owned()
                    );
                }
                if !ovpn_ready {
                    return Err(
                        "OpenVPN için VPN sekmesinden bir .ovpn profili ekleyin.".to_owned()
                    );
                }
                self.profile.hybrid_vpn = false;
                self.profile.openvpn = true;
                self.profile.wireguard = false;
                self.profile.dns_only = false;
                self.profile.singbox_enabled = false;
            }
            QuickMode::SingBox => {
                if !self.singbox_enabled {
                    return Err(
                        "3. Nesil (sing-box) kapalı. Önce VPN sekmesinden etkinleştirin."
                            .to_owned(),
                    );
                }
                if let Err(err) = parse_share_uri(&self.profile.singbox_uri) {
                    return Err(format!("3. Nesil (sing-box) bağlantısı geçersiz: {err}"));
                }
                self.profile.hybrid_vpn = false;
                self.profile.openvpn = false;
                self.profile.wireguard = false;
                self.profile.dns_only = false;
                self.profile.singbox_enabled = true;
            }
        }
        self.normalize_legacy_traffic_mode();
        let has_socks = (self.profile.singbox_enabled && !self.profile.singbox_tun)
            || (self.profile.traffic_mode == TrafficMode::Split
                && self.apps.iter().any(|a| a.selected)
                && !self.profile.dns_only);
        if !has_socks {
            self.profile.http_proxy = false;
        }
        self.profile.normalize();
        Ok(())
    }
}

fn validate_profile_bounds(profile: &Profile, catalog: &Catalog) -> Result<()> {
    let serialized = serde_json::to_vec(profile).context("Profil serileştirilemedi")?;
    ensure!(
        serialized.len() <= MAX_REQUEST_BYTES,
        "Profil boyutu izin verilen sınırı ({MAX_REQUEST_BYTES} bayt) aşıyor"
    );
    let ips = profile.selected_ip_targets()?;
    let domains = match profile.selected_domains(catalog) {
        Ok(d) => d,
        Err(ProfileError::Empty) => BTreeSet::new(),
        Err(err) => return Err(err.into()),
    };
    profile.validate_target_limits(&domains, &ips)?;
    Ok(())
}

pub fn remove_legacy_autostart() -> Result<()> {
    let path = config_home()?.join("autostart/io.github.spodpi.Spodpi.desktop");
    if let Err(error) = fs::remove_file(&path)
        && error.kind() != ErrorKind::NotFound
    {
        return Err(error.into());
    }
    Ok(())
}

pub fn config_dir() -> Result<PathBuf> {
    Ok(config_home()?.join("spodpi"))
}

pub fn settings_path() -> Result<PathBuf> {
    Ok(config_dir()?.join("settings.toml"))
}

fn config_home() -> Result<PathBuf> {
    if let Some(path) = env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
    {
        return Ok(path);
    }
    Ok(PathBuf::from(env::var_os("HOME").context("HOME değişkeni eksik")?).join(".config"))
}

/// Hedefle aynı dizinde `0o600` izinli geçici dosya oluşturur, `sync_all` sonrası atomik olarak taşır.
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().context("Hedef dizin eksik")?;
    fs::create_dir_all(parent)?;
    let mut temporary = tempfile::Builder::new()
        .prefix(".spodpi-tmp-")
        .permissions(fs::Permissions::from_mode(0o600))
        .tempfile_in(parent)?;
    // Ensure mode is strictly 0600 even under unexpected umask configurations.
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o600))?;
    temporary.write_all(bytes)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path).map_err(|e| e.error)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

/// Normal bir dosyayı `O_NONBLOCK | O_NOFOLLOW` ile açar, tür ve boyut sınırını (`max_bytes + 1`) doğrular.
pub fn read_bounded_regular_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.file_type().is_file(),
        "Yalnızca normal dosyalar okunabilir"
    );
    ensure!(
        meta.len() <= max_bytes as u64,
        "Dosya izin verilen boyut sınırını ({max_bytes} bayt) aşıyor"
    );
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit).read_to_end(&mut buf)?;
    ensure!(
        buf.len() <= max_bytes,
        "Dosya izin verilen boyut sınırını ({max_bytes} bayt) aşıyor"
    );
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn write_private_atomic_enforces_0600_on_new_and_preexisting_0644_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        fs::write(path.with_extension("tmp"), b"stale").unwrap();
        write_private_atomic(&path, b"new").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Pre-existing world-readable 0644 target must become 0600 after atomic replace (Y17)
        let backup = dir.path().join("export.toml");
        fs::write(&backup, b"old-public").unwrap();
        fs::set_permissions(&backup, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
            0o644
        );
        write_private_atomic(&backup, b"secret-backup").unwrap();
        assert_eq!(fs::read(&backup).unwrap(), b"secret-backup");
        assert_eq!(
            fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn read_bounded_regular_file_rejects_oversized_symlinks_and_directories() {
        let dir = tempfile::tempdir().unwrap();
        let ok_file = dir.path().join("ok.toml");
        fs::write(&ok_file, b"hello").unwrap();
        assert_eq!(read_bounded_regular_file(&ok_file, 5).unwrap(), b"hello");
        assert!(read_bounded_regular_file(&ok_file, 4).is_err());

        // Symlink must be rejected (O_NOFOLLOW)
        let link = dir.path().join("link.toml");
        symlink(&ok_file, &link).unwrap();
        assert!(read_bounded_regular_file(&link, 1024).is_err());

        // Directory must be rejected
        assert!(read_bounded_regular_file(dir.path(), 1024).is_err());
    }

    #[test]
    fn backup_validation_rejects_empty_unknown_fields_and_clamps_hours() {
        let catalog = Catalog::built_in();

        // Empty or comment-only TOML must be rejected (Y21)
        assert!(Preferences::parse_backup_toml("", &catalog).is_err());
        assert!(Preferences::parse_backup_toml("   \n# comment\n", &catalog).is_err());

        // Unknown field must be rejected (deny_unknown_fields)
        assert!(Preferences::parse_backup_toml("mystery_flag = true\n", &catalog).is_err());

        // Valid backup clamps update_interval_hours to 1..=168
        let mut prefs =
            Preferences::parse_backup_toml("update_interval_hours = 9999\n", &catalog).unwrap();
        assert_eq!(prefs.update_interval_hours, 168);

        prefs.update_interval_hours = 0;
        prefs.validate_and_clamp(&catalog).unwrap();
        assert_eq!(prefs.update_interval_hours, 1);

        // Invalid IP target in backup must be rejected
        let bad_ip = "[profile.service_ips]\ndiscord = [\"not-an-ip/99\"]\n";
        assert!(Preferences::parse_backup_toml(bad_ip, &catalog).is_err());
    }

    #[test]
    fn quick_modes_and_hybrid_provider_selection_share_single_source_of_truth() {
        let mut prefs = Preferences::default();
        assert_eq!(
            prefs.available_quick_modes(false, false),
            vec![QuickMode::Dpi]
        );

        // DNS disabled -> DnsOnly rejected without mutating prefs
        assert!(
            prefs
                .apply_quick_mode(QuickMode::DnsOnly, false, false)
                .is_err()
        );
        assert!(!prefs.profile.dns_only);

        // WireGuard ready but disabled -> Hybrid & WireGuard unavailable (Y05 / O17)
        prefs
            .profile
            .hybrid_vpn_domains
            .insert("openai.com".parse().unwrap());
        assert_eq!(
            prefs.available_quick_modes(true, true),
            vec![QuickMode::Dpi]
        );
        assert!(
            prefs
                .apply_quick_mode(QuickMode::Hybrid, true, true)
                .is_err()
        );

        // Enable WireGuard only (even while OpenVPN is also imported/ready!) -> Hybrid must select WireGuard
        prefs.wireguard_enabled = true;
        assert_eq!(
            prefs.available_quick_modes(true, true),
            vec![QuickMode::Dpi, QuickMode::Hybrid, QuickMode::WireGuard]
        );
        prefs
            .apply_quick_mode(QuickMode::Hybrid, true, true)
            .unwrap();
        let eff = prefs.effective_profile(true, true);
        assert!(eff.hybrid_vpn);
        assert!(eff.wireguard);
        assert!(!eff.openvpn);
        assert_eq!(eff.traffic_mode, TrafficMode::Split);

        // Enable OpenVPN too -> OpenVPN has documented priority in select_vpn_provider
        prefs.openvpn_enabled = true;
        let eff2 = prefs.effective_profile(true, true);
        assert!(eff2.hybrid_vpn);
        assert!(eff2.openvpn);
        assert!(!eff2.wireguard);

        // Singbox enabled with invalid URI must not be available and must fail apply_quick_mode (Y20)
        prefs.singbox_enabled = true;
        prefs.profile.singbox_uri = "vless://bad@example.com:443".into();
        assert!(
            !prefs
                .available_quick_modes(true, true)
                .contains(&QuickMode::SingBox)
        );
        assert!(
            prefs
                .apply_quick_mode(QuickMode::SingBox, true, true)
                .is_err()
        );

        prefs.profile.singbox_uri =
            "vless://550e8400-e29b-41d4-a716-446655440000@example.com:443".into();
        assert!(
            prefs
                .available_quick_modes(true, true)
                .contains(&QuickMode::SingBox)
        );
        prefs
            .apply_quick_mode(QuickMode::SingBox, true, true)
            .unwrap();
        assert!(prefs.profile.singbox_enabled);
    }

    #[test]
    fn app_launch_preserves_fixed_args_and_slice_runner_checks_exit_status() {
        let dir = tempfile::tempdir().unwrap();
        let fake_app = dir.path().join("fake-app");
        fs::write(&fake_app, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&fake_app, fs::Permissions::from_mode(0o755)).unwrap();

        let app = App {
            name: "Flatpak Discord".into(),
            executable: fake_app.clone(),
            arguments: vec![
                "run".into(),
                "com.discordapp.Discord".into(),
                "--proxy-server={proxy_dns}".into(),
            ],
            selected: true,
        };
        assert_eq!(
            app.resolved_proxy_args(1080),
            vec![
                "run",
                "com.discordapp.Discord",
                "--proxy-server=socks5h://127.0.0.1:1080"
            ]
        );
        assert_eq!(app.non_proxy_args(), vec!["run", "com.discordapp.Discord"]);

        // Mock failing systemd-run -> must return Err instead of silently succeeding (Y03)
        let fail_runner = dir.path().join("fail-systemd-run");
        fs::write(&fail_runner, "#!/bin/sh\necho 'unit failed' >&2\nexit 1\n").unwrap();
        fs::set_permissions(&fail_runner, fs::Permissions::from_mode(0o755)).unwrap();
        let err = app
            .launch_in_slice_with_runner(CGROUP_OFFLINE_SLICE, &fail_runner)
            .unwrap_err();
        assert!(err.to_string().contains("unit failed"), "{err}");

        // Mock succeeding systemd-run records exact arguments passed
        let args_log = dir.path().join("args.log");
        let ok_runner = dir.path().join("ok-systemd-run");
        fs::write(
            &ok_runner,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\nexit 0\n",
                args_log.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&ok_runner, fs::Permissions::from_mode(0o755)).unwrap();
        app.launch_in_slice_with_runner(CGROUP_APP_SLICE, &ok_runner)
            .unwrap();
        let recorded = fs::read_to_string(&args_log).unwrap();
        let lines: Vec<&str> = recorded.lines().collect();
        assert_eq!(
            lines,
            vec![
                "--user",
                "--collect",
                "--slice=spodpi-app.slice",
                "--",
                fake_app.to_str().unwrap(),
                "run",
                "com.discordapp.Discord",
            ]
        );
    }

    #[test]
    fn hybrid_quick_mode_works_with_cgroup_direct_app_even_without_domains() {
        let mut prefs = Preferences {
            wireguard_enabled: true,
            ..Default::default()
        };
        prefs.profile.hybrid_vpn_domains.clear();
        prefs.profile.cgroup_tunnel = false;

        // Neither hybrid domains nor cgroup_tunnel -> Hybrid mode is unavailable
        assert!(
            !prefs
                .available_quick_modes(true, false)
                .contains(&QuickMode::Hybrid)
        );
        assert!(
            prefs
                .apply_quick_mode(QuickMode::Hybrid, true, false)
                .is_err()
        );

        // Enabling cgroup_tunnel (direct VPN app) makes Hybrid mode available without domains
        prefs.profile.cgroup_tunnel = true;
        assert!(
            prefs
                .available_quick_modes(true, false)
                .contains(&QuickMode::Hybrid)
        );
        prefs
            .apply_quick_mode(QuickMode::Hybrid, true, false)
            .unwrap();
        let eff = prefs.effective_profile(true, false);
        assert!(eff.hybrid_vpn);
        assert!(eff.wireguard);
        assert!(eff.cgroup_tunnel);
        assert!(eff.hybrid_vpn_domains.is_empty());
    }

    #[test]
    fn hybrid_quick_mode_supports_split_tunnel_scope_when_split_is_active() {
        let mut prefs = Preferences {
            openvpn_enabled: true,
            ..Default::default()
        };
        prefs.profile.traffic_mode = TrafficMode::Split;
        prefs.profile.services.clear();
        prefs.profile.domains.clear();
        prefs.profile.hybrid_vpn_domains.clear();
        prefs.profile.cgroup_tunnel = false;

        // No split targets and no hybrid domains -> Hybrid unavailable
        assert!(
            !prefs
                .available_quick_modes(false, true)
                .contains(&QuickMode::Hybrid)
        );

        // Adding a split target makes Hybrid available even without hybrid_vpn_domains
        prefs.profile.domains.insert("discord.com".parse().unwrap());
        assert!(
            prefs
                .available_quick_modes(false, true)
                .contains(&QuickMode::Hybrid)
        );
        prefs.profile.hybrid_vpn_scope = HybridVpnScope::SplitTunnel;
        prefs
            .apply_quick_mode(QuickMode::Hybrid, false, true)
            .unwrap();
        let eff = prefs.effective_profile(false, true);
        assert!(eff.hybrid_vpn);
        assert!(eff.openvpn);
        assert!(eff.uses_split_for_hybrid_vpn());
    }

    #[test]
    fn effective_profile_masks_disabled_tunnels_and_quick_mode_clears_incompatible_http_proxy() {
        // 1. Disabled tunnel flags must mask stale profile flags
        let mut prefs = Preferences {
            wireguard_enabled: false,
            openvpn_enabled: false,
            singbox_enabled: false,
            ..Default::default()
        };
        prefs.profile.wireguard = true;
        prefs.profile.singbox_enabled = true;
        let eff = prefs.effective_profile(true, true);
        assert!(!eff.wireguard);
        assert!(!eff.openvpn);
        assert!(!eff.singbox_enabled);

        // 2. Switching to DnsOnly clears http_proxy
        prefs.profile.dns = DnsMode::Dot;
        prefs.profile.http_proxy = true;
        prefs
            .apply_quick_mode(QuickMode::DnsOnly, false, false)
            .unwrap();
        assert!(!prefs.profile.http_proxy);

        // 3. SplitTunnel with empty split targets falls back to HybridProfile when hybrid_vpn_domains is non-empty
        prefs.openvpn_enabled = true;
        prefs.profile.traffic_mode = TrafficMode::Split;
        prefs.profile.services.clear();
        prefs.profile.domains.clear();
        prefs.profile.hybrid_vpn_scope = HybridVpnScope::SplitTunnel;
        prefs
            .profile
            .hybrid_vpn_domains
            .insert("openai.com".parse().unwrap());
        prefs
            .apply_quick_mode(QuickMode::Hybrid, false, true)
            .unwrap();
        assert_eq!(
            prefs.profile.hybrid_vpn_scope,
            HybridVpnScope::HybridProfile
        );
        assert!(prefs.profile.hybrid_vpn && prefs.profile.openvpn);
    }
}
