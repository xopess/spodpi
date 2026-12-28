use crate::{
    appimage,
    releases::{self, Release, UpdateConfig},
};
use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{io::AsyncWriteExt, process::Command};

const MAX_ASSET_SIZE: u64 = 512 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackageManager {
    Debian,
    Pacman,
    Rpm,
    Nix,
}

impl PackageManager {
    pub fn label_tr(self) -> &'static str {
        match self {
            Self::Debian => "Debian / APT",
            Self::Pacman => "Arch / Pacman",
            Self::Rpm => "RPM / DNF",
            Self::Nix => "Nix",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InstallKind {
    AppImage(PathBuf),
    PackageManaged(PackageManager),
    ManualSystem { bin_dir: PathBuf },
    Development,
}

pub fn detect_install_kind() -> InstallKind {
    let exe = std::env::current_exe().ok();
    detect_install_kind_with(
        appimage::current(),
        exe.as_deref(),
        option_env!("SPODPI_PACKAGE_MANAGER"),
        option_env!("SPODPI_PACMAN_MANAGED").is_some(),
        Path::new("/"),
    )
}

pub fn detect_install_kind_with(
    appimage_path: Option<PathBuf>,
    exe_path: Option<&Path>,
    compile_pkg_mgr: Option<&str>,
    compile_pacman_legacy: bool,
    root: &Path,
) -> InstallKind {
    if let Some(path) = appimage_path {
        return InstallKind::AppImage(path);
    }
    if let Some(mgr) = compile_pkg_mgr {
        match mgr.trim().to_ascii_lowercase().as_str() {
            "deb" | "debian" | "apt" => return InstallKind::PackageManaged(PackageManager::Debian),
            "pacman" | "arch" => return InstallKind::PackageManaged(PackageManager::Pacman),
            "rpm" | "dnf" | "fedora" => return InstallKind::PackageManaged(PackageManager::Rpm),
            "nix" | "nixos" => return InstallKind::PackageManaged(PackageManager::Nix),
            _ => {}
        }
    }
    if compile_pacman_legacy {
        return InstallKind::PackageManaged(PackageManager::Pacman);
    }
    let Some(exe) = exe_path else {
        return InstallKind::Development;
    };
    let exe_str = exe.to_string_lossy();
    if exe_str.starts_with("/nix/store/") || exe_str.contains("/nix/store/") {
        return InstallKind::PackageManaged(PackageManager::Nix);
    }
    let parent = exe.parent();
    if parent == Some(Path::new("/usr/bin")) || parent == Some(&root.join("usr/bin")) {
        if root.join("usr/share/doc/spodpi/copyright").is_file()
            || root.join("var/lib/dpkg/info/spodpi.list").is_file()
        {
            return InstallKind::PackageManaged(PackageManager::Debian);
        }
        if root.join("usr/lib/spodpi/.rpm-managed").is_file() {
            return InstallKind::PackageManaged(PackageManager::Rpm);
        }
        if has_pacman_db_entry(&root.join("var/lib/pacman/local")) {
            return InstallKind::PackageManaged(PackageManager::Pacman);
        }
        if let Some(pkg) = read_package_marker(&root.join("usr/lib/spodpi/.package-manager")) {
            return InstallKind::PackageManaged(pkg);
        }
    }
    if let Some(dir) = parent
        && (dir == Path::new("/usr/bin")
            || dir == Path::new("/usr/local/bin")
            || dir == root.join("usr/bin")
            || dir == root.join("usr/local/bin"))
    {
        return InstallKind::ManualSystem {
            bin_dir: dir.to_path_buf(),
        };
    }
    InstallKind::Development
}

fn has_pacman_db_entry(local_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(local_dir) else {
        return false;
    };
    entries.flatten().any(|e| {
        e.file_name()
            .to_str()
            .is_some_and(|n| n.starts_with("spodpi-"))
    })
}

fn read_package_marker(path: &Path) -> Option<PackageManager> {
    let text = fs::read_to_string(path).ok()?;
    match text.trim().to_ascii_lowercase().as_str() {
        "deb" | "debian" => Some(PackageManager::Debian),
        "pacman" | "arch" => Some(PackageManager::Pacman),
        "rpm" => Some(PackageManager::Rpm),
        "nix" => Some(PackageManager::Nix),
        _ => None,
    }
}

pub fn is_system_install() -> bool {
    matches!(
        detect_install_kind(),
        InstallKind::ManualSystem { .. } | InstallKind::PackageManaged(PackageManager::Debian)
    )
}

pub async fn install(release: &Release, config: &UpdateConfig, protocol: u32) -> Result<()> {
    let uid = unsafe { libc::geteuid() };
    ensure!(
        uid != 0,
        "Güncelleme normal kullanıcı oturumundan başlatılmalı"
    );
    let running_version = semver::Version::parse(env!("CARGO_PKG_VERSION"))?;
    ensure!(
        release.version > running_version,
        "Yeni sürüm çalışan sürümden daha yüksek olmalı"
    );

    let install_kind = detect_install_kind();
    match &install_kind {
        InstallKind::PackageManaged(PackageManager::Debian) => {}
        InstallKind::PackageManaged(other) => {
            bail!(
                "Bu kurulum {} paket yöneticisi tarafından yönetiliyor; elle sistem güncellemesi yapılmadı. Lütfen dağıtım paket yöneticinizle güncelleyin.",
                other.label_tr()
            );
        }
        InstallKind::ManualSystem { .. } => {}
        InstallKind::AppImage(_) => {
            bail!("AppImage kurulumları kendi güncelleyicisini kullanmalıdır");
        }
        InstallKind::Development => {
            bail!(
                "Geliştirme veya tanınmayan kurulum üzerinde otomatik sistem güncellemesi desteklenmez"
            );
        }
    }

    let client = releases::client()?;
    let checksums = release.checksums(&client, config).await?;
    let temp = tempfile::Builder::new()
        .prefix("spodpi-update-")
        .tempdir()
        .context("Geçici güncelleme dizini oluşturulamadı")?;
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o755))?;

    if matches!(
        install_kind,
        InstallKind::PackageManaged(PackageManager::Debian)
    ) && has_program("apt-get").await
    {
        let deb_arch = match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            other => bail!("Desteklenmeyen Debian mimarisi: {other}"),
        };
        let deb_name = format!("spodpi_{}-1_{deb_arch}.deb", release.version);
        let expected = checksums
            .get(&deb_name)
            .with_context(|| format!("SHA256SUMS içinde {deb_name} bulunamadı"))?;
        let deb_path = temp.path().join(&deb_name);
        download_verified(&client, release, &deb_name, expected, &deb_path).await?;
        let status = Command::new("pkexec")
            .args(["apt-get", "install", "-y"])
            .arg(&deb_path)
            .status()
            .await
            .context("pkexec çalıştırılamadı")?;
        return check_pkexec_status(status);
    }

    let target_bin_dir = match install_kind {
        InstallKind::ManualSystem { bin_dir } => bin_dir,
        _ => bail!("Paket yöneticisi bulunamadı; Debian paketini elle güncelleyin"),
    };

    let arch = std::env::consts::ARCH;
    let tarball_name = format!("spodpi-daemon-{}-linux-{arch}.tar.gz", release.version);
    let appimage_name = format!("Spodpi-{arch}.AppImage");

    let tarball_digest = checksums
        .get(&tarball_name)
        .with_context(|| format!("SHA256SUMS içinde {tarball_name} bulunamadı"))?;
    let appimage_digest = checksums
        .get(&appimage_name)
        .with_context(|| format!("SHA256SUMS içinde {appimage_name} bulunamadı"))?;

    let tarball_path = temp.path().join(&tarball_name);
    let appimage_path = temp.path().join(&appimage_name);

    download_verified(
        &client,
        release,
        &tarball_name,
        tarball_digest,
        &tarball_path,
    )
    .await?;
    download_verified(
        &client,
        release,
        &appimage_name,
        appimage_digest,
        &appimage_path,
    )
    .await?;
    fs::set_permissions(&appimage_path, fs::Permissions::from_mode(0o755))?;

    let daemon_dir = temp.path().join("daemon");
    let appimage_dir = temp.path().join("appimage");
    fs::create_dir_all(&daemon_dir)?;
    fs::create_dir_all(&appimage_dir)?;

    let tar_status = Command::new("tar")
        .arg("-xzf")
        .arg(&tarball_path)
        .arg("-C")
        .arg(&daemon_dir)
        .status()
        .await
        .context("Daemon arşivi açılamadı")?;
    ensure!(tar_status.success(), "Daemon arşivi açılamadı");

    let extract_out = Command::new(&appimage_path)
        .arg("--appimage-extract")
        .current_dir(&appimage_dir)
        .env("APPIMAGE_EXTRACT_AND_RUN", "1")
        .output()
        .await
        .context("AppImage içeriği çıkarılamadı")?;
    ensure!(
        extract_out.status.success(),
        "AppImage içeriği çıkarılamadı"
    );

    let extracted_root = appimage_dir.join("squashfs-root");
    let new_gui = extracted_root.join("usr/bin/spodpi-gui");
    let new_desktop = extracted_root.join("io.github.spodpi.Spodpi.desktop");
    let new_icon = extracted_root.join("io.github.spodpi.Spodpi.png");
    let daemon_pkg = daemon_dir.join(format!("spodpi-daemon-{}-linux-{arch}", release.version));
    let daemon_bin_dir = daemon_pkg.join("bin");
    let new_daemon = daemon_bin_dir.join("spodpi-daemon");
    let install_script = daemon_pkg.join("packaging/install.sh");

    ensure!(
        new_gui.is_file(),
        "Güncelleme paketinde spodpi-gui bulunamadı"
    );
    ensure!(
        new_daemon.is_file() && install_script.is_file(),
        "Daemon arşiv yapısı eksik"
    );

    let expected_health = format!("spodpi-health:{}:{protocol}", release.version);
    verify_gui_health(&new_gui, &expected_health).await?;
    verify_daemon_binary(&new_daemon, &release.version).await?;

    let script = transactional_manual_update_script();

    let output = Command::new("pkexec")
        .arg("/bin/sh")
        .arg("-c")
        .arg(script)
        .arg("--")
        .arg(&daemon_bin_dir)
        .arg(&install_script)
        .arg(&new_gui)
        .arg(&new_desktop)
        .arg(&new_icon)
        .arg(&target_bin_dir)
        .output()
        .await
        .context("pkexec çalıştırılamadı")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if let Err(err) = check_pkexec_status(output.status) {
            if !stderr.is_empty() && !matches!(output.status.code(), Some(126 | 127)) {
                bail!("{err}: {stderr}");
            }
            return Err(err);
        }
    }
    Ok(())
}

/// Önce yedekleri alır, ardından daemon + GUI ikililerini tek yeniden başlatma ile günceller.
/// Herhangi bir adımda hata olursa hem daemon hem GUI önceki sürüme geri alınır.
fn transactional_manual_update_script() -> &'static str {
    "\
set -eu
DAEMON_BIN_DIR=\"$1\"
INSTALL_SCRIPT=\"$2\"
NEW_GUI=\"$3\"
NEW_DESKTOP=\"$4\"
NEW_ICON=\"$5\"
TARGET_BIN_DIR=\"$6\"
BACKUP_DIR=$(mktemp -d /tmp/spodpi-rollback.XXXXXX)
RESTORE_NEEDED=1

rollback() {
    if [ \"$RESTORE_NEEDED\" -eq 1 ]; then
        if [ -f \"$BACKUP_DIR/spodpi-daemon\" ]; then
            install -Dm0755 \"$BACKUP_DIR/spodpi-daemon\" /usr/lib/spodpi/spodpi-daemon || true
        fi
        if [ -f \"$BACKUP_DIR/spodpi-gui\" ]; then
            install -Dm0755 \"$BACKUP_DIR/spodpi-gui\" \"$TARGET_BIN_DIR/spodpi-gui\" || true
            ln -sfn spodpi-gui \"$TARGET_BIN_DIR/spodpi\" || true
        fi
        if [ -f \"$BACKUP_DIR/desktop\" ]; then
            install -Dm0644 \"$BACKUP_DIR/desktop\" /usr/share/applications/io.github.spodpi.Spodpi.desktop || true
        fi
        if [ -f \"$BACKUP_DIR/icon\" ]; then
            install -Dm0644 \"$BACKUP_DIR/icon\" /usr/share/icons/hicolor/256x256/apps/io.github.spodpi.Spodpi.png || true
        fi
        systemctl daemon-reload 2>/dev/null || true
        systemctl restart spodpi-daemon.service 2>/dev/null || true
    fi
    rm -rf \"$BACKUP_DIR\"
}
trap rollback EXIT

if [ -f /usr/lib/spodpi/spodpi-daemon ]; then
    cp -p /usr/lib/spodpi/spodpi-daemon \"$BACKUP_DIR/spodpi-daemon\"
fi
if [ -f \"$TARGET_BIN_DIR/spodpi-gui\" ]; then
    cp -p \"$TARGET_BIN_DIR/spodpi-gui\" \"$BACKUP_DIR/spodpi-gui\"
fi
if [ -f /usr/share/applications/io.github.spodpi.Spodpi.desktop ]; then
    cp -p /usr/share/applications/io.github.spodpi.Spodpi.desktop \"$BACKUP_DIR/desktop\"
fi
if [ -f /usr/share/icons/hicolor/256x256/apps/io.github.spodpi.Spodpi.png ]; then
    cp -p /usr/share/icons/hicolor/256x256/apps/io.github.spodpi.Spodpi.png \"$BACKUP_DIR/icon\"
fi

SPODPI_RELEASE_DIR=\"$DAEMON_BIN_DIR\" SPODPI_NO_RESTART=1 sh \"$INSTALL_SCRIPT\" daemon
install -Dm0755 \"$NEW_GUI\" \"$TARGET_BIN_DIR/spodpi-gui\"
ln -sfn spodpi-gui \"$TARGET_BIN_DIR/spodpi\"
if [ -f \"$NEW_DESKTOP\" ]; then
    install -Dm0644 \"$NEW_DESKTOP\" /usr/share/applications/io.github.spodpi.Spodpi.desktop
fi
if [ -f \"$NEW_ICON\" ]; then
    install -Dm0644 \"$NEW_ICON\" /usr/share/icons/hicolor/256x256/apps/io.github.spodpi.Spodpi.png
fi
systemctl daemon-reload
systemctl reset-failed spodpi-daemon.service spodpi-boot.service 2>/dev/null || true
systemctl restart spodpi-daemon.service
RESTORE_NEEDED=0
"
}

/// Test edilebilir atomik iki bileşenli sistem güncellemesi ve geri alma yardımcısı.
pub fn apply_staged_pair_atomic(
    daemon_src: &Path,
    gui_src: &Path,
    daemon_dst: &Path,
    gui_dst: &Path,
    symlink_dst: &Path,
    restart_daemon: impl FnOnce() -> Result<()>,
) -> Result<()> {
    ensure!(daemon_src.is_file(), "Daemon ikilisi eksik");
    ensure!(gui_src.is_file(), "GUI ikilisi eksik");

    let daemon_backup = daemon_dst
        .is_file()
        .then(|| fs::read(daemon_dst))
        .transpose()?;
    let gui_backup = gui_dst.is_file().then(|| fs::read(gui_dst)).transpose()?;

    let rollback = || {
        if let Some(ref bytes) = daemon_backup {
            let _ = atomic_replace_file(daemon_dst, bytes, 0o755);
        }
        if let Some(ref bytes) = gui_backup {
            let _ = atomic_replace_file(gui_dst, bytes, 0o755);
            let _ = replace_relative_symlink(symlink_dst, "spodpi-gui");
        }
    };

    let daemon_bytes = fs::read(daemon_src)?;
    let gui_bytes = fs::read(gui_src)?;

    if let Err(err) = atomic_replace_file(daemon_dst, &daemon_bytes, 0o755) {
        rollback();
        return Err(err.context("Daemon güncellenemedi"));
    }
    if let Err(err) = atomic_replace_file(gui_dst, &gui_bytes, 0o755) {
        rollback();
        return Err(err.context("GUI güncellenemedi"));
    }
    if let Err(err) = replace_relative_symlink(symlink_dst, "spodpi-gui") {
        rollback();
        return Err(err.context("spodpi kısayolu güncellenemedi"));
    }
    if let Err(err) = restart_daemon() {
        rollback();
        return Err(err.context("Daemon yeniden başlatılamadı; değişiklikler geri alındı"));
    }
    Ok(())
}

fn atomic_replace_file(dest: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let parent = dest.parent().context("Hedef dizin eksik")?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".spodpi-stage-")
        .tempfile_in(parent)?;
    use std::io::Write;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(mode))?;
    tmp.persist(dest).map_err(|e| e.error)?;
    Ok(())
}

fn replace_relative_symlink(link: &Path, target: &str) -> Result<()> {
    let parent = link.parent().context("Bağlantı dizini eksik")?;
    let tmp = parent.join(format!(".spodpi-link-{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    std::os::unix::fs::symlink(target, &tmp)?;
    fs::rename(&tmp, link)?;
    Ok(())
}

async fn download_verified(
    client: &reqwest::Client,
    release: &Release,
    filename: &str,
    expected: &[u8; 32],
    dest: &Path,
) -> Result<()> {
    let mut response = release.fetch(client, filename).await?;
    ensure!(
        response
            .content_length()
            .is_none_or(|size| size <= MAX_ASSET_SIZE),
        "Güncelleme dosyası çok büyük: {filename}"
    );
    let mut file = tokio::fs::File::create(dest).await?;
    let mut hash = Sha256::new();
    let mut size = 0u64;
    while let Some(chunk) = response.chunk().await? {
        size += chunk.len() as u64;
        ensure!(
            size <= MAX_ASSET_SIZE,
            "Güncelleme dosyası çok büyük: {filename}"
        );
        hash.update(&chunk);
        file.write_all(&chunk).await?;
    }
    ensure!(size > 0, "Güncelleme dosyası boş: {filename}");
    let actual = hash.finalize();
    ensure!(
        actual.as_slice() == expected.as_slice(),
        "SHA-256 doğrulaması başarısız: {filename}"
    );
    file.sync_all().await?;
    Ok(())
}

async fn verify_gui_health(binary: &Path, expected: &str) -> Result<()> {
    let mut command = Command::new(binary);
    command
        .arg("--spodpi-health")
        .env_remove("APPIMAGE")
        .env_remove("APPDIR")
        .kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(35), command.output())
        .await
        .context("Yeni sürüm sağlık kontrolü zaman aşımına uğradı")??;
    let stdout = String::from_utf8_lossy(&output.stdout);
    ensure!(
        output.status.success() && stdout.lines().any(|line| line == expected),
        "Yeni sürüm sağlık kontrolünü geçemedi"
    );
    Ok(())
}

async fn verify_daemon_binary(binary: &Path, expected_version: &semver::Version) -> Result<()> {
    let meta = fs::metadata(binary)?;
    ensure!(meta.is_file() && meta.len() > 0, "Daemon ikilisi geçersiz");
    fs::set_permissions(binary, fs::Permissions::from_mode(0o755))?;
    let mut command = Command::new(binary);
    command.arg("--version").kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(10), command.output())
        .await
        .context("Yeni daemon sürüm doğrulaması zaman aşımına uğradı")??;
    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let expected = expected_version.to_string();
        ensure!(
            stdout.contains(&expected),
            "Daemon sürümü beklenen yayın sürümüyle ({expected}) uyuşmuyor"
        );
    }
    Ok(())
}

async fn has_program(name: &str) -> bool {
    Command::new("sh")
        .arg("-c")
        .arg("command -v \"$1\" >/dev/null 2>&1")
        .arg("--")
        .arg(name)
        .status()
        .await
        .is_ok_and(|s| s.success())
}

fn check_pkexec_status(status: std::process::ExitStatus) -> Result<()> {
    if status.success() {
        return Ok(());
    }
    match status.code() {
        Some(126 | 127) => bail!("Güncelleme iptal edildi (yönetici izni verilmedi)"),
        Some(code) => bail!("Kurulum komutu hata verdi (çıkış kodu {code})"),
        None => bail!("Kurulum komutu sonlandırıldı"),
    }
}

#[cfg(test)]
mod tests {
    use super::{InstallKind, PackageManager, apply_staged_pair_atomic, detect_install_kind_with};
    use crate::releases::{Release, parse_checksums};
    use std::fs;
    use std::path::{Path, PathBuf};

    #[test]
    fn parses_valid_sha256sums_and_rejects_duplicates_or_extra_columns() {
        let sample = "\
bd2aae07a4b2455b31fe10ef0000000000000000000000000000000000000001  Spodpi-x86_64.AppImage
20f1018bcaeb560754b1a3540000000000000000000000000000000000000002 *spodpi-daemon-1.0.0-linux-x86_64.tar.gz
";
        let map = parse_checksums(sample).unwrap();
        assert_eq!(map.len(), 2);
        assert!(map.contains_key("Spodpi-x86_64.AppImage"));
        assert!(map.contains_key("spodpi-daemon-1.0.0-linux-x86_64.tar.gz"));

        // Duplicate filename must be rejected (D03)
        let dup = "\
bd2aae07a4b2455b31fe10ef0000000000000000000000000000000000000001  Spodpi-x86_64.AppImage
20f1018bcaeb560754b1a3540000000000000000000000000000000000000002  Spodpi-x86_64.AppImage
";
        assert!(parse_checksums(dup).is_err());

        // Extra trailing column must be rejected (D03)
        let extra = "bd2aae07a4b2455b31fe10ef0000000000000000000000000000000000000001  Spodpi-x86_64.AppImage extra\n";
        assert!(parse_checksums(extra).is_err());

        // Double star filename must be rejected (D03)
        let stars = "bd2aae07a4b2455b31fe10ef0000000000000000000000000000000000000001 **Spodpi-x86_64.AppImage\n";
        assert!(parse_checksums(stars).is_err());
    }

    #[test]
    fn release_url_preserves_original_tag_with_or_without_v_prefix() {
        let with_v =
            Release::local_fixture_with_tag("1.2.0".parse().unwrap(), "v1.2.0".into(), &[]);
        assert_eq!(
            with_v.release_url(),
            "https://github.com/fixture/project/releases/tag/v1.2.0"
        );
        let without_v =
            Release::local_fixture_with_tag("1.2.0".parse().unwrap(), "1.2.0".into(), &[]);
        assert_eq!(
            without_v.release_url(),
            "https://github.com/fixture/project/releases/tag/1.2.0"
        );
    }

    #[test]
    fn install_kind_matrix_distinguishes_packages_manual_and_appimage() {
        let root = tempfile::tempdir().unwrap();
        // AppImage takes precedence
        assert_eq!(
            detect_install_kind_with(
                Some(PathBuf::from("/home/u/Spodpi.AppImage")),
                Some(Path::new("/usr/bin/spodpi-gui")),
                None,
                false,
                root.path()
            ),
            InstallKind::AppImage(PathBuf::from("/home/u/Spodpi.AppImage"))
        );
        // Compile-time RPM/Pacman/Nix
        assert_eq!(
            detect_install_kind_with(
                None,
                Some(Path::new("/usr/bin/spodpi-gui")),
                Some("rpm"),
                false,
                root.path()
            ),
            InstallKind::PackageManaged(PackageManager::Rpm)
        );
        assert_eq!(
            detect_install_kind_with(
                None,
                Some(Path::new("/usr/bin/spodpi-gui")),
                None,
                true,
                root.path()
            ),
            InstallKind::PackageManaged(PackageManager::Pacman)
        );
        assert_eq!(
            detect_install_kind_with(
                None,
                Some(Path::new("/nix/store/abc-spodpi/bin/spodpi-gui")),
                None,
                false,
                root.path()
            ),
            InstallKind::PackageManaged(PackageManager::Nix)
        );
        // Manual /usr/local/bin preserves target dir
        assert_eq!(
            detect_install_kind_with(
                None,
                Some(Path::new("/usr/local/bin/spodpi-gui")),
                None,
                false,
                root.path()
            ),
            InstallKind::ManualSystem {
                bin_dir: PathBuf::from("/usr/local/bin")
            }
        );
        // Debian marker detected
        fs::create_dir_all(root.path().join("usr/share/doc/spodpi")).unwrap();
        fs::write(root.path().join("usr/share/doc/spodpi/copyright"), "MIT").unwrap();
        assert_eq!(
            detect_install_kind_with(
                None,
                Some(&root.path().join("usr/bin/spodpi-gui")),
                None,
                false,
                root.path()
            ),
            InstallKind::PackageManaged(PackageManager::Debian)
        );
    }

    #[test]
    fn staged_pair_rolls_back_both_binaries_on_restart_or_second_copy_failure() {
        let dir = tempfile::tempdir().unwrap();
        let d_src = dir.path().join("new-daemon");
        let g_src = dir.path().join("new-gui");
        let d_dst = dir.path().join("spodpi-daemon");
        let g_dst = dir.path().join("spodpi-gui");
        let link = dir.path().join("spodpi");
        fs::write(&d_dst, b"old-daemon").unwrap();
        fs::write(&g_dst, b"old-gui").unwrap();
        fs::write(&d_src, b"new-daemon").unwrap();
        fs::write(&g_src, b"new-gui").unwrap();

        // Failure during restart rolls back both daemon and GUI
        let err = apply_staged_pair_atomic(&d_src, &g_src, &d_dst, &g_dst, &link, || {
            anyhow::bail!("simulated restart failure")
        });
        assert!(err.is_err());
        assert_eq!(fs::read(&d_dst).unwrap(), b"old-daemon");
        assert_eq!(fs::read(&g_dst).unwrap(), b"old-gui");

        // Failure on second copy (gui_dst is a directory) rolls back daemon
        let bad_gui_dst = dir.path().join("gui-is-dir");
        fs::create_dir(&bad_gui_dst).unwrap();
        let err = apply_staged_pair_atomic(&d_src, &g_src, &d_dst, &bad_gui_dst, &link, || Ok(()));
        assert!(err.is_err());
        assert_eq!(fs::read(&d_dst).unwrap(), b"old-daemon");

        // Success updates both and symlink
        apply_staged_pair_atomic(&d_src, &g_src, &d_dst, &g_dst, &link, || Ok(())).unwrap();
        assert_eq!(fs::read(&d_dst).unwrap(), b"new-daemon");
        assert_eq!(fs::read(&g_dst).unwrap(), b"new-gui");
        assert_eq!(fs::read_link(&link).unwrap(), Path::new("spodpi-gui"));
    }
}
