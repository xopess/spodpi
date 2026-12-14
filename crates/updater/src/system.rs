use crate::{
    appimage,
    releases::{self, Release, UpdateConfig},
};
use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    time::Duration,
};
use tokio::{io::AsyncWriteExt, process::Command};

const MAX_ASSET_SIZE: u64 = 512 * 1024 * 1024;

pub fn is_system_install() -> bool {
    if appimage::current().is_some() {
        return false;
    }
    std::env::current_exe().is_ok_and(|path| {
        matches!(
            path.parent().and_then(Path::to_str),
            Some("/usr/bin" | "/usr/local/bin")
        )
    })
}

pub async fn install(release: &Release, config: &UpdateConfig, protocol: u32) -> Result<()> {
    let uid = unsafe { libc::geteuid() };
    ensure!(uid != 0, "Güncelleme normal kullanıcı oturumundan başlatılmalı");
    let running_version = semver::Version::parse(env!("CARGO_PKG_VERSION"))?;
    ensure!(
        release.version > running_version,
        "Yeni sürüm çalışan sürümden daha yüksek olmalı"
    );

    let client = releases::client()?;
    let checksums = release.checksums(&client, config).await?;
    let temp = tempfile::Builder::new()
        .prefix("spodpi-update-")
        .tempdir()
        .context("Geçici güncelleme dizini oluşturulamadı")?;
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o755))?;

    if appimage::distribution_package() && has_program("apt-get").await {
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

    download_verified(&client, release, &tarball_name, tarball_digest, &tarball_path).await?;
    download_verified(&client, release, &appimage_name, appimage_digest, &appimage_path).await?;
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
    let install_script = daemon_pkg.join("packaging/install.sh");

    ensure!(new_gui.is_file(), "Güncelleme paketinde spodpi-gui bulunamadı");
    ensure!(
        daemon_bin_dir.join("spodpi-daemon").is_file() && install_script.is_file(),
        "Daemon arşiv yapısı eksik"
    );

    let expected_health = format!("spodpi-health:{}:{protocol}", release.version);
    verify_gui_health(&new_gui, &expected_health).await?;

    let script = "\
set -eu
SPODPI_RELEASE_DIR=\"$1\" sh \"$2\" daemon
install -Dm0755 \"$3\" /usr/bin/spodpi-gui
if [ -f \"$4\" ]; then
    install -Dm0644 \"$4\" /usr/share/applications/io.github.spodpi.Spodpi.desktop
fi
if [ -f \"$5\" ]; then
    install -Dm0644 \"$5\" /usr/share/icons/hicolor/256x256/apps/io.github.spodpi.Spodpi.png
fi
systemctl daemon-reload
systemctl reset-failed spodpi-daemon.service spodpi-boot.service 2>/dev/null || true
systemctl restart spodpi-daemon.service
";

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
        ensure!(size <= MAX_ASSET_SIZE, "Güncelleme dosyası çok büyük: {filename}");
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
    use crate::releases::parse_checksums;

    #[test]
    fn parses_valid_sha256sums() {
        let sample = "\
bd2aae07a4b2455b31fe10ef0000000000000000000000000000000000000001  Spodpi-x86_64.AppImage
20f1018bcaeb560754b1a3540000000000000000000000000000000000000002 *spodpi-daemon-1.0.0-linux-x86_64.tar.gz
";
        let map = parse_checksums(sample).unwrap();
        assert_eq!(map.len(), 2);
        assert!(map.contains_key("Spodpi-x86_64.AppImage"));
        assert!(map.contains_key("spodpi-daemon-1.0.0-linux-x86_64.tar.gz"));
    }
}
