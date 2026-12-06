use crate::releases::{self, Release, UpdateConfig};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::ErrorKind,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::io::AsyncWriteExt;

const MAX_IMAGE_SIZE: u64 = 512 * 1024 * 1024;

#[cfg(test)]
mod tests;

pub fn current() -> Option<PathBuf> {
    std::env::var_os("APPIMAGE")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute() && path.is_file())
}

pub fn distribution_package() -> bool {
    std::env::current_exe().is_ok_and(|path| {
        path.parent() == Some(Path::new("/usr/bin"))
            && Path::new("/usr/share/doc/spodpi/copyright").is_file()
    })
}

struct Target {
    image: PathBuf,
    directory: PathBuf,
    pending: PathBuf,
    previous: PathBuf,
    staging: PathBuf,
    lock: fs::File,
}

impl Target {
    fn new(path: &Path) -> Result<Self> {
        let uid = unsafe { libc::geteuid() };
        ensure!(
            uid != 0,
            "AppImage güncellemesi kullanıcı yetkisi gerektirir"
        );
        let image = fs::symlink_metadata(path)?;
        ensure!(
            image.is_file() && image.uid() == uid && image.mode() & 0o022 == 0,
            "AppImage kullanıcıya ait, güvenli bir dosya olmalı"
        );
        let parent = path
            .parent()
            .context("AppImage dizini eksik")?
            .canonicalize()?;
        let directory = fs::metadata(&parent)?;
        ensure!(
            directory.uid() == uid && directory.mode() & 0o022 == 0,
            "AppImage dizini kullanıcıya ait ve yazmaya karşı korunmuş olmalı"
        );
        let filename = path
            .file_name()
            .context("AppImage adı eksik")?
            .to_string_lossy();
        let lock = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(parent.join(format!(".{filename}.lock")))?;
        Ok(Self {
            image: parent.join(path.file_name().context("AppImage adı eksik")?),
            pending: parent.join(format!(".{filename}.pending")),
            previous: parent.join(format!(".{filename}.previous")),
            staging: parent.join(format!(".{filename}.download")),
            directory: parent,
            lock,
        })
    }

    fn lock(&self) -> Result<bool> {
        // The fd remains open while the update or recovery is active.
        if unsafe { libc::flock(self.lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(true);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == ErrorKind::WouldBlock {
            Ok(false)
        } else {
            Err(error.into())
        }
    }

    fn sync(&self) -> Result<()> {
        fs::File::open(&self.directory)?.sync_all()?;
        Ok(())
    }

    fn rollback(&self) -> Result<bool> {
        let backup = match fs::symlink_metadata(&self.pending) {
            Ok(backup) => backup,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        ensure!(
            backup.is_file()
                && backup.uid() == unsafe { libc::geteuid() }
                && backup.mode() & 0o022 == 0,
            "Güncelleme geri dönüş dosyası geçersiz"
        );
        let current = fs::symlink_metadata(&self.image)?;
        if current.dev() == backup.dev() && current.ino() == backup.ino() {
            fs::remove_file(&self.pending)?;
        } else {
            fs::rename(&self.pending, &self.image)?;
        }
        self.sync()?;
        Ok(true)
    }

    fn remove_staging(&self) -> Result<()> {
        match fs::remove_file(&self.staging) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

// A normal launch can recover an interrupted update. The running previous updater
// holds the file lock while its health check launches a separate instance.
pub fn recover(path: &Path) -> Result<bool> {
    let filename = path
        .file_name()
        .context("AppImage adı eksik")?
        .to_string_lossy();
    if !path
        .with_file_name(format!(".{filename}.pending"))
        .try_exists()?
        && !path
            .with_file_name(format!(".{filename}.download"))
            .try_exists()?
    {
        return Ok(false);
    }
    let target = Target::new(path)?;
    if !target.lock()? {
        return Ok(false);
    }
    let recovered = target.rollback()?;
    target.remove_staging()?;
    Ok(recovered)
}

pub async fn install(
    path: &Path,
    release: &Release,
    config: &UpdateConfig,
    protocol: u32,
) -> Result<()> {
    let target = Target::new(path)?;
    let client = releases::client()?;
    install_to(&target, release, config, protocol, &client).await
}

async fn install_to(
    target: &Target,
    release: &Release,
    config: &UpdateConfig,
    protocol: u32,
    client: &reqwest::Client,
) -> Result<()> {
    let running_version = semver::Version::parse(env!("CARGO_PKG_VERSION"))?;
    ensure!(
        release.version > running_version,
        "Yeni sürüm çalışan sürümden daha yüksek olmalı"
    );
    ensure!(target.lock()?, "Başka bir AppImage güncellemesi sürüyor");
    target.rollback()?;
    target.remove_staging()?;
    let manifest = release.manifest(client, config).await?;
    let result = async {
        let mut response = release.fetch(client, &manifest.asset).await?;
        ensure!(
            response
                .content_length()
                .is_none_or(|size| size <= MAX_IMAGE_SIZE),
            "AppImage çok büyük"
        );
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&target.staging)
            .await?;
        let mut size = 0u64;
        let mut hash = Sha256::new();
        while let Some(chunk) = response.chunk().await? {
            size += chunk.len() as u64;
            ensure!(size <= MAX_IMAGE_SIZE, "AppImage çok büyük");
            hash.update(&chunk);
            file.write_all(&chunk).await?;
        }
        ensure!(size != 0, "AppImage boş");
        manifest.verify_payload(hash.finalize())?;
        file.set_permissions(fs::Permissions::from_mode(0o755))
            .await?;
        file.sync_all().await?;
        drop(file);
        fs::hard_link(&target.image, &target.pending)?;
        target.sync()?;
        fs::rename(&target.staging, &target.image)?;
        target.sync()?;
        let expected = format!("spodpi-health:{}:{protocol}", release.version);
        health(&target.image, &expected).await?;
        fs::rename(&target.pending, &target.previous)?;
        target.sync()
    }
    .await;
    if let Err(error) = result {
        let rollback = target.rollback();
        let _ = target.remove_staging();
        rollback.context("AppImage geri yüklenemedi")?;
        return Err(error);
    }
    Ok(())
}

async fn health(path: &Path, expected: &str) -> Result<()> {
    let mut command = tokio::process::Command::new(path);
    command
        .arg("--spodpi-health")
        .env_remove("APPIMAGE")
        .env_remove("APPDIR")
        .kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(35), command.output())
        .await
        .context("Yeni AppImage açılış kontrolü zaman aşımı")??;
    let stdout = String::from_utf8_lossy(&output.stdout);
    ensure!(
        output.status.success() && stdout.lines().any(|line| line == expected),
        "Yeni AppImage açılış ya da IPC sürüm kontrolünü geçemedi"
    );
    Ok(())
}
