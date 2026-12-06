use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use spodpi_core::config::EngineKind;
use std::{
    ffi::{CStr, OsStr},
    fs,
    io::{self, Read},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Output, Stdio},
    time::Duration,
};
use tokio::{io::AsyncWriteExt, process::Command, time::timeout};

pub const RUNTIME: &str = "/run/spodpi";
pub const STATE: &str = "/var/lib/spodpi";
pub const ETC: &str = "/etc/spodpi";

pub fn tool(name: &str) -> Result<PathBuf> {
    for dir in ["/usr/sbin", "/usr/bin", "/sbin", "/bin"] {
        let path = Path::new(dir).join(name);
        if path.is_file() {
            return Ok(path);
        }
    }
    bail!("Eksik sistem aracı: {name}");
}

pub fn command(path: impl AsRef<OsStr>) -> Command {
    let mut command = Command::new(path);
    command
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .kill_on_drop(true);
    command
}

pub async fn output(name: &str, arguments: &[&str]) -> Result<Output> {
    timeout(
        Duration::from_secs(5),
        command(tool(name)?).args(arguments).output(),
    )
    .await
    .context("Sistem komutu zaman aşımına uğradı")?
    .with_context(|| format!("{name} çalıştırılamadı"))
}

pub async fn run(name: &str, arguments: &[&str]) -> Result<Vec<u8>> {
    let output = output(name, arguments).await?;
    ensure!(
        output.status.success(),
        "{name}: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output.stdout)
}

pub async fn nft_batch(batch: &str) -> Result<()> {
    let mut child = command(tool("nft")?)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().context("nft stdin")?;
    timeout(Duration::from_secs(5), async {
        input.write_all(batch.as_bytes()).await?;
        drop(input);
        let output = child.wait_with_output().await?;
        ensure!(
            output.status.success(),
            "nft: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Ok(())
    })
    .await
    .context("nft zaman aşımı")?
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub version: String,
    pub sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pins {
    nfqws: Option<Pin>,
    ciadpi: Option<Pin>,
}

pub fn installed_pins() -> Result<Vec<(String, String)>> {
    let pins = read_pins()?;
    Ok([("nfqws", pins.nfqws), ("ciadpi", pins.ciadpi)]
        .into_iter()
        .filter_map(|(name, pin)| pin.map(|pin| (name.to_owned(), pin.version)))
        .collect())
}

fn read_pins() -> Result<Pins> {
    let path = Path::new(ETC).join("engines.toml");
    ensure_root_file(&path)?;
    Ok(toml::from_str(&fs::read_to_string(path)?)?)
}

pub fn pinned_engine(kind: EngineKind) -> Result<PathBuf> {
    let pins = read_pins().context("Motor sabitleme dosyası okunamadı")?;
    let (name, pin) = match kind {
        EngineKind::Zapret => ("nfqws", pins.nfqws),
        EngineKind::ByeDpi => ("ciadpi", pins.ciadpi),
    };
    let pin = pin.with_context(|| format!("{name} sürümü ve SHA-256 değeri yapılandırılmalı"))?;
    let path = Path::new("/usr/lib/spodpi/engines").join(name);
    ensure_root_file(&path)?;
    let expected: [u8; 32] = hex::decode(&pin.sha256)?
        .try_into()
        .map_err(|_| anyhow!("{name}: SHA-256 32 bayt olmalı"))?;
    ensure!(!pin.version.trim().is_empty(), "{name}: sürüm eksik");
    let mut file = fs::File::open(&path)?;
    let mut sha256 = Sha256::new();
    let mut buffer = [0; 32 * 1024];
    loop {
        let size = file.read(&mut buffer)?;
        if size == 0 {
            break;
        }
        sha256.update(&buffer[..size]);
    }
    let actual: [u8; 32] = sha256.finalize().into();
    ensure!(expected == actual, "{name}: SHA-256 uyuşmuyor");
    Ok(path)
}

pub fn ensure_root_file(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path).with_context(|| path.display().to_string())?;
    ensure!(
        metadata.is_file() && metadata.uid() == 0 && metadata.permissions().mode() & 0o022 == 0,
        "{} güvenli bir root dosyası olmalı",
        path.display()
    );
    Ok(())
}

pub fn service_account() -> Result<(u32, u32)> {
    let mut passwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut result = std::ptr::null_mut();
    let mut buffer = [0u8; 16384];
    let name: &CStr = c"spodpi";
    // getpwnam_r ties the borrowed pointers to buffer, which remains alive here.
    let code = unsafe {
        libc::getpwnam_r(
            name.as_ptr(),
            passwd.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code)).context("spodpi kullanıcı hesabı");
    }
    ensure!(!result.is_null(), "spodpi sistem hesabı eksik");
    let passwd = unsafe { passwd.assume_init() };
    ensure!(
        passwd.pw_uid != 0 && passwd.pw_gid != 0,
        "spodpi hesabı yetkisiz olmalı"
    );
    Ok((passwd.pw_uid, passwd.pw_gid))
}

pub fn unprivileged(command: &mut Command, uid: u32, gid: u32) {
    // Change supplementary groups first while the child still has the required privilege.
    unsafe {
        command.pre_exec(move || {
            if libc::setgroups(0, std::ptr::null()) == -1
                || libc::setgid(gid) == -1
                || libc::setuid(uid) == -1
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

pub fn atomic_write(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let temporary = path.with_extension("new");
    if let Err(error) = fs::remove_file(&temporary)
        && error.kind() != io::ErrorKind::NotFound
    {
        return Err(error.into());
    }
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(mode)
        .open(&temporary)?;
    let result = (|| {
        file.write_all(data)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        fs::File::open(path.parent().context("Geçersiz hedef dizin")?)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}
