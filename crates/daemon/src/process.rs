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
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};
    use std::time::Instant;
    type Cache = HashMap<&'static str, (Fingerprint, Fingerprint, Instant)>;
    static CACHE: LazyLock<Mutex<Cache>> = LazyLock::new(Default::default);
    let name = match kind {
        EngineKind::Zapret => "nfqws",
        EngineKind::ByeDpi => "ciadpi",
    };
    let path = Path::new("/usr/lib/spodpi/engines").join(name);
    let manifest = Path::new(ETC).join("engines.toml");
    let binary = fingerprint(&path)?;
    let pins_key = fingerprint(&manifest)?;
    let mut cache = CACHE.lock().unwrap_or_else(|error| error.into_inner());
    if cache.get(name).is_some_and(|(file, pins, time)| {
        *file == binary && *pins == pins_key && time.elapsed() < Duration::from_secs(120)
    }) {
        return Ok(path);
    }
    let pins = read_pins().context("Motor sabitleme dosyası okunamadı")?;
    let pin = match kind {
        EngineKind::Zapret => pins.nfqws,
        EngineKind::ByeDpi => pins.ciadpi,
    }
    .with_context(|| format!("{name} sürümü ve SHA-256 değeri yapılandırılmalı"))?;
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
    ensure!(
        binary == fingerprint(&path)? && pins_key == fingerprint(&manifest)?,
        "Doğrulama sırasında motor dosyaları değişti"
    );
    cache.insert(name, (binary, pins_key, Instant::now()));
    Ok(path)
}

type Fingerprint = (u64, u64, u64, i64, i64, i64, i64);
fn fingerprint(path: &Path) -> Result<Fingerprint> {
    let m = root_metadata(path)?;
    Ok((
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    ))
}

pub fn ensure_root_file(path: &Path) -> Result<()> {
    root_metadata(path).map(drop)
}

fn root_metadata(path: &Path) -> Result<fs::Metadata> {
    let metadata = fs::symlink_metadata(path).with_context(|| path.display().to_string())?;
    ensure!(
        metadata.is_file() && metadata.uid() == 0 && metadata.permissions().mode() & 0o022 == 0,
        "{} güvenli bir root dosyası olmalı",
        path.display()
    );
    Ok(metadata)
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

pub async fn stop_child(child: &mut tokio::process::Child) -> Result<()> {
    if child.try_wait()?.is_some() {
        return Ok(());
    }
    if let Some(pid) = child.id() {
        // The child remains ours until wait reaps it.
        if unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) } < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error.into());
            }
        }
    }
    match timeout(Duration::from_millis(1500), child.wait()).await {
        Ok(result) => {
            result?;
        }
        Err(_) => child.kill().await?,
    }
    Ok(())
}

// Continuously drain stderr while retaining at most its final 4 KiB.
pub fn stderr_tail(child: &mut tokio::process::Child) -> tokio::task::JoinHandle<String> {
    use tokio::io::AsyncReadExt;
    let mut stderr = child.stderr.take().expect("piped child stderr");
    tokio::spawn(async move {
        let mut tail = Vec::new();
        let mut buf = [0; 4096];
        while let Ok(count) = stderr.read(&mut buf).await {
            if count == 0 {
                break;
            }
            tail.extend_from_slice(&buf[..count]);
            tail.drain(..tail.len().saturating_sub(4096));
        }
        String::from_utf8_lossy(&tail)
            .lines()
            .rev()
            .map(str::trim)
            .find(|s| !s.is_empty())
            .unwrap_or_default()
            .to_owned()
    })
}
pub async fn startup_error(
    error: anyhow::Error,
    tail: tokio::task::JoinHandle<String>,
) -> anyhow::Error {
    match timeout(Duration::from_millis(200), tail).await {
        Ok(Ok(line)) if !line.is_empty() => anyhow!("{error:#}: {line}"),
        _ => error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    #[tokio::test]
    async fn graceful_exit_and_kill_fallback_both_reap_child() {
        use tokio::io::AsyncReadExt;
        for (handler, expected) in [("exit 7", None), ("", Some(libc::SIGKILL))] {
            let mut child = command("/bin/sh")
                .args([
                    "-c",
                    &format!("trap '{handler}' TERM; printf x; while read line; do :; done"),
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let _input = child.stdin.take().unwrap();
            child.stdout.take().unwrap().read_u8().await.unwrap();
            stop_child(&mut child).await.unwrap();
            let status = child.try_wait().unwrap().unwrap();
            assert_eq!(status.signal(), expected);
            if expected.is_none() {
                assert_eq!(status.code(), Some(7));
            }
        }
    }
}
