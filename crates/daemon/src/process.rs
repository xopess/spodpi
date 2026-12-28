use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use spodpi_core::config::EngineKind;
use spodpi_updater::{releases::UpdateConfig, verify::EngineManifest};
use std::{
    collections::BTreeSet,
    ffi::{CStr, OsStr},
    fs,
    io::{self, Read},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    process::{Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use tokio::{io::AsyncWriteExt, process::Command, time::timeout};

pub const RUNTIME: &str = "/run/spodpi";
pub const STATE: &str = "/var/lib/spodpi";
pub const ETC: &str = "/etc/spodpi";

const MAX_METADATA_BYTES: usize = 2 * 1024 * 1024;
const MAX_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;
const MAX_BINARY_BYTES: usize = 32 * 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 16 * 1024;
const MAX_SIGNATURE_BYTES: usize = 64;
const MAX_TAR_ENTRIES: usize = 4096;
const MAX_TAR_UNPACKED_BYTES: u64 = 128 * 1024 * 1024;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn engines_dir() -> PathBuf {
    PathBuf::from(option_env!("SPODPI_ENGINES_DIR").unwrap_or("/usr/lib/spodpi/engines"))
}

pub fn tool_path_env() -> &'static str {
    option_env!("SPODPI_TOOL_PATH").unwrap_or("/usr/sbin:/usr/bin:/sbin:/bin")
}

pub fn tool(name: &str) -> Result<PathBuf> {
    for dir in tool_path_env().split(':').filter(|d| !d.is_empty()) {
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
        .env("PATH", tool_path_env())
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

/// RAII koruyucu: kapsamdan hata ile çıkıldığında geçici/hassas dosyayı kaldırır.
pub struct FileGuard(Option<PathBuf>);

impl FileGuard {
    pub fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    pub fn defuse(&mut self) {
        self.0 = None;
    }
}

impl Drop for FileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
        }
    }
}

/// RAII geçici dizin koruyucusu: indirme/açma başarısız olsa bile kalıntı bırakmaz.
pub struct TempDirGuard(PathBuf);

impl TempDirGuard {
    pub fn create_in(parent: &Path, prefix: &str) -> Result<Self> {
        fs::create_dir_all(parent)?;
        let pid = std::process::id();
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!("{prefix}-{pid}-{seq}"));
        fs::create_dir(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        Ok(Self(path))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Debug, Deserialize, serde::Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub version: String,
    pub sha256: String,
}

#[derive(Clone, Debug, Default, Deserialize, serde::Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Pins {
    nfqws: Option<Pin>,
    ciadpi: Option<Pin>,
}

async fn read_response_limited(
    resp: &mut reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length() {
        ensure!(len <= max_bytes as u64, "{label} boyut sınırını aşıyor");
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("{label} akışı kesildi"))?
    {
        ensure!(
            out.len().saturating_add(chunk.len()) <= max_bytes,
            "{label} boyut sınırını aşıyor"
        );
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn read_regular_file_limited(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path).with_context(|| path.display().to_string())?;
    ensure!(
        meta.file_type().is_file() && !meta.file_type().is_symlink(),
        "Beklenen normal dosya değil: {}",
        path.display()
    );
    ensure!(
        meta.len() > 0 && meta.len() <= max_bytes as u64,
        "Motor ikilisi boyutu geçersiz"
    );
    let mut file = fs::File::open(path)?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    file.by_ref()
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)?;
    ensure!(
        !buf.is_empty() && buf.len() <= max_bytes,
        "Motor ikilisi boyutu geçersiz"
    );
    Ok(buf)
}

fn validate_tar_listing(
    listing: &str,
    max_entries: usize,
    max_unpacked_bytes: u64,
) -> Result<Vec<String>> {
    let mut files = Vec::new();
    let mut seen = BTreeSet::new();
    let mut count = 0usize;
    let mut total_bytes = 0u64;

    for raw_line in listing.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        count += 1;
        ensure!(
            count <= max_entries,
            "Motor arşivi çok fazla girdi içeriyor"
        );
        let kind = line.as_bytes()[0] as char;
        ensure!(
            matches!(kind, '-' | 'd'),
            "Motor arşivinde izin verilmeyen dosya türü bulundu ({kind})"
        );
        // Format: perms owner/group size YYYY-MM-DD HH:MM path
        let mut parts = line.splitn(6, char::is_whitespace);
        let _perms = parts.next();
        let rest = parts.next().unwrap_or("").trim_start();
        // More robust token extraction for variable spacing between columns in GNU/BSD tar -tvf
        let tokens: Vec<&str> = line.split_whitespace().collect();
        ensure!(tokens.len() >= 6, "Motor arşivi dizin satırı okunamadı");
        let _ = rest;
        let size: u64 = tokens[2]
            .parse()
            .context("Motor arşivi girdi boyutu okunamadı")?;
        total_bytes = total_bytes
            .checked_add(size)
            .context("Motor arşivi toplam boyut taşması")?;
        ensure!(
            total_bytes <= max_unpacked_bytes,
            "Motor arşivi açılmış boyut sınırını aşıyor"
        );
        // Find path after the 5th column (HH:MM)
        let mut idx = 0usize;
        let mut col = 0usize;
        let bytes = line.as_bytes();
        while idx < bytes.len() && col < 5 {
            while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            while idx < bytes.len() && !bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            col += 1;
        }
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        let raw_path = &line[idx..];
        ensure!(
            !raw_path.is_empty() && !raw_path.chars().any(char::is_control),
            "Motor arşivinde geçersiz yol var"
        );
        ensure!(
            !raw_path.contains(" -> ") && !raw_path.contains(" link to "),
            "Motor arşivinde bağlantılara izin verilmiyor"
        );
        let normalized = normalize_safe_relative_path(raw_path)?;
        if kind == '-' {
            ensure!(
                seen.insert(normalized.clone()),
                "Motor arşivinde yinelenen dosya yolu bulundu: {normalized}"
            );
            files.push(normalized);
        }
    }
    ensure!(!files.is_empty(), "Motor arşivi boş");
    Ok(files)
}

fn normalize_safe_relative_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim_end_matches('/');
    ensure!(
        !trimmed.starts_with('/'),
        "Arşivde mutlak yola izin verilmiyor"
    );
    let mut parts = Vec::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                let s = seg.to_str().context("Arşiv yolu geçerli UTF-8 değil")?;
                ensure!(
                    !s.is_empty() && !s.contains('\0'),
                    "Geçersiz arşiv yol bileşeni"
                );
                parts.push(s);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("Arşivde güvenli olmayan yol bileşeni bulundu: {raw}");
            }
        }
    }
    ensure!(!parts.is_empty(), "Arşivde boş göreli yol bulundu");
    Ok(parts.join("/"))
}

fn version_components(version: &str) -> Option<Vec<u64>> {
    let cleaned = version.trim().trim_start_matches('v');
    if cleaned.is_empty() {
        return None;
    }
    let core = cleaned.split(['-', '+']).next()?;
    let mut out = Vec::new();
    for part in core.split('.') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        out.push(part.parse::<u64>().ok()?);
    }
    (!out.is_empty()).then_some(out)
}

fn ensure_not_downgraded(existing: Option<&Pin>, new_version: &str) -> Result<()> {
    let new_parts =
        version_components(new_version).context("Motor sürüm biçimi tanınamadı veya geçersiz")?;
    if let Some(prev) = existing {
        let prev_parts = version_components(&prev.version)
            .context("Mevcut sabitlenmiş motor sürüm biçimi bozuk")?;
        let max_len = prev_parts.len().max(new_parts.len());
        for i in 0..max_len {
            let a = new_parts.get(i).copied().unwrap_or(0);
            let b = prev_parts.get(i).copied().unwrap_or(0);
            if a > b {
                return Ok(());
            }
            if a < b {
                bail!(
                    "Motor sürümü düşürülemez (mevcut: {}, yeni: {})",
                    prev.version,
                    new_version
                );
            }
        }
    }
    Ok(())
}

fn read_pins_strict_at(path: &Path, require_root: bool) -> Result<Option<Pins>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if require_root {
                ensure_root_file(path)?;
            } else {
                ensure!(
                    meta.file_type().is_file() && !meta.file_type().is_symlink(),
                    "Motor sabitleme dosyası normal bir dosya olmalı"
                );
            }
            let text = fs::read_to_string(path).context("Motor sabitleme dosyası okunamadı")?;
            let pins: Pins = toml::from_str(&text).context(
                "Motor sabitleme dosyası (engines.toml) bozuk; mevcut kurulum korunuyor",
            )?;
            Ok(Some(pins))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).context("Motor sabitleme dosyası kontrol edilemedi"),
    }
}

fn publish_verified_engine(
    dest_dir: &Path,
    pins_path: &Path,
    bin_name: &str,
    bin_bytes: &[u8],
    manifest: &EngineManifest,
    require_root_pins: bool,
) -> Result<()> {
    let mut sha = Sha256::new();
    sha.update(bin_bytes);
    let digest = sha.finalize();
    manifest.verify_payload(digest)?;
    let sha_hex = hex::encode(digest);

    let mut pins = read_pins_strict_at(pins_path, require_root_pins)?.unwrap_or_default();
    let current_pin = match bin_name {
        "nfqws" => pins.nfqws.as_ref(),
        "ciadpi" => pins.ciadpi.as_ref(),
        _ => bail!("Bilinmeyen motor: {bin_name}"),
    };
    ensure_not_downgraded(current_pin, &manifest.version)?;

    fs::create_dir_all(dest_dir)?;
    if let Some(parent) = pins_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let dest_bin = dest_dir.join(bin_name);
    let previous_bin = match fs::symlink_metadata(&dest_bin) {
        Ok(meta) if meta.file_type().is_file() => Some(fs::read(&dest_bin)?),
        Ok(_) => bail!("Hedef motor yolu normal bir dosya değil"),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(err.into()),
    };

    let new_pin = Pin {
        version: manifest.version.clone(),
        sha256: sha_hex,
    };
    if bin_name == "nfqws" {
        pins.nfqws = Some(new_pin);
    } else {
        pins.ciadpi = Some(new_pin);
    }
    let toml_text = toml::to_string_pretty(&pins)?;

    atomic_write(&dest_bin, bin_bytes, 0o755)?;
    if let Err(err) = atomic_write(pins_path, toml_text.as_bytes(), 0o644) {
        // İşlem atomikliği: pin dosyası yazılamazsa önceki motor ikilisini geri yükle.
        match previous_bin {
            Some(old_bytes) => {
                let _ = atomic_write(&dest_bin, &old_bytes, 0o755);
            }
            None => {
                let _ = fs::remove_file(&dest_bin);
            }
        }
        return Err(err.context("Motor sabitleme dosyası güncellenemedi; önceki kurulum korundu"));
    }
    Ok(())
}

pub async fn install_engine(engine: &str) -> Result<String> {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        other => bail!("Desteklenmeyen işlemci mimarisi: {other}"),
    };
    let (repo, bin_name) = match engine {
        "nfqws" | "zapret" => ("bol-van/zapret", "nfqws"),
        "ciadpi" | "byedpi" => ("hufrea/byedpi", "ciadpi"),
        _ => bail!("Bilinmeyen motor: {engine}"),
    };
    let update_cfg = UpdateConfig::load()?
        .context("Motor kurulumu için imzalı yayın doğrulama anahtarı (/etc/spodpi/updates.toml) yapılandırılmalıdır; mevcut kurulum korundu")?;
    let trust_key = update_cfg.key()?;

    let client = reqwest::Client::builder()
        .https_only(true)
        .timeout(Duration::from_secs(60))
        .connect_timeout(Duration::from_secs(10))
        .user_agent(format!("Spodpi/{}", env!("CARGO_PKG_VERSION")))
        .build()?;

    #[derive(Deserialize)]
    struct GhAsset {
        name: String,
        browser_download_url: String,
        size: u64,
    }
    #[derive(Deserialize)]
    struct GhRelease {
        tag_name: String,
        assets: Vec<GhAsset>,
    }

    let api_url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let mut release_resp = client
        .get(&api_url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .context("GitHub motor sürüm bilgisi alınamadı")?
        .error_for_status()
        .context("GitHub motor sürüm yanıtı başarısız")?;
    let release_bytes =
        read_response_limited(&mut release_resp, MAX_METADATA_BYTES, "Sürüm metaverisi").await?;
    let release: GhRelease = serde_json::from_slice(&release_bytes)?;

    let manifest_name = format!("{bin_name}-{arch}.manifest.json");
    let sig_name = format!("{manifest_name}.sig");
    let manifest_asset = release
        .assets
        .iter()
        .find(|a| a.name == manifest_name)
        .with_context(|| {
            format!(
                "Yayın imzalı motor manifesti ({manifest_name}) içermiyor; mevcut doğrulanmış kurulum korundu"
            )
        })?;
    let sig_asset = release
        .assets
        .iter()
        .find(|a| a.name == sig_name)
        .with_context(|| {
            format!(
                "Yayın motor manifest imzası ({sig_name}) içermiyor; mevcut doğrulanmış kurulum korundu"
            )
        })?;

    let mut manifest_resp = client
        .get(&manifest_asset.browser_download_url)
        .send()
        .await
        .context("Motor manifesti indirilemedi")?
        .error_for_status()?;
    let manifest_bytes =
        read_response_limited(&mut manifest_resp, MAX_MANIFEST_BYTES, "Motor manifesti").await?;

    let mut sig_resp = client
        .get(&sig_asset.browser_download_url)
        .send()
        .await
        .context("Motor manifest imzası indirilemedi")?
        .error_for_status()?;
    let sig_bytes =
        read_response_limited(&mut sig_resp, MAX_SIGNATURE_BYTES, "Motor manifest imzası").await?;

    let manifest = EngineManifest::verify(&trust_key, &manifest_bytes, &sig_bytes, bin_name, arch)?;

    let release_version = release.tag_name.trim_start_matches('v');
    ensure!(
        manifest.version.trim_start_matches('v') == release_version,
        "Motor manifest sürümü yayın etiketiyle uyuşmuyor"
    );

    let archive_asset = if bin_name == "nfqws" {
        release
            .assets
            .iter()
            .find(|a| {
                a.name.starts_with("zapret-")
                    && a.name.ends_with(".tar.gz")
                    && !a.name.contains("openwrt")
            })
            .context("Zapret Linux arşivi yayında bulunamadı")?
    } else {
        let suffix = format!("{arch}.tar.gz");
        release
            .assets
            .iter()
            .find(|a| a.name.starts_with("byedpi-") && a.name.ends_with(&suffix))
            .context("ByeDPI Linux arşivi yayında bulunamadı")?
    };
    ensure!(
        archive_asset.size <= MAX_ARCHIVE_BYTES as u64,
        "Motor arşivi boyut sınırını aşıyor"
    );

    let mut archive_resp = client
        .get(&archive_asset.browser_download_url)
        .send()
        .await
        .context("Motor arşivi indirilemedi")?
        .error_for_status()?;
    let archive_bytes =
        read_response_limited(&mut archive_resp, MAX_ARCHIVE_BYTES, "Motor arşivi").await?;

    let tmp_dir =
        TempDirGuard::create_in(Path::new(RUNTIME), &format!("engine-install-{bin_name}"))?;
    let archive_path = tmp_dir.path().join("archive.tar.gz");
    fs::write(&archive_path, &archive_bytes)?;

    let tar_bin = tool("tar")?;
    let list_output = timeout(
        Duration::from_secs(15),
        command(&tar_bin)
            .args(["-tzvf", archive_path.to_str().context("Geçici arşiv yolu")?])
            .stdin(Stdio::null())
            .output(),
    )
    .await
    .context("Arşiv inceleme zaman aşımına uğradı")?
    .context("tar dizin listeleme çalıştırılamadı")?;
    ensure!(list_output.status.success(), "Motor arşivi okunamadı");
    let valid_files = validate_tar_listing(
        &String::from_utf8_lossy(&list_output.stdout),
        MAX_TAR_ENTRIES,
        MAX_TAR_UNPACKED_BYTES,
    )?;

    let extract_dir = tmp_dir.path().join("extracted");
    fs::create_dir(&extract_dir)?;
    let tar_status = timeout(
        Duration::from_secs(30),
        command(&tar_bin)
            .args([
                "--no-same-owner",
                "--no-same-permissions",
                "-xzf",
                archive_path.to_str().context("Geçici arşiv yolu")?,
                "-C",
                extract_dir.to_str().context("Çıkarma dizini")?,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status(),
    )
    .await
    .context("Arşiv açma zaman aşımına uğradı")?
    .context("tar komutu çalıştırılamadı")?;
    ensure!(tar_status.success(), "Motor arşivi açılamadı");

    let target_rel = if bin_name == "nfqws" {
        let suffix = format!("binaries/linux-{arch}/nfqws");
        valid_files
            .iter()
            .find(|rel| rel.ends_with(&suffix))
            .with_context(|| format!("Arşivde {suffix} bulunamadı"))?
            .clone()
    } else {
        let expected_prefix = format!("ciadpi-{arch}");
        valid_files
            .iter()
            .find(|rel| {
                Path::new(rel)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| name == "ciadpi" || name == expected_prefix)
            })
            .context("Arşivde ciadpi ikilisi bulunamadı")?
            .clone()
    };

    let binary_path = extract_dir.join(&target_rel);
    let bin_bytes = read_regular_file_limited(&binary_path, MAX_BINARY_BYTES)?;

    let dest_dir = engines_dir();
    let pins_path = Path::new(ETC).join("engines.toml");
    publish_verified_engine(&dest_dir, &pins_path, bin_name, &bin_bytes, &manifest, true)?;
    Ok(manifest.version)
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
    read_pins_strict_at(&path, true)?.context("Motor sabitleme dosyası eksik")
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
    let path = engines_dir().join(name);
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

pub fn temp_path_for(path: &Path) -> Result<PathBuf> {
    let parent = path.parent().context("Geçersiz hedef dizin")?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("Geçersiz hedef dosya adı")?;
    let pid = std::process::id();
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    Ok(parent.join(format!("{name}.tmp.{pid}.{seq}")))
}

pub fn cleanup_stale_temp_files(dir: &Path, managed_names: &[&str]) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let legacy_new: BTreeSet<String> = managed_names
        .iter()
        .flat_map(|name| {
            let mut items = vec![format!("{name}.new")];
            if let Some(stem) = Path::new(name).file_stem().and_then(|s| s.to_str()) {
                items.push(format!("{stem}.new"));
            }
            items
        })
        .collect();

    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let is_legacy_new = legacy_new.contains(name_str);
        let is_tmp = managed_names
            .iter()
            .any(|base| name_str.starts_with(&format!("{base}.tmp.")));
        if is_legacy_new || is_tmp {
            let _ = fs::remove_file(entry.path());
        }
    }
}

pub fn atomic_write(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let temporary = temp_path_for(path)?;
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

    #[test]
    fn atomic_write_uses_unique_temp_names_and_cleans_legacy_new_files() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("singbox.json");
        let t1 = temp_path_for(&target).unwrap();
        let t2 = temp_path_for(&target).unwrap();
        assert_ne!(t1, t2);
        assert!(
            t1.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("singbox.json.tmp.")
        );

        atomic_write(&target, b"{\"ok\":true}", 0o600).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"{\"ok\":true}");

        // Legacy .new (with_extension) + .json.new + .tmp.* leftovers are all cleaned
        let legacy1 = dir.path().join("singbox.new");
        let legacy2 = dir.path().join("singbox.json.new");
        let legacy3 = dir.path().join("openvpn.new");
        let tmp_leftover = dir.path().join("singbox.json.tmp.99999.1");
        let unrelated = dir.path().join("keep-me.txt");
        for f in [&legacy1, &legacy2, &legacy3, &tmp_leftover, &unrelated] {
            fs::write(f, b"x").unwrap();
        }
        cleanup_stale_temp_files(dir.path(), &["singbox.json", "openvpn.conf"]);
        assert!(!legacy1.exists());
        assert!(!legacy2.exists());
        assert!(!legacy3.exists());
        assert!(!tmp_leftover.exists());
        assert!(unrelated.exists());
        assert!(target.exists());
    }

    #[test]
    fn validate_tar_listing_rejects_traversal_symlinks_duplicates_and_oversize() {
        let valid = "\
drwxr-xr-x root/root 0 2026-01-01 00:00 zapret/
-rwxr-xr-x root/root 1024 2026-01-01 00:00 zapret/binaries/linux-x86_64/nfqws
";
        let files = validate_tar_listing(valid, 100, 10_000).unwrap();
        assert_eq!(files, vec!["zapret/binaries/linux-x86_64/nfqws"]);

        let traversal = "-rw-r--r-- root/root 10 2026-01-01 00:00 ../evil\n";
        assert!(validate_tar_listing(traversal, 100, 10_000).is_err());

        let absolute = "-rw-r--r-- root/root 10 2026-01-01 00:00 /etc/passwd\n";
        assert!(validate_tar_listing(absolute, 100, 10_000).is_err());

        let symlink = "lrwxrwxrwx root/root 0 2026-01-01 00:00 a -> /etc/passwd\n";
        assert!(validate_tar_listing(symlink, 100, 10_000).is_err());

        let duplicate = "\
-rwxr-xr-x root/root 10 2026-01-01 00:00 bin/nfqws
-rwxr-xr-x root/root 20 2026-01-01 00:00 ./bin/nfqws
";
        assert!(validate_tar_listing(duplicate, 100, 10_000).is_err());

        assert!(validate_tar_listing(valid, 1, 10_000).is_err());
        assert!(validate_tar_listing(valid, 100, 512).is_err());
    }

    #[test]
    fn publish_verified_engine_enforces_manifest_anti_downgrade_corrupt_pins_and_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let eng_dir = dir.path().join("engines");
        let pins_path = dir.path().join("etc").join("engines.toml");

        let bin_v2 = b"fake-nfqws-v2";
        let digest_v2 = hex::encode(Sha256::digest(bin_v2));
        let manifest_v2 = EngineManifest {
            schema: 1,
            engine: "nfqws".into(),
            version: "72.1".into(),
            architecture: "x86_64".into(),
            sha256: digest_v2.clone(),
        };

        // 1. Valid publish succeeds
        publish_verified_engine(&eng_dir, &pins_path, "nfqws", bin_v2, &manifest_v2, false)
            .unwrap();
        assert_eq!(fs::read(eng_dir.join("nfqws")).unwrap(), bin_v2);
        let pins = read_pins_strict_at(&pins_path, false).unwrap().unwrap();
        assert_eq!(pins.nfqws.as_ref().unwrap().version, "72.1");

        // 2. Wrong digest fails without touching existing binary
        let bad_manifest = EngineManifest {
            sha256: hex::encode(Sha256::digest(b"different")),
            version: "73.0".into(),
            ..manifest_v2.clone()
        };
        assert!(
            publish_verified_engine(
                &eng_dir,
                &pins_path,
                "nfqws",
                b"new-bin",
                &bad_manifest,
                false
            )
            .is_err()
        );
        assert_eq!(fs::read(eng_dir.join("nfqws")).unwrap(), bin_v2);

        // 3. Downgrade rejected
        let old_bin = b"fake-nfqws-v1";
        let manifest_v1 = EngineManifest {
            version: "71.9".into(),
            sha256: hex::encode(Sha256::digest(old_bin)),
            ..manifest_v2.clone()
        };
        assert!(
            publish_verified_engine(&eng_dir, &pins_path, "nfqws", old_bin, &manifest_v1, false)
                .is_err()
        );
        assert_eq!(fs::read(eng_dir.join("nfqws")).unwrap(), bin_v2);

        // 4. Corrupt engines.toml is NOT overwritten
        fs::write(&pins_path, b"not = [valid toml").unwrap();
        let bin_v3 = b"fake-nfqws-v3";
        let manifest_v3 = EngineManifest {
            version: "73.0".into(),
            sha256: hex::encode(Sha256::digest(bin_v3)),
            ..manifest_v2.clone()
        };
        assert!(
            publish_verified_engine(&eng_dir, &pins_path, "nfqws", bin_v3, &manifest_v3, false)
                .is_err()
        );
        assert_eq!(fs::read(&pins_path).unwrap(), b"not = [valid toml");
        assert_eq!(fs::read(eng_dir.join("nfqws")).unwrap(), bin_v2);
    }

    #[test]
    fn file_guard_and_temp_dir_guard_clean_up_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let guarded = dir.path().join("secret.conf");
        fs::write(&guarded, b"secret").unwrap();
        {
            let _guard = FileGuard::new(guarded.clone());
        }
        assert!(!guarded.exists());

        let kept = dir.path().join("kept.conf");
        fs::write(&kept, b"keep").unwrap();
        {
            let mut guard = FileGuard::new(kept.clone());
            guard.defuse();
        }
        assert!(kept.exists());

        let td_path = {
            let td = TempDirGuard::create_in(dir.path(), "test").unwrap();
            let p = td.path().to_path_buf();
            assert!(p.is_dir());
            p
        };
        assert!(!td_path.exists());
    }
}
