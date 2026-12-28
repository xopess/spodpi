use crate::{data::SignedCatalog, verify};
use anyhow::{Context, Result, ensure};
use ed25519_dalek::VerifyingKey;
use reqwest::{Client, Response};
use semver::Version;
use serde::{Deserialize, Serialize};
use std::{fs, io::ErrorKind, os::unix::fs::MetadataExt, path::Path, time::Duration};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    #[default]
    Stable,
    Beta,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateConfig {
    pub repository: String,
    pub public_key: String,
    pub data_repository: Option<String>,
}

impl UpdateConfig {
    pub fn load() -> Result<Option<Self>> {
        Self::load_from(
            Path::new("/etc/spodpi/updates.toml"),
            (
                option_env!("SPODPI_RELEASE_REPOSITORY"),
                option_env!("SPODPI_RELEASE_PUBLIC_KEY"),
                option_env!("SPODPI_DATA_REPOSITORY"),
            ),
        )
    }

    fn load_from(
        path: &Path,
        defaults: (Option<&str>, Option<&str>, Option<&str>),
    ) -> Result<Option<Self>> {
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                ensure!(
                    metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
                    "Güncelleme güven dosyası root tarafından korunmalı"
                );
                ensure!(
                    metadata.len() <= 16_384,
                    "Güncelleme güven dosyası çok büyük"
                );
                let config: Self = toml::from_str(&fs::read_to_string(path)?)?;
                config.validate()?;
                Ok(Some(config))
            }
            Err(error) if error.kind() == ErrorKind::NotFound => match defaults {
                (Some(repository), Some(key), data_repository) => {
                    let config = Self {
                        repository: repository.into(),
                        public_key: key.into(),
                        data_repository: data_repository.map(str::to_owned),
                    };
                    config.validate()?;
                    Ok(Some(config))
                }
                (None, None, _) => Ok(None),
                _ => anyhow::bail!("Derleme deposu ile açık anahtar birlikte verilmeli"),
            },
            Err(error) => Err(error.into()),
        }
    }

    fn validate(&self) -> Result<()> {
        validate_repo(&self.repository)?;
        if let Some(repo) = &self.data_repository {
            validate_repo(repo)?;
        }
        self.key()?;
        Ok(())
    }

    pub fn key(&self) -> Result<VerifyingKey> {
        verify::public_key(&self.public_key)
    }

    pub async fn check(&self, current: &Version, channel: Channel) -> Result<Option<Release>> {
        self.check_with_client(&client()?, current, channel).await
    }

    pub async fn check_with_client(
        &self,
        updates: &Client,
        current: &Version,
        channel: Channel,
    ) -> Result<Option<Release>> {
        let releases = list(updates, &self.repository).await?;
        Ok(releases
            .into_iter()
            .filter_map(|release| {
                if release.draft || (channel == Channel::Stable && release.prerelease) {
                    return None;
                }
                let version = release.version().ok()?;
                if &version <= current || (channel == Channel::Stable && !version.pre.is_empty()) {
                    return None;
                }
                if !is_safe_tag(&release.tag_name) {
                    return None;
                }
                Some(Release {
                    version,
                    tag_name: release.tag_name,
                    notes: release.body.unwrap_or_default(),
                    assets: release.assets,
                    repository: self.repository.clone(),
                })
            })
            .max_by(|a, b| a.version.cmp(&b.version)))
    }

    pub async fn download_catalog(&self) -> Result<SignedCatalog> {
        let repo = self.data_repository.as_deref().unwrap_or(&self.repository);
        let client = client()?;
        for release in list(&client, repo)
            .await?
            .into_iter()
            .filter(|release| !release.draft && !release.prerelease)
        {
            if !release
                .assets
                .iter()
                .any(|asset| asset.name == "catalog.json")
            {
                continue;
            }
            let document = fetch_asset(
                &client,
                repo,
                &release.assets,
                "catalog.json",
                crate::data::MAX_BYTES,
            )
            .await?;
            let signature =
                fetch_asset(&client, repo, &release.assets, "catalog.json.sig", 64).await?;
            let signed = SignedCatalog {
                document: String::from_utf8(document)?,
                signature,
            };
            signed.verify(&self.key()?)?;
            return Ok(signed);
        }
        anyhow::bail!("Yayınlanan bir imzalı katalog bulunamadı")
    }
}

#[derive(Clone, Debug)]
pub struct Release {
    pub version: Version,
    pub tag_name: String,
    pub notes: String,
    repository: String,
    assets: Vec<Asset>,
}

impl Release {
    #[cfg(test)]
    pub(crate) fn local_fixture(version: Version, asset_names: &[&str]) -> Self {
        Self::local_fixture_with_tag(version.clone(), format!("v{version}"), asset_names)
    }

    #[cfg(test)]
    pub(crate) fn local_fixture_with_tag(
        version: Version,
        tag_name: String,
        asset_names: &[&str],
    ) -> Self {
        let repository = "fixture/project";
        let assets = asset_names
            .iter()
            .map(|name| Asset {
                name: (*name).to_owned(),
                browser_download_url: format!(
                    "https://github.com/{repository}/releases/download/{tag_name}/{name}"
                ),
            })
            .collect();
        Self {
            version,
            tag_name,
            assets,
            notes: String::new(),
            repository: repository.to_owned(),
        }
    }

    pub async fn manifest(
        &self,
        client: &Client,
        config: &UpdateConfig,
    ) -> Result<verify::AppManifest> {
        ensure!(
            self.repository == config.repository,
            "Güncelleme deposu değişti"
        );
        let filename = format!("appimage-{}.json", std::env::consts::ARCH);
        let manifest =
            fetch_asset(client, &self.repository, &self.assets, &filename, 16_384).await?;
        let signature = fetch_asset(
            client,
            &self.repository,
            &self.assets,
            &format!("{filename}.sig"),
            64,
        )
        .await?;
        verify::AppManifest::verify(&config.key()?, &manifest, &signature, &self.version)
    }

    pub async fn fetch(&self, client: &Client, filename: &str) -> Result<Response> {
        request_asset(client, &self.repository, &self.assets, filename).await
    }

    pub fn release_url(&self) -> String {
        let tag = if is_safe_tag(&self.tag_name) {
            self.tag_name.as_str()
        } else {
            ""
        };
        if tag.is_empty() {
            format!(
                "https://github.com/{}/releases/tag/v{}",
                self.repository, self.version
            )
        } else {
            format!(
                "https://github.com/{}/releases/tag/{}",
                self.repository, tag
            )
        }
    }

    pub async fn checksums(
        &self,
        client: &Client,
        config: &UpdateConfig,
    ) -> Result<std::collections::BTreeMap<String, [u8; 32]>> {
        ensure!(
            self.repository == config.repository,
            "Güncelleme deposu değişti"
        );
        let sums =
            fetch_asset(client, &self.repository, &self.assets, "SHA256SUMS", 65_536).await?;
        let signature =
            fetch_asset(client, &self.repository, &self.assets, "SHA256SUMS.sig", 64).await?;
        verify::verify_signature(&config.key()?, &sums, &signature)?;
        parse_checksums(&String::from_utf8(sums)?)
    }
}

pub(crate) fn parse_checksums(
    content: &str,
) -> Result<std::collections::BTreeMap<String, [u8; 32]>> {
    let mut map = std::collections::BTreeMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hex_digest = parts.next().context("SHA256SUMS satırı geçersiz")?;
        let raw_filename = parts.next().context("SHA256SUMS dosya adı eksik")?;
        ensure!(
            parts.next().is_none(),
            "SHA256SUMS satırında beklenmeyen ek sütun var"
        );
        let filename = raw_filename.strip_prefix('*').unwrap_or(raw_filename);
        ensure!(
            !filename.is_empty()
                && !filename.starts_with('*')
                && !filename.contains('/')
                && !filename.contains('\\')
                && !matches!(filename, "." | "..")
                && filename
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')),
            "SHA256SUMS dosya adı geçersiz: {raw_filename}"
        );
        let digest = verify::decode::<32>(hex_digest)?;
        ensure!(
            map.insert(filename.to_string(), digest).is_none(),
            "SHA256SUMS içinde yinelenen dosya adı: {filename}"
        );
    }
    ensure!(!map.is_empty(), "SHA256SUMS boş");
    Ok(map)
}

fn is_safe_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 128
        && !matches!(tag, "." | "..")
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
}

#[derive(Clone, Debug, Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
}

#[derive(Debug, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    body: Option<String>,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
}

impl GitHubRelease {
    fn version(&self) -> Result<Version> {
        Ok(Version::parse(
            self.tag_name.strip_prefix('v').unwrap_or(&self.tag_name),
        )?)
    }
}

pub fn client() -> Result<Client> {
    Ok(Client::builder()
        .https_only(true)
        .user_agent("Spodpi-Updater")
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(180))
        .build()?)
}

pub async fn latest_engine(repo: &str) -> Result<String> {
    latest_engine_with_client(&client()?, repo).await
}

pub async fn latest_engine_with_client(client: &Client, repo: &str) -> Result<String> {
    validate_repo(repo)?;
    let response = client
        .get(format!(
            "https://api.github.com/repos/{repo}/releases/latest"
        ))
        .timeout(Duration::from_secs(15))
        .send()
        .await?
        .error_for_status()?;
    let release: GitHubRelease =
        serde_json::from_slice(&read_limited(response, 1024 * 1024).await?)?;
    parse_engine_version(&release.tag_name)?;
    Ok(release.tag_name)
}

pub fn engine_is_newer(latest: &str, installed: &str) -> bool {
    match (
        parse_engine_version(latest),
        parse_engine_version(installed),
    ) {
        (Ok(latest), Ok(installed)) => latest > installed,
        _ => false,
    }
}

fn parse_engine_version(input: &str) -> Result<Version, semver::Error> {
    let version = input.trim().trim_start_matches('v');
    Version::parse(version).or_else(|_| Version::parse(&format!("{version}.0")))
}

fn validate_repo(repo: &str) -> Result<()> {
    let (owner, repo) = repo
        .split_once('/')
        .context("Depo sahibi/depo biçiminde olmalı")?;
    for segment in [owner, repo] {
        ensure!(
            !segment.is_empty()
                && segment.len() <= 100
                && !matches!(segment, "." | "..")
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')),
            "Geçersiz GitHub depo adı"
        );
    }
    Ok(())
}

async fn list(client: &Client, repo: &str) -> Result<Vec<GitHubRelease>> {
    validate_repo(repo)?;
    let response = client
        .get(format!(
            "https://api.github.com/repos/{repo}/releases?per_page=30"
        ))
        .header("Accept", "application/vnd.github+json")
        .timeout(Duration::from_secs(18))
        .send()
        .await?
        .error_for_status()?;
    Ok(serde_json::from_slice(
        &read_limited(response, 4 * 1024 * 1024).await?,
    )?)
}

async fn fetch_asset(
    client: &Client,
    repo: &str,
    assets: &[Asset],
    name: &str,
    max: usize,
) -> Result<Vec<u8>> {
    let response = request_asset(client, repo, assets, name).await?;
    read_limited(response, max).await
}

async fn request_asset(
    client: &Client,
    repo: &str,
    assets: &[Asset],
    name: &str,
) -> Result<Response> {
    let asset = assets
        .iter()
        .find(|asset| asset.name == name)
        .with_context(|| format!("Yayın dosyası eksik: {name}"))?;
    let url = reqwest::Url::parse(&asset.browser_download_url)?;
    ensure!(
        url.scheme() == "https"
            && url.host_str() == Some("github.com")
            && url
                .path()
                .starts_with(&format!("/{repo}/releases/download/"))
            && url.path_segments().and_then(Iterator::last) == Some(name),
        "Beklenmeyen GitHub yayın dosyası adresi"
    );
    Ok(client.get(url).send().await?.error_for_status()?)
}

async fn read_limited(mut response: Response, max: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            data.len() + chunk.len() <= max,
            "Güncelleme yanıtı çok büyük"
        );
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::UpdateConfig;

    #[test]
    fn unconfigured_updates_are_optional_and_partial_trust_is_rejected() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("updates.toml");
        assert!(
            UpdateConfig::load_from(&path, (None, None, None))
                .unwrap()
                .is_none()
        );
        let error = UpdateConfig::load_from(&path, (Some("qa/repo"), None, None)).unwrap_err();
        assert!(error.to_string().contains("açık anahtar"));
        println!("No configured release returns None, missing key reports: {error}");
    }
}
