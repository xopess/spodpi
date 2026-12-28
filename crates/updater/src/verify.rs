use anyhow::{Result, anyhow, ensure};
use ed25519_dalek::{Signature, VerifyingKey};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppManifest {
    pub schema: u32,
    pub version: Version,
    pub architecture: String,
    pub asset: String,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineManifest {
    pub schema: u32,
    pub engine: String,
    pub version: String,
    pub architecture: String,
    pub sha256: String,
}

impl EngineManifest {
    pub fn verify(
        key: &VerifyingKey,
        manifest: &[u8],
        signature: &[u8],
        expected_engine: &str,
        expected_arch: &str,
    ) -> Result<Self> {
        ensure!(manifest.len() <= 16_384, "Motor manifesti çok büyük");
        verify_signature(key, manifest, signature)?;
        let manifest: Self = serde_json::from_slice(manifest)?;
        ensure!(manifest.schema == 1, "Desteklenmeyen motor manifest şeması");
        ensure!(
            manifest.engine == expected_engine,
            "Motor manifesti istenen motorla uyuşmuyor"
        );
        ensure!(
            manifest.architecture == expected_arch,
            "Motor manifesti sistem mimarisiyle uyuşmuyor"
        );
        ensure!(
            !manifest.version.trim().is_empty() && manifest.version.len() <= 64,
            "Motor manifest sürümü geçersiz"
        );
        decode::<32>(&manifest.sha256)?;
        Ok(manifest)
    }

    pub fn verify_payload(&self, digest: sha2::digest::Output<Sha256>) -> Result<()> {
        let expected = decode::<32>(&self.sha256)?;
        ensure!(
            expected.as_slice() == digest.as_slice(),
            "Motor ikilisi SHA-256 doğrulaması başarısız"
        );
        Ok(())
    }
}

pub fn decode<const N: usize>(value: &str) -> Result<[u8; N]> {
    hex::decode(value.trim())?
        .try_into()
        .map_err(|_| anyhow!("Beklenen veri uzunluğu {N} bayt"))
}

pub fn public_key(value: &str) -> Result<VerifyingKey> {
    Ok(VerifyingKey::from_bytes(&decode(value)?)?)
}

pub fn verify_signature(key: &VerifyingKey, data: &[u8], signature: &[u8]) -> Result<()> {
    let signature = Signature::from_slice(signature)?;
    key.verify_strict(data, &signature)?;
    Ok(())
}

impl AppManifest {
    pub fn verify(
        key: &VerifyingKey,
        manifest: &[u8],
        signature: &[u8],
        version: &Version,
    ) -> Result<Self> {
        ensure!(manifest.len() <= 16_384, "Güncelleme manifesti çok büyük");
        verify_signature(key, manifest, signature)?;
        let manifest: Self = serde_json::from_slice(manifest)?;
        ensure!(
            manifest.schema == 1 && &manifest.version == version,
            "Yanlış güncelleme sürümü"
        );
        ensure!(
            manifest.architecture == std::env::consts::ARCH,
            "Yanlış sistem mimarisi"
        );
        ensure!(
            manifest.asset.ends_with(".AppImage")
                && manifest.asset.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_')
                }),
            "Geçersiz AppImage adı"
        );
        decode::<32>(&manifest.sha256)?;
        Ok(manifest)
    }

    pub fn verify_payload(&self, digest: sha2::digest::Output<Sha256>) -> Result<()> {
        let expected = decode::<32>(&self.sha256)?;
        ensure!(
            expected.as_slice() == digest.as_slice(),
            "AppImage SHA-256 doğrulaması başarısız"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{AppManifest, Sha256, verify_signature};
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::Digest;

    #[test]
    fn rejects_modified_content_or_wrong_trust_key() {
        let publisher = SigningKey::from_bytes(&[7; 32]);
        let other = SigningKey::from_bytes(&[8; 32]);
        let signed = b"release manifest";
        let signature = publisher.sign(signed).to_bytes();
        assert!(verify_signature(&publisher.verifying_key(), signed, &signature).is_ok());
        assert!(verify_signature(&publisher.verifying_key(), b"tampered", &signature).is_err());
        assert!(verify_signature(&other.verifying_key(), signed, &signature).is_err());
    }

    #[test]
    fn rejects_payload_with_wrong_digest() {
        let manifest = AppManifest {
            schema: 1,
            version: "1.2.3".parse().unwrap(),
            architecture: std::env::consts::ARCH.into(),
            asset: "test.AppImage".into(),
            sha256: hex::encode(Sha256::digest(b"verified")),
        };
        assert!(manifest.verify_payload(Sha256::digest(b"verified")).is_ok());
        assert!(manifest.verify_payload(Sha256::digest(b"wrong")).is_err());
    }
}
