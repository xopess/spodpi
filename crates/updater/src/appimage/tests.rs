use super::{Target, fs, install_to};
use crate::{
    releases::{Release, UpdateConfig},
    verify::AppManifest,
};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

mod tls {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../qa/fixtures/tls.rs"
    ));
}

const OLD: &[u8] = b"previous executable";
const ASSET: &str = "Spodpi.AppImage";

struct Case {
    fixture: tls::Fixture,
    target: Target,
    config: UpdateConfig,
    publisher: SigningKey,
}

impl Case {
    fn new() -> Self {
        let fixture = tls::Fixture::spawn("http");
        let image = fixture.files.join("Current.AppImage");
        fs::write(&image, OLD).unwrap();
        let target = Target {
            image,
            directory: fixture.files.clone(),
            lock: fs::File::create(fixture.files.join(".lock")).unwrap(),
            pending: fixture.files.join(".pending"),
            previous: fixture.files.join(".previous"),
            staging: fixture.files.join(".download"),
        };
        let publisher = SigningKey::from_bytes(&[7; 32]);
        let config = UpdateConfig {
            repository: "fixture/project".into(),
            public_key: hex::encode(publisher.verifying_key().to_bytes()),
            data_repository: None,
        };
        Self {
            fixture,
            target,
            config,
            publisher,
        }
    }

    fn release(&self, version: &str, options: &str) -> Release {
        let manifest_name = format!("appimage-{}.json", std::env::consts::ARCH);
        let signature_name = format!("{manifest_name}.sig");
        let application = format!("#!/bin/sh\nprintf '%s\\n' 'spodpi-health:{version}:1'\n");
        let data = if options == "health" {
            b"#!/bin/sh\nexit 23\n".as_slice()
        } else {
            application.as_bytes()
        };
        let version = version.parse().unwrap();
        let manifest = AppManifest {
            schema: 1,
            version,
            architecture: std::env::consts::ARCH.into(),
            asset: ASSET.into(),
            sha256: hex::encode(Sha256::digest(data)),
        };
        let bytes = serde_json::to_vec(&manifest).unwrap();
        let signature = if options == "key" {
            SigningKey::from_bytes(&[8; 32]).sign(&bytes)
        } else {
            self.publisher.sign(&bytes)
        };
        let mut asset_payload = data.to_vec();
        if options == "sha" {
            asset_payload.push(b' ');
        }
        let manifest_payload = if options == "manifest" {
            let mut payload = bytes.clone();
            payload.push(b' ');
            payload
        } else {
            bytes
        };
        fs::write(self.fixture.files.join(ASSET), asset_payload).unwrap();
        fs::write(self.fixture.files.join(&manifest_name), manifest_payload).unwrap();
        let signature_path = self.fixture.files.join(&signature_name);
        if options == "missing" {
            let _ = fs::remove_file(signature_path);
        } else {
            fs::write(signature_path, signature.to_bytes()).unwrap();
        }
        let short = self.fixture.files.join("short");
        if options == "short" {
            fs::write(short, []).unwrap();
        } else {
            let _ = fs::remove_file(short);
        }
        Release::local_fixture(manifest.version, &[ASSET, &manifest_name, &signature_name])
    }

    async fn install(&self, version: &str, options: &str) -> anyhow::Result<()> {
        install_to(
            &self.target,
            &self.release(version, options),
            &self.config,
            1,
            &self.fixture.client(true),
        )
        .await
    }

    fn assert_restored(&self) {
        assert_eq!(fs::read(&self.target.image).unwrap(), OLD);
        assert!(!self.target.pending.exists());
        assert!(!self.target.staging.exists());
    }
}

#[tokio::test]
async fn rejects_signed_appimage_downgrade() {
    let case = Case::new();
    let result = case.install("0.0.9", "valid").await;
    assert!(result.is_err(), "signed downgrade was installed");
    assert!(result.unwrap_err().to_string().contains("sürüm"));
    case.assert_restored();
}

#[tokio::test]
async fn verifies_network_assets_and_rolls_back_failed_activation() {
    let case = Case::new();
    let mut next: semver::Version = env!("CARGO_PKG_VERSION").parse().unwrap();
    next.patch += 1;
    let next = next.to_string();
    for rejection in ["key", "manifest", "missing", "sha", "short", "health"] {
        let error = case.install(&next, rejection).await.unwrap_err();
        case.assert_restored();
        println!("Local TLS fixture rejected {rejection}: {error:#}");
    }
    case.install(&next, "valid").await.unwrap();
    assert_eq!(fs::read(&case.target.previous).unwrap(), OLD);
    let current = fs::read(&case.target.image).unwrap();
    assert!(current.starts_with(b"#!/bin/sh"));
    println!("Signed {next} installed, previous image bytes preserved");
}
