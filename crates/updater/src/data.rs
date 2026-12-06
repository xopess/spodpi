use crate::verify;
use anyhow::{Context, Result, ensure};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use spodpi_core::profiles::Catalog;

pub const MAX_BYTES: usize = 512 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCatalog {
    pub document: String,
    pub signature: Vec<u8>,
}

impl SignedCatalog {
    pub fn verify(&self, key: &VerifyingKey) -> Result<Catalog> {
        ensure!(
            self.document.len() <= MAX_BYTES && self.signature.len() == 64,
            "Profil paketi boyutu veya imza uzunluğu geçersiz"
        );
        verify::verify_signature(key, self.document.as_bytes(), &self.signature)?;
        let catalog: Catalog = serde_json::from_str(&self.document)?;
        ensure!(catalog.valid(), "Geçersiz profil paketi şeması");
        Ok(catalog)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Store {
    highest: u64,
    current: Option<SignedCatalog>,
    previous: Option<SignedCatalog>,
}

impl Store {
    pub fn load(bytes: &[u8], key: &VerifyingKey) -> Result<Self> {
        ensure!(bytes.len() <= MAX_BYTES * 5, "Profil veri durumu çok büyük");
        let store: Self = serde_json::from_slice(bytes)?;
        for catalog in [&store.current, &store.previous].into_iter().flatten() {
            ensure!(
                catalog.verify(key)?.version <= store.highest,
                "Profil sürüm geçmişi tutarsız"
            );
        }
        Ok(store)
    }

    pub fn catalog(&self, key: &VerifyingKey) -> Result<Catalog> {
        self.current
            .as_ref()
            .map_or_else(|| Ok(Catalog::built_in()), |signed| signed.verify(key))
    }

    pub fn install(&mut self, signed: SignedCatalog, key: &VerifyingKey) -> Result<Catalog> {
        let catalog = signed.verify(key)?;
        ensure!(
            catalog.version > self.highest.max(Catalog::built_in().version),
            "Profil paketi en yeni sürümden eski veya aynı"
        );
        self.highest = catalog.version;
        self.previous = self.current.replace(signed);
        Ok(catalog)
    }

    pub fn rollback(&mut self, key: &VerifyingKey) -> Result<Catalog> {
        self.current
            .as_ref()
            .context("Geri alınacak indirilmiş profil yok")?
            .verify(key)?;
        let previous = self
            .previous
            .as_ref()
            .map_or_else(|| Ok(Catalog::built_in()), |signed| signed.verify(key))?;
        self.current = self.previous.take();
        Ok(previous)
    }
}

#[cfg(test)]
mod tests {
    use super::{SignedCatalog, Store};
    use ed25519_dalek::{Signer, SigningKey};
    use spodpi_core::profiles::Catalog;

    #[test]
    fn rollback_does_not_reset_the_highest_seen_version() {
        let publisher = SigningKey::from_bytes(&[7; 32]);
        let key = publisher.verifying_key();
        let mut catalog = Catalog::built_in();
        catalog.version += 1;
        let document = serde_json::to_string(&catalog).unwrap();
        let signature = publisher.sign(document.as_bytes()).to_bytes().to_vec();
        let signed = SignedCatalog {
            document,
            signature,
        };
        let mut store = Store::default();
        assert_eq!(
            store.install(signed.clone(), &key).unwrap().version,
            catalog.version
        );
        assert_eq!(
            store.rollback(&key).unwrap().version,
            Catalog::built_in().version
        );
        assert!(store.install(signed, &key).is_err());
    }
}
