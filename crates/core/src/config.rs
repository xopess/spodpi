use crate::{domain::Domain, profiles::Catalog};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
pub const MAX_DOMAINS: usize = 128;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineKind {
    #[default]
    Zapret,
    ByeDpi,
}

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    #[default]
    Split,
    Disorder,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsMode {
    #[default]
    Off,
    Doh,
    Dot,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsProvider {
    #[default]
    Cloudflare,
    Quad9,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Profile {
    pub engine: EngineKind,
    pub strategy: Strategy,
    pub isp: String,
    pub services: BTreeSet<String>,
    pub domains: BTreeSet<Domain>,
    pub dns: DnsMode,
    pub dns_provider: DnsProvider,
    pub wireguard: bool,
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            engine: EngineKind::default(),
            strategy: Strategy::default(),
            isp: "other".into(),
            services: ["discord".into(), "roblox".into()].into(),
            domains: BTreeSet::new(),
            dns: DnsMode::Off,
            dns_provider: DnsProvider::default(),
            wireguard: false,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ProfileError {
    #[error("select at least one service or domain")]
    Empty,
    #[error("the selected service or internet provider does not exist")]
    UnknownProfile,
    #[error("too many selected domains")]
    TooManyDomains,
    #[error("request exceeds the permitted size")]
    TooLarge,
    #[error("invalid profile: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid TOML profile: {0}")]
    Toml(#[from] toml::de::Error),
}

impl Profile {
    pub fn from_toml(config: &str) -> Result<Self, ProfileError> {
        if config.len() > MAX_REQUEST_BYTES {
            return Err(ProfileError::TooLarge);
        }
        Ok(toml::from_str(config)?)
    }

    pub fn from_request(json: &str) -> Result<Self, ProfileError> {
        if json.len() > MAX_REQUEST_BYTES {
            return Err(ProfileError::TooLarge);
        }
        Ok(serde_json::from_str(json)?)
    }

    pub fn selected_domains(&self, catalog: &Catalog) -> Result<BTreeSet<Domain>, ProfileError> {
        if !catalog.isps.contains_key(&self.isp) {
            return Err(ProfileError::UnknownProfile);
        }
        let mut domains = self.domains.clone();
        for id in &self.services {
            domains.extend(
                catalog
                    .services
                    .get(id)
                    .ok_or(ProfileError::UnknownProfile)?
                    .domains
                    .iter()
                    .cloned(),
            );
        }
        if domains.is_empty() {
            return Err(ProfileError::Empty);
        }
        if domains.len() > MAX_DOMAINS {
            return Err(ProfileError::TooManyDomains);
        }
        Ok(domains)
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_REQUEST_BYTES, Profile, ProfileError};
    use crate::profiles::Catalog;

    #[test]
    fn empty_and_unknown_profiles_cannot_activate() {
        let catalog = Catalog::built_in();
        let mut profile = Profile::default();
        profile.services.clear();
        assert!(matches!(
            profile.selected_domains(&catalog),
            Err(ProfileError::Empty)
        ));
        profile.services.insert("unknown".into());
        assert!(matches!(
            profile.selected_domains(&catalog),
            Err(ProfileError::UnknownProfile)
        ));
    }

    #[test]
    fn ipc_rejects_bad_and_overlong_messages_and_oversized_hostlists() {
        for request in [
            "",
            "[",
            r#"{"domains":["a.com\nb.com"]}"#,
            r#"{"wireguard":"true"}"#,
            r#"{"unknown":0}"#,
        ] {
            assert!(matches!(
                Profile::from_request(request),
                Err(ProfileError::Json(_))
            ));
        }
        assert!(matches!(
            Profile::from_request(&" ".repeat(MAX_REQUEST_BYTES + 1)),
            Err(ProfileError::TooLarge)
        ));
        let domains = (0..129)
            .map(|index| format!("host-{index}.example").parse().unwrap())
            .collect();
        let profile = Profile {
            domains,
            services: Default::default(),
            ..Profile::default()
        };
        assert!(matches!(
            profile.selected_domains(&Catalog::built_in()),
            Err(ProfileError::TooManyDomains)
        ));
    }

    #[test]
    fn toml_rejects_bad_and_overlong_messages() {
        for config in [
            "domains = [",
            "engine = 'unknown'",
            "domains = ['bad;name.example']",
            "surprise = true",
        ] {
            assert!(matches!(
                Profile::from_toml(config),
                Err(ProfileError::Toml(_))
            ));
        }
        let huge = format!("#{}", " ".repeat(MAX_REQUEST_BYTES));
        assert!(matches!(
            Profile::from_toml(&huge),
            Err(ProfileError::TooLarge)
        ));
    }
}
