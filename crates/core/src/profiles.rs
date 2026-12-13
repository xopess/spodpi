use crate::{
    config::{DpiMethod, Strategy},
    domain::Domain,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub schema: u32,
    pub version: u64,
    pub services: BTreeMap<String, Service>,
    pub isps: BTreeMap<String, Isp>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub name: String,
    pub domains: BTreeSet<Domain>,
    pub probes: BTreeSet<Domain>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Isp {
    pub name: String,
    pub strategies: Vec<Strategy>,
    #[serde(default)]
    pub methods: Vec<DpiMethod>,
}

impl Isp {
    pub fn available_methods(&self) -> &[DpiMethod] {
        if self.methods.is_empty() {
            &DpiMethod::ALL
        } else {
            &self.methods
        }
    }
}

impl Catalog {
    pub fn built_in() -> Self {
        toml::from_str(include_str!("../../../assets/profiles/default.toml"))
            .expect("built-in profile catalog must be valid")
    }

    pub fn valid(&self) -> bool {
        self.schema == 1
            && self.version != 0
            && self.isps.contains_key("other")
            && !self.services.is_empty()
            && self.services.len() <= 128
            && self.isps.len() <= 64
            && self.services.iter().all(|(id, service)| {
                valid_id(id)
                    && valid_label(&service.name)
                    && !service.domains.is_empty()
                    && service.domains.len() <= 64
                    && service.probes.len() <= 8
                    && service
                        .probes
                        .iter()
                        .all(|probe| service.domains.iter().any(|domain| domain.matches(probe)))
            })
            && self.isps.iter().all(|(id, isp)| {
                valid_id(id)
                    && valid_label(&isp.name)
                    && !isp.strategies.is_empty()
                    && isp.strategies.len() <= 2
                    && isp.strategies.iter().collect::<BTreeSet<_>>().len() == isp.strategies.len()
                    && isp.methods.len() <= 32
                    && isp.methods.iter().collect::<BTreeSet<_>>().len() == isp.methods.len()
            })
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

fn valid_label(label: &str) -> bool {
    !label.trim().is_empty() && label.len() <= 96 && !label.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::Catalog;

    #[test]
    fn bundled_catalog_passes_the_same_validation_as_downloaded_data() {
        let catalog = Catalog::built_in();
        assert!(catalog.valid());
        for (id, isp) in &catalog.isps {
            assert!(
                (10..=15).contains(&isp.methods.len()),
                "ISP {id} should have 10-15 DPI methods, got {}",
                isp.methods.len()
            );
        }
    }
}
