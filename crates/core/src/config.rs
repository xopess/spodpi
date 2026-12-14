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

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficMode {
    #[default]
    Legacy,
    Split,
    System,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DpiPlan {
    Legacy(EngineKind),
    Split { services: bool, applications: bool },
    System,
    DnsOnly,
}

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    #[default]
    Split,
    Disorder,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DpiMethod {
    MultisplitSni,
    MultidisorderMidsld,
    FakeMultisplitBadseq,
    FakeMultidisorderBadseq,
    FakeMultisplitMd5sig,
    FakeMultidisorderMd5sig,
    FakeAutottlMultisplit,
    FakeAutottlMultidisorder,
    FakedsplitBadseq,
    FakeddisorderBadseqMd5,
    HostfakesplitCloudflare,
    SeqovlMultisplit,
    Ttl4FakeMultisplit,
    WssizeMultidisorder,
    DatanoackFakeDisorder,
}

impl DpiMethod {
    pub const ALL: [Self; 15] = [
        Self::MultisplitSni,
        Self::MultidisorderMidsld,
        Self::FakeMultisplitBadseq,
        Self::FakeMultidisorderBadseq,
        Self::FakeMultisplitMd5sig,
        Self::FakeMultidisorderMd5sig,
        Self::FakeAutottlMultisplit,
        Self::FakeAutottlMultidisorder,
        Self::FakedsplitBadseq,
        Self::FakeddisorderBadseqMd5,
        Self::HostfakesplitCloudflare,
        Self::SeqovlMultisplit,
        Self::Ttl4FakeMultisplit,
        Self::WssizeMultidisorder,
        Self::DatanoackFakeDisorder,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::MultisplitSni => "Çoklu Bölme · SNI Uzantısı (MultiSplit + SNI)",
            Self::MultidisorderMidsld => "Çoklu Sıra Değiştirme · Alan Ortası (MultiDisorder)",
            Self::FakeMultisplitBadseq => "Sahte Paket + Çoklu Bölme (BadSeq + RndSNI)",
            Self::FakeMultidisorderBadseq => "Sahte Paket + Sıra Değiştirme (BadSeq + RndSNI)",
            Self::FakeMultisplitMd5sig => "Sahte Paket + Çoklu Bölme (MD5 İmza)",
            Self::FakeMultidisorderMd5sig => "Sahte Paket + Sıra Değiştirme (MD5 İmza)",
            Self::FakeAutottlMultisplit => "Otomatik TTL Sahte Paket + Bölme (AutoTTL)",
            Self::FakeAutottlMultidisorder => "Otomatik TTL + Zaman Damgalı Sıra Değiştirme (TS)",
            Self::FakedsplitBadseq => "Sahte Kaydırmalı Bölme (FakedSplit + BadSeq)",
            Self::FakeddisorderBadseqMd5 => "Sahte Kaydırmalı Sıra Değiştirme (FakedDisorder)",
            Self::HostfakesplitCloudflare => "Sahte Host Bölme (HostFakeSplit · Cloudflare)",
            Self::SeqovlMultisplit => "TCP Dizi Örtüşmeli Bölme (SeqOvl)",
            Self::Ttl4FakeMultisplit => "Düşük TTL (TTL=4) Sahte Paket + Bölme",
            Self::WssizeMultidisorder => "TCP Pencere Küçültme (WSSize) + Sıra Değiştirme",
            Self::DatanoackFakeDisorder => "Tam Kapsamlı Agresif (DataNoAck + PadEncap)",
        }
    }

    pub fn fallback_strategy(self) -> Strategy {
        match self {
            Self::MultisplitSni
            | Self::FakeMultisplitBadseq
            | Self::FakeMultisplitMd5sig
            | Self::FakeAutottlMultisplit
            | Self::FakedsplitBadseq
            | Self::HostfakesplitCloudflare
            | Self::SeqovlMultisplit
            | Self::Ttl4FakeMultisplit => Strategy::Split,
            Self::MultidisorderMidsld
            | Self::FakeMultidisorderBadseq
            | Self::FakeMultidisorderMd5sig
            | Self::FakeAutottlMultidisorder
            | Self::FakeddisorderBadseqMd5
            | Self::WssizeMultidisorder
            | Self::DatanoackFakeDisorder => Strategy::Disorder,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuicMode {
    #[default]
    Block,
    Desync,
    Off,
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
    Google,
    AdGuard,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Profile {
    pub engine: EngineKind,
    pub traffic_mode: TrafficMode,
    pub applications: bool,
    pub strategy: Strategy,
    pub dpi_method: Option<DpiMethod>,
    pub quic_mode: QuicMode,
    pub isp: String,
    pub services: BTreeSet<String>,
    pub domains: BTreeSet<Domain>,
    pub dns: DnsMode,
    pub dns_provider: DnsProvider,
    pub dns_only: bool,
    pub wireguard: bool,
    pub openvpn: bool,
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            engine: EngineKind::default(),
            traffic_mode: TrafficMode::Legacy,
            applications: false,
            strategy: Strategy::default(),
            dpi_method: None,
            quic_mode: QuicMode::default(),
            isp: "other".into(),
            services: ["discord".into(), "roblox".into()].into(),
            domains: BTreeSet::new(),
            dns: DnsMode::Off,
            dns_provider: DnsProvider::default(),
            dns_only: false,
            wireguard: false,
            openvpn: false,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ProfileError {
    #[error("En az bir servis veya alan adı seçin")]
    Empty,
    #[error("WireGuard ve OpenVPN aynı anda etkinleştirilemez")]
    ConflictingTunnels,
    #[error("Sadece DNS modu için DoH veya DoT seçin")]
    DnsRequired,
    #[error("Seçilen servis veya internet sağlayıcısı bulunamadı")]
    UnknownProfile,
    #[error("Çok fazla alan adı seçildi")]
    TooManyDomains,
    #[error("İstek izin verilen boyutu aşıyor")]
    TooLarge,
    #[error("Geçersiz profil: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Geçersiz TOML profili: {0}")]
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

    pub fn activation(
        &self,
        catalog: &Catalog,
    ) -> Result<(DpiPlan, BTreeSet<Domain>), ProfileError> {
        if self.wireguard && self.openvpn {
            return Err(ProfileError::ConflictingTunnels);
        }
        if !catalog.isps.contains_key(&self.isp) {
            return Err(ProfileError::UnknownProfile);
        }
        if self.dns_only {
            if self.wireguard || self.openvpn {
                return Err(ProfileError::ConflictingTunnels);
            }
            if self.dns == DnsMode::Off {
                return Err(ProfileError::DnsRequired);
            }
            let needs_domains = self.traffic_mode != TrafficMode::System;
            let domains = match self.selected_domains(catalog) {
                Err(ProfileError::Empty) if !needs_domains => BTreeSet::new(),
                result => result?,
            };
            return Ok((DpiPlan::DnsOnly, domains));
        }
        let needs_domains = self.wireguard
            || self.traffic_mode == TrafficMode::Legacy
            || (self.traffic_mode == TrafficMode::Split
                && (!self.applications || self.dns != DnsMode::Off || self.openvpn));
        let domains = match self.selected_domains(catalog) {
            Err(ProfileError::Empty) if !needs_domains => BTreeSet::new(),
            result => result?,
        };
        let plan = match self.traffic_mode {
            TrafficMode::Legacy => DpiPlan::Legacy(self.engine),
            TrafficMode::Split => DpiPlan::Split {
                services: !domains.is_empty(),
                applications: self.applications,
            },
            TrafficMode::System => DpiPlan::System,
        };
        Ok((plan, domains))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DnsMode, DpiMethod, DpiPlan, MAX_REQUEST_BYTES, Profile, ProfileError, TrafficMode,
    };
    use crate::profiles::Catalog;

    #[test]
    fn scope_choices_are_accepted_over_ipc() {
        assert!(Profile::from_request(r#"{"traffic_mode":"system","services":[]}"#).is_ok());
        assert!(
            Profile::from_request(r#"{"traffic_mode":"split","services":[],"applications":true}"#)
                .is_ok()
        );
        assert!(
            Profile::from_request(
                r#"{"traffic_mode":"system","dpi_method":"fake_multidisorder_badseq","openvpn":true,"services":[]}"#
            )
            .is_ok()
        );
    }

    #[test]
    fn split_never_falls_back_to_system_scope() {
        let catalog = Catalog::built_in();
        let mut profile = Profile {
            traffic_mode: TrafficMode::Split,
            ..Profile::default()
        };
        assert_eq!(
            profile.activation(&catalog).unwrap().0,
            DpiPlan::Split {
                services: true,
                applications: false
            }
        );
        profile.applications = true;
        assert_eq!(
            profile.activation(&catalog).unwrap().0,
            DpiPlan::Split {
                services: true,
                applications: true
            }
        );
        profile.services.clear();
        assert_eq!(
            profile.activation(&catalog).unwrap(),
            (
                DpiPlan::Split {
                    services: false,
                    applications: true
                },
                Default::default()
            )
        );
        profile.applications = false;
        assert!(matches!(
            profile.activation(&catalog),
            Err(ProfileError::Empty)
        ));
        profile.dns = DnsMode::Dot;
        assert!(matches!(
            profile.activation(&catalog),
            Err(ProfileError::Empty)
        ));
        profile.traffic_mode = TrafficMode::System;
        assert_eq!(profile.activation(&catalog).unwrap().0, DpiPlan::System);
        profile.openvpn = true;
        assert_eq!(profile.activation(&catalog).unwrap().0, DpiPlan::System);
        profile.wireguard = true;
        assert!(matches!(
            profile.activation(&catalog),
            Err(ProfileError::ConflictingTunnels)
        ));
        profile.openvpn = false;
        assert!(matches!(
            profile.activation(&catalog),
            Err(ProfileError::Empty)
        ));
        assert_eq!(DpiMethod::ALL.len(), 15);
    }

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
