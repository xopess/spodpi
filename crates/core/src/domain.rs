use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Domain(String);

#[derive(Debug, thiserror::Error)]
#[error("invalid fully qualified domain name")]
pub struct InvalidDomain;

impl Domain {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn matches(&self, candidate: &Self) -> bool {
        candidate == self
            || candidate
                .0
                .strip_suffix(&self.0)
                .is_some_and(|prefix| prefix.ends_with('.'))
    }
}

impl FromStr for Domain {
    type Err = InvalidDomain;

    fn from_str(value: &str) -> Result<Self, InvalidDomain> {
        if value.len() > 1024 || value.trim() != value || value.is_empty() {
            return Err(InvalidDomain);
        }
        let value = value.strip_suffix('.').unwrap_or(value);
        let ascii = idna::domain_to_ascii_strict(value).map_err(|_| InvalidDomain)?;
        let (_, suffix) = ascii.rsplit_once('.').ok_or(InvalidDomain)?;
        if ascii.len() > 253
            || !suffix.bytes().any(|byte| byte.is_ascii_alphabetic())
            || ascii.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
        {
            return Err(InvalidDomain);
        }
        Ok(Self(ascii.to_ascii_lowercase()))
    }
}

impl TryFrom<String> for Domain {
    type Error = InvalidDomain;

    fn try_from(value: String) -> Result<Self, InvalidDomain> {
        value.parse()
    }
}

impl From<Domain> for String {
    fn from(value: Domain) -> Self {
        value.0
    }
}

impl fmt::Display for Domain {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::Domain;
    use proptest::prelude::*;

    #[test]
    fn domain_parser_rejects_hostlist_and_command_syntax() {
        for invalid in [
            "a.com\nb.com",
            "--hostlist=a.com",
            "https://a.com",
            "a.com:443",
            "127.0.0.1",
            "localhost",
            "*.a.com",
            " a.com",
            "a..com",
            "a.com/.",
            "evil.com;id",
            "a.com..",
            "^a.com",
            "",
            "a.com|id",
            "a.com$(id)",
            "a.com\x60id\x60",
            "a b.com",
            "a.com\t",
            "a.com\r\nb.com",
            "a.com\0",
        ] {
            assert!(invalid.parse::<Domain>().is_err(), "{invalid}");
        }
    }

    #[test]
    fn canonicalizes_and_matches_only_at_label_boundaries() {
        let domain: Domain = "Örnek.COM.".parse().unwrap();
        assert_eq!(domain.as_str(), "xn--rnek-4qa.com");
        assert_eq!(domain, "xn--rnek-4qa.com".parse::<Domain>().unwrap());
        let domain: Domain = "discord.com".parse().unwrap();
        assert!(domain.matches(&"cdn.discord.com".parse().unwrap()));
        assert!(!domain.matches(&"notdiscord.com".parse().unwrap()));
    }

    #[test]
    fn rejects_overlength_names_and_labels() {
        assert!(
            format!("{}.example", "a".repeat(64))
                .parse::<Domain>()
                .is_err()
        );
        assert!(
            format!("{}.example", "a.".repeat(130))
                .parse::<Domain>()
                .is_err()
        );
        assert!("x".repeat(1025).parse::<Domain>().is_err());
    }

    proptest! {
        #[test]
        fn arbitrary_domains_cannot_generate_a_hostlist_directive(input in any::<String>()) {
            if let Ok(domain) = input.parse::<Domain>() {
                let rendered = domain.as_str();
                prop_assert!(!rendered.starts_with(['-', '^', '#']));
                prop_assert!(rendered.bytes().all(|byte|
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-')));
                prop_assert_eq!(rendered.parse::<Domain>().unwrap(), domain);
            }
        }
    }
}
