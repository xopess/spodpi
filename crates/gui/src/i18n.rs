use fluent_bundle::{FluentBundle, FluentResource};

pub struct Strings(FluentBundle<FluentResource>);

impl Strings {
    pub fn new() -> Self {
        let resource = FluentResource::try_new(include_str!("../../../i18n/tr/main.ftl").into())
            .expect("the Turkish Fluent catalog must be valid");
        let mut bundle = FluentBundle::new(vec!["tr".parse().expect("valid Fluent locale")]);
        bundle
            .add_resource(resource)
            .expect("Fluent messages must be unique");
        Self(bundle)
    }

    pub fn get(&self, key: &str) -> String {
        self.0
            .get_message(key)
            .and_then(|message| message.value())
            .map_or_else(
                || key.to_owned(),
                |pattern| {
                    self.0
                        .format_pattern(pattern, None, &mut Vec::new())
                        .into_owned()
                },
            )
    }
}

#[cfg(test)]
mod tests {
    use super::Strings;

    #[test]
    fn network_limitations_are_explicit_in_turkish() {
        let strings = Strings::new();
        assert!(strings.get("wireguard-detail").contains("başka siteler"));
        assert!(strings.get("apps-udp-detail").contains("UDP"));
        assert!(
            strings
                .get("dns-networkmanager-only")
                .contains("systemd-resolved")
        );
        assert!(strings.get("dns-plain-resolv-conf").contains("resolv.conf"));
    }
}
