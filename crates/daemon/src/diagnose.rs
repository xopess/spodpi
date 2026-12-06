use crate::process;
use regex::{Captures, Regex};
use std::{collections::BTreeSet, net::Ipv6Addr, sync::LazyLock};

static SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r#"(?im)(\b(?:private[_ -]?key|public[_ -]?key|preshared[_ -]?key|api[_ -]?key|token|password|authorization|secret)\b["']?[ \t]*[:=][ \t]*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\r\n]+)"#,
).unwrap()
});
static PEM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)-----BEGIN [^-]+-----.*?-----END [^-]+-----").unwrap());
static LONG_TOKEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[a-zA-Z0-9_+/-]{32,}={0,2}").unwrap());
static MAC: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:[a-f0-9]{2}:){5}[a-f0-9]{2}\b").unwrap());
static IPV6: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)[0-9a-f.]*:[0-9a-f:.]*:[0-9a-f:.]*(?:%[a-z0-9_-]+)?").unwrap()
});
static IPV4: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b").unwrap());
static HOME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"/(?:home|run/user)/[^/\s"':,;]+"#).unwrap());
static ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b((?:u|g)id=)[0-9]+\b").unwrap());
static DOMAIN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]*\b").unwrap());
static CONTROL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\x00-\x08\x0b-\x1f\x7f]").unwrap());

fn redact(input: &str, identities: &[String]) -> String {
    let text = CONTROL.replace_all(input, "");
    let text = PEM.replace_all(&text, "[anahtar]");
    let text = SECRET.replace_all(&text, "${1}[gizli]");
    let text = MAC.replace_all(&text, "[mac]");
    let text = IPV6.replace_all(&text, |capture: &Captures<'_>| {
        let candidate = &capture[0];
        let address = candidate.split('%').next().unwrap_or(candidate);
        if address.parse::<Ipv6Addr>().is_ok() {
            "[ipv6]".to_owned()
        } else {
            candidate.to_owned()
        }
    });
    let text = IPV4.replace_all(&text, "[ipv4]");
    let text = HOME.replace_all(&text, "[oturum-dizini]");
    let text = ID.replace_all(&text, "${1}[kimlik]");
    let text = DOMAIN.replace_all(&text, "[alan]");
    let text = LONG_TOKEN.replace_all(&text, "[uzun-değer]");
    let mut redacted = text.into_owned();
    for identity in identities {
        let pattern = Regex::new(&format!(r"(?i)\b{}\b", regex::escape(identity)))
            .expect("escaped identity is valid");
        redacted = pattern.replace_all(&redacted, "[kimlik]").into_owned();
    }
    redacted
}

async fn identities() -> Vec<String> {
    let mut names = BTreeSet::new();
    if let Ok(output) = process::run("uname", &["-n"]).await {
        names.insert(String::from_utf8_lossy(&output).trim().to_owned());
    }
    if let Ok(data) = std::fs::read_to_string("/etc/passwd") {
        for line in data.lines() {
            let mut fields = line.split(':');
            let (Some(name), Some(uid)) = (fields.next(), fields.nth(1)) else {
                continue;
            };
            if uid
                .parse::<u32>()
                .is_ok_and(|uid| (1000..65534).contains(&uid))
            {
                names.insert(name.to_owned());
            }
        }
    }
    for key in ["USER", "LOGNAME", "HOSTNAME"] {
        if let Ok(value) = std::env::var(key) {
            names.insert(value);
        }
    }
    names
        .into_iter()
        .filter(|value| !value.is_empty())
        .collect()
}

pub async fn report() {
    let identities = identities().await;
    println!(
        "=== Spodpi destek çıktısı ===\nSürüm {}",
        env!("CARGO_PKG_VERSION")
    );
    let commands: &[(&str, &str, &[&str])] = &[
        ("Çekirdek", "uname", &["-sr"]),
        (
            "Sistem servisi",
            "systemctl",
            &[
                "show",
                "spodpi-daemon.service",
                "-p",
                "LoadState",
                "-p",
                "ActiveState",
                "-p",
                "SubState",
                "-p",
                "Result",
            ],
        ),
        (
            "DNS servisleri",
            "systemctl",
            &[
                "is-active",
                "systemd-resolved.service",
                "NetworkManager.service",
            ],
        ),
        (
            "Son hizmet günlükleri",
            "journalctl",
            &[
                "--no-pager",
                "--output=cat",
                "-n",
                "60",
                "-u",
                "spodpi-daemon.service",
            ],
        ),
    ];
    for (section, program, arguments) in commands {
        println!("\n--- {section} ---");
        match process::output(program, arguments).await {
            Ok(output) if !output.stdout.is_empty() => {
                let data = String::from_utf8_lossy(&output.stdout);
                println!("{}", redact(&data, &identities).trim());
            }
            _ => println!("Bilgi bu kullanıcıyla okunamadı."),
        }
    }
    println!("\n=== Çıktı sonu ===");
}

#[cfg(test)]
mod tests {
    use super::redact;

    #[test]
    fn masks_addresses_users_hosts_and_keys() {
        let fixture = "alice laptop-name /home/alice/test uid=1000 192.0.2.4 [2001:db8::4]:443 fe80::3%wlan0 aa:bb:cc:dd:ee:ff private.example\nPrivateKey = ZmFrZS1rZXktbG9uZy1lbm91Z2g=\nAuthorization: Bearer short-secret\n";
        let redacted = redact(fixture, &["alice".into(), "laptop-name".into()]);
        for secret in [
            "alice",
            "laptop-name",
            "1000",
            "192.0.2.4",
            "2001:db8",
            "wlan0",
            "aa:bb",
            "private.example",
            "ZmFr",
            "short-secret",
        ] {
            assert!(!redacted.contains(secret), "leaked {secret}: {redacted}");
        }
        for marker in ["[kimlik]", "[ipv4]", "[ipv6]", "[mac]", "[alan]", "[gizli]"] {
            assert!(redacted.contains(marker), "{marker}");
        }
        println!("Diagnostic fixture has no original IP, hostname, username or key.");
    }
}
