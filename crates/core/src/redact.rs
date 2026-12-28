use std::net::{Ipv4Addr, Ipv6Addr};

pub const MAX_DIAGNOSTICS_BYTES: usize = 32 * 1024;

const PRESERVED_TECHNICAL_NAMES: &[&str] = &[
    "spodpi-daemon.service",
    "spodpi-boot.service",
    "spodpi-app.slice",
    "spodpi-offline.slice",
    "spodpi.slice",
    "dbus.service",
    "systemd-resolved.service",
    "networkmanager.service",
    "io.github.spodpi.spodpi",
    "io.github.spodpi.spodpi1",
    "io.github.spodpi.spodpi.manage",
    "io.github.spodpi.spodpi.desktop",
    "proxy.pac",
    "settings.toml",
    "engines.toml",
    "iptables.toml",
    "wireguard.toml",
    "boot-profile.json",
    "index.json",
];

const SECRET_KEYS: &[&str] = &[
    "privatekey",
    "private_key",
    "presharedkey",
    "preshared_key",
    "password",
    "passwd",
    "pass",
    "secret",
    "token",
    "auth",
    "authorization",
    "apikey",
    "api_key",
    "bearer",
    "pbk",
    "sid",
    "uuid",
    "credential",
    "obfs-password",
    "obfs_password",
    "key",
];

/// Günlük veya hata mesajları için URL içindeki kullanıcı bilgisi, yol, sorgu ve parçayı temizler.
pub fn redact_url_for_log(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return "<gecersiz-url>".into();
    };
    if !scheme
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        || scheme.is_empty()
    {
        return "<gecersiz-url>".into();
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, hp)| hp)
        .trim();
    if host_port.is_empty() {
        return format!("{scheme}://<gizli>");
    }
    format!("{}://{}", scheme.to_ascii_lowercase(), host_port)
}

/// Paylaşılabilir tanılama raporları ve günlükler için hassas bilgileri maskeler.
pub fn redact_diagnostics(input: &str) -> String {
    let mut sanitized = String::with_capacity(input.len().min(MAX_DIAGNOSTICS_BYTES));
    for line in input.lines() {
        if !sanitized.is_empty() {
            sanitized.push('\n');
        }
        let redacted_line = redact_line(line);
        if sanitized.len() + redacted_line.len() > MAX_DIAGNOSTICS_BYTES {
            let remaining = MAX_DIAGNOSTICS_BYTES.saturating_sub(sanitized.len());
            if remaining > 0 {
                let mut end = remaining;
                while end > 0 && !redacted_line.is_char_boundary(end) {
                    end -= 1;
                }
                sanitized.push_str(&redacted_line[..end]);
            }
            sanitized.push_str("\n... [rapor boyut sınırı nedeniyle kısaltıldı]");
            break;
        }
        sanitized.push_str(&redacted_line);
    }
    sanitized
}

fn strip_control_chars(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // Strip ANSI CSI sequences like \x1b[31m
            if chars.peek() == Some(&'[') {
                chars.next();
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            continue;
        }
        if c == '\t' || !c.is_control() {
            out.push(c);
        }
    }
    out
}

fn redact_line(raw: &str) -> String {
    let clean = strip_control_chars(raw);
    let mut out = String::with_capacity(clean.len());
    let mut chars = clean.char_indices().peekable();

    while let Some((start, ch)) = chars.peek().copied() {
        if ch.is_whitespace() {
            out.push(ch);
            chars.next();
            continue;
        }
        let mut end = clean.len();
        while let Some((idx, c)) = chars.peek().copied() {
            if c.is_whitespace() {
                end = idx;
                break;
            }
            chars.next();
        }
        let token = &clean[start..end];
        out.push_str(&redact_token(token));
    }
    out
}

fn is_punct_wrap(c: char) -> bool {
    matches!(
        c,
        '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '<' | '>'
    )
}

fn redact_token(token: &str) -> String {
    // 1. Keep leading/trailing punctuation wrappers except brackets around IPv6
    let (prefix, core, suffix) = split_wrappers(token);
    if core.is_empty() {
        return token.to_owned();
    }

    // 2. Share URIs & HTTP/HTTPS URLs
    let lower = core.to_ascii_lowercase();
    if lower.starts_with("vless://")
        || lower.starts_with("trojan://")
        || lower.starts_with("ss://")
        || lower.starts_with("hy2://")
        || lower.starts_with("hysteria2://")
    {
        return format!("{prefix}<uri-gizlendi>{suffix}");
    }
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return format!("{prefix}<url-gizlendi>{suffix}");
    }

    // 3. Home directory paths (/home/<user>/..., /Users/<user>/..., /root/...)
    if let Some(redacted_path) = redact_home_path(core) {
        return format!("{prefix}{redacted_path}{suffix}");
    }

    // 4. Key=Value or Key:Value secret pairs
    if let Some(redacted_kv) = redact_key_value(core) {
        return format!("{prefix}{redacted_kv}{suffix}");
    }

    // 5. Bare IPv4 / IPv4:port / IPv4/prefix
    if is_ipv4_like(core) {
        return format!("{prefix}<ipv4>{suffix}");
    }

    // 6. Bare IPv6 / [IPv6]:port / IPv6/prefix
    if is_ipv6_like(core) || is_ipv6_like(token) {
        if is_ipv6_like(token) {
            return "<ipv6>".into();
        }
        return format!("{prefix}<ipv6>{suffix}");
    }

    // 7. Preserved technical identifiers (unit names, DBus names, config filenames)
    let core_trim_dot = core.trim_end_matches('.');
    if PRESERVED_TECHNICAL_NAMES.contains(&core_trim_dot.to_ascii_lowercase().as_str()) {
        return token.to_owned();
    }

    // 8. Email / user@host
    if let Some((_, host)) = core.split_once('@')
        && (is_domain_like(host) || is_ipv4_like(host) || is_ipv6_like(host))
    {
        return format!("{prefix}<adres-gizlendi>{suffix}");
    }

    // 9. Long opaque tokens (hex/base64/uuid >= 20 chars)
    if is_opaque_secret_token(core) {
        return format!("{prefix}<belirtec>{suffix}");
    }

    // 10. Domain names (including host:port)
    let host_part = core
        .rsplit_once(':')
        .and_then(|(h, p)| p.parse::<u16>().ok().map(|_| h))
        .unwrap_or(core_trim_dot);
    if is_domain_like(host_part)
        && !PRESERVED_TECHNICAL_NAMES.contains(&host_part.to_ascii_lowercase().as_str())
    {
        return format!("{prefix}<alan-adi>{suffix}");
    }

    token.to_owned()
}

fn split_wrappers(token: &str) -> (&str, &str, &str) {
    let bytes = token.as_bytes();
    let mut start = 0;
    while start < bytes.len() {
        let ch = token[start..].chars().next().unwrap();
        if is_punct_wrap(ch) {
            start += ch.len_utf8();
        } else {
            break;
        }
    }
    let mut end = token.len();
    while end > start {
        let ch = token[..end].chars().next_back().unwrap();
        if is_punct_wrap(ch) || ch == '.' && token[start..end].ends_with("..") {
            end -= ch.len_utf8();
        } else {
            break;
        }
    }
    (&token[..start], &token[start..end], &token[end..])
}

fn redact_home_path(s: &str) -> Option<String> {
    for prefix in ["/home/", "/Users/"] {
        if let Some(pos) = s.find(prefix) {
            let before = &s[..pos];
            let after = &s[pos + prefix.len()..];
            let rest = after.find('/').map(|slash| &after[slash..]).unwrap_or("");
            let sanitized_rest = if rest.is_empty() { "" } else { "/<yol>" };
            return Some(format!("{before}{prefix}<kullanici>{sanitized_rest}"));
        }
    }
    if let Some(pos) = s.find("/root/") {
        let before = &s[..pos];
        return Some(format!("{before}/root/<yol>"));
    }
    None
}

fn redact_key_value(s: &str) -> Option<String> {
    for sep in ['=', ':'] {
        if let Some((key, val)) = s.split_once(sep) {
            let key_norm = key
                .trim_start_matches('-')
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                .to_ascii_lowercase();
            if !val.is_empty() && SECRET_KEYS.contains(&key_norm.as_str()) {
                return Some(format!("{key}{sep}<gizli>"));
            }
            if !val.is_empty() && key_norm.ends_with("token") || key_norm.ends_with("secret") {
                return Some(format!("{key}{sep}<gizli>"));
            }
            if !val.is_empty() {
                if let Some(hp) = redact_home_path(val) {
                    return Some(format!("{key}{sep}{hp}"));
                }
                let lower_val = val.to_ascii_lowercase();
                if lower_val.starts_with("http://") || lower_val.starts_with("https://") {
                    return Some(format!("{key}{sep}<url-gizlendi>"));
                }
                if lower_val.starts_with("vless://")
                    || lower_val.starts_with("trojan://")
                    || lower_val.starts_with("ss://")
                    || lower_val.starts_with("hy2://")
                    || lower_val.starts_with("hysteria2://")
                {
                    return Some(format!("{key}{sep}<uri-gizlendi>"));
                }
                if is_ipv4_like(val) {
                    return Some(format!("{key}{sep}<ipv4>"));
                }
                if is_ipv6_like(val) {
                    return Some(format!("{key}{sep}<ipv6>"));
                }
                if is_opaque_secret_token(val) {
                    return Some(format!("{key}{sep}<belirtec>"));
                }
                let host_part = val
                    .rsplit_once(':')
                    .and_then(|(h, p)| p.parse::<u16>().ok().map(|_| h))
                    .unwrap_or(val.trim_end_matches('.'));
                if is_domain_like(host_part)
                    && !PRESERVED_TECHNICAL_NAMES.contains(&host_part.to_ascii_lowercase().as_str())
                {
                    return Some(format!("{key}{sep}<alan-adi>"));
                }
            }
        }
    }
    None
}

fn is_ipv4_like(s: &str) -> bool {
    let s = s.trim_end_matches('.');
    if s.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    if let Some((ip, mask)) = s.split_once('/')
        && ip.parse::<Ipv4Addr>().is_ok()
        && mask.parse::<u8>().is_ok_and(|m| m <= 32)
    {
        return true;
    }
    if let Some((ip, port)) = s.rsplit_once(':')
        && ip.parse::<Ipv4Addr>().is_ok()
        && port.parse::<u16>().is_ok()
    {
        return true;
    }
    false
}

fn is_ipv6_like(s: &str) -> bool {
    if !s.contains(':') {
        return false;
    }
    let trimmed = s.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';'));
    if trimmed.parse::<Ipv6Addr>().is_ok() {
        return true;
    }
    if let Some(inner) = trimmed.strip_prefix('[')
        && let Some((ip, rest)) = inner.split_once(']')
        && ip.parse::<Ipv6Addr>().is_ok()
    {
        if rest.is_empty() {
            return true;
        }
        if let Some(port) = rest.strip_prefix(':')
            && port.parse::<u16>().is_ok()
        {
            return true;
        }
    }
    if let Some((ip, mask)) = trimmed.split_once('/')
        && ip.parse::<Ipv6Addr>().is_ok()
        && mask.parse::<u8>().is_ok_and(|m| m <= 128)
    {
        return true;
    }
    false
}

fn is_opaque_secret_token(s: &str) -> bool {
    // UUID format 8-4-4-4-12
    if s.len() == 36 {
        let parts: Vec<&str> = s.split('-').collect();
        if parts.len() == 5
            && parts[0].len() == 8
            && parts[1].len() == 4
            && parts[2].len() == 4
            && parts[3].len() == 4
            && parts[4].len() == 12
            && parts
                .iter()
                .all(|p| p.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return true;
        }
    }
    if s.len() < 20 {
        return false;
    }
    // Must not look like a normal hyphenated English/Turkish word or path
    if s.contains('/') || s.contains('.') {
        return false;
    }
    let allowed = s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-'));
    if !allowed {
        return false;
    }
    let has_digit = s.bytes().any(|b| b.is_ascii_digit());
    let has_alpha = s.bytes().any(|b| b.is_ascii_alphabetic());
    let has_mixed_case =
        s.bytes().any(|b| b.is_ascii_uppercase()) && s.bytes().any(|b| b.is_ascii_lowercase());
    let all_hex = s.bytes().all(|b| b.is_ascii_hexdigit());
    (has_digit && has_alpha) || has_mixed_case || (all_hex && s.len() >= 24)
}

fn is_domain_like(s: &str) -> bool {
    if s.len() < 4 || s.len() > 253 || s.contains('/') || s.contains('\\') {
        return false;
    }
    let Some((prefix, tld)) = s.rsplit_once('.') else {
        return false;
    };
    if prefix.is_empty() || tld.len() < 2 || tld.len() > 24 {
        return false;
    }
    if !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    // Avoid redacting Rust/system error tokens like e.g. file extensions such as `.rs`, `.toml`, `.json`, `.log`, `.service`, `.slice`, `.conf`, `.ovpn`, `.txt`, `.sh`, `.deb`, `.rpm`
    let tld_lower = tld.to_ascii_lowercase();
    if matches!(
        tld_lower.as_str(),
        "rs" | "toml"
            | "json"
            | "log"
            | "service"
            | "slice"
            | "conf"
            | "ovpn"
            | "txt"
            | "sh"
            | "deb"
            | "rpm"
            | "png"
            | "svg"
            | "pac"
            | "pem"
            | "sig"
            | "key"
            | "lock"
            | "nix"
            | "spec"
            | "patch"
            | "desktop"
            | "policy"
            | "ftl"
    ) {
        return false;
    }
    s.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

#[cfg(test)]
mod tests {
    use super::{redact_diagnostics, redact_url_for_log};

    #[test]
    fn redacts_secrets_ips_domains_paths_and_controls_while_keeping_status_codes() {
        let raw = "HTTP 503 hatası: /home/testuser/.config/spodpi/settings.toml\n\
                   token=abc12345 pbk=ShortKey99 host=secret.example.com\n\
                   ip4=198.51.100.42 ip6=2001:db8::42\n\
                   uri=vless://550e8400-e29b-41d4-a716-446655440000@vpn.example.org:443?pbk=xyz\n\
                   unit spodpi-daemon.service exit=1\x07\x1b[31m";
        let out = redact_diagnostics(raw);
        assert!(out.contains("HTTP 503"), "{out}");
        assert!(out.contains("spodpi-daemon.service"), "{out}");
        assert!(!out.contains("testuser"), "{out}");
        assert!(!out.contains("abc12345"), "{out}");
        assert!(!out.contains("ShortKey99"), "{out}");
        assert!(!out.contains("secret.example.com"), "{out}");
        assert!(!out.contains("198.51.100.42"), "{out}");
        assert!(!out.contains("2001:db8::42"), "{out}");
        assert!(!out.contains("550e8400"), "{out}");
        assert!(!out.contains("vpn.example.org"), "{out}");
        assert!(
            !out.chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t')
        );
    }

    #[test]
    fn redacts_url_credentials_and_query_for_logs() {
        assert_eq!(
            redact_url_for_log(
                "https://user:pass@lists.example.com:8443/secret/list.txt?token=123#frag"
            ),
            "https://lists.example.com:8443"
        );
        assert_eq!(redact_url_for_log("not-a-url"), "<gecersiz-url>");
    }
}
