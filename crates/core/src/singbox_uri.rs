use std::collections::BTreeMap;
use std::net::IpAddr;

pub const MAX_SHARE_URI_BYTES: usize = 4096;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ShareProtocol {
    Vless {
        uuid: String,
        flow: Option<String>,
        security: VlessSecurity,
        transport: ShareTransport,
    },
    Trojan {
        password: String,
        sni: String,
        transport: ShareTransport,
    },
    Hysteria2 {
        password: String,
        sni: String,
        obfs: Option<(String, String)>,
    },
    Shadowsocks {
        method: String,
        password: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VlessSecurity {
    None,
    Tls {
        sni: String,
        fingerprint: Option<String>,
    },
    Reality {
        sni: String,
        public_key: String,
        short_id: String,
        fingerprint: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ShareTransport {
    Tcp,
    Ws { path: String, host: Option<String> },
    Grpc { service_name: String },
    Http { path: String, host: Option<String> },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedShareUri {
    pub scheme: String,
    pub server: String,
    pub port: u16,
    pub label: String,
    pub protocol: ShareProtocol,
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum ShareUriError {
    #[error("Bağlantı URI'si boş")]
    Empty,
    #[error("Bağlantı URI'si izin verilen uzunluğu aşıyor")]
    TooLong,
    #[error("Bağlantı URI'si geçersiz denetim karakteri içeriyor")]
    ControlChars,
    #[error("Desteklenmeyen bağlantı protokolü (vless, trojan, hy2, hysteria2, ss desteklenir)")]
    UnsupportedScheme,
    #[error("Geçersiz URI biçimi: {0}")]
    Malformed(String),
    #[error("Güvensiz TLS doğrulama kapatma seçeneği (insecure=1) reddedildi")]
    InsecureTlsDisallowed,
    #[error("Desteklenmeyen taşıma türü: {0}")]
    UnsupportedTransport(String),
    #[error("Desteklenmeyen Shadowsocks şifreleme yöntemi: {0}")]
    UnsupportedCipher(String),
}

const SUPPORTED_SS_METHODS: &[&str] = &[
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
];

pub fn parse_share_uri(raw: &str) -> Result<ParsedShareUri, ShareUriError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ShareUriError::Empty);
    }
    if trimmed.len() > MAX_SHARE_URI_BYTES {
        return Err(ShareUriError::TooLong);
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ShareUriError::ControlChars);
    }
    let (scheme_raw, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| ShareUriError::Malformed("protokol ayracı bulunamadı".into()))?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if !matches!(
        scheme.as_str(),
        "vless" | "trojan" | "hy2" | "hysteria2" | "ss"
    ) {
        return Err(ShareUriError::UnsupportedScheme);
    }

    let (without_frag, frag_raw) = match rest.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (rest, None),
    };
    let (authority_and_path, query_raw) = match without_frag.split_once('?') {
        Some((before, query)) => (before, Some(query)),
        None => (without_frag, None),
    };
    let authority = authority_and_path
        .split_once('/')
        .map_or(authority_and_path, |(a, _)| a);
    let params = parse_query(query_raw.unwrap_or(""))?;

    if matches!(
        params.get("insecure").map(String::as_str),
        Some("1" | "true" | "yes")
    ) || matches!(
        params.get("allowinsecure").map(String::as_str),
        Some("1" | "true" | "yes")
    ) {
        return Err(ShareUriError::InsecureTlsDisallowed);
    }

    let (server, port, protocol) = match scheme.as_str() {
        "vless" => {
            let (user_raw, host_port) = authority
                .rsplit_once('@')
                .ok_or_else(|| ShareUriError::Malformed("VLESS kullanıcı bilgisi eksik".into()))?;
            let uuid = percent_decode(user_raw)?;
            validate_uuid(&uuid)?;
            let (server, port) = parse_host_port(host_port)?;
            let security_raw = params
                .get("security")
                .map(String::as_str)
                .unwrap_or("none")
                .to_ascii_lowercase();
            let sni = params
                .get("sni")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| server.clone());
            validate_sni_or_host(&sni)?;
            let fp = params.get("fp").filter(|s| !s.is_empty()).cloned();
            let security = match security_raw.as_str() {
                "none" | "" => VlessSecurity::None,
                "tls" => VlessSecurity::Tls {
                    sni,
                    fingerprint: fp,
                },
                "reality" => {
                    let public_key = params
                        .get("pbk")
                        .filter(|s| !s.is_empty())
                        .cloned()
                        .ok_or_else(|| {
                            ShareUriError::Malformed(
                                "VLESS Reality için pbk parametresi zorunlu".into(),
                            )
                        })?;
                    let short_id = params.get("sid").cloned().unwrap_or_default();
                    VlessSecurity::Reality {
                        sni,
                        public_key,
                        short_id,
                        fingerprint: fp.unwrap_or_else(|| "chrome".into()),
                    }
                }
                other => {
                    return Err(ShareUriError::Malformed(format!(
                        "desteklenmeyen güvenlik türü: {other}"
                    )));
                }
            };
            let transport = parse_transport(&params)?;
            let flow = params.get("flow").filter(|s| !s.is_empty()).cloned();
            (
                server,
                port,
                ShareProtocol::Vless {
                    uuid,
                    flow,
                    security,
                    transport,
                },
            )
        }
        "trojan" => {
            let (user_raw, host_port) = authority
                .rsplit_once('@')
                .ok_or_else(|| ShareUriError::Malformed("Trojan parolası eksik".into()))?;
            let password = percent_decode(user_raw)?;
            if password.is_empty() {
                return Err(ShareUriError::Malformed("Trojan parolası boş".into()));
            }
            let (server, port) = parse_host_port(host_port)?;
            let sni = params
                .get("sni")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| server.clone());
            validate_sni_or_host(&sni)?;
            let transport = parse_transport(&params)?;
            (
                server,
                port,
                ShareProtocol::Trojan {
                    password,
                    sni,
                    transport,
                },
            )
        }
        "hy2" | "hysteria2" => {
            let (user_raw, host_port) = authority
                .rsplit_once('@')
                .ok_or_else(|| ShareUriError::Malformed("Hysteria2 parolası eksik".into()))?;
            let password = percent_decode(user_raw)?;
            if password.is_empty() {
                return Err(ShareUriError::Malformed("Hysteria2 parolası boş".into()));
            }
            let (server, port) = parse_host_port(host_port)?;
            let sni = params
                .get("sni")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| server.clone());
            validate_sni_or_host(&sni)?;
            let obfs = match params.get("obfs").map(String::as_str) {
                Some("salamander") => {
                    let obfs_pass = params
                        .get("obfs-password")
                        .filter(|s| !s.is_empty())
                        .cloned()
                        .ok_or_else(|| {
                            ShareUriError::Malformed(
                                "Hysteria2 salamander için obfs-password zorunlu".into(),
                            )
                        })?;
                    Some(("salamander".into(), obfs_pass))
                }
                Some("" | "none") | None => None,
                Some(other) => {
                    return Err(ShareUriError::Malformed(format!(
                        "desteklenmeyen Hysteria2 obfs türü: {other}"
                    )));
                }
            };
            (
                server,
                port,
                ShareProtocol::Hysteria2 {
                    password,
                    sni,
                    obfs,
                },
            )
        }
        "ss" => {
            let (method, password, server, port) = parse_shadowsocks_authority(authority)?;
            let method_lower = method.to_ascii_lowercase();
            if !SUPPORTED_SS_METHODS.contains(&method_lower.as_str()) {
                return Err(ShareUriError::UnsupportedCipher(method));
            }
            if password.is_empty() {
                return Err(ShareUriError::Malformed("Shadowsocks parolası boş".into()));
            }
            (
                server,
                port,
                ShareProtocol::Shadowsocks {
                    method: method_lower,
                    password,
                },
            )
        }
        _ => return Err(ShareUriError::UnsupportedScheme),
    };

    let default_label = format!("{}: {server}:{port}", scheme.to_ascii_uppercase());
    let label = match frag_raw {
        Some(f) if !f.is_empty() => {
            let decoded = percent_decode(f).unwrap_or_else(|_| f.to_owned());
            let clean: String = decoded
                .chars()
                .filter(|c| !c.is_control())
                .take(80)
                .collect();
            let clean = clean.trim();
            if clean.is_empty() {
                default_label
            } else {
                clean.to_owned()
            }
        }
        _ => default_label,
    };

    Ok(ParsedShareUri {
        scheme,
        server,
        port,
        label,
        protocol,
    })
}

fn parse_shadowsocks_authority(
    authority: &str,
) -> Result<(String, String, String, u16), ShareUriError> {
    if let Some((userinfo, host_port)) = authority.rsplit_once('@') {
        let (server, port) = parse_host_port(host_port)?;
        let decoded_user = percent_decode(userinfo)?;
        let creds = if decoded_user.contains(':') {
            decoded_user
        } else {
            decode_base64_utf8(&decoded_user)?
        };
        let (method, password) = creds.split_once(':').ok_or_else(|| {
            ShareUriError::Malformed("Shadowsocks yöntem:parola biçimi eksik".into())
        })?;
        Ok((method.to_owned(), password.to_owned(), server, port))
    } else {
        // Legacy full-base64: ss://base64(method:password@host:port)
        let decoded = decode_base64_utf8(authority)?;
        let (creds, host_port) = decoded
            .rsplit_once('@')
            .ok_or_else(|| ShareUriError::Malformed("Shadowsocks sunucu adresi eksik".into()))?;
        let (method, password) = creds.split_once(':').ok_or_else(|| {
            ShareUriError::Malformed("Shadowsocks yöntem:parola biçimi eksik".into())
        })?;
        let (server, port) = parse_host_port(host_port)?;
        Ok((method.to_owned(), password.to_owned(), server, port))
    }
}

fn parse_transport(params: &BTreeMap<String, String>) -> Result<ShareTransport, ShareUriError> {
    let kind = params
        .get("type")
        .map(String::as_str)
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    match kind.as_str() {
        "" | "tcp" | "raw" => Ok(ShareTransport::Tcp),
        "ws" => {
            let path = params
                .get("path")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| "/".into());
            let host = params.get("host").filter(|s| !s.is_empty()).cloned();
            Ok(ShareTransport::Ws { path, host })
        }
        "grpc" => {
            let service_name = params
                .get("servicename")
                .or_else(|| params.get("service_name"))
                .filter(|s| !s.is_empty())
                .cloned()
                .ok_or_else(|| {
                    ShareUriError::Malformed("gRPC taşıması için serviceName zorunlu".into())
                })?;
            Ok(ShareTransport::Grpc { service_name })
        }
        "http" | "h2" => {
            let path = params
                .get("path")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| "/".into());
            let host = params.get("host").filter(|s| !s.is_empty()).cloned();
            Ok(ShareTransport::Http { path, host })
        }
        other => Err(ShareUriError::UnsupportedTransport(other.to_owned())),
    }
}

fn parse_query(query: &str) -> Result<BTreeMap<String, String>, ShareUriError> {
    let mut map = BTreeMap::new();
    if query.is_empty() {
        return Ok(map);
    }
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(k)?.to_ascii_lowercase();
        let val = percent_decode(v)?;
        map.insert(key, val);
    }
    Ok(map)
}

pub fn parse_host_port(host_port: &str) -> Result<(String, u16), ShareUriError> {
    if host_port.is_empty() {
        return Err(ShareUriError::Malformed("sunucu adresi boş".into()));
    }
    let (host, port_str) = if let Some(rest) = host_port.strip_prefix('[') {
        let (ipv6, after) = rest
            .split_once(']')
            .ok_or_else(|| ShareUriError::Malformed("IPv6 köşeli parantezi kapanmamış".into()))?;
        let port_str = after
            .strip_prefix(':')
            .ok_or_else(|| ShareUriError::Malformed("port numarası eksik".into()))?;
        if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(ShareUriError::Malformed(
                "geçersiz IPv6 sunucu adresi".into(),
            ));
        }
        (ipv6.to_owned(), port_str)
    } else {
        let (h, p) = host_port
            .rsplit_once(':')
            .ok_or_else(|| ShareUriError::Malformed("port numarası eksik".into()))?;
        if h.contains(':') {
            return Err(ShareUriError::Malformed(
                "IPv6 adresleri köşeli parantez içinde yazılmalı".into(),
            ));
        }
        validate_sni_or_host(h)?;
        (h.to_ascii_lowercase(), p)
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| ShareUriError::Malformed("geçersiz port numarası".into()))?;
    if port == 0 {
        return Err(ShareUriError::Malformed("port 0 olamaz".into()));
    }
    Ok((host, port))
}

fn validate_sni_or_host(host: &str) -> Result<(), ShareUriError> {
    if host.is_empty() || host.len() > 253 {
        return Err(ShareUriError::Malformed("geçersiz sunucu adı".into()));
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    if host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return Ok(());
    }
    Err(ShareUriError::Malformed("geçersiz sunucu adı".into()))
}

fn validate_uuid(uuid: &str) -> Result<(), ShareUriError> {
    let parts: Vec<&str> = uuid.split('-').collect();
    if uuid.len() == 36
        && parts.len() == 5
        && parts[0].len() == 8
        && parts[1].len() == 4
        && parts[2].len() == 4
        && parts[3].len() == 4
        && parts[4].len() == 12
        && parts
            .iter()
            .all(|p| p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Ok(());
    }
    Err(ShareUriError::Malformed(
        "VLESS UUID biçimi geçersiz (8-4-4-4-12 hex bekleniyor)".into(),
    ))
}

pub fn percent_decode(input: &str) -> Result<String, ShareUriError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ShareUriError::Malformed("eksik yüzde kodlaması".into()));
            }
            let hi = hex_val(bytes[i + 1])
                .ok_or_else(|| ShareUriError::Malformed("geçersiz yüzde kodlaması".into()))?;
            let lo = hex_val(bytes[i + 2])
                .ok_or_else(|| ShareUriError::Malformed("geçersiz yüzde kodlaması".into()))?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| ShareUriError::Malformed("geçersiz UTF-8 yüzde kodlaması".into()))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_base64_utf8(input: &str) -> Result<String, ShareUriError> {
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => continue,
            _ => {
                return Err(ShareUriError::Malformed(
                    "Shadowsocks Base64 kimlik bilgisi geçersiz".into(),
                ));
            }
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    let mut i = 0;
    while i + 1 < vals.len() {
        let a = vals[i];
        let b = vals[i + 1];
        out.push((a << 2) | (b >> 4));
        if i + 2 < vals.len() {
            let c = vals[i + 2];
            out.push((b << 4) | (c >> 2));
            if i + 3 < vals.len() {
                let d = vals[i + 3];
                out.push((c << 6) | d);
            }
        }
        i += 4;
    }
    String::from_utf8(out)
        .map_err(|_| ShareUriError::Malformed("Shadowsocks Base64 UTF-8 çözülemedi".into()))
}

#[cfg(test)]
mod tests {
    use super::{ShareProtocol, ShareTransport, ShareUriError, VlessSecurity, parse_share_uri};

    #[test]
    fn parses_vless_reality_ws_and_ipv6() {
        let uri = "vless://550e8400-e29b-41d4-a716-446655440000@[2001:db8::1]:443?security=reality&pbk=TESTKEY123&sni=cdn.example.com&type=ws&path=%2Fws&host=ws.example.com#Benim%20Sunucu";
        let parsed = parse_share_uri(uri).unwrap();
        assert_eq!(parsed.server, "2001:db8::1");
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.label, "Benim Sunucu");
        assert!(matches!(
            parsed.protocol,
            ShareProtocol::Vless {
                security: VlessSecurity::Reality { .. },
                transport: ShareTransport::Ws { .. },
                ..
            }
        ));
    }

    #[test]
    fn rejects_invalid_uuid_missing_pbk_insecure_tls_and_bad_transport() {
        assert!(parse_share_uri("vless://not-a-uuid@example.com:443").is_err());
        assert!(
            parse_share_uri(
                "vless://550e8400-e29b-41d4-a716-446655440000@example.com:443?security=reality"
            )
            .is_err()
        );
        assert_eq!(
            parse_share_uri("hy2://pass%40123@example.com:443?insecure=1"),
            Err(ShareUriError::InsecureTlsDisallowed)
        );
        assert!(matches!(
            parse_share_uri(
                "vless://550e8400-e29b-41d4-a716-446655440000@example.com:443?type=kcp"
            ),
            Err(ShareUriError::UnsupportedTransport(_))
        ));
    }

    #[test]
    fn decodes_percent_encoded_trojan_and_hy2_passwords_and_ss() {
        let tr = parse_share_uri("trojan://p%40ss%3A1@example.com:443?sni=example.com").unwrap();
        assert!(matches!(
            tr.protocol,
            ShareProtocol::Trojan { ref password, .. } if password == "p@ss:1"
        ));
        let ss = parse_share_uri("ss://YWVzLTI1Ni1nY206c2VjcmV0@example.com:8388#SS").unwrap();
        assert!(matches!(
            ss.protocol,
            ShareProtocol::Shadowsocks { ref method, ref password } if method == "aes-256-gcm" && password == "secret"
        ));
    }
}
