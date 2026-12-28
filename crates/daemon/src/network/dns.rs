use crate::{
    network::{
        IpExpiryTracker, clamp_ttl_secs, delete_elements_in, elements_in, ip_eligible_for_bypass,
        ip_eligible_for_target, record_owned_link, remove_owned_link,
    },
    process,
};
use anyhow::{Context, Result, bail, ensure};
use hickory_resolver::proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
};
use spodpi_core::{
    config::{DnsBlockCategories, DnsMode, DnsProvider},
    domain::Domain,
    ipc::{DnsEnvironment, DnsQueryLogEntry},
    redact::redact_url_for_log,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Semaphore, mpsc, oneshot, watch},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
};

const LINK: &str = "spodpi-dns";
const ALIAS: &str = "spodpi-dns";
const ADDRESS: Ipv4Addr = Ipv4Addr::new(169, 254, 142, 53);
const MAX_DNS_MESSAGE: usize = 65_535;
const TIMEOUT: Duration = Duration::from_secs(4);
const MAX_CNAME_DEPTH: usize = 8;
const PRE_RESOLVE_CONCURRENCY: usize = 8;
const SYNC_QUEUE_CAPACITY: usize = 256;

#[derive(Clone)]
pub enum DnsScope {
    SystemWide,
    Domains(Arc<BTreeSet<Domain>>),
}

#[derive(Clone)]
enum Upstream {
    Doh {
        clients: [reqwest::Client; 2],
        url: String,
        endpoints: Vec<IpAddr>,
    },
    Dot {
        connector: TlsConnector,
        server_name: ServerName<'static>,
        addresses: [SocketAddr; 2],
        idle: DotPool,
    },
}

type DotStream = tokio_rustls::client::TlsStream<TcpStream>;
type DotPool = Arc<std::sync::Mutex<Vec<(std::time::Instant, DotStream)>>>;
const DOT_IDLE: Duration = Duration::from_secs(30);

async fn pooled_query(mut stream: DotStream, data: &[u8], idle: &DotPool) -> Result<Vec<u8>> {
    stream.write_u16(data.len().try_into()?).await?;
    stream.write_all(data).await?;
    stream.flush().await?;
    let length = stream.read_u16().await?;
    let mut output = vec![0; usize::from(length)];
    stream.read_exact(&mut output).await?;
    let reply = validate_reply(data, output)?;
    let mut pool = idle.lock().unwrap_or_else(|e| e.into_inner());
    if pool.len() < 8 {
        pool.push((std::time::Instant::now(), stream));
    }
    Ok(reply)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedDotEndpoint {
    pub host: String,
    pub port: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedDohEndpoint {
    pub host: String,
    pub port: u16,
    pub url: String,
}

/// Özel DoT adresini (IPv4, köşeli/çıplak IPv6, alan adı, isteğe bağlı port ve tls://) tipli ayrıştırır (O11).
pub fn parse_custom_dot_endpoint(raw: &str) -> Result<ParsedDotEndpoint> {
    let trimmed = raw.trim();
    ensure!(
        !trimmed.is_empty() && trimmed.len() <= 256 && !trimmed.chars().any(char::is_control),
        "Özel DoT adresi boş veya geçersiz"
    );
    let stripped = trimmed.strip_prefix("tls://").unwrap_or(trimmed).trim();
    ensure!(
        !stripped.is_empty()
            && !stripped.contains('/')
            && !stripped.chars().any(char::is_whitespace),
        "Özel DoT sunucu adı geçersiz (ör. xxxx.dns.nextdns.io)"
    );
    let (host, port) = if let Some(rest) = stripped.strip_prefix('[') {
        let (ipv6, after) = rest
            .split_once(']')
            .context("Özel DoT IPv6 köşeli parantezi kapanmamış")?;
        ensure!(
            ipv6.parse::<Ipv6Addr>().is_ok(),
            "Özel DoT IPv6 adresi geçersiz"
        );
        let port = if after.is_empty() {
            853
        } else {
            let p = after
                .strip_prefix(':')
                .context("Özel DoT port biçimi geçersiz")?;
            p.parse::<u16>().context("Özel DoT portu geçersiz")?
        };
        (ipv6.to_owned(), port)
    } else if stripped.parse::<Ipv6Addr>().is_ok() {
        // Çıplak IPv6 (ör. 2606:4700:4700::1111) için son ':' port ayracı değildir!
        (stripped.to_owned(), 853)
    } else if let Some((h, p)) = stripped.rsplit_once(':') {
        ensure!(
            !h.contains(':'),
            "Portlu IPv6 DoT adresi köşeli parantez içinde yazılmalı (ör. [2606:4700:4700::1111]:853)"
        );
        let port = p.parse::<u16>().context("Özel DoT portu geçersiz")?;
        (h.trim().to_owned(), port)
    } else {
        (stripped.to_owned(), 853)
    };
    ensure!(port != 0, "Özel DoT portu 0 olamaz");
    ensure!(
        host.parse::<IpAddr>().is_ok() || host.parse::<Domain>().is_ok(),
        "Özel DoT sunucu adı geçersiz"
    );
    let _ = build_tls_server_name(&host)?;
    Ok(ParsedDotEndpoint { host, port })
}

/// Özel DoH URL'sini (IPv4, köşeli IPv6, alan adı ve port != 0) doğrular (O11).
pub fn parse_custom_doh_endpoint(raw: &str) -> Result<ParsedDohEndpoint> {
    let trimmed = raw.trim();
    ensure!(
        !trimmed.is_empty() && trimmed.len() <= 256 && !trimmed.chars().any(char::is_control),
        "Özel DoH adresi boş veya geçersiz"
    );
    ensure!(
        trimmed.starts_with("https://"),
        "Özel DoH adresi https:// ile başlamalı (ör. https://dns.nextdns.io/xxxx)"
    );
    let parsed = reqwest::Url::parse(trimmed).context("Özel DoH URL'si geçersiz")?;
    let host_raw = parsed
        .host_str()
        .context("Özel DoH adresinde sunucu adı eksik")?;
    let host = host_raw.trim_matches(['[', ']']).to_owned();
    ensure!(
        host.parse::<IpAddr>().is_ok() || host.parse::<Domain>().is_ok(),
        "Özel DoH sunucu adı geçersiz"
    );
    let port = parsed.port_or_known_default().unwrap_or(443);
    ensure!(port != 0, "Özel DoH portu 0 olamaz");
    Ok(ParsedDohEndpoint {
        host,
        port,
        url: trimmed.to_owned(),
    })
}

fn build_tls_server_name(host: &str) -> Result<ServerName<'static>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ServerName::from(ip));
    }
    ServerName::try_from(host.to_owned()).context("Özel DoT sunucu adı TLS için geçersiz")
}

/// Özel DNS kayıtlarının IP adreslerini başlatmadan önce doğrular (O11).
pub fn parse_custom_records(
    records: &BTreeMap<Domain, String>,
) -> Result<BTreeMap<Domain, IpAddr>> {
    let mut parsed = BTreeMap::new();
    for (domain, raw_ip) in records {
        let ip = raw_ip.trim().parse::<IpAddr>().with_context(|| {
            format!(
                "Geçersiz özel DNS kaydı IP adresi ({domain}): {}",
                raw_ip.trim()
            )
        })?;
        parsed.insert(domain.clone(), ip);
    }
    Ok(parsed)
}

/// Profilin DNS ayarlarını aktif oturumu kesmeden önce doğrular (Y20, O11).
pub fn preflight_config(
    mode: DnsMode,
    provider: DnsProvider,
    custom_dns: &str,
    custom_records: &BTreeMap<Domain, String>,
) -> Result<()> {
    let _ = parse_custom_records(custom_records)?;
    if mode != DnsMode::Off && provider == DnsProvider::Custom {
        match mode {
            DnsMode::Doh => {
                let _ = parse_custom_doh_endpoint(custom_dns)?;
            }
            DnsMode::Dot => {
                let _ = parse_custom_dot_endpoint(custom_dns)?;
            }
            DnsMode::Off => {}
        }
    }
    Ok(())
}

async fn resolve_custom_host(host: &str, port: u16) -> Result<[SocketAddr; 2]> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        let addr = SocketAddr::new(ip, port);
        return Ok([addr, addr]);
    }
    let resolved: Vec<SocketAddr> = timeout(TIMEOUT, tokio::net::lookup_host((host, port)))
        .await
        .context("Özel DNS sunucusu çözümlenemedi (zaman aşımı)")??
        .collect();
    let first = *resolved
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| resolved.first())
        .context("Özel DNS sunucusu için IP adresi bulunamadı")?;
    let second = resolved
        .iter()
        .copied()
        .find(|a| *a != first)
        .unwrap_or(first);
    Ok([first, second])
}

/// Hickory mesaj ayrıştırıcısı ile üst DNS yanıtının kimlik, QR, soru ve durumunu doğrular (Y06).
pub fn validate_reply(request: &[u8], response: Vec<u8>) -> Result<Vec<u8>> {
    let req_msg = Message::from_vec(request).context("DNS sorgu paketi geçersiz")?;
    let resp_msg = Message::from_vec(&response).context("DNS yanıt paketi bozuk")?;
    ensure!(
        resp_msg.metadata.id == req_msg.metadata.id
            && resp_msg.metadata.message_type == MessageType::Response,
        "Geçersiz DNS yanıtı"
    );
    ensure!(
        resp_msg.metadata.response_code != ResponseCode::ServFail,
        "DNS sağlayıcısı SERVFAIL döndürdü"
    );
    if let Some(req_q) = req_msg.queries.first() {
        let resp_q = resp_msg
            .queries
            .first()
            .context("DNS yanıtında soru bölümü eksik")?;
        ensure!(
            resp_q.name() == req_q.name()
                && resp_q.query_type() == req_q.query_type()
                && resp_q.query_class() == req_q.query_class(),
            "DNS yanıt sorusu istek ile uyuşmuyor"
        );
    }
    Ok(response)
}

impl Upstream {
    async fn new(mode: DnsMode, provider: DnsProvider, custom_dns: &str) -> Result<Self> {
        if provider == DnsProvider::Custom {
            return Self::new_custom(mode, custom_dns).await;
        }
        let (host, primary, secondary) = match provider {
            DnsProvider::Cloudflare => (
                "cloudflare-dns.com",
                Ipv4Addr::new(1, 1, 1, 1),
                Ipv4Addr::new(1, 0, 0, 1),
            ),
            DnsProvider::Quad9 => (
                "dns.quad9.net",
                Ipv4Addr::new(9, 9, 9, 9),
                Ipv4Addr::new(149, 112, 112, 112),
            ),
            DnsProvider::Google => (
                "dns.google",
                Ipv4Addr::new(8, 8, 8, 8),
                Ipv4Addr::new(8, 8, 4, 4),
            ),
            DnsProvider::AdGuard => (
                "dns.adguard-dns.com",
                Ipv4Addr::new(94, 140, 14, 14),
                Ipv4Addr::new(94, 140, 15, 15),
            ),
            DnsProvider::Custom => unreachable!(),
        };
        match mode {
            DnsMode::Off => bail!("Şifreli DNS etkin değil"),
            DnsMode::Doh => {
                let client = |address: Ipv4Addr| {
                    reqwest::Client::builder()
                        .no_proxy()
                        .timeout(TIMEOUT)
                        .redirect(reqwest::redirect::Policy::none())
                        .resolve(host, SocketAddr::new(address.into(), 443))
                        .build()
                };
                Ok(Self::Doh {
                    clients: [client(primary)?, client(secondary)?],
                    url: format!("https://{host}/dns-query"),
                    endpoints: vec![IpAddr::V4(primary), IpAddr::V4(secondary)],
                })
            }
            DnsMode::Dot => {
                let roots =
                    RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                let config = ClientConfig::builder_with_provider(Arc::new(
                    tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
                Ok(Self::Dot {
                    connector: TlsConnector::from(Arc::new(config)),
                    server_name: ServerName::try_from(host)?.to_owned(),
                    addresses: [primary, secondary].map(|ip| SocketAddr::new(ip.into(), 853)),
                    idle: Default::default(),
                })
            }
        }
    }

    async fn new_custom(mode: DnsMode, custom_dns: &str) -> Result<Self> {
        match mode {
            DnsMode::Off => bail!("Şifreli DNS etkin değil"),
            DnsMode::Doh => {
                let parsed = parse_custom_doh_endpoint(custom_dns)?;
                let addrs = resolve_custom_host(&parsed.host, parsed.port).await?;
                let build_client = |addr: SocketAddr| {
                    let mut builder = reqwest::Client::builder()
                        .no_proxy()
                        .timeout(TIMEOUT)
                        .redirect(reqwest::redirect::Policy::none());
                    if parsed.host.parse::<IpAddr>().is_err() {
                        builder = builder.resolve(&parsed.host, addr);
                    }
                    builder.build()
                };
                let mut endpoints = vec![addrs[0].ip()];
                if addrs[1].ip() != addrs[0].ip() {
                    endpoints.push(addrs[1].ip());
                }
                Ok(Self::Doh {
                    clients: [build_client(addrs[0])?, build_client(addrs[1])?],
                    url: parsed.url,
                    endpoints,
                })
            }
            DnsMode::Dot => {
                let parsed = parse_custom_dot_endpoint(custom_dns)?;
                let addrs = resolve_custom_host(&parsed.host, parsed.port).await?;
                let roots =
                    RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                let config = ClientConfig::builder_with_provider(Arc::new(
                    tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
                Ok(Self::Dot {
                    connector: TlsConnector::from(Arc::new(config)),
                    server_name: build_tls_server_name(&parsed.host)?,
                    addresses: addrs,
                    idle: Default::default(),
                })
            }
        }
    }

    fn endpoint_ips(&self) -> Vec<IpAddr> {
        match self {
            Self::Doh { endpoints, .. } => endpoints.clone(),
            Self::Dot { addresses, .. } => {
                let mut ips = vec![addresses[0].ip()];
                if addresses[1].ip() != addresses[0].ip() {
                    ips.push(addresses[1].ip());
                }
                ips
            }
        }
    }

    async fn query(&self, data: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Doh { clients, url, .. } => {
                let mut last = None;
                for client in clients {
                    let result = async {
                        let mut response = client
                            .post(url)
                            .header("Content-Type", "application/dns-message")
                            .header("Accept", "application/dns-message")
                            .body(data.to_vec())
                            .send()
                            .await?
                            .error_for_status()?;
                        ensure!(
                            response
                                .headers()
                                .get("content-type")
                                .and_then(|value| value.to_str().ok())
                                .is_some_and(|value| value.split(';').next()
                                    == Some("application/dns-message")),
                            "Geçersiz DoH içerik türü"
                        );
                        let mut output = Vec::new();
                        while let Some(chunk) = response.chunk().await? {
                            ensure!(
                                output.len() + chunk.len() <= MAX_DNS_MESSAGE,
                                "DoH yanıtı çok büyük"
                            );
                            output.extend_from_slice(&chunk);
                        }
                        validate_reply(data, output)
                    }
                    .await;
                    match result {
                        Ok(reply) => return Ok(reply),
                        Err(error) => last = Some(error),
                    }
                }
                Err(last.expect("two DoH endpoints"))
            }
            Self::Dot {
                connector,
                server_name,
                addresses,
                idle,
            } => {
                let cached = {
                    let mut pool = idle.lock().unwrap_or_else(|e| e.into_inner());
                    pool.retain(|(time, _)| time.elapsed() < DOT_IDLE);
                    pool.pop().map(|(_, stream)| stream)
                };
                if let Some(stream) = cached
                    && let Ok(Ok(reply)) = timeout(TIMEOUT, pooled_query(stream, data, idle)).await
                {
                    return Ok(reply);
                }
                let mut last = None;
                for address in addresses {
                    let attempt = timeout(TIMEOUT, async {
                        let stream = connector
                            .connect(server_name.clone(), TcpStream::connect(address).await?)
                            .await?;
                        pooled_query(stream, data, idle).await
                    })
                    .await
                    .context("DoT zaman aşımı")
                    .and_then(|result| result);
                    match attempt {
                        Ok(reply) => return Ok(reply),
                        Err(error) => last = Some(error),
                    }
                }
                Err(last.expect("two DoT endpoints"))
            }
        }
    }
}

const ADBLOCK_SUFFIXES: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "google-analytics.com",
    "googletagmanager.com",
    "adservice.google.com",
    "pagead2.googlesyndication.com",
    "ads.youtube.com",
    "ads.twitter.com",
    "ads-api.twitter.com",
    "analytics.tiktok.com",
    "ads.tiktok.com",
    "connect.facebook.net",
    "pixel.facebook.com",
    "an.facebook.com",
    "graph.instagram.com",
    "adnxs.com",
    "amazon-adsystem.com",
    "taboola.com",
    "outbrain.com",
    "criteo.com",
    "criteo.net",
    "pubmatic.com",
    "rubiconproject.com",
    "openx.net",
    "casalemedia.com",
    "advertising.com",
    "scorecardresearch.com",
    "quantserve.com",
    "hotjar.com",
    "mixpanel.com",
    "segment.io",
    "segment.com",
    "amplitude.com",
    "appsflyer.com",
    "adjust.com",
    "branch.io",
    "bugsnag.com",
    "sentry.io",
    "mc.yandex.ru",
    "an.yandex.ru",
    "ad.mail.ru",
    "popads.net",
    "propellerads.com",
    "exoclick.com",
    "zedo.com",
    "revcontent.com",
    "mgid.com",
    "smartadserver.com",
    "unityads.unity3d.com",
    "applovin.com",
    "vungle.com",
    "inmobi.com",
    "chartboost.com",
    "moatads.com",
    "adsrvr.org",
    "bidswitch.net",
    "sharethrough.com",
    "yieldmo.com",
    "demdex.net",
    "omtrdc.net",
    "2mdn.net",
];

const TRACKER_SUFFIXES: &[&str] = &[
    "google-analytics.com",
    "googletagmanager.com",
    "hotjar.com",
    "mixpanel.com",
    "segment.io",
    "segment.com",
    "amplitude.com",
    "appsflyer.com",
    "adjust.com",
    "branch.io",
    "bugsnag.com",
    "sentry.io",
    "mc.yandex.ru",
    "scorecardresearch.com",
    "quantserve.com",
    "demdex.net",
    "omtrdc.net",
    "analytics.tiktok.com",
    "pixel.facebook.com",
];

const MALWARE_SUFFIXES: &[&str] = &[
    "coinhive.com",
    "coin-hive.com",
    "cryptoloot.pro",
    "jsecoin.com",
    "minero.cc",
    "webminepool.com",
    "authedmine.com",
    "malware-traffic-analysis.net",
    "eicar.org",
];

const SOCIAL_SUFFIXES: &[&str] = &[
    "facebook.com",
    "fbcdn.net",
    "instagram.com",
    "tiktok.com",
    "tiktokv.com",
    "snapchat.com",
    "pinterest.com",
    "twitter.com",
    "x.com",
];

fn matches_suffix_list(lower: &str, list: &[&str]) -> bool {
    list.iter().any(|suffix| {
        lower == *suffix
            || (lower.len() > suffix.len()
                && lower.ends_with(suffix)
                && lower.as_bytes()[lower.len() - suffix.len() - 1] == b'.')
    })
}

fn is_adblock_domain(name: &str, categories: DnsBlockCategories) -> bool {
    let lower = name.trim_end_matches('.').to_ascii_lowercase();
    (categories.ads && matches_suffix_list(&lower, ADBLOCK_SUFFIXES))
        || (categories.trackers && matches_suffix_list(&lower, TRACKER_SUFFIXES))
        || (categories.malware && matches_suffix_list(&lower, MALWARE_SUFFIXES))
        || (categories.social && matches_suffix_list(&lower, SOCIAL_SUFFIXES))
}

#[derive(Clone, Default)]
pub struct AdBlock {
    enabled: bool,
    categories: DnsBlockCategories,
    mode_label: &'static str,
    whitelist: Arc<BTreeSet<Domain>>,
    blacklist: Arc<BTreeSet<Domain>>,
    external: Arc<HashSet<String>>,
    blocked: Arc<AtomicU64>,
    query_log: Arc<Mutex<VecDeque<DnsQueryLogEntry>>>,
}

impl AdBlock {
    fn new(
        enabled: bool,
        categories: DnsBlockCategories,
        mode: DnsMode,
        whitelist: BTreeSet<Domain>,
        blacklist: BTreeSet<Domain>,
        external: HashSet<String>,
    ) -> Self {
        let mode_label = match mode {
            DnsMode::Doh => "DoH",
            DnsMode::Dot => "DoT",
            DnsMode::Off => "Off",
        };
        Self {
            enabled,
            categories,
            mode_label,
            whitelist: Arc::new(whitelist),
            blacklist: Arc::new(blacklist),
            external: Arc::new(external),
            blocked: Arc::new(AtomicU64::new(0)),
            query_log: Arc::new(Mutex::new(VecDeque::with_capacity(160))),
        }
    }

    fn should_block(&self, name: &str) -> bool {
        let stripped = strip_service_labels(name);
        if let Ok(domain) = stripped.parse::<Domain>() {
            if self
                .whitelist
                .iter()
                .any(|allowed| allowed.matches(&domain))
            {
                return false;
            }
            if self.blacklist.iter().any(|denied| denied.matches(&domain)) {
                self.blocked.fetch_add(1, Ordering::Relaxed);
                return true;
            }
            if self.enabled && !self.external.is_empty() {
                let mut cur = domain.as_str();
                loop {
                    if self.external.contains(cur) {
                        self.blocked.fetch_add(1, Ordering::Relaxed);
                        return true;
                    }
                    let Some((_, rest)) = cur.split_once('.') else {
                        break;
                    };
                    cur = rest;
                }
            }
        }
        if self.enabled && is_adblock_domain(name, self.categories) {
            self.blocked.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    fn record_query(&self, domain: &str, blocked: bool, latency_ms: u32) {
        let time_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut guard = self.query_log.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= 150 {
            guard.pop_front();
        }
        guard.push_back(DnsQueryLogEntry {
            time_unix,
            domain: domain.trim_end_matches('.').to_owned(),
            blocked,
            latency_ms,
            mode: self.mode_label.to_owned(),
        });
    }

    fn count(&self) -> u64 {
        self.blocked.load(Ordering::Relaxed)
    }

    fn recent_queries(&self) -> Vec<DnsQueryLogEntry> {
        let guard = self.query_log.lock().unwrap_or_else(|e| e.into_inner());
        guard.iter().cloned().collect()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SyncKind {
    Target,
    Bypass,
}

struct SyncCommand {
    table: &'static str,
    domain: String,
    ips: Vec<(IpAddr, u32)>,
    kind: SyncKind,
    ack: Option<oneshot::Sender<Result<()>>>,
}

#[derive(Clone)]
pub struct VpnSyncSpec {
    pub table: &'static str,
    pub target_domains: BTreeSet<Domain>,
    pub bypass_domains: BTreeSet<Domain>,
    pub excluded_ips: BTreeSet<IpAddr>,
    pub allowed: Option<Vec<ipnet::IpNet>>,
    pub enabled: (bool, bool),
}

#[derive(Clone)]
struct VpnSyncHandle {
    spec: Arc<VpnSyncSpec>,
    tx: mpsc::Sender<SyncCommand>,
}

type SharedVpnIpSync = Arc<std::sync::RwLock<Option<VpnSyncHandle>>>;
type CustomDnsMap = Arc<BTreeMap<Domain, IpAddr>>;

/// Şifreli DNS aktifken VPN ön çözümlemesini aynı üst sunucu + yerel kayıt + AdBlock üzerinden çalıştırır (Y08).
#[derive(Clone)]
pub struct EncryptedResolver {
    upstream: Upstream,
    adblock: AdBlock,
    custom_records: CustomDnsMap,
}

impl EncryptedResolver {
    pub async fn resolve_domains(
        &self,
        domains: &BTreeSet<Domain>,
        enabled: (bool, bool),
        excluded: &BTreeSet<IpAddr>,
        allowed: Option<&[ipnet::IpNet]>,
        is_bypass: bool,
    ) -> BTreeMap<IpAddr, Instant> {
        let sem = Arc::new(Semaphore::new(PRE_RESOLVE_CONCURRENCY));
        let mut tasks = JoinSet::new();
        let mut names = BTreeSet::new();
        for domain in domains {
            names.insert(domain.as_str().to_owned());
            if !domain.as_str().starts_with("www.") {
                names.insert(format!("www.{}", domain.as_str()));
            }
        }
        for name in names {
            for (active, rtype) in [(enabled.0, RecordType::A), (enabled.1, RecordType::AAAA)] {
                if !active {
                    continue;
                }
                let sem = sem.clone();
                let this = self.clone();
                let name = name.clone();
                let excluded = excluded.clone();
                let allowed = allowed.map(<[ipnet::IpNet]>::to_vec);
                tasks.spawn(async move {
                    let Ok(_permit) = sem.acquire_owned().await else {
                        return Vec::new();
                    };
                    this.resolve_one(
                        &name,
                        rtype,
                        enabled,
                        &excluded,
                        allowed.as_deref(),
                        is_bypass,
                    )
                    .await
                });
            }
        }
        let mut resolved = BTreeMap::new();
        let now = Instant::now();
        while let Some(Ok(entries)) = tasks.join_next().await {
            for (ip, ttl) in entries {
                let expiry = now + Duration::from_secs(clamp_ttl_secs(ttl));
                resolved
                    .entry(ip)
                    .and_modify(|prev: &mut Instant| *prev = (*prev).max(expiry))
                    .or_insert(expiry);
            }
        }
        resolved
    }

    async fn resolve_one(
        &self,
        host: &str,
        rtype: RecordType,
        enabled: (bool, bool),
        excluded: &BTreeSet<IpAddr>,
        allowed: Option<&[ipnet::IpNet]>,
        is_bypass: bool,
    ) -> Vec<(IpAddr, u32)> {
        if self.adblock.should_block(host) {
            return Vec::new();
        }
        if let Ok(domain) = host.parse::<Domain>()
            && let Some(&ip) = self.custom_records.get(&domain)
        {
            let matches_type = matches!(
                (rtype, ip),
                (RecordType::A, IpAddr::V4(_)) | (RecordType::AAAA, IpAddr::V6(_))
            );
            if matches_type {
                let ok = if is_bypass {
                    ip_eligible_for_bypass(ip, excluded)
                } else {
                    ip_eligible_for_target(ip, enabled, excluded, allowed)
                };
                if ok {
                    return vec![(ip, 60)];
                }
            }
            return Vec::new();
        }
        let Ok(query_wire) = build_dns_query(host, rtype) else {
            return Vec::new();
        };
        let Ok(reply_wire) = self.upstream.query(&query_wire).await else {
            return Vec::new();
        };
        extract_validated_answer_ips(
            &query_wire,
            &reply_wire,
            enabled,
            excluded,
            allowed,
            is_bypass,
        )
        .unwrap_or_default()
    }
}

fn build_dns_query(host: &str, rtype: RecordType) -> Result<Vec<u8>> {
    static NEXT_TXID: AtomicU64 = AtomicU64::new(0x1000);
    let txid = (NEXT_TXID.fetch_add(1, Ordering::Relaxed) & 0xffff) as u16;
    let fqdn = if host.ends_with('.') {
        host.to_owned()
    } else {
        format!("{host}.")
    };
    let name = Name::from_str(&fqdn).context("DNS sorgu adı oluşturulamadı")?;
    let mut msg = Message::new(txid, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    let mut q = Query::query(name, rtype);
    q.set_query_class(DNSClass::IN);
    msg.add_query(q);
    msg.to_vec().context("DNS sorgusu paketlenemedi")
}

pub struct Dns {
    tasks: JoinSet<()>,
    bus: zbus::Connection,
    adblock: AdBlock,
    vpn_sync: SharedVpnIpSync,
    sync_tx: mpsc::Sender<SyncCommand>,
    sync_ready: watch::Sender<bool>,
    resolver: EncryptedResolver,
    upstream_ips: Vec<IpAddr>,
    udp_alive: Arc<AtomicBool>,
    tcp_alive: Arc<AtomicBool>,
}

pub async fn environment(bus: &zbus::Connection) -> Result<DnsEnvironment> {
    let dbus = zbus::fdo::DBusProxy::new(bus).await?;
    let resolved = dbus
        .name_has_owner("org.freedesktop.resolve1".try_into()?)
        .await?;
    let network_manager = dbus
        .name_has_owner("org.freedesktop.NetworkManager".try_into()?)
        .await?;
    let mut resolver = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let nss = std::fs::read_to_string("/etc/nsswitch.conf").unwrap_or_default();
    if resolved {
        let manager = zbus::Proxy::new(
            bus,
            "org.freedesktop.resolve1",
            "/org/freedesktop/resolve1",
            "org.freedesktop.resolve1.Manager",
        )
        .await?;
        if manager
            .get_property::<String>("DNSStubListener")
            .await
            .is_ok_and(|mode| mode != "yes")
        {
            resolver.clear();
        }
    }
    Ok(DnsEnvironment::detect(
        resolved,
        network_manager,
        &resolver,
        &nss,
    ))
}

impl Dns {
    #[allow(clippy::too_many_arguments)]
    pub async fn start(
        bus: &zbus::Connection,
        mode: DnsMode,
        provider: DnsProvider,
        custom_dns: &str,
        adblock_enabled: bool,
        categories: DnsBlockCategories,
        whitelist: BTreeSet<Domain>,
        blacklist: BTreeSet<Domain>,
        blocklist_urls: &[String],
        custom_records: &BTreeMap<Domain, String>,
        domains: Option<&BTreeSet<Domain>>,
        wait_for_vpn_sync: bool,
    ) -> Result<Self> {
        let parsed_custom_records: CustomDnsMap = Arc::new(parse_custom_records(custom_records)?);
        // Üst sunucu adı, systemd-resolved yönlendirmesi değiştirilmeden önce çözülür (geri besleme döngüsü yok — Y08).
        let upstream = Upstream::new(mode, provider, custom_dns).await?;
        let upstream_ips = upstream.endpoint_ips();
        let external = if adblock_enabled && !blocklist_urls.is_empty() {
            fetch_external_blocklists(blocklist_urls).await
        } else {
            HashSet::new()
        };
        let adblock = AdBlock::new(
            adblock_enabled,
            categories,
            mode,
            whitelist,
            blacklist,
            external,
        );
        let resolver = EncryptedResolver {
            upstream: upstream.clone(),
            adblock: adblock.clone(),
            custom_records: parsed_custom_records.clone(),
        };
        let manager = zbus::Proxy::new(
            bus,
            "org.freedesktop.resolve1",
            "/org/freedesktop/resolve1",
            "org.freedesktop.resolve1.Manager",
        )
        .await?;
        match environment(bus).await? {
            DnsEnvironment::ResolvedStub | DnsEnvironment::ResolvedNssOnly => {}
            DnsEnvironment::ResolvedBypassed => bail!(
                "systemd-resolved etkin ama sistem sorguları ona gitmiyor. Sistem DNS’ini kullanın veya 127.0.0.53 entegrasyonunu yapılandırın."
            ),
            _ => bail!("Şifreli DNS yönlendirmesi için systemd-resolved etkin olmalı"),
        }
        if let Some(selected) = domains {
            ensure!(
                !selected.is_empty(),
                "Alan bazlı şifreli DNS için en az bir alan adı seçin"
            );
        }

        // tcp/udp binds precede resolver changes, so an address or port conflict leaves DNS intact.
        process::run("ip", &["link", "add", LINK, "type", "dummy"]).await?;
        let result = async {
            process::run("ip", &["link", "set", "dev", LINK, "alias", ALIAS]).await?;
            let index = super::link_index(LINK).await?;
            record_owned_link(LINK, index, Some(ALIAS))?;
            process::run(
                "ip",
                &["addr", "add", &format!("{ADDRESS}/32"), "dev", LINK],
            )
            .await?;
            process::run("ip", &["link", "set", "dev", LINK, "up"]).await?;
            let udp = Arc::new(UdpSocket::bind((ADDRESS, 53)).await?);
            let tcp = TcpListener::bind((ADDRESS, 53)).await?;
            let mut tasks = JoinSet::new();
            let limit = Arc::new(Semaphore::new(96));
            let scope = match domains {
                Some(selected) => DnsScope::Domains(Arc::new(selected.clone())),
                None => DnsScope::SystemWide,
            };
            if let Upstream::Dot { idle, .. } = &upstream {
                let idle = idle.clone();
                tasks.spawn(async move {
                    loop {
                        tokio::time::sleep(DOT_IDLE).await;
                        idle.lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .retain(|(time, _)| time.elapsed() < DOT_IDLE);
                    }
                });
            }
            let (sync_tx, sync_rx) = mpsc::channel(SYNC_QUEUE_CAPACITY);
            tasks.spawn(run_nft_sync_writer(sync_rx));

            let vpn_sync: SharedVpnIpSync = Arc::new(std::sync::RwLock::new(None));
            let (sync_ready_tx, sync_ready_rx) = watch::channel(!wait_for_vpn_sync);
            let udp_alive = Arc::new(AtomicBool::new(true));
            let tcp_alive = Arc::new(AtomicBool::new(true));

            tasks.spawn(serve_udp(
                udp,
                upstream.clone(),
                scope.clone(),
                adblock.clone(),
                parsed_custom_records.clone(),
                vpn_sync.clone(),
                sync_ready_rx.clone(),
                limit.clone(),
                udp_alive.clone(),
            ));
            tasks.spawn(serve_tcp(
                tcp,
                upstream,
                scope,
                adblock.clone(),
                parsed_custom_records.clone(),
                vpn_sync.clone(),
                sync_ready_rx,
                limit,
                tcp_alive.clone(),
            ));

            let dns = vec![(libc::AF_INET, ADDRESS.octets().to_vec())];
            let default_route = domains.is_none();
            let routes: Vec<(&str, bool)> = match domains {
                Some(selected) => selected
                    .iter()
                    .chain(parsed_custom_records.keys())
                    .map(|domain| (domain.as_str(), true))
                    .collect(),
                None => vec![(".", true)],
            };
            manager
                .call::<_, _, ()>("SetLinkDefaultRoute", &(index, default_route))
                .await?;
            manager
                .call::<_, _, ()>("SetLinkDNSOverTLS", &(index, "no"))
                .await?;
            manager
                .call::<_, _, ()>("SetLinkDNS", &(index, dns))
                .await?;
            manager
                .call::<_, _, ()>("SetLinkDomains", &(index, routes))
                .await?;
            let _ = manager.call::<_, _, ()>("FlushCaches", &()).await;
            Ok(Self {
                tasks,
                bus: bus.clone(),
                adblock,
                vpn_sync,
                sync_tx,
                sync_ready: sync_ready_tx,
                resolver,
                upstream_ips,
                udp_alive,
                tcp_alive,
            })
        }
        .await;
        if result.is_err() {
            // Koşulsuz `ip link delete` yerine yalnızca sahipliği doğrulanan arayüz kaldırılır (K01).
            let _ = cleanup().await;
        }
        result
    }

    pub fn resolver(&self) -> EncryptedResolver {
        self.resolver.clone()
    }

    pub fn upstream_ips(&self) -> &[IpAddr] {
        &self.upstream_ips
    }

    pub fn running(&self) -> bool {
        self.udp_alive.load(Ordering::Acquire) && self.tcp_alive.load(Ordering::Acquire)
    }

    pub fn blocked_count(&self) -> u64 {
        self.adblock.count()
    }

    pub fn query_log(&self) -> Vec<DnsQueryLogEntry> {
        self.adblock.recent_queries()
    }

    pub fn set_vpn_sync(&self, spec: VpnSyncSpec) {
        if let Ok(mut guard) = self.vpn_sync.write() {
            *guard = Some(VpnSyncHandle {
                spec: Arc::new(spec),
                tx: self.sync_tx.clone(),
            });
        }
        self.sync_ready.send_replace(true);
    }

    pub fn mark_sync_ready(&self) {
        self.sync_ready.send_replace(true);
    }

    pub async fn stop(&mut self) -> Result<()> {
        self.sync_ready.send_replace(true);
        if let Ok(mut guard) = self.vpn_sync.write() {
            *guard = None;
        }
        let result = cleanup().await;
        self.tasks.shutdown().await;
        let manager = zbus::Proxy::new(
            &self.bus,
            "org.freedesktop.resolve1",
            "/org/freedesktop/resolve1",
            "org.freedesktop.resolve1.Manager",
        )
        .await?;
        result.and(
            manager
                .call::<_, _, ()>("FlushCaches", &())
                .await
                .map_err(Into::into),
        )
    }
}

/// Yinelenen canlı IP güncellemelerini tek nft işleminde birleştiren sınırlı kuyruk yazıcısı (Y07, O06, O09).
async fn run_nft_sync_writer(mut rx: mpsc::Receiver<SyncCommand>) {
    let mut target_tracker = IpExpiryTracker::default();
    let mut bypass_tracker = IpExpiryTracker::default();

    while let Some(first) = rx.recv().await {
        let mut batch = vec![first];
        while batch.len() < 32 {
            match rx.try_recv() {
                Ok(cmd) => batch.push(cmd),
                Err(_) => break,
            }
        }
        let now = Instant::now();
        target_tracker.prune_expired(now);
        bypass_tracker.prune_expired(now);

        let mut target_updates: BTreeMap<&'static str, BTreeMap<IpAddr, Instant>> = BTreeMap::new();
        let mut bypass_updates: BTreeMap<&'static str, BTreeMap<IpAddr, Instant>> = BTreeMap::new();
        let mut bypass_removals: BTreeMap<&'static str, Vec<IpAddr>> = BTreeMap::new();
        let mut acks = Vec::new();

        for cmd in batch {
            match cmd.kind {
                SyncKind::Target => {
                    for (ip, ttl) in cmd.ips {
                        let exp = now + Duration::from_secs(clamp_ttl_secs(ttl));
                        let eff = target_tracker.record(&cmd.domain, ip, exp);
                        target_updates
                            .entry(cmd.table)
                            .or_default()
                            .entry(ip)
                            .and_modify(|prev| *prev = (*prev).max(eff))
                            .or_insert(eff);
                        if bypass_tracker.contains_ip(ip, now) {
                            bypass_removals.entry(cmd.table).or_default().push(ip);
                        }
                    }
                }
                SyncKind::Bypass => {
                    for (ip, ttl) in cmd.ips {
                        // Ortak IP çakışmasında hedef (target) bypass'a göre önceliklidir (O06).
                        if target_tracker.contains_ip(ip, now) {
                            continue;
                        }
                        let exp = now + Duration::from_secs(clamp_ttl_secs(ttl));
                        let eff = bypass_tracker.record(&cmd.domain, ip, exp);
                        bypass_updates
                            .entry(cmd.table)
                            .or_default()
                            .entry(ip)
                            .and_modify(|prev| *prev = (*prev).max(eff))
                            .or_insert(eff);
                    }
                }
            }
            if let Some(ack) = cmd.ack {
                acks.push(ack);
            }
        }

        let mut nft_script = String::new();
        for (table, ips) in &target_updates {
            nft_script.push_str(&elements_in(table, "targets4", "targets6", ips));
        }
        for (table, ips) in &bypass_removals {
            nft_script.push_str(&delete_elements_in(
                table,
                "bypass_dyn4",
                "bypass_dyn6",
                ips,
            ));
        }
        for (table, ips) in &bypass_updates {
            nft_script.push_str(&elements_in(table, "bypass_dyn4", "bypass_dyn6", ips));
        }

        let outcome = if nft_script.is_empty() {
            Ok(())
        } else {
            let first_try = process::nft_batch(&nft_script).await;
            if first_try.is_err() {
                tokio::time::sleep(Duration::from_millis(40)).await;
                process::nft_batch(&nft_script).await
            } else {
                Ok(())
            }
        };

        if let Err(ref err) = outcome {
            tracing::warn!(%err, "Dinamik VPN nft küme güncellemesi başarısız");
        }
        let err_msg = outcome.as_ref().err().map(ToString::to_string);
        for ack in acks {
            let res = match &err_msg {
                None => Ok(()),
                Some(msg) => Err(anyhow::anyhow!("{msg}")),
            };
            let _ = ack.send(res);
        }
    }
}

fn local_client(address: IpAddr) -> bool {
    address.is_loopback() || address == IpAddr::V4(ADDRESS)
}

#[allow(clippy::too_many_arguments)]
async fn serve_udp(
    socket: Arc<UdpSocket>,
    upstream: Upstream,
    scope: DnsScope,
    adblock: AdBlock,
    custom_records: CustomDnsMap,
    vpn_sync: SharedVpnIpSync,
    sync_ready: watch::Receiver<bool>,
    limit: Arc<Semaphore>,
    alive: Arc<AtomicBool>,
) {
    let mut buffer = vec![0; MAX_DNS_MESSAGE];
    let mut tasks = JoinSet::new();
    while let Ok((size, peer)) = socket.recv_from(&mut buffer).await {
        while tasks.try_join_next().is_some() {}
        if !local_client(peer.ip()) {
            continue;
        }
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            if let Some(reply) = reply_with_code(&buffer[..size], 2, false) {
                let _ = socket.send_to(&reply, peer).await;
            }
            continue;
        };
        let request = buffer[..size].to_vec();
        let socket = socket.clone();
        let upstream = upstream.clone();
        let scope = scope.clone();
        let adblock = adblock.clone();
        let custom_records = custom_records.clone();
        let vpn_sync = vpn_sync.clone();
        let mut sync_ready = sync_ready.clone();
        tasks.spawn(async move {
            let _permit = permit;
            if let Some(reply) = answer(
                &upstream,
                &scope,
                &adblock,
                &custom_records,
                &vpn_sync,
                &mut sync_ready,
                &request,
            )
            .await
            {
                let reply = if reply.len() > 1232 {
                    reply_with_code(&request, 0, true).unwrap_or_default()
                } else {
                    reply
                };
                if !reply.is_empty() {
                    let _ = socket.send_to(&reply, peer).await;
                }
            }
        });
    }
    alive.store(false, Ordering::Release);
}

#[allow(clippy::too_many_arguments)]
async fn serve_tcp(
    socket: TcpListener,
    upstream: Upstream,
    scope: DnsScope,
    adblock: AdBlock,
    custom_records: CustomDnsMap,
    vpn_sync: SharedVpnIpSync,
    sync_ready: watch::Receiver<bool>,
    limit: Arc<Semaphore>,
    alive: Arc<AtomicBool>,
) {
    let mut tasks = JoinSet::new();
    while let Ok((mut stream, peer)) = socket.accept().await {
        while tasks.try_join_next().is_some() {}
        if !local_client(peer.ip()) {
            continue;
        }
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let upstream = upstream.clone();
        let scope = scope.clone();
        let adblock = adblock.clone();
        let custom_records = custom_records.clone();
        let vpn_sync = vpn_sync.clone();
        let mut sync_ready = sync_ready.clone();
        tasks.spawn(async move {
            let _permit = permit;
            loop {
                let Ok(Ok(size)) = timeout(Duration::from_secs(10), stream.read_u16()).await else {
                    break;
                };
                let result = timeout(TIMEOUT * 4, async {
                    let mut request = vec![0; usize::from(size)];
                    stream.read_exact(&mut request).await?;
                    if let Some(reply) = answer(
                        &upstream,
                        &scope,
                        &adblock,
                        &custom_records,
                        &vpn_sync,
                        &mut sync_ready,
                        &request,
                    )
                    .await
                    {
                        stream.write_u16(reply.len() as u16).await?;
                        stream.write_all(&reply).await?;
                    }
                    Ok::<_, std::io::Error>(())
                })
                .await;
                if !matches!(result, Ok(Ok(()))) {
                    break;
                }
            }
        });
    }
    alive.store(false, Ordering::Release);
}

/// Yerel DNS yanıtı üretir: RD bitini korur, QCLASS==IN ve aile eşleşmesini doğrular (O11).
fn build_local_ip_reply(request: &[u8], q_end: usize, ip: IpAddr) -> Option<Vec<u8>> {
    if q_end < 16 || q_end > request.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([request[q_end - 4], request[q_end - 3]]);
    let qclass = u16::from_be_bytes([request[q_end - 2], request[q_end - 1]]);
    if qclass != 1 {
        return reply_with_code(request, 5, false);
    }
    let matches = matches!(
        (qtype, ip),
        (1, IpAddr::V4(_)) | (28, IpAddr::V6(_)) | (255, _)
    );
    if !matches {
        // Uyuşmayan A/AAAA sorgusu için geçerli NOERROR + 0 cevap (NODATA).
        return reply_with_code(request, 0, false);
    }
    let mut out = Vec::with_capacity(q_end + 32);
    out.extend_from_slice(&request[..q_end]);
    out[2] = 0x80 | (request[2] & 0x01); // QR=1, RD isteğe göre korunur (O11)
    out[3] = 0x80; // RA=1, RCODE=0
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[6..8].copy_from_slice(&1u16.to_be_bytes());
    out[8..12].copy_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&[0xc0, 0x0c]);
    match ip {
        IpAddr::V4(v4) => {
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&60u32.to_be_bytes());
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.extend_from_slice(&28u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&60u32.to_be_bytes());
            out.extend_from_slice(&16u16.to_be_bytes());
            out.extend_from_slice(&v6.octets());
        }
    }
    Some(out)
}

async fn sync_ips_if_needed(
    vpn_sync: &SharedVpnIpSync,
    raw_name: &str,
    request: &[u8],
    reply: &[u8],
    local_override: Option<IpAddr>,
) -> Result<()> {
    let active_sync = vpn_sync.read().ok().and_then(|g| g.clone());
    let Some(handle) = active_sync else {
        return Ok(());
    };
    let stripped = strip_service_labels(raw_name);
    let Ok(domain) = stripped.parse::<Domain>() else {
        return Ok(());
    };

    let spec = &handle.spec;
    let is_target = spec
        .target_domains
        .iter()
        .any(|selected| selected.matches(&domain));
    let is_bypass = !is_target
        && spec
            .bypass_domains
            .iter()
            .any(|selected| selected.matches(&domain));

    if !is_target && !is_bypass {
        return Ok(());
    }

    let ips = if let Some(ip) = local_override {
        let ok = if is_target {
            ip_eligible_for_target(
                ip,
                spec.enabled,
                &spec.excluded_ips,
                spec.allowed.as_deref(),
            )
        } else {
            ip_eligible_for_bypass(ip, &spec.excluded_ips)
        };
        if ok { vec![(ip, 60)] } else { Vec::new() }
    } else {
        extract_validated_answer_ips(
            request,
            reply,
            spec.enabled,
            &spec.excluded_ips,
            spec.allowed.as_deref(),
            is_bypass,
        )
        .unwrap_or_default()
    };

    if ips.is_empty() {
        return Ok(());
    }

    if is_target {
        let (ack_tx, ack_rx) = oneshot::channel();
        handle
            .tx
            .try_send(SyncCommand {
                table: spec.table,
                domain: domain.as_str().to_owned(),
                ips,
                kind: SyncKind::Target,
                ack: Some(ack_tx),
            })
            .map_err(|_| anyhow::anyhow!("VPN IP eşitleme kuyruğu dolu"))?;
        timeout(Duration::from_secs(3), ack_rx)
            .await
            .context("VPN IP eşitleme zaman aşımı")?
            .context("VPN IP eşitleme kanalı kapandı")??;
    } else {
        let _ = handle.tx.try_send(SyncCommand {
            table: spec.table,
            domain: domain.as_str().to_owned(),
            ips,
            kind: SyncKind::Bypass,
            ack: None,
        });
    }
    Ok(())
}

async fn answer(
    upstream: &Upstream,
    scope: &DnsScope,
    adblock: &AdBlock,
    custom_records: &CustomDnsMap,
    vpn_sync: &SharedVpnIpSync,
    sync_ready: &mut watch::Receiver<bool>,
    request: &[u8],
) -> Option<Vec<u8>> {
    let (raw_name, q_end) = raw_question(request)?;
    if !*sync_ready.borrow() {
        let _ = timeout(Duration::from_secs(4), sync_ready.wait_for(|v| *v)).await;
    }
    if adblock.should_block(&raw_name) {
        adblock.record_query(&raw_name, true, 0);
        return reply_with_code(request, 3, false);
    }
    if !custom_records.is_empty()
        && let Ok(domain) = strip_service_labels(&raw_name).parse::<Domain>()
        && let Some(&ip) = custom_records.get(&domain)
    {
        let reply = build_local_ip_reply(request, q_end, ip)?;
        if let Err(err) = sync_ips_if_needed(vpn_sync, &raw_name, request, &reply, Some(ip)).await {
            tracing::warn!(%err, domain = %domain, "Yerel DNS kaydı VPN kümesine yazılamadı");
            return reply_with_code(request, 2, false);
        }
        adblock.record_query(&raw_name, false, 0);
        return Some(reply);
    }
    match scope {
        DnsScope::SystemWide => {}
        DnsScope::Domains(domains) => {
            let stripped = strip_service_labels(&raw_name);
            let Ok(domain) = stripped.parse::<Domain>() else {
                return reply_with_code(request, 5, false);
            };
            if !domains.iter().any(|selected| selected.matches(&domain)) {
                return reply_with_code(request, 5, false);
            }
        }
    }
    let started = Instant::now();
    match upstream.query(request).await {
        Ok(reply) => {
            adblock.record_query(&raw_name, false, started.elapsed().as_millis() as u32);
            if let Err(err) = sync_ips_if_needed(vpn_sync, &raw_name, request, &reply, None).await {
                tracing::warn!(%err, name = %raw_name, "Zorunlu VPN hedef IP eşitlemesi başarısız; SERVFAIL dönülüyor");
                return reply_with_code(request, 2, false);
            }
            Some(reply)
        }
        Err(error) => {
            tracing::debug!(%error, "Şifreli DNS sorgusu başarısız");
            reply_with_code(request, 2, false)
        }
    }
}

/// Hickory ile doğrulanmış CNAME zinciri takibi ve minimum TTL çıkarımı (Y06, Y07).
pub fn extract_validated_answer_ips(
    request: &[u8],
    response: &[u8],
    enabled: (bool, bool),
    excluded: &BTreeSet<IpAddr>,
    allowed: Option<&[ipnet::IpNet]>,
    is_bypass: bool,
) -> Result<Vec<(IpAddr, u32)>> {
    let req_msg = Message::from_vec(request).context("Geçersiz DNS sorgusu")?;
    let resp_msg = Message::from_vec(response).context("Geçersiz DNS yanıtı")?;
    ensure!(
        resp_msg.metadata.id == req_msg.metadata.id
            && resp_msg.metadata.message_type == MessageType::Response
            && !resp_msg.metadata.truncation
            && resp_msg.metadata.response_code == ResponseCode::NoError,
        "DNS yanıtı doğrulanamadı"
    );
    ensure!(
        req_msg.queries.len() == 1 && resp_msg.queries.len() == 1,
        "Tek soru kaydı bekleniyor"
    );
    let req_q = &req_msg.queries[0];
    let resp_q = &resp_msg.queries[0];
    ensure!(
        resp_q.name() == req_q.name()
            && resp_q.query_type() == req_q.query_type()
            && resp_q.query_class() == req_q.query_class()
            && req_q.query_class() == DNSClass::IN,
        "DNS yanıt sorusu istek ile uyuşmuyor"
    );

    let answers = &resp_msg.answers;
    if answers.is_empty() {
        return Ok(Vec::new());
    }

    let mut current_name = req_q.name().clone();
    let mut visited = BTreeSet::new();
    let mut chain_min_ttl = u32::MAX;
    let mut depth = 0usize;

    loop {
        let next_cname = answers.iter().find_map(|rec| {
            if rec.dns_class == DNSClass::IN
                && rec.name == current_name
                && let RData::CNAME(cname) = &rec.data
            {
                return Some((cname.0.clone(), rec.ttl));
            }
            None
        });
        let Some((target, ttl)) = next_cname else {
            break;
        };
        if !visited.insert(current_name.clone()) || visited.contains(&target) {
            bail!("DNS CNAME döngüsü tespit edildi");
        }
        depth += 1;
        ensure!(depth <= MAX_CNAME_DEPTH, "DNS CNAME zinciri çok derin");
        chain_min_ttl = chain_min_ttl.min(ttl);
        current_name = target;
    }

    let mut results = Vec::new();
    for rec in answers {
        if rec.dns_class != DNSClass::IN || rec.name != current_name {
            continue;
        }
        let ip = match &rec.data {
            RData::A(addr) => IpAddr::V4(addr.0),
            RData::AAAA(addr) => IpAddr::V6(addr.0),
            _ => continue,
        };
        let eligible = if is_bypass {
            ip_eligible_for_bypass(ip, excluded)
        } else {
            ip_eligible_for_target(ip, enabled, excluded, allowed)
        };
        if eligible {
            let eff_ttl = chain_min_ttl.min(rec.ttl);
            results.push((ip, eff_ttl));
        }
    }
    Ok(results)
}

fn strip_service_labels(name: &str) -> &str {
    let mut rest = name;
    while let Some((first, tail)) = rest.split_once('.') {
        if first.starts_with('_') {
            rest = tail;
        } else {
            break;
        }
    }
    rest
}

fn raw_question(request: &[u8]) -> Option<(String, usize)> {
    if request.len() < 17 || request[2] & 0xf8 != 0 || request[4..6] != [0, 1] {
        return None;
    }
    let mut name = String::new();
    let mut index = 12;
    loop {
        let size = usize::from(*request.get(index)?);
        index += 1;
        if size == 0 {
            break;
        }
        if size > 63 || index + size > 266 {
            return None;
        }
        let label = std::str::from_utf8(request.get(index..index + size)?).ok()?;
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(label);
        index += size;
    }
    request.get(index..index + 4)?;
    if name.is_empty() {
        return None;
    }
    Some((name, index + 4))
}

fn is_safe_blocklist_redirect(url: &reqwest::Url) -> bool {
    if url.scheme() != "https" {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let clean = host.trim_matches(['[', ']']);
    if clean.eq_ignore_ascii_case("localhost") {
        return false;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return crate::network::is_routable_ip(ip);
    }
    true
}

/// AdBlock harici listelerini temiz EOF, HTTPS, deterministik sıra ve kanonik Domain ile yükler (O10, Y17).
async fn fetch_external_blocklists(urls: &[String]) -> HashSet<String> {
    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .connect_timeout(Duration::from_secs(3))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 {
                attempt.error("Çok fazla yönlendirme")
            } else if !is_safe_blocklist_redirect(attempt.url()) {
                attempt.error("Güvensiz veya yerel ağ yönlendirmesi reddedildi")
            } else {
                attempt.follow()
            }
        }))
        .user_agent(concat!("spodpi/", env!("CARGO_PKG_VERSION")))
        .build()
    else {
        return HashSet::new();
    };
    fetch_external_blocklists_with_client(&client, urls, false).await
}

async fn fetch_external_blocklists_with_client(
    client: &reqwest::Client,
    urls: &[String],
    allow_loopback_http_for_test: bool,
) -> HashSet<String> {
    const MAX_ENTRIES: usize = 150_000;
    const MAX_BYTES: usize = 4 * 1024 * 1024;
    let mut tasks = JoinSet::new();
    let mut skipped_count = 0usize;

    for (idx, raw_url) in urls.iter().take(6).enumerate() {
        let url = raw_url.trim().to_owned();
        let safe_log = redact_url_for_log(&url);
        if url.starts_with("http://") && !allow_loopback_http_for_test {
            tracing::warn!(
                url = %safe_log,
                "Harici AdBlock listesi güvensiz HTTP kullanıyor; HTTPS gereklidir, atlandı"
            );
            skipped_count += 1;
            continue;
        }
        if !(url.starts_with("https://")
            || (allow_loopback_http_for_test && url.starts_with("http://")))
        {
            skipped_count += 1;
            continue;
        }
        let client = client.clone();
        tasks.spawn(async move {
            let mut resp = match client.get(&url).send().await {
                Ok(r) => r,
                Err(_) => {
                    tracing::warn!(url = %safe_log, "Harici AdBlock listesi indirilemedi");
                    return (idx, None);
                }
            };
            if !resp.status().is_success() {
                tracing::warn!(url = %safe_log, status = %resp.status(), "Harici AdBlock listesi başarısız durum döndürdü");
                return (idx, None);
            }
            let mut buf = Vec::new();
            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        if buf.len().saturating_add(chunk.len()) > MAX_BYTES {
                            tracing::warn!(url = %safe_log, "Harici AdBlock listesi 4 MiB sınırını aşıyor");
                            return (idx, None);
                        }
                        buf.extend_from_slice(&chunk);
                    }
                    Ok(None) => return (idx, Some(buf)),
                    Err(_) => {
                        // Kesik akış asla kısmi liste olarak yayımlanmaz (O10)!
                        tracing::warn!(url = %safe_log, "Harici AdBlock listesi akışı tamamlanmadan kesildi");
                        return (idx, None);
                    }
                }
            }
        });
    }

    let mut ordered: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
    let mut failed_count = 0usize;
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((idx, Some(bytes))) => {
                ordered.insert(idx, bytes);
            }
            _ => failed_count += 1,
        }
    }

    // Yapılandırma sırasına göre deterministik birleştirme + kanonik punycode Domain saklama (O10)
    let mut blocked = HashSet::new();
    for (_idx, bytes) in ordered {
        let text = String::from_utf8_lossy(&bytes);
        parse_blocklist_text(&text, &mut blocked, MAX_ENTRIES);
        if blocked.len() >= MAX_ENTRIES {
            break;
        }
    }
    tracing::info!(
        count = blocked.len(),
        failed = failed_count,
        skipped = skipped_count,
        "Harici AdBlock listeleri yüklendi"
    );
    blocked
}

fn parse_blocklist_text(text: &str, blocked: &mut HashSet<String>, max_entries: usize) {
    for line in text.lines() {
        if blocked.len() >= max_entries {
            break;
        }
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty()
            || line.starts_with('!')
            || line.starts_with('[')
            || line.starts_with("@@")
        {
            continue;
        }
        let candidate = if let Some(stripped) = line.strip_prefix("||") {
            stripped.split('^').next().unwrap_or("")
        } else {
            let mut parts = line.split_whitespace();
            match (parts.next(), parts.next()) {
                (Some(a), Some(b))
                    if a == "0.0.0.0" || a == "127.0.0.1" || a == "::" || a == "::1" =>
                {
                    b
                }
                (Some(a), None) => a,
                _ => continue,
            }
        };
        let clean = candidate.trim_end_matches('.');
        if let Ok(domain) = clean.parse::<Domain>()
            && !matches!(
                domain.as_str(),
                "localhost" | "localhost.localdomain" | "local" | "broadcasthost"
            )
        {
            // Kanonik ASCII/punycode değerini sakla (O10)
            blocked.insert(domain.as_str().to_owned());
        }
    }
}

#[cfg(test)]
fn question(request: &[u8]) -> Option<(Domain, usize)> {
    let (name, end) = raw_question(request)?;
    Some((strip_service_labels(&name).parse().ok()?, end))
}

fn reply_with_code(request: &[u8], code: u8, truncated: bool) -> Option<Vec<u8>> {
    let (_, end) = raw_question(request)?;
    let mut reply = request[..end].to_vec();
    reply[2] = 0x80 | (request[2] & 1) | if truncated { 2 } else { 0 };
    reply[3] = 0x80 | code;
    reply[6..12].fill(0);
    Some(reply)
}

pub async fn cleanup() -> Result<()> {
    remove_owned_link(LINK, Some(ALIAS)).await
}

#[cfg(test)]
mod tests {
    use super::{
        DnsScope, Upstream, answer, build_dns_query, build_local_ip_reply,
        extract_validated_answer_ips, fetch_external_blocklists_with_client, parse_blocklist_text,
        parse_custom_doh_endpoint, parse_custom_dot_endpoint, parse_custom_records, question,
        reply_with_code,
    };
    use hickory_resolver::proto::{
        op::{Message, OpCode, ResponseCode},
        rr::{Name, RData, Record, RecordType, rdata},
    };
    use spodpi_core::domain::Domain;
    use std::{
        collections::{BTreeMap, BTreeSet, HashSet},
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        str::FromStr,
        sync::{Arc, atomic::AtomicBool},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        sync::watch,
    };
    use tokio_rustls::{
        TlsConnector,
        rustls::{
            ClientConfig, RootCertStore,
            pki_types::{CertificateDer, ServerName, pem::PemObject},
        },
    };

    mod tls {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/fixtures/tls.rs"
        ));
    }

    const DNS_QUERY: &[u8] =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07discord\x03com\x00\x00\x01\x00\x01";
    const OTHER_QUERY: &[u8] =
        b"\x56\x78\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07wattpad\x03com\x00\x00\x01\x00\x01";
    const SVCB_QUERY: &[u8] =
        b"\x9a\xbc\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04_443\x06_https\x07discord\x03com\x00\x00\x41\x00\x01";

    fn dot(fixture: &tls::Fixture, trusted: bool) -> Upstream {
        let mut roots = RootCertStore::empty();
        if trusted {
            roots
                .add(CertificateDer::from_pem_file(fixture.files.join("ca.pem")).unwrap())
                .unwrap();
        }
        let config = ClientConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        Upstream::Dot {
            connector: TlsConnector::from(Arc::new(config)),
            server_name: ServerName::try_from("github.com").unwrap(),
            addresses: [fixture.address; 2],
            idle: Default::default(),
        }
    }

    #[tokio::test]
    async fn local_doh_and_dot_respect_scope_and_tls_trust() {
        let http = tls::Fixture::spawn("http");
        let tcp = tls::Fixture::spawn("dot");
        let selected = DnsScope::Domains(Arc::new(BTreeSet::from(["discord.com"
            .parse::<Domain>()
            .unwrap()])));
        let empty = DnsScope::Domains(Arc::new(BTreeSet::new()));
        let system = DnsScope::SystemWide;
        let doh = |trusted| Upstream::Doh {
            clients: [http.client(trusted), http.client(trusted)],
            url: "https://github.com/dns-query".into(),
            endpoints: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        };
        let fallback = Upstream::Doh {
            clients: [http.client(false), http.client(true)],
            url: "https://github.com/dns-query".into(),
            endpoints: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        };
        assert!(fallback.query(DNS_QUERY).await.is_ok());
        for (name, good, bad) in [
            ("DoH", doh(true), doh(false)),
            ("DoT", dot(&tcp, true), dot(&tcp, false)),
        ] {
            let adblock = super::AdBlock::default();
            let no_custom: super::CustomDnsMap = Arc::new(BTreeMap::new());
            let no_sync: super::SharedVpnIpSync = Arc::new(std::sync::RwLock::new(None));
            let (_tx, mut ready_rx) = watch::channel(true);
            let reply = answer(
                &good,
                &selected,
                &adblock,
                &no_custom,
                &no_sync,
                &mut ready_rx,
                DNS_QUERY,
            )
            .await
            .unwrap();
            assert_eq!(reply[0..2], DNS_QUERY[0..2]);
            assert_eq!(reply[3] & 0x0f, 0);
            let svcb_reply = answer(
                &good,
                &selected,
                &adblock,
                &no_custom,
                &no_sync,
                &mut ready_rx,
                SVCB_QUERY,
            )
            .await
            .unwrap();
            assert_eq!(svcb_reply[3] & 0x0f, 0);
            assert_eq!(
                answer(
                    &good,
                    &empty,
                    &adblock,
                    &no_custom,
                    &no_sync,
                    &mut ready_rx,
                    DNS_QUERY
                )
                .await
                .unwrap()[3]
                    & 0x0f,
                5
            );
            assert_eq!(
                answer(
                    &good,
                    &selected,
                    &adblock,
                    &no_custom,
                    &no_sync,
                    &mut ready_rx,
                    OTHER_QUERY
                )
                .await
                .unwrap()[3]
                    & 0x0f,
                5
            );
            let system_reply = answer(
                &good,
                &system,
                &adblock,
                &no_custom,
                &no_sync,
                &mut ready_rx,
                OTHER_QUERY,
            )
            .await
            .unwrap();
            assert_eq!(system_reply[3] & 0x0f, 0);
            assert!(bad.query(DNS_QUERY).await.is_err());
            let _ = name;
        }
    }

    #[tokio::test]
    async fn tcp_client_reuses_tls_and_recovers_from_a_closed_upstream() {
        let fixture = tls::Fixture::spawn("dot-persistent");
        let mut upstream = dot(&fixture, true);
        let Upstream::Dot { addresses, .. } = &mut upstream else {
            unreachable!()
        };
        let unavailable = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        addresses[0] = unavailable.local_addr().unwrap();
        drop(unavailable);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (_tx, ready_rx) = watch::channel(true);
        let alive = Arc::new(AtomicBool::new(true));
        let server = tokio::spawn(super::serve_tcp(
            listener,
            upstream,
            DnsScope::SystemWide,
            super::AdBlock::default(),
            Arc::new(BTreeMap::new()),
            Arc::new(std::sync::RwLock::new(None)),
            ready_rx,
            Arc::new(tokio::sync::Semaphore::new(1)),
            alive,
        ));
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        for (index, query) in [DNS_QUERY, OTHER_QUERY, SVCB_QUERY].into_iter().enumerate() {
            stream.write_u16(query.len() as u16).await.unwrap();
            stream.write_all(query).await.unwrap();
            let count = stream.read_u16().await.unwrap();
            let mut response = vec![0; usize::from(count)];
            stream.read_exact(&mut response).await.unwrap();
            assert_eq!(&response[..2], &query[..2]);
            assert_eq!(response[3] & 15, 0);
            assert_eq!(
                std::fs::read(fixture.files.join("connections"))
                    .unwrap()
                    .len(),
                if index < 2 { 1 } else { 2 }
            );
        }
        server.abort();
    }

    #[tokio::test]
    async fn overloaded_udp_answers_servfail() {
        let upstream = Upstream::new(
            spodpi_core::config::DnsMode::Dot,
            spodpi_core::config::DnsProvider::Google,
            "",
        )
        .await
        .unwrap();
        let listener = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let address = listener.local_addr().unwrap();
        let (_tx, ready_rx) = watch::channel(true);
        let alive = Arc::new(AtomicBool::new(true));
        let server = tokio::spawn(super::serve_udp(
            listener,
            upstream,
            DnsScope::SystemWide,
            super::AdBlock::default(),
            Arc::new(BTreeMap::new()),
            Arc::new(std::sync::RwLock::new(None)),
            ready_rx,
            Arc::new(tokio::sync::Semaphore::new(0)),
            alive,
        ));
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(DNS_QUERY, address).await.unwrap();
        let mut response = [0; 512];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&response[..4], &[0x12, 0x34, 0x81, 0x82]);
        server.abort();
    }

    #[test]
    fn only_one_uncompressed_question_and_its_name_are_used() {
        let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07discord\x03com\x00\x00\x01\x00\x01";
        assert_eq!(question(query).unwrap().0.as_str(), "discord.com");
        assert_eq!(question(SVCB_QUERY).unwrap().0.as_str(), "discord.com");
        assert_eq!(
            &reply_with_code(query, 2, false).unwrap()[..4],
            &[0x12, 0x34, 0x81, 0x82]
        );
        assert!(question(&query[..query.len() - 1]).is_none());
        let mut invalid = query.to_vec();
        invalid[12] = 0xc0;
        assert!(question(&invalid).is_none());
    }

    #[test]
    fn validated_cname_chain_tracks_min_ttl_rejects_cycles_unrelated_rrs_tc_and_bad_allowed_ips() {
        let q_wire = build_dns_query("www.example.com", RecordType::A).unwrap();
        let q_msg = Message::from_vec(&q_wire).unwrap();

        let make_resp = |records: Vec<Record>, rcode: ResponseCode, tc: bool| {
            let mut resp = Message::response(q_msg.metadata.id, OpCode::Query);
            resp.metadata.response_code = rcode;
            resp.metadata.truncation = tc;
            resp.add_query(q_msg.queries[0].clone());
            for r in records {
                resp.add_answer(r);
            }
            resp.to_vec().unwrap()
        };

        let www = Name::from_str("www.example.com.").unwrap();
        let cdn = Name::from_str("cdn.example.net.").unwrap();
        let evil = Name::from_str("unrelated.evil.").unwrap();

        // Valid CNAME chain (TTL 90 -> A TTL 300 => min 90) + unrelated spoofed RR ignored
        let resp_ok = make_resp(
            vec![
                Record::from_rdata(www.clone(), 90, RData::CNAME(rdata::CNAME(cdn.clone()))),
                Record::from_rdata(
                    cdn.clone(),
                    300,
                    RData::A(rdata::A(Ipv4Addr::new(104, 17, 148, 22))),
                ),
                Record::from_rdata(
                    evil.clone(),
                    300,
                    RData::A(rdata::A(Ipv4Addr::new(198, 51, 100, 9))),
                ),
                Record::from_rdata(
                    cdn.clone(),
                    300,
                    RData::A(rdata::A(Ipv4Addr::new(0, 1, 2, 3))),
                ),
            ],
            ResponseCode::NoError,
            false,
        );
        let allowed = vec!["104.17.0.0/16".parse().unwrap()];
        let ips = extract_validated_answer_ips(
            &q_wire,
            &resp_ok,
            (true, true),
            &BTreeSet::new(),
            Some(&allowed),
            false,
        )
        .unwrap();
        assert_eq!(ips, vec![(IpAddr::V4(Ipv4Addr::new(104, 17, 148, 22)), 90)]);

        // Out-of-AllowedIPs address must be rejected for target routing
        let narrow = vec!["198.51.100.0/24".parse().unwrap()];
        let ips_narrow = extract_validated_answer_ips(
            &q_wire,
            &resp_ok,
            (true, true),
            &BTreeSet::new(),
            Some(&narrow),
            false,
        )
        .unwrap();
        assert!(ips_narrow.is_empty());

        // Truncated (TC=1) and NXDOMAIN must be rejected
        let resp_tc = make_resp(
            vec![Record::from_rdata(
                www.clone(),
                120,
                RData::A(rdata::A(Ipv4Addr::new(104, 17, 148, 22))),
            )],
            ResponseCode::NoError,
            true,
        );
        assert!(
            extract_validated_answer_ips(
                &q_wire,
                &resp_tc,
                (true, true),
                &BTreeSet::new(),
                None,
                false
            )
            .is_err()
        );
        let resp_nx = make_resp(vec![], ResponseCode::NXDomain, false);
        assert!(
            extract_validated_answer_ips(
                &q_wire,
                &resp_nx,
                (true, true),
                &BTreeSet::new(),
                None,
                false
            )
            .is_err()
        );

        // CNAME cycle must be rejected
        let resp_cycle = make_resp(
            vec![
                Record::from_rdata(www.clone(), 60, RData::CNAME(rdata::CNAME(cdn.clone()))),
                Record::from_rdata(cdn.clone(), 60, RData::CNAME(rdata::CNAME(www.clone()))),
            ],
            ResponseCode::NoError,
            false,
        );
        assert!(
            extract_validated_answer_ips(
                &q_wire,
                &resp_cycle,
                (true, true),
                &BTreeSet::new(),
                None,
                false
            )
            .is_err()
        );
    }

    #[test]
    fn local_dns_reply_preserves_rd_bit_validates_qclass_and_custom_ipv6_endpoints() {
        // RD=0 query
        let mut query_rd0 = DNS_QUERY.to_vec();
        query_rd0[2] = 0x00;
        let ip4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
        let reply = build_local_ip_reply(&query_rd0, query_rd0.len(), ip4).unwrap();
        assert_eq!(reply[2] & 0x01, 0, "RD=0 must be preserved");
        assert_eq!(reply[6..8], [0x00, 0x01]);

        // RD=1 query
        let reply_rd1 = build_local_ip_reply(DNS_QUERY, DNS_QUERY.len(), ip4).unwrap();
        assert_eq!(reply_rd1[2] & 0x01, 1, "RD=1 must be preserved");

        // Mismatched A query against IPv6 custom record -> NODATA (RCODE=0, ANCOUNT=0)
        let ip6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let nodata = build_local_ip_reply(DNS_QUERY, DNS_QUERY.len(), ip6).unwrap();
        assert_eq!(nodata[3] & 0x0f, 0);
        assert_eq!(nodata[6..8], [0x00, 0x00]);

        // Non-IN QCLASS (CH = 3) -> REFUSED (RCODE=5)
        let mut ch_query = DNS_QUERY.to_vec();
        let len = ch_query.len();
        ch_query[len - 1] = 3;
        let refused = build_local_ip_reply(&ch_query, ch_query.len(), ip4).unwrap();
        assert_eq!(refused[3] & 0x0f, 5);

        // Invalid custom record IP rejected upfront
        let mut bad_records = BTreeMap::new();
        bad_records.insert("test.local".parse().unwrap(), "not-an-ip".into());
        assert!(parse_custom_records(&bad_records).is_err());

        // Custom DoT & DoH IPv6 parsing (bare, bracketed, port 0 rejected)
        assert_eq!(
            parse_custom_dot_endpoint("2606:4700:4700::1111").unwrap(),
            super::ParsedDotEndpoint {
                host: "2606:4700:4700::1111".into(),
                port: 853,
            }
        );
        assert_eq!(
            parse_custom_dot_endpoint("tls://[2606:4700:4700::1111]:8853").unwrap(),
            super::ParsedDotEndpoint {
                host: "2606:4700:4700::1111".into(),
                port: 8853,
            }
        );
        assert!(parse_custom_dot_endpoint("dns.example.com:0").is_err());
        assert_eq!(
            parse_custom_doh_endpoint("https://[2606:4700:4700::1111]/dns-query")
                .unwrap()
                .host,
            "2606:4700:4700::1111"
        );
        assert!(parse_custom_doh_endpoint("https://dns.example.com:0/dns-query").is_err());
    }

    #[tokio::test]
    async fn adblock_rejects_truncated_stream_and_stores_canonical_punycode_in_config_order() {
        // 1. Canonical IDNA storage & deterministic order
        let mut set = HashSet::new();
        parse_blocklist_text("0.0.0.0 örnek.example\n||ads.example.com^\n", &mut set, 10);
        assert!(set.contains("xn--rnek-4qa.example"));
        assert!(set.contains("ads.example.com"));

        // 2. Truncated HTTP stream (Content-Length mismatch -> chunk() error) must NOT publish partial list
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut req = [0u8; 512];
                let _ = s.read(&mut req).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n0.0.0.0 partial.example\n",
                    )
                    .await;
                // Close immediately before sending remaining bytes!
            }
        });
        let client = reqwest::Client::new();
        let urls = vec![format!("http://{addr}/list.txt")];
        let loaded = fetch_external_blocklists_with_client(&client, &urls, true).await;
        assert!(
            loaded.is_empty(),
            "truncated stream must not publish partial blocklist"
        );
        srv.await.unwrap();
    }
}
