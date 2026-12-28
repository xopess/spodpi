use adw::{gtk, prelude::*};
use anyhow::{Result, bail};
use reqwest::Url;
use std::{
    cell::{Cell, RefCell},
    collections::HashSet,
    f64::consts::PI,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    rc::Rc,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, watch};

const MAX_SERVERS: usize = 25;
const MAX_SERVER_LIST_BYTES: usize = 512 * 1024;
const MAX_GEO_BYTES: usize = 64 * 1024;
const MAX_LABEL_FIELD_CHARS: usize = 48;
const MAX_GEO_FIELD_CHARS: usize = 64;

const PING_STAGE_TIMEOUT: Duration = Duration::from_secs(8);
const DOWNLOAD_STAGE_TIMEOUT: Duration = Duration::from_secs(8);
const DOWNLOAD_TRANSFER_WINDOW: Duration = Duration::from_secs(7);
const UPLOAD_STAGE_TIMEOUT: Duration = Duration::from_secs(7);
const UPLOAD_TRANSFER_WINDOW: Duration = Duration::from_secs(6);

const CARD_TITLES: [&str; 4] = ["PING", "JITTER", "İNDİRME", "YÜKLEME"];

#[derive(Clone, Debug, Eq, PartialEq)]
struct SpeedServer {
    id: String,
    label: String,
    ping_url: String,
    download_url: String,
    upload_url: String,
    is_fallback: bool,
}

#[derive(Clone, Debug)]
struct ServerListResult {
    servers: Vec<SpeedServer>,
    ookla_count: usize,
}

fn fallback_server() -> SpeedServer {
    SpeedServer {
        id: "cloudflare-fallback".into(),
        label: "Cloudflare (Otomatik — Yedek)".into(),
        ping_url: "https://speed.cloudflare.com/__down?bytes=0".into(),
        download_url: "https://speed.cloudflare.com/__down?bytes=25000000".into(),
        upload_url: "https://speed.cloudflare.com/__up".into(),
        is_fallback: true,
    }
}

fn sanitize_display_text(raw: &str, max_chars: usize) -> String {
    let mut cleaned = String::new();
    let mut prev_space = false;
    for ch in raw.chars() {
        if ch.is_control() {
            continue;
        }
        if ch.is_whitespace() {
            if !prev_space && !cleaned.is_empty() {
                cleaned.push(' ');
                prev_space = true;
            }
        } else {
            cleaned.push(ch);
            prev_space = false;
        }
    }
    let trimmed = cleaned.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_owned();
    }
    let keep = max_chars.saturating_sub(1);
    let mut out: String = trimmed.chars().take(keep).collect();
    out.push('…');
    out
}

fn is_forbidden_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        // 0.0.0.0/8 ("this network")
        || o[0] == 0
        // 100.64.0.0/10 (CGNAT)
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        // 198.18.0.0/15 (benchmarking)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        // 240.0.0.0/4 (reserved)
        || o[0] >= 240
}

fn is_forbidden_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_v4(v4);
    }
    let seg = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // Unique local fc00::/7
        || (seg[0] & 0xfe00) == 0xfc00
        // Link-local fe80::/10
        || (seg[0] & 0xffc0) == 0xfe80
        // Documentation 2001:db8::/32
        || (seg[0] == 0x2001 && seg[1] == 0x0db8)
}

fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => is_forbidden_v6(v6),
    }
}

fn is_forbidden_domain(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".home.arpa")
        || !lower.contains('.')
}

fn validate_public_url(url: &Url, allow_local_test: bool) -> Result<()> {
    if !allow_local_test && url.scheme() != "https" {
        bail!("Yalnızca HTTPS uç noktaları desteklenir");
    }
    if allow_local_test && !matches!(url.scheme(), "http" | "https") {
        bail!("Geçersiz URL şeması");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("URL kullanıcı bilgisi içeremez");
    }
    let Some(host_str) = url.host_str() else {
        bail!("Sunucu adı eksik");
    };
    let unbracketed = host_str
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_str);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        if !allow_local_test && is_forbidden_ip(ip) {
            bail!("Özel veya yerel IP hedefi reddedildi");
        }
    } else if !allow_local_test && is_forbidden_domain(host_str) {
        bail!("Geçersiz veya yerel alan adı reddedildi");
    }
    Ok(())
}

fn build_http_client(timeout: Duration, allow_local_test: bool) -> Result<reqwest::Client> {
    let policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 3 {
            return attempt.stop();
        }
        if validate_public_url(attempt.url(), allow_local_test).is_err() {
            return attempt.error("Güvensiz veya yerel ağa yönlendirme engellendi");
        }
        attempt.follow()
    });
    Ok(reqwest::Client::builder()
        .timeout(timeout)
        .redirect(policy)
        .user_agent("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36")
        .build()?)
}

/// `host` veya `host:port` girdisini sıkı biçimde doğrular ve `reqwest::Url` API'si ile uç URL'leri üretir.
fn build_speedtest_urls(raw_host: &str) -> Option<(String, String, String, String)> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty()
        || trimmed.len() > 260
        || trimmed.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '@' | '/' | '?' | '#' | '\\')
        })
    {
        return None;
    }

    // Parse optional port explicitly so port 0 or malformed ports are rejected cleanly.
    let (host_only, port) = if let Some(rest) = trimmed.strip_prefix('[') {
        let (ipv6, after) = rest.split_once(']')?;
        ipv6.parse::<Ipv6Addr>().ok()?;
        let port = if after.is_empty() {
            None
        } else {
            let p_str = after.strip_prefix(':')?;
            let p: u16 = p_str.parse().ok()?;
            if p == 0 {
                return None;
            }
            Some(p)
        };
        (format!("[{ipv6}]"), port)
    } else if let Some((h, p_str)) = trimmed.rsplit_once(':') {
        if h.contains(':') {
            return None;
        }
        let p: u16 = p_str.parse().ok()?;
        if p == 0 {
            return None;
        }
        (h.to_ascii_lowercase(), Some(p))
    } else {
        (trimmed.to_ascii_lowercase(), None)
    };

    let authority = match port {
        Some(p) => format!("{host_only}:{p}"),
        None => host_only,
    };
    let mut base = Url::parse(&format!("https://{authority}")).ok()?;
    if base.path() != "/" || base.query().is_some() || base.fragment().is_some() {
        return None;
    }
    validate_public_url(&base, false).ok()?;
    let canonical = match base.port() {
        Some(p) => format!("{}:{p}", base.host_str()?),
        None => base.host_str()?.to_owned(),
    };

    base.set_path("/hello");
    base.set_query(None);
    let ping_url = base.to_string();

    base.set_path("/download");
    base.set_query(Some("size=25000000"));
    let download_url = base.to_string();

    base.set_path("/upload");
    base.set_query(None);
    let upload_url = base.to_string();

    Some((canonical, ping_url, download_url, upload_url))
}

async fn wait_cancelled(cancel: &mut watch::Receiver<bool>) {
    if *cancel.borrow() {
        return;
    }
    loop {
        if cancel.changed().await.is_err() || *cancel.borrow() {
            return;
        }
    }
}

async fn read_limited(
    resp: &mut reqwest::Response,
    max_bytes: usize,
    cancel: &mut watch::Receiver<bool>,
) -> Result<Vec<u8>> {
    if !resp.status().is_success() {
        bail!("HTTP hata durumu: {}", resp.status().as_u16());
    }
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        bail!("Yanıt boyutu izin verilen sınırı ({max_bytes} bayt) aşıyor");
    }
    let mut buf = Vec::with_capacity(
        resp.content_length()
            .map(|n| (n as usize).min(max_bytes))
            .unwrap_or(0),
    );
    loop {
        let next_chunk = tokio::select! {
            biased;
            _ = wait_cancelled(cancel) => bail!("İşlem iptal edildi"),
            chunk = resp.chunk() => chunk?,
        };
        let Some(chunk) = next_chunk else {
            break;
        };
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            bail!("Yanıt akışı izin verilen sınırı ({max_bytes} bayt) aşıyor");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn parse_ookla_servers_json(bytes: &[u8]) -> Result<ServerListResult> {
    let items: Vec<serde_json::Value> = serde_json::from_slice(bytes)?;
    let mut servers = Vec::with_capacity(MAX_SERVERS + 1);
    let mut seen_ids = HashSet::new();
    let mut seen_hosts = HashSet::new();

    for item in items {
        if servers.len() >= MAX_SERVERS {
            break;
        }
        let Some(raw_host) = item
            .get("host")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        else {
            continue;
        };
        let Some((canonical_host, ping_url, download_url, upload_url)) =
            build_speedtest_urls(raw_host)
        else {
            continue;
        };
        let raw_id = item
            .get("id")
            .and_then(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .or_else(|| v.as_u64().map(|n| n.to_string()))
            })
            .filter(|s| !s.trim().is_empty())
            .map(|s| sanitize_display_text(&s, 32))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| canonical_host.clone());

        if !seen_ids.insert(raw_id.clone()) || !seen_hosts.insert(canonical_host.clone()) {
            continue;
        }

        let sponsor_raw = item
            .get("sponsor")
            .and_then(|v| v.as_str())
            .unwrap_or("Speedtest");
        let sponsor = {
            let s = sanitize_display_text(sponsor_raw, MAX_LABEL_FIELD_CHARS);
            if s.is_empty() { "Speedtest".into() } else { s }
        };
        let city = sanitize_display_text(
            item.get("name").and_then(|v| v.as_str()).unwrap_or(""),
            MAX_LABEL_FIELD_CHARS,
        );
        let country = sanitize_display_text(
            item.get("country").and_then(|v| v.as_str()).unwrap_or(""),
            MAX_LABEL_FIELD_CHARS,
        );
        let dist = item.get("distance").and_then(|v| v.as_u64());
        let label = match (city.is_empty(), country.is_empty(), dist) {
            (false, _, Some(km)) => format!("{sponsor} — {city} ({km} km)"),
            (false, false, None) => format!("{sponsor} — {city}, {country}"),
            (false, true, None) => format!("{sponsor} — {city}"),
            _ => format!("{sponsor} ({canonical_host})"),
        };

        servers.push(SpeedServer {
            id: raw_id,
            label,
            ping_url,
            download_url,
            upload_url,
            is_fallback: false,
        });
    }

    let ookla_count = servers.len();
    servers.push(fallback_server());
    Ok(ServerListResult {
        servers,
        ookla_count,
    })
}

fn parse_geo_json(bytes: &[u8]) -> Option<(String, String)> {
    let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    if !v.get("success").and_then(|b| b.as_bool()).unwrap_or(false) {
        return None;
    }
    let ip_raw = v.get("ip").and_then(|x| x.as_str()).unwrap_or("—");
    let ip = {
        let s = sanitize_display_text(ip_raw, MAX_GEO_FIELD_CHARS);
        if s.is_empty() { "—".into() } else { s }
    };
    let country = sanitize_display_text(
        v.get("country").and_then(|x| x.as_str()).unwrap_or(""),
        MAX_GEO_FIELD_CHARS,
    );
    let city = sanitize_display_text(
        v.get("city").and_then(|x| x.as_str()).unwrap_or(""),
        MAX_GEO_FIELD_CHARS,
    );
    let isp = sanitize_display_text(
        v.get("connection")
            .and_then(|c| c.get("isp"))
            .and_then(|x| x.as_str())
            .unwrap_or(""),
        MAX_GEO_FIELD_CHARS,
    );
    let loc = match (country.is_empty(), city.is_empty(), isp.is_empty()) {
        (false, false, false) => format!("{city}, {country} · {isp}"),
        (false, false, true) => format!("{city}, {country}"),
        (false, true, _) => country,
        _ => "Bilinmiyor".into(),
    };
    Some((ip, loc))
}

fn format_server_list_status(ookla_count: usize, is_refresh: bool) -> String {
    if ookla_count == 0 {
        "Speedtest.net sunucuları alınamadı — Yalnız yedek sunucu (Cloudflare) kullanılabilir"
            .into()
    } else if is_refresh {
        format!("{ookla_count} Speedtest.net sunucusu (+1 yedek) güncellendi")
    } else {
        format!("{ookla_count} Speedtest.net sunucusu (+1 yedek) hazır — Testi Başlat'a dokunun")
    }
}

async fn fetch_ookla_servers_from(
    client: &reqwest::Client,
    url: &str,
    cancel: &mut watch::Receiver<bool>,
) -> ServerListResult {
    let fallback_only = || ServerListResult {
        servers: vec![fallback_server()],
        ookla_count: 0,
    };
    let resp = tokio::select! {
        biased;
        _ = wait_cancelled(cancel) => return fallback_only(),
        res = client.get(url).send() => match res {
            Ok(r) => r,
            Err(_) => return fallback_only(),
        },
    };
    let mut resp = resp;
    let Ok(bytes) = read_limited(&mut resp, MAX_SERVER_LIST_BYTES, cancel).await else {
        return fallback_only();
    };
    parse_ookla_servers_json(&bytes).unwrap_or_else(|_| fallback_only())
}

async fn fetch_ookla_servers(cancel: &mut watch::Receiver<bool>) -> ServerListResult {
    let Ok(client) = build_http_client(Duration::from_secs(6), false) else {
        return ServerListResult {
            servers: vec![fallback_server()],
            ookla_count: 0,
        };
    };
    fetch_ookla_servers_from(
        &client,
        "https://www.speedtest.net/api/js/servers?engine=js&https_functional=true&limit=25",
        cancel,
    )
    .await
}

async fn fetch_geo_from(
    client: &reqwest::Client,
    url: &str,
    cancel: &mut watch::Receiver<bool>,
) -> Option<(String, String)> {
    let mut resp = tokio::select! {
        biased;
        _ = wait_cancelled(cancel) => return None,
        res = client.get(url).send() => res.ok()?,
    };
    let bytes = read_limited(&mut resp, MAX_GEO_BYTES, cancel).await.ok()?;
    parse_geo_json(&bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    Ping,
    Download,
    Upload,
    Done,
    Error,
}

struct LiveState {
    phase: Phase,
    live_mbps: f64,
    display_mbps: f64,
    ping_ms: Option<f64>,
    jitter_ms: Option<f64>,
    download_mbps: Option<f64>,
    upload_mbps: Option<f64>,
    ip_text: String,
    loc_text: String,
    status_text: String,
    servers: Vec<SpeedServer>,
    servers_dirty: bool,
    servers_generation: u64,
    selected_server_id: Option<String>,
    ui_dirty: bool,
}

impl Default for LiveState {
    fn default() -> Self {
        Self {
            phase: Phase::Idle,
            live_mbps: 0.0,
            display_mbps: 0.0,
            ping_ms: None,
            jitter_ms: None,
            download_mbps: None,
            upload_mbps: None,
            ip_text: "Yükleniyor…".into(),
            loc_text: "Konum alınıyor…".into(),
            status_text: "Speedtest.net sunucuları yükleniyor…".into(),
            servers: vec![fallback_server()],
            servers_dirty: false,
            servers_generation: 0,
            selected_server_id: None,
            ui_dirty: true,
        }
    }
}

/// Monotonik yenileme nesli ile sunucu listesini uygular ve seçili sunucuyu kimliğine göre korur.
fn apply_server_refresh(
    state: &mut LiveState,
    generation: u64,
    result: ServerListResult,
    is_refresh: bool,
) -> bool {
    if generation < state.servers_generation {
        return false;
    }
    state.servers_generation = generation;
    state.servers = result.servers;
    state.servers_dirty = true;
    state.ui_dirty = true;
    if state.phase == Phase::Idle {
        state.status_text = format_server_list_status(result.ookla_count, is_refresh);
    }
    true
}

fn resolve_selected_server_index(servers: &[SpeedServer], selected_id: Option<&str>) -> u32 {
    let Some(target) = selected_id else {
        return 0;
    };
    servers.iter().position(|s| s.id == target).unwrap_or(0) as u32
}

/// Tek bir aşama için atomik toplam bayt + başlangıç zamanı toplayıcısı (O20).
struct PhaseAggregator {
    start: Instant,
    bytes: AtomicU64,
    last_reported_bytes: AtomicU64,
}

impl PhaseAggregator {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            bytes: AtomicU64::new(0),
            last_reported_bytes: AtomicU64::new(0),
        }
    }

    fn record_bytes(&self, added: u64) -> Option<f64> {
        if added == 0 {
            return None;
        }
        let total = self.bytes.fetch_add(added, Ordering::Relaxed) + added;
        let elapsed = self.start.elapsed().as_secs_f64();
        if elapsed < 0.05 {
            return None;
        }
        // Only advance reported sample monotonically so slower workers never overwrite newer totals.
        let prev = self.last_reported_bytes.fetch_max(total, Ordering::Relaxed);
        if total < prev {
            return None;
        }
        Some(compute_mbps(total, elapsed))
    }

    fn total_bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }

    fn finalize_mbps(&self) -> Option<f64> {
        let total = self.total_bytes();
        if total == 0 {
            return None;
        }
        let elapsed = self.start.elapsed().as_secs_f64().max(0.001);
        Some(compute_mbps(total, elapsed))
    }
}

fn compute_mbps(bytes: u64, elapsed_secs: f64) -> f64 {
    if bytes == 0 || elapsed_secs <= 0.0 {
        return 0.0;
    }
    (bytes as f64 * 8.0) / (elapsed_secs * 1_000_000.0)
}

#[derive(Default)]
struct LabelSyncCache {
    ip: String,
    loc: String,
    ping: String,
    jitter: String,
    download: String,
    upload: String,
    status: String,
    button: String,
}

impl LabelSyncCache {
    fn update_if_changed(slot: &mut String, next: String) -> Option<&str> {
        if *slot == next {
            None
        } else {
            *slot = next;
            Some(slot.as_str())
        }
    }

    fn sync_diff(&mut self, snap: &UiSnapshot) -> LabelDiff<'_> {
        LabelDiff {
            ip: Self::update_if_changed(&mut self.ip, format!("IP: {}", snap.ip_text)),
            loc: Self::update_if_changed(&mut self.loc, snap.loc_text.clone()),
            ping: Self::update_if_changed(
                &mut self.ping,
                match snap.ping_ms {
                    Some(v) => format!("{v:.0} ms"),
                    None => "—".into(),
                },
            ),
            jitter: Self::update_if_changed(
                &mut self.jitter,
                match snap.jitter_ms {
                    Some(v) => format!("{v:.1} ms"),
                    None => "—".into(),
                },
            ),
            download: Self::update_if_changed(
                &mut self.download,
                match snap.download_mbps {
                    Some(v) => format!("{v:.1} Mbps"),
                    None => "—".into(),
                },
            ),
            upload: Self::update_if_changed(
                &mut self.upload,
                match snap.upload_mbps {
                    Some(v) => format!("{v:.1} Mbps"),
                    None => "—".into(),
                },
            ),
            status: Self::update_if_changed(&mut self.status, snap.status_text.clone()),
            button: Self::update_if_changed(
                &mut self.button,
                if snap.is_running {
                    "Durdur".into()
                } else {
                    "Testi Başlat".into()
                },
            ),
        }
    }
}

struct UiSnapshot {
    ip_text: String,
    loc_text: String,
    ping_ms: Option<f64>,
    jitter_ms: Option<f64>,
    download_mbps: Option<f64>,
    upload_mbps: Option<f64>,
    status_text: String,
    is_running: bool,
}

struct LabelDiff<'a> {
    ip: Option<&'a str>,
    loc: Option<&'a str>,
    ping: Option<&'a str>,
    jitter: Option<&'a str>,
    download: Option<&'a str>,
    upload: Option<&'a str>,
    status: Option<&'a str>,
    button: Option<&'a str>,
}

impl LabelDiff<'_> {
    #[cfg(test)]
    fn write_count(&self) -> usize {
        [
            self.ip.is_some(),
            self.loc.is_some(),
            self.ping.is_some(),
            self.jitter.is_some(),
            self.download.is_some(),
            self.upload.is_some(),
            self.status.is_some(),
            self.button.is_some(),
        ]
        .into_iter()
        .filter(|b| *b)
        .count()
    }
}

fn should_continue_tick(is_running: bool, anim_diff: f64, dirty: bool) -> bool {
    is_running || anim_diff.abs() > 0.005 || dirty
}

/// Non-linear Speedtest.net-like scale mapping Mbps -> [0.0, 1.0]
fn mbps_to_fraction(mbps: f64) -> f64 {
    const STOPS: &[(f64, f64)] = &[
        (0.0, 0.0),
        (5.0, 0.14),
        (10.0, 0.25),
        (25.0, 0.40),
        (50.0, 0.55),
        (100.0, 0.70),
        (250.0, 0.84),
        (500.0, 0.93),
        (1000.0, 1.0),
    ];
    if mbps <= 0.0 {
        return 0.0;
    }
    for win in STOPS.windows(2) {
        let (v0, f0) = win[0];
        let (v1, f1) = win[1];
        if mbps <= v1 {
            let t = (mbps - v0) / (v1 - v0);
            return f0 + t * (f1 - f0);
        }
    }
    1.0
}

fn metric_card(title: &str) -> (gtk::Box, gtk::Label) {
    let card = gtk::Box::new(gtk::Orientation::Vertical, 4);
    card.set_hexpand(true);
    card.add_css_class("card");
    card.set_margin_top(2);
    card.set_margin_bottom(2);
    let inner = gtk::Box::new(gtk::Orientation::Vertical, 3);
    inner.set_margin_top(10);
    inner.set_margin_bottom(10);
    inner.set_margin_start(12);
    inner.set_margin_end(12);
    let k = gtk::Label::new(Some(title));
    k.add_css_class("dim-label");
    k.add_css_class("caption");
    let v = gtk::Label::new(Some("—"));
    v.add_css_class("title-3");
    inner.append(&k);
    inner.append(&v);
    card.append(&inner);
    (card, v)
}

pub fn show_speedtest_window(
    parent: &adw::ApplicationWindow,
    runtime: Arc<tokio::runtime::Runtime>,
    initial_ip: Option<String>,
    initial_loc: Option<String>,
) {
    let win = adw::Window::builder()
        .title("Spodpi Hız Testi")
        .transient_for(parent)
        .modal(true)
        .default_width(580)
        .default_height(590)
        .resizable(false)
        .build();

    let state = Arc::new(Mutex::new(LiveState::default()));
    {
        let mut st = state.lock().unwrap();
        if let Some(ip) = initial_ip {
            st.ip_text = sanitize_display_text(&ip, MAX_GEO_FIELD_CHARS);
        }
        if let Some(loc) = initial_loc {
            st.loc_text = sanitize_display_text(&loc, MAX_GEO_FIELD_CHARS);
        }
    }

    let (window_cancel_tx, window_cancel_rx) = watch::channel(false);
    let run_cancel_slot: Arc<Mutex<Option<watch::Sender<bool>>>> = Arc::new(Mutex::new(None));
    let bg_handles: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
    let refresh_gen = Arc::new(AtomicU64::new(0));
    let run_counter = Arc::new(AtomicU64::new(0));
    let (wake_tx, mut wake_rx) = mpsc::unbounded_channel::<()>();

    let track_handle = |handles: &Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
                        handle: tokio::task::JoinHandle<()>| {
        if let Ok(mut list) = handles.lock() {
            list.retain(|h| !h.is_finished());
            list.push(handle);
        }
    };

    // Fetch live Ookla Speedtest.net servers + IP/location in parallel (cancellable on close)
    {
        let st_bg = state.clone();
        let wake_bg = wake_tx.clone();
        let generation = refresh_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let mut cancel_rx = window_cancel_rx.clone();
        let handle = runtime.spawn(async move {
            let result = fetch_ookla_servers(&mut cancel_rx).await;
            if *cancel_rx.borrow() {
                return;
            }
            if let Ok(mut guard) = st_bg.lock()
                && apply_server_refresh(&mut guard, generation, result, false)
            {
                let _ = wake_bg.send(());
            }
        });
        track_handle(&bg_handles, handle);
    }
    {
        let st_bg = state.clone();
        let wake_bg = wake_tx.clone();
        let mut cancel_rx = window_cancel_rx.clone();
        let handle = runtime.spawn(async move {
            let Ok(client) = build_http_client(Duration::from_secs(5), false) else {
                return;
            };
            if let Some((ip, loc)) =
                fetch_geo_from(&client, "https://ipwho.is/", &mut cancel_rx).await
                && !*cancel_rx.borrow()
                && let Ok(mut guard) = st_bg.lock()
            {
                guard.ip_text = ip;
                guard.loc_text = loc;
                guard.ui_dirty = true;
                let _ = wake_bg.send(());
            }
        });
        track_handle(&bg_handles, handle);
    }

    let outer = gtk::Box::new(gtk::Orientation::Vertical, 0);
    outer.append(&adw::HeaderBar::new());

    let body = gtk::Box::new(gtk::Orientation::Vertical, 14);
    body.set_margin_top(16);
    body.set_margin_bottom(20);
    body.set_margin_start(22);
    body.set_margin_end(22);

    // Searchable Speedtest.net server selector + Refresh button
    let server_model = gtk::StringList::new(&["Speedtest.net sunucuları yükleniyor…"]);
    let server_dropdown = gtk::DropDown::builder()
        .model(&server_model)
        .enable_search(true)
        .hexpand(true)
        .build();
    let refresh_servers_btn = gtk::Button::with_label("Yenile");
    let server_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let server_lbl = gtk::Label::new(Some("Sunucu"));
    server_lbl.add_css_class("heading");
    server_row.append(&server_lbl);
    server_row.append(&server_dropdown);
    server_row.append(&refresh_servers_btn);
    body.append(&server_row);

    let syncing_servers = Rc::new(Cell::new(false));
    {
        let st_sel = state.clone();
        let syncing_flag = syncing_servers.clone();
        server_dropdown.connect_selected_notify(move |dd| {
            if syncing_flag.get() {
                return;
            }
            if let Ok(mut guard) = st_sel.lock()
                && let Some(srv) = guard.servers.get(dd.selected() as usize)
            {
                guard.selected_server_id = Some(srv.id.clone());
            }
        });
    }

    {
        let st_ref = state.clone();
        let rt_ref = runtime.clone();
        let gen_ref = refresh_gen.clone();
        let cancel_base = window_cancel_rx.clone();
        let wake_ref = wake_tx.clone();
        let handles_ref = bg_handles.clone();
        refresh_servers_btn.connect_clicked(move |_| {
            let st_bg = st_ref.clone();
            let generation = gen_ref.fetch_add(1, Ordering::SeqCst) + 1;
            let mut cancel_rx = cancel_base.clone();
            let wake_bg = wake_ref.clone();
            let handle = rt_ref.spawn(async move {
                let result = fetch_ookla_servers(&mut cancel_rx).await;
                if *cancel_rx.borrow() {
                    return;
                }
                if let Ok(mut guard) = st_bg.lock()
                    && apply_server_refresh(&mut guard, generation, result, true)
                {
                    let _ = wake_bg.send(());
                }
            });
            track_handle(&handles_ref, handle);
        });
    }

    // Connected IP & Location pill
    let info_row = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    info_row.set_halign(gtk::Align::Center);
    let ip_lbl = gtk::Label::new(Some("IP: Yükleniyor…"));
    ip_lbl.add_css_class("dim-label");
    ip_lbl.add_css_class("monospace");
    ip_lbl.set_selectable(true);
    let loc_lbl = gtk::Label::new(Some("Konum alınıyor…"));
    loc_lbl.add_css_class("dim-label");
    info_row.append(&ip_lbl);
    info_row.append(&loc_lbl);
    body.append(&info_row);

    // Cairo Speedometer Gauge
    let gauge = gtk::DrawingArea::builder()
        .content_width(340)
        .content_height(210)
        .halign(gtk::Align::Center)
        .build();
    {
        let st_draw = state.clone();
        gauge.set_draw_func(move |_, cr, width, height| {
            let (phase, mbps) = {
                let st = st_draw.lock().unwrap();
                (st.phase, st.display_mbps)
            };
            let w = f64::from(width);
            let h = f64::from(height);
            let cx = w / 2.0;
            let cy = h * 0.64;
            let r = (w.min(h * 1.45)) * 0.42;

            let start_ang = 145.0_f64.to_radians();
            let sweep = 250.0_f64.to_radians();
            let end_ang = start_ang + sweep;

            // Background arc
            cr.set_line_width(14.0);
            cr.set_line_cap(gtk::cairo::LineCap::Round);
            cr.set_source_rgba(0.5, 0.55, 0.65, 0.22);
            cr.arc(cx, cy, r, start_ang, end_ang);
            let _ = cr.stroke();

            // Tick marks
            const TICKS: &[(&str, f64)] = &[
                ("0", 0.0),
                ("10", 10.0),
                ("25", 25.0),
                ("50", 50.0),
                ("100", 100.0),
                ("250", 250.0),
                ("500", 500.0),
                ("1G", 1000.0),
            ];
            cr.select_font_face(
                "Sans",
                gtk::cairo::FontSlant::Normal,
                gtk::cairo::FontWeight::Normal,
            );
            cr.set_font_size(10.5);
            for &(txt, val) in TICKS {
                let ang = start_ang + mbps_to_fraction(val) * sweep;
                let lx = cx + (r + 20.0) * ang.cos();
                let ly = cy + (r + 20.0) * ang.sin();
                cr.set_source_rgba(0.62, 0.68, 0.78, 0.75);
                if let Ok(ext) = cr.text_extents(txt) {
                    cr.move_to(lx - ext.width() / 2.0, ly + ext.height() / 2.0);
                    let _ = cr.show_text(txt);
                }
            }

            // Active progress arc
            let frac = mbps_to_fraction(mbps);
            let cur_ang = start_ang + frac * sweep;
            let (rc, gc, bc) = match phase {
                Phase::Upload => (0.66, 0.33, 0.97),
                Phase::Done => (0.06, 0.73, 0.51),
                Phase::Error => (0.94, 0.27, 0.27),
                _ => (0.22, 0.74, 0.97),
            };
            if frac > 0.002 {
                cr.set_line_width(22.0);
                cr.set_source_rgba(rc, gc, bc, 0.18);
                cr.arc(cx, cy, r, start_ang, cur_ang);
                let _ = cr.stroke();

                cr.set_line_width(14.0);
                cr.set_source_rgba(rc, gc, bc, 0.95);
                cr.arc(cx, cy, r, start_ang, cur_ang);
                let _ = cr.stroke();
            }

            // Needle
            let needle_len = r - 18.0;
            let nx = cx + needle_len * cur_ang.cos();
            let ny = cy + needle_len * cur_ang.sin();
            cr.set_line_width(3.0);
            cr.set_source_rgba(rc, gc, bc, 0.95);
            cr.move_to(cx, cy);
            cr.line_to(nx, ny);
            let _ = cr.stroke();
            cr.set_source_rgba(0.95, 0.97, 1.0, 0.95);
            cr.arc(cx, cy, 5.5, 0.0, 2.0 * PI);
            let _ = cr.fill();

            // Large centered Mbps readout
            let value_str = format!("{mbps:.1}");
            cr.select_font_face(
                "Sans",
                gtk::cairo::FontSlant::Normal,
                gtk::cairo::FontWeight::Bold,
            );
            cr.set_font_size(30.0);
            cr.set_source_rgba(0.93, 0.96, 1.0, 0.95);
            if let Ok(ext) = cr.text_extents(&value_str) {
                cr.move_to(cx - ext.width() / 2.0, cy + 44.0);
                let _ = cr.show_text(&value_str);
            }
            cr.select_font_face(
                "Sans",
                gtk::cairo::FontSlant::Normal,
                gtk::cairo::FontWeight::Normal,
            );
            cr.set_font_size(12.0);
            cr.set_source_rgba(0.65, 0.72, 0.82, 0.85);
            let unit = match phase {
                Phase::Download => "Mbps · İndirme",
                Phase::Upload => "Mbps · Yükleme",
                Phase::Ping => "Ping ölçülüyor…",
                Phase::Done => "Mbps · Tamamlandı",
                Phase::Error => "Hata",
                Phase::Idle => "Mbps",
            };
            if let Ok(ext) = cr.text_extents(unit) {
                cr.move_to(cx - ext.width() / 2.0, cy + 62.0);
                let _ = cr.show_text(unit);
            }
        });
    }
    body.append(&gauge);

    // 4 Result cards (Turkish labels - D02)
    let cards_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    cards_row.set_homogeneous(true);
    let (ping_card, ping_val) = metric_card(CARD_TITLES[0]);
    let (jitter_card, jitter_val) = metric_card(CARD_TITLES[1]);
    let (dl_card, dl_val) = metric_card(CARD_TITLES[2]);
    let (ul_card, ul_val) = metric_card(CARD_TITLES[3]);
    cards_row.append(&ping_card);
    cards_row.append(&jitter_card);
    cards_row.append(&dl_card);
    cards_row.append(&ul_card);
    body.append(&cards_row);

    let status_lbl = gtk::Label::new(Some("Speedtest.net sunucuları yükleniyor…"));
    status_lbl.add_css_class("dim-label");
    status_lbl.set_wrap(true);
    status_lbl.set_justify(gtk::Justification::Center);
    body.append(&status_lbl);

    let start_btn = gtk::Button::with_label("Testi Başlat");
    start_btn.add_css_class("suggested-action");
    start_btn.add_css_class("pill");
    start_btn.set_halign(gtk::Align::Center);
    body.append(&start_btn);

    outer.append(&body);
    win.set_content(Some(&outer));

    let running = Arc::new(AtomicBool::new(false));

    // Shared UI synchronization helper + on-demand VSync tick driver (zero idle writes - O21)
    let label_cache = Rc::new(RefCell::new(LabelSyncCache::default()));
    let tick_active = Rc::new(Cell::new(false));

    let sync_ui_now: Rc<dyn Fn()> = {
        let st_sync = state.clone();
        let running_sync = running.clone();
        let cache_ref = label_cache.clone();
        let ip_ref = ip_lbl.clone();
        let loc_ref = loc_lbl.clone();
        let ping_ref = ping_val.clone();
        let jitter_ref = jitter_val.clone();
        let dl_ref = dl_val.clone();
        let ul_ref = ul_val.clone();
        let status_ref = status_lbl.clone();
        let btn_ref = start_btn.clone();
        let model_ref = server_model.clone();
        let dropdown_ref = server_dropdown.clone();
        let syncing_flag = syncing_servers.clone();
        let gauge_ref = gauge.clone();
        Rc::new(move || {
            let mut st = st_sync.lock().unwrap();
            if st.servers_dirty {
                st.servers_dirty = false;
                if st.selected_server_id.is_none()
                    && let Some(first) = st.servers.first()
                {
                    st.selected_server_id = Some(first.id.clone());
                }
                let target_idx =
                    resolve_selected_server_index(&st.servers, st.selected_server_id.as_deref());
                let labels: Vec<&str> = st.servers.iter().map(|s| s.label.as_str()).collect();
                syncing_flag.set(true);
                let n = model_ref.n_items();
                model_ref.splice(0, n, &labels);
                dropdown_ref.set_selected(target_idx);
                syncing_flag.set(false);
            }
            let snap = UiSnapshot {
                ip_text: st.ip_text.clone(),
                loc_text: st.loc_text.clone(),
                ping_ms: st.ping_ms,
                jitter_ms: st.jitter_ms,
                download_mbps: st.download_mbps,
                upload_mbps: st.upload_mbps,
                status_text: st.status_text.clone(),
                is_running: running_sync.load(Ordering::Relaxed),
            };
            st.ui_dirty = false;
            drop(st);

            let mut cache = cache_ref.borrow_mut();
            let diff = cache.sync_diff(&snap);
            if let Some(v) = diff.ip {
                ip_ref.set_label(v);
            }
            if let Some(v) = diff.loc {
                loc_ref.set_label(v);
            }
            if let Some(v) = diff.ping {
                ping_ref.set_label(v);
            }
            if let Some(v) = diff.jitter {
                jitter_ref.set_label(v);
            }
            if let Some(v) = diff.download {
                dl_ref.set_label(v);
            }
            if let Some(v) = diff.upload {
                ul_ref.set_label(v);
            }
            if let Some(v) = diff.status {
                status_ref.set_label(v);
            }
            if let Some(v) = diff.button {
                btn_ref.set_label(v);
            }
            gauge_ref.queue_draw();
        })
    };

    let ensure_tick: Rc<dyn Fn()> = {
        let st_tick = state.clone();
        let running_tick = running.clone();
        let tick_flag = tick_active.clone();
        let gauge_ref = gauge.clone();
        let win_weak = win.downgrade();
        let sync_fn = sync_ui_now.clone();
        Rc::new(move || {
            if win_weak.upgrade().is_none() {
                return;
            }
            sync_fn();
            let needs_tick = {
                let st = st_tick.lock().unwrap();
                should_continue_tick(
                    running_tick.load(Ordering::Relaxed),
                    st.live_mbps - st.display_mbps,
                    st.servers_dirty || st.ui_dirty,
                )
            };
            if !needs_tick || tick_flag.replace(true) {
                return;
            }
            let st_cb = st_tick.clone();
            let run_cb = running_tick.clone();
            let tick_cb_flag = tick_flag.clone();
            let win_cb_weak = win_weak.clone();
            let sync_cb = sync_fn.clone();
            let last_frame_us = Cell::new(None::<i64>);
            let last_label_sync_us = Cell::new(0i64);
            gauge_ref.add_tick_callback(move |widget, frame_clock| {
                if win_cb_weak.upgrade().is_none() {
                    tick_cb_flag.set(false);
                    return gtk::glib::ControlFlow::Break;
                }
                let now_us = frame_clock.frame_time();
                let dt = match last_frame_us.get() {
                    Some(prev) => ((now_us - prev).max(0) as f64 / 1_000_000.0).clamp(0.001, 0.1),
                    None => 1.0 / 60.0,
                };
                last_frame_us.set(Some(now_us));

                let (keep_going, dirty) = {
                    let mut st = st_cb.lock().unwrap();
                    let alpha = 1.0 - (-12.0 * dt).exp();
                    let diff = st.live_mbps - st.display_mbps;
                    if diff.abs() > 0.005 {
                        st.display_mbps += diff * alpha;
                    } else {
                        st.display_mbps = st.live_mbps;
                    }
                    let is_running = run_cb.load(Ordering::Relaxed);
                    let dirty = st.servers_dirty || st.ui_dirty;
                    let keep =
                        should_continue_tick(is_running, st.live_mbps - st.display_mbps, dirty);
                    (keep, dirty)
                };

                if dirty || !keep_going || now_us - last_label_sync_us.get() >= 50_000 {
                    last_label_sync_us.set(now_us);
                    sync_cb();
                } else {
                    widget.queue_draw();
                }

                if keep_going {
                    gtk::glib::ControlFlow::Continue
                } else {
                    tick_cb_flag.set(false);
                    gtk::glib::ControlFlow::Break
                }
            });
        })
    };

    // Event-driven wakeup from background Tokio tasks -> GTK main loop (zero polling when idle)
    {
        let ensure_wake = ensure_tick.clone();
        let win_weak = win.downgrade();
        gtk::glib::MainContext::default().spawn_local(async move {
            while wake_rx.recv().await.is_some() {
                if win_weak.upgrade().is_none() {
                    break;
                }
                // Drain coalesced wakeups
                while wake_rx.try_recv().is_ok() {}
                ensure_wake();
            }
        });
    }

    // Initial UI sync once on open
    ensure_tick();

    // Window close cancels ALL background & running jobs immediately (O21)
    {
        let win_cancel_close = window_cancel_tx.clone();
        let run_cancel_close = run_cancel_slot.clone();
        let handles_close = bg_handles.clone();
        win.connect_close_request(move |_| {
            let _ = win_cancel_close.send(true);
            if let Ok(mut slot) = run_cancel_close.lock()
                && let Some(tx) = slot.take()
            {
                let _ = tx.send(true);
            }
            if let Ok(mut handles) = handles_close.lock() {
                for handle in handles.drain(..) {
                    handle.abort();
                }
            }
            gtk::glib::Propagation::Proceed
        });
    }

    // Start / Stop button handler
    {
        let st_run = state.clone();
        let running_btn = running.clone();
        let run_cancel_btn = run_cancel_slot.clone();
        let run_id_btn = run_counter.clone();
        let dropdown_ref = server_dropdown.clone();
        let wake_btn = wake_tx.clone();
        let ensure_btn = ensure_tick.clone();
        let handles_btn = bg_handles.clone();
        start_btn.connect_clicked(move |_| {
            if running_btn.load(Ordering::Relaxed) {
                if let Ok(mut slot) = run_cancel_btn.lock()
                    && let Some(tx) = slot.take()
                {
                    let _ = tx.send(true);
                }
                return;
            }
            let server = {
                let st = st_run.lock().unwrap();
                let idx =
                    (dropdown_ref.selected() as usize).min(st.servers.len().saturating_sub(1));
                st.servers.get(idx).cloned().unwrap_or_else(fallback_server)
            };
            let my_run_id = run_id_btn.fetch_add(1, Ordering::SeqCst) + 1;
            let (cancel_tx, cancel_rx) = watch::channel(false);
            if let Ok(mut slot) = run_cancel_btn.lock()
                && let Some(prev) = slot.replace(cancel_tx)
            {
                let _ = prev.send(true);
            }
            running_btn.store(true, Ordering::Relaxed);
            {
                let mut st = st_run.lock().unwrap();
                st.phase = Phase::Ping;
                st.live_mbps = 0.0;
                st.ping_ms = None;
                st.jitter_ms = None;
                st.download_mbps = None;
                st.upload_mbps = None;
                st.status_text = format!("{} sunucusuna ping ölçülüyor…", server.label);
                st.ui_dirty = true;
            }
            ensure_btn();

            let st_task = st_run.clone();
            let run_task = running_btn.clone();
            let run_id_check = run_id_btn.clone();
            let wake_task = wake_btn.clone();
            let server_label = server.label.clone();
            let handle = runtime.spawn(async move {
                let res = run_speedtest_job(
                    server,
                    st_task.clone(),
                    cancel_rx.clone(),
                    Some(wake_task.clone()),
                    false,
                )
                .await;
                if run_id_check.load(Ordering::SeqCst) != my_run_id {
                    return;
                }
                if let Ok(mut st) = st_task.lock() {
                    if *cancel_rx.borrow() {
                        st.phase = Phase::Idle;
                        st.live_mbps = 0.0;
                        st.status_text = "Hız testi iptal edildi.".into();
                    } else if let Err(err) = res {
                        st.phase = Phase::Error;
                        st.live_mbps = 0.0;
                        st.status_text = format!("Test başarısız: {err}");
                    } else {
                        st.phase = Phase::Done;
                        st.live_mbps = st.download_mbps.unwrap_or(0.0);
                        st.status_text = format!("Tamamlandı · {server_label}");
                    }
                    st.ui_dirty = true;
                }
                run_task.store(false, Ordering::Relaxed);
                let _ = wake_task.send(());
            });
            track_handle(&handles_btn, handle);
        });
    }

    win.present();
}

async fn run_speedtest_job(
    server: SpeedServer,
    state: Arc<Mutex<LiveState>>,
    mut cancel_rx: watch::Receiver<bool>,
    wake_tx: Option<mpsc::UnboundedSender<()>>,
    allow_local_test: bool,
) -> Result<()> {
    let client = build_http_client(Duration::from_secs(12), allow_local_test)?;
    let notify = || {
        if let Some(tx) = &wake_tx {
            let _ = tx.send(());
        }
    };

    // 1. Ping & Jitter (6 probes, bounded by PING_STAGE_TIMEOUT, racing with cancel)
    let ping_deadline = tokio::time::Instant::now() + PING_STAGE_TIMEOUT;
    let mut pings = Vec::with_capacity(6);
    for _ in 0..6 {
        if *cancel_rx.borrow() {
            return Ok(());
        }
        let t0 = Instant::now();
        let probe_res = tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => return Ok(()),
            _ = tokio::time::sleep_until(ping_deadline) => break,
            res = client.get(&server.ping_url).send() => res,
        };
        if let Ok(resp) = probe_res
            && resp.status().is_success()
        {
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            pings.push(ms);
            let avg = pings.iter().sum::<f64>() / pings.len() as f64;
            let jitter = if pings.len() >= 2 {
                pings.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>()
                    / (pings.len() - 1) as f64
            } else {
                0.0
            };
            if let Ok(mut st) = state.lock() {
                st.ping_ms = Some(avg);
                st.jitter_ms = Some(jitter);
                st.ui_dirty = true;
            }
            notify();
        }
    }
    if *cancel_rx.borrow() {
        return Ok(());
    }
    if pings.is_empty() {
        bail!("Sunucuya ulaşılamadı veya geçersiz HTTP yanıtı alındı");
    }

    // 2. Multi-stream Download (4 parallel streams, strict HTTP check + stage timeout + single aggregator)
    if let Ok(mut st) = state.lock() {
        st.phase = Phase::Download;
        st.live_mbps = 0.0;
        st.status_text = format!("İndirme hızı ölçülüyor ({})…", server.label);
        st.ui_dirty = true;
    }
    notify();

    let dl_agg = Arc::new(PhaseAggregator::new());
    let dl_deadline = tokio::time::Instant::now() + DOWNLOAD_STAGE_TIMEOUT;
    let mut dl_tasks = tokio::task::JoinSet::new();
    for _ in 0..4 {
        let client_c = client.clone();
        let url_c = server.download_url.clone();
        let agg_c = dl_agg.clone();
        let mut cancel_c = cancel_rx.clone();
        let state_c = state.clone();
        let wake_c = wake_tx.clone();
        dl_tasks.spawn(async move {
            let mut resp = tokio::select! {
                biased;
                _ = wait_cancelled(&mut cancel_c) => return Ok::<u64, String>(0),
                _ = tokio::time::sleep_until(dl_deadline) => return Ok(0),
                res = client_c.get(&url_c).send() => {
                    res.map_err(|e| format!("İndirme bağlantısı başarısız: {e}"))?
                }
            };
            if !resp.status().is_success() {
                return Err(format!("İndirme HTTP hatası: {}", resp.status().as_u16()));
            }
            let mut stream_bytes = 0u64;
            loop {
                if agg_c.start.elapsed() >= DOWNLOAD_TRANSFER_WINDOW {
                    break;
                }
                let next_chunk = tokio::select! {
                    biased;
                    _ = wait_cancelled(&mut cancel_c) => break,
                    _ = tokio::time::sleep_until(dl_deadline) => break,
                    chunk = resp.chunk() => {
                        chunk.map_err(|e| format!("İndirme akışı kesildi: {e}"))?
                    }
                };
                let Some(chunk) = next_chunk else {
                    break;
                };
                let len = chunk.len() as u64;
                stream_bytes += len;
                if let Some(mbps) = agg_c.record_bytes(len)
                    && let Ok(mut st) = state_c.lock()
                {
                    st.live_mbps = mbps;
                    st.download_mbps = Some(mbps);
                    st.ui_dirty = true;
                    if let Some(tx) = &wake_c {
                        let _ = tx.send(());
                    }
                }
            }
            Ok(stream_bytes)
        });
    }

    let mut dl_errors = Vec::new();
    loop {
        let joined = tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => {
                dl_tasks.abort_all();
                while dl_tasks.join_next().await.is_some() {}
                return Ok(());
            }
            _ = tokio::time::sleep_until(dl_deadline) => {
                dl_tasks.abort_all();
                while dl_tasks.join_next().await.is_some() {}
                break;
            }
            res = dl_tasks.join_next() => res,
        };
        let Some(join_res) = joined else {
            break;
        };
        match join_res {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => dl_errors.push(e),
            Err(e) if !e.is_cancelled() => {
                dl_errors.push(format!("İndirme görevi hata verdi: {e}"))
            }
            Err(_) => {}
        }
    }
    if *cancel_rx.borrow() {
        return Ok(());
    }
    let Some(final_dl_mbps) = dl_agg.finalize_mbps() else {
        if let Some(first_err) = dl_errors.first() {
            bail!("İndirme ölçümü başarısız: {first_err}");
        }
        bail!("İndirme ölçümü başarısız: geçerli veri aktarılamadı");
    };
    if let Ok(mut st) = state.lock() {
        st.download_mbps = Some(final_dl_mbps);
        st.live_mbps = final_dl_mbps;
        st.ui_dirty = true;
    }
    notify();

    // 3. Multi-stream Upload (2 parallel streams, strict HTTP check + stage timeout + single aggregator)
    if *cancel_rx.borrow() {
        return Ok(());
    }
    if let Ok(mut st) = state.lock() {
        st.phase = Phase::Upload;
        st.live_mbps = 0.0;
        st.status_text = format!("Yükleme hızı ölçülüyor ({})…", server.label);
        st.ui_dirty = true;
    }
    notify();

    let ul_agg = Arc::new(PhaseAggregator::new());
    let ul_deadline = tokio::time::Instant::now() + UPLOAD_STAGE_TIMEOUT;
    let payload_chunk = Arc::new(vec![0x55u8; 256 * 1024]);
    let mut ul_tasks = tokio::task::JoinSet::new();
    for _ in 0..2 {
        let client_c = client.clone();
        let url_c = server.upload_url.clone();
        let agg_c = ul_agg.clone();
        let mut cancel_c = cancel_rx.clone();
        let state_c = state.clone();
        let wake_c = wake_tx.clone();
        let payload_c = payload_chunk.clone();
        ul_tasks.spawn(async move {
            let mut stream_bytes = 0u64;
            for _ in 0..32 {
                if *cancel_c.borrow() || agg_c.start.elapsed() >= UPLOAD_TRANSFER_WINDOW {
                    break;
                }
                let resp = tokio::select! {
                    biased;
                    _ = wait_cancelled(&mut cancel_c) => break,
                    _ = tokio::time::sleep_until(ul_deadline) => break,
                    res = client_c.post(&url_c).body((*payload_c).clone()).send() => {
                        res.map_err(|e| format!("Yükleme bağlantısı başarısız: {e}"))?
                    }
                };
                if !resp.status().is_success() {
                    return Err(format!("Yükleme HTTP hatası: {}", resp.status().as_u16()));
                }
                let sent = payload_c.len() as u64;
                stream_bytes += sent;
                if let Some(mbps) = agg_c.record_bytes(sent)
                    && let Ok(mut st) = state_c.lock()
                {
                    st.live_mbps = mbps;
                    st.upload_mbps = Some(mbps);
                    st.ui_dirty = true;
                    if let Some(tx) = &wake_c {
                        let _ = tx.send(());
                    }
                }
            }
            Ok::<u64, String>(stream_bytes)
        });
    }

    let mut ul_errors = Vec::new();
    loop {
        let joined = tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => {
                ul_tasks.abort_all();
                while ul_tasks.join_next().await.is_some() {}
                return Ok(());
            }
            _ = tokio::time::sleep_until(ul_deadline) => {
                ul_tasks.abort_all();
                while ul_tasks.join_next().await.is_some() {}
                break;
            }
            res = ul_tasks.join_next() => res,
        };
        let Some(join_res) = joined else {
            break;
        };
        match join_res {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => ul_errors.push(e),
            Err(e) if !e.is_cancelled() => {
                ul_errors.push(format!("Yükleme görevi hata verdi: {e}"))
            }
            Err(_) => {}
        }
    }
    if *cancel_rx.borrow() {
        return Ok(());
    }
    let Some(final_ul_mbps) = ul_agg.finalize_mbps() else {
        if let Some(first_err) = ul_errors.first() {
            bail!("Yükleme ölçümü başarısız: {first_err}");
        }
        bail!("Yükleme ölçümü başarısız: sunucu geçerli veri kabul etmedi");
    };
    if let Ok(mut st) = state.lock() {
        st.upload_mbps = Some(final_ul_mbps);
        st.live_mbps = final_ul_mbps;
        st.ui_dirty = true;
    }
    notify();

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[test]
    fn card_titles_are_turkish_and_free_of_english_download_upload() {
        assert!(CARD_TITLES.contains(&"İNDİRME"));
        assert!(CARD_TITLES.contains(&"YÜKLEME"));
        assert!(!CARD_TITLES.contains(&"DOWNLOAD"));
        assert!(!CARD_TITLES.contains(&"UPLOAD"));
    }

    #[test]
    fn validates_and_filters_ookla_servers_strictly_and_separates_fallback() {
        // Reject private, loopback, link-local, malformed, userinfo, path, and port 0 hosts (O28)
        for bad in [
            "",
            "localhost",
            "sub.localhost:8080",
            "127.0.0.1:8080",
            "10.0.0.1:443",
            "192.168.1.5",
            "169.254.1.1",
            "[::1]:443",
            "[::ffff:127.0.0.1]:443",
            "user:pass@speed.example.com",
            "speed.example.com/evil",
            "speed.example.com?a=b",
            "speed.example.com:0",
            "printer.local",
        ] {
            assert!(
                build_speedtest_urls(bad).is_none(),
                "host '{bad}' must be rejected"
            );
        }

        // Valid public host with port builds proper HTTPS URLs
        let (canonical, ping, dl, ul) = build_speedtest_urls("speed.example.com:8080").unwrap();
        assert_eq!(canonical, "speed.example.com:8080");
        assert_eq!(ping, "https://speed.example.com:8080/hello");
        assert_eq!(dl, "https://speed.example.com:8080/download?size=25000000");
        assert_eq!(ul, "https://speed.example.com:8080/upload");

        // Build 30 valid + 2 duplicate + 2 invalid + 1 overlong label with control chars
        let mut items = Vec::new();
        items.push(serde_json::json!({"id": "bad1", "host": "127.0.0.1:8080", "sponsor": "Evil"}));
        items
            .push(serde_json::json!({"id": "bad2", "host": "bad@host.example", "sponsor": "Evil"}));
        for i in 0..30 {
            items.push(serde_json::json!({
                "id": format!("srv-{i}"),
                "host": format!("s{i}.speed.example.com:8080"),
                "sponsor": format!("Sponsor\x07 {}", "A".repeat(80)),
                "name": format!("City\n{i}"),
                "country": "TR",
                "distance": i * 5
            }));
        }
        // Duplicate of srv-0
        items.push(serde_json::json!({
            "id": "srv-0",
            "host": "s0.speed.example.com:8080",
            "sponsor": "Dup"
        }));

        let bytes = serde_json::to_vec(&items).unwrap();
        let parsed = parse_ookla_servers_json(&bytes).unwrap();
        // Local cap <= 25 Ookla servers + 1 fallback server = 26 total
        assert_eq!(parsed.ookla_count, MAX_SERVERS);
        assert_eq!(parsed.servers.len(), MAX_SERVERS + 1);
        assert!(parsed.servers.last().unwrap().is_fallback);
        assert!(!parsed.servers[0].label.contains('\x07'));
        assert!(!parsed.servers[0].label.contains('\n'));
        assert!(parsed.servers[0].label.chars().count() < 140);

        // Fallback-only status never claims "1 Speedtest.net sunucusu"
        let status_zero = format_server_list_status(0, false);
        assert!(status_zero.contains("yedek"), "{status_zero}");
        assert!(!status_zero.contains("1 Speedtest.net"), "{status_zero}");
    }

    #[test]
    fn geo_parser_clamps_long_fields_and_rejects_unsuccessful_payloads() {
        assert!(parse_geo_json(br#"{"success":false,"ip":"1.2.3.4"}"#).is_none());
        let long_isp = "X".repeat(200);
        let payload = serde_json::json!({
            "success": true,
            "ip": "198.51.100.10\x07",
            "city": "Istanbul",
            "country": "Turkey",
            "connection": { "isp": long_isp }
        });
        let (ip, loc) = parse_geo_json(&serde_json::to_vec(&payload).unwrap()).unwrap();
        assert_eq!(ip, "198.51.100.10");
        assert!(loc.contains("Istanbul, Turkey"));
        assert!(loc.chars().count() < 120);
    }

    #[test]
    fn refresh_generation_ignores_stale_results_and_preserves_selected_server_by_id() {
        let mut st = LiveState {
            selected_server_id: Some("srv-2".into()),
            ..LiveState::default()
        };
        let mk = |ids: &[&str]| ServerListResult {
            ookla_count: ids.len(),
            servers: ids
                .iter()
                .map(|id| SpeedServer {
                    id: (*id).into(),
                    label: format!("Server {id}"),
                    ping_url: "https://example.com/hello".into(),
                    download_url: "https://example.com/download".into(),
                    upload_url: "https://example.com/upload".into(),
                    is_fallback: false,
                })
                .collect(),
        };

        assert!(apply_server_refresh(
            &mut st,
            2,
            mk(&["srv-1", "srv-2", "srv-3"]),
            true
        ));
        assert_eq!(
            resolve_selected_server_index(&st.servers, st.selected_server_id.as_deref()),
            1
        );
        // Out-of-order generation 1 must be ignored (O21)
        assert!(!apply_server_refresh(&mut st, 1, mk(&["srv-old"]), true));
        assert_eq!(st.servers.len(), 3);

        // Refresh generation 3 moves srv-2 to index 2; selection follows id!
        assert!(apply_server_refresh(
            &mut st,
            3,
            mk(&["srv-9", "srv-8", "srv-2"]),
            true
        ));
        assert_eq!(
            resolve_selected_server_index(&st.servers, st.selected_server_id.as_deref()),
            2
        );
    }

    #[test]
    fn idle_tick_stops_and_label_cache_performs_zero_idle_writes() {
        assert!(!should_continue_tick(false, 0.0, false));
        assert!(should_continue_tick(true, 0.0, false));
        assert!(should_continue_tick(false, 0.5, false));
        assert!(should_continue_tick(false, 0.0, true));

        let mut cache = LabelSyncCache::default();
        let snap = UiSnapshot {
            ip_text: "198.51.100.1".into(),
            loc_text: "Ankara, TR".into(),
            ping_ms: Some(12.0),
            jitter_ms: Some(1.5),
            download_mbps: Some(100.0),
            upload_mbps: Some(50.0),
            status_text: "Tamamlandı".into(),
            is_running: false,
        };
        assert_eq!(cache.sync_diff(&snap).write_count(), 8);
        // Subsequent sync with unchanged state must perform ZERO label writes (O21)
        assert_eq!(cache.sync_diff(&snap).write_count(), 0);
    }

    #[test]
    fn compute_mbps_matches_known_bytes_and_duration() {
        // 12_500_000 bytes in 1.0 second = 100.0 Mbps
        let mbps = compute_mbps(12_500_000, 1.0);
        assert!((mbps - 100.0).abs() < 1e-6, "got {mbps}");
        assert_eq!(compute_mbps(0, 1.0), 0.0);
    }

    #[tokio::test]
    async fn read_limited_rejects_http_error_and_oversized_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 512];
                let n = s.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains(" /err ") {
                    s.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail")
                        .await
                        .unwrap();
                } else {
                    let body = vec![b'x'; 2048];
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    s.write_all(hdr.as_bytes()).await.unwrap();
                    s.write_all(&body).await.unwrap();
                }
            }
        });

        let client = build_http_client(Duration::from_secs(2), true).unwrap();
        let (_tx, mut rx) = watch::channel(false);

        let mut resp_err = client
            .get(format!("http://{addr}/err"))
            .send()
            .await
            .unwrap();
        assert!(read_limited(&mut resp_err, 1024, &mut rx).await.is_err());

        let mut resp_big = client
            .get(format!("http://{addr}/big"))
            .send()
            .await
            .unwrap();
        assert!(read_limited(&mut resp_big, 512, &mut rx).await.is_err());

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn speedtest_rejects_http_500_and_empty_download_and_records_fast_transfers() {
        // 1) Fast <150ms transfer must still produce final download & upload Mbps (O20)
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let Ok(n) = s.read(&mut buf).await else {
                        return;
                    };
                    let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                    if head.starts_with("GET /hello") {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                            .await;
                    } else if head.starts_with("GET /download") {
                        let body = vec![0x42u8; 16 * 1024];
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = s.write_all(hdr.as_bytes()).await;
                        let _ = s.write_all(&body).await;
                    } else if head.starts_with("POST /upload") {
                        // Drain request body briefly then respond 200 OK
                        let mut cl = 0usize;
                        for line in head.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                cl = v.trim().parse().unwrap_or(0);
                            }
                        }
                        let header_end = head.find("\r\n\r\n").map(|i| i + 4).unwrap_or(n);
                        let mut read_body = n.saturating_sub(header_end);
                        let mut drain = vec![0u8; 8192];
                        while read_body < cl {
                            match s.read(&mut drain).await {
                                Ok(0) | Err(_) => break,
                                Ok(k) => read_body += k,
                            }
                        }
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                            .await;
                    } else if head.starts_with("GET /empty-dl") {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else {
                        let _ = s
                            .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 5\r\nConnection: close\r\n\r\nerror")
                            .await;
                    }
                });
            }
        });

        let state = Arc::new(Mutex::new(LiveState::default()));
        let (_tx, rx) = watch::channel(false);
        let ok_server = SpeedServer {
            id: "local".into(),
            label: "Local".into(),
            ping_url: format!("http://{addr}/hello"),
            download_url: format!("http://{addr}/download"),
            upload_url: format!("http://{addr}/upload"),
            is_fallback: false,
        };
        run_speedtest_job(ok_server, state.clone(), rx.clone(), None, true)
            .await
            .unwrap();
        {
            let st = state.lock().unwrap();
            assert!(st.ping_ms.is_some());
            assert!(st.download_mbps.is_some_and(|v| v > 0.0));
            assert!(st.upload_mbps.is_some_and(|v| v > 0.0));
        }

        // 2) HTTP 500 ping must fail
        let bad_ping = SpeedServer {
            id: "bad-ping".into(),
            label: "Bad".into(),
            ping_url: format!("http://{addr}/err"),
            download_url: format!("http://{addr}/download"),
            upload_url: format!("http://{addr}/upload"),
            is_fallback: false,
        };
        assert!(
            run_speedtest_job(
                bad_ping,
                Arc::new(Mutex::new(LiveState::default())),
                rx.clone(),
                None,
                true
            )
            .await
            .is_err()
        );

        // 3) Empty 200 download body must fail (never fake 0 Mbps success!)
        let empty_dl = SpeedServer {
            id: "empty-dl".into(),
            label: "Empty".into(),
            ping_url: format!("http://{addr}/hello"),
            download_url: format!("http://{addr}/empty-dl"),
            upload_url: format!("http://{addr}/upload"),
            is_fallback: false,
        };
        assert!(
            run_speedtest_job(
                empty_dl,
                Arc::new(Mutex::new(LiveState::default())),
                rx.clone(),
                None,
                true
            )
            .await
            .is_err()
        );

        // 4) HTTP 500 upload must fail
        let bad_ul = SpeedServer {
            id: "bad-ul".into(),
            label: "BadUl".into(),
            ping_url: format!("http://{addr}/hello"),
            download_url: format!("http://{addr}/download"),
            upload_url: format!("http://{addr}/err"),
            is_fallback: false,
        };
        assert!(
            run_speedtest_job(
                bad_ul,
                Arc::new(Mutex::new(LiveState::default())),
                rx,
                None,
                true
            )
            .await
            .is_err()
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn cancellation_immediately_aborts_hung_download_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hung_server = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let Ok(n) = s.read(&mut buf).await else {
                        return;
                    };
                    let head = String::from_utf8_lossy(&buf[..n]);
                    if head.starts_with("GET /hello") {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                            .await;
                    } else {
                        // Send headers for a huge body, then hang forever without closing!
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10000000\r\n\r\n")
                            .await;
                        tokio::time::sleep(Duration::from_secs(60)).await;
                    }
                });
            }
        });

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let server = SpeedServer {
            id: "hung".into(),
            label: "Hung".into(),
            ping_url: format!("http://{addr}/hello"),
            download_url: format!("http://{addr}/hung-dl"),
            upload_url: format!("http://{addr}/hung-ul"),
            is_fallback: false,
        };

        let t0 = Instant::now();
        let job = tokio::spawn(run_speedtest_job(
            server,
            Arc::new(Mutex::new(LiveState::default())),
            cancel_rx,
            None,
            true,
        ));
        tokio::time::sleep(Duration::from_millis(120)).await;
        let _ = cancel_tx.send(true);
        let res = tokio::time::timeout(Duration::from_secs(2), job)
            .await
            .expect("cancel must wake hung stream promptly")
            .unwrap();
        assert!(res.is_ok());
        assert!(t0.elapsed() < Duration::from_secs(2));

        hung_server.abort();
    }

    #[test]
    fn public_url_validator_blocks_redirects_to_private_or_http_targets() {
        assert!(
            validate_public_url(&Url::parse("https://speed.example.com/ok").unwrap(), false)
                .is_ok()
        );
        for blocked in [
            "http://speed.example.com/ok",
            "https://127.0.0.1/internal",
            "https://10.0.0.5/internal",
            "https://192.168.1.1/router",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/local",
            "https://[::ffff:127.0.0.1]/local",
            "https://localhost/local",
            "https://user:pass@speed.example.com/ok",
        ] {
            let url = Url::parse(blocked).unwrap();
            assert!(
                validate_public_url(&url, false).is_err(),
                "redirect target '{blocked}' must be rejected"
            );
        }
    }
}
