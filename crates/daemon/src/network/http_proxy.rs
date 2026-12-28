use anyhow::{Context, Result, bail, ensure};
use spodpi_core::config::IpOrCidr;
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    task::{JoinHandle, JoinSet},
    time::{Instant, timeout},
};

const MAX_REQUEST_LINE_BYTES: usize = 8192;
const MAX_TOTAL_HEADERS_BYTES: usize = 16_384;
const HEADER_TOTAL_TIMEOUT: Duration = Duration::from_secs(10);
const SOCKS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PacPolicy {
    System,
    Split {
        domains: Vec<String>,
        ips: Vec<IpOrCidr>,
    },
}

/// Hafif HTTP CONNECT + düz HTTP -> SOCKS5 köprüsü ve güvenli PAC sunucusu.
pub struct HttpProxyBridge {
    port: u16,
    lan_addresses: Vec<String>,
    cancel: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl HttpProxyBridge {
    pub async fn start(
        socks_port: u16,
        lan: bool,
        lan_socks_port: Option<u16>,
        pac_policy: PacPolicy,
    ) -> Result<Self> {
        let local_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .context("HTTP proxy köprüsü başlatılamadı")?;
        let port = local_listener.local_addr()?.port();

        let mut listeners = vec![(local_listener, false, socks_port)];
        let mut lan_addresses = Vec::new();
        if lan {
            let lan_ips = discover_lan_ipv4_addrs();
            let advertised_socks = lan_socks_port.unwrap_or(socks_port);
            for ip in lan_ips {
                let listener = match TcpListener::bind((ip, port)).await {
                    Ok(l) => l,
                    Err(_) => match TcpListener::bind((ip, 0)).await {
                        Ok(l) => l,
                        Err(err) => {
                            tracing::warn!(%ip, %err, "LAN HTTP proxy adresi bağlanamadı");
                            continue;
                        }
                    },
                };
                if let Ok(addr) = listener.local_addr() {
                    lan_addresses.push(format!("http://{}:{}", addr.ip(), addr.port()));
                    listeners.push((listener, true, advertised_socks));
                }
            }
        }

        let (cancel, cancel_rx) = watch::channel(false);
        let limit = Arc::new(Semaphore::new(128));
        let pac_policy = Arc::new(pac_policy);

        let task = tokio::spawn(async move {
            let mut accept_tasks = JoinSet::new();
            for (listener, is_lan, advertised_socks) in listeners {
                let limit = limit.clone();
                let pac_policy = pac_policy.clone();
                let mut cancel_rx = cancel_rx.clone();
                accept_tasks.spawn(async move {
                    let mut clients = JoinSet::new();
                    let local_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
                    loop {
                        while clients.try_join_next().is_some() {}
                        let client_cancel_next = cancel_rx.clone();
                        tokio::select! {
                            _ = cancel_rx.wait_for(|v| *v) => break,
                            accepted = listener.accept() => {
                                let Ok((client, peer)) = accepted else {
                                    break;
                                };
                                if is_lan && !is_allowed_lan_peer(peer.ip()) {
                                    drop(client);
                                    continue;
                                }
                                let Ok(permit) = limit.clone().try_acquire_owned() else {
                                    drop(client);
                                    continue;
                                };
                                let pac_policy = pac_policy.clone();
                                let mut client_cancel = client_cancel_next;
                                clients.spawn(async move {
                                    let _permit = permit;
                                    tokio::select! {
                                        _ = client_cancel.wait_for(|v| *v) => {},
                                        _ = handle_client(
                                            client,
                                            socks_port,
                                            advertised_socks,
                                            local_port,
                                            &pac_policy,
                                        ) => {},
                                    }
                                });
                            }
                        }
                    }
                    clients.abort_all();
                    while clients.join_next().await.is_some() {}
                });
            }
            while accept_tasks.join_next().await.is_some() {}
        });

        Ok(Self {
            port,
            lan_addresses,
            cancel,
            task,
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn lan_addresses(&self) -> &[String] {
        &self.lan_addresses
    }

    pub async fn stop(self) {
        self.cancel.send_replace(true);
        let _ = self.task.await;
    }
}

/// Denetimli LAN SOCKS5 köprüsü: iç motorları 127.0.0.1'de tutarken yalnızca doğrulanmış özel LAN istemcilerini aktarır (Y13).
pub struct LanSocksBridge {
    port: u16,
    lan_addresses: Vec<String>,
    cancel: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl LanSocksBridge {
    pub async fn start(loopback_socks_port: u16) -> Result<Option<Self>> {
        let lan_ips = discover_lan_ipv4_addrs();
        if lan_ips.is_empty() {
            return Ok(None);
        }
        let mut listeners = Vec::new();
        let mut lan_addresses = Vec::new();
        let mut first_port = 0u16;
        for ip in lan_ips {
            let bind_port = if first_port == 0 {
                loopback_socks_port
            } else {
                first_port
            };
            let listener = match TcpListener::bind((ip, bind_port)).await {
                Ok(l) => l,
                Err(_) => match TcpListener::bind((ip, 0)).await {
                    Ok(l) => l,
                    Err(err) => {
                        tracing::warn!(%ip, %err, "LAN SOCKS5 köprü adresi bağlanamadı");
                        continue;
                    }
                },
            };
            if let Ok(addr) = listener.local_addr() {
                if first_port == 0 {
                    first_port = addr.port();
                }
                lan_addresses.push(format!("socks5://{}:{}", addr.ip(), addr.port()));
                listeners.push(listener);
            }
        }
        if listeners.is_empty() {
            return Ok(None);
        }
        let (cancel, cancel_rx) = watch::channel(false);
        let limit = Arc::new(Semaphore::new(128));
        let task = tokio::spawn(async move {
            let mut accept_tasks = JoinSet::new();
            for listener in listeners {
                let limit = limit.clone();
                let mut cancel_rx = cancel_rx.clone();
                accept_tasks.spawn(async move {
                    let mut clients = JoinSet::new();
                    loop {
                        while clients.try_join_next().is_some() {}
                        let client_cancel_next = cancel_rx.clone();
                        tokio::select! {
                            _ = cancel_rx.wait_for(|v| *v) => break,
                            accepted = listener.accept() => {
                                let Ok((mut inbound, peer)) = accepted else {
                                    break;
                                };
                                if !is_allowed_lan_peer(peer.ip()) {
                                    drop(inbound);
                                    continue;
                                }
                                let Ok(permit) = limit.clone().try_acquire_owned() else {
                                    drop(inbound);
                                    continue;
                                };
                                let mut client_cancel = client_cancel_next;
                                clients.spawn(async move {
                                    let _permit = permit;
                                    let outbound = timeout(
                                        SOCKS_CONNECT_TIMEOUT,
                                        TcpStream::connect((Ipv4Addr::LOCALHOST, loopback_socks_port)),
                                    )
                                    .await;
                                    if let Ok(Ok(mut outbound)) = outbound {
                                        tokio::select! {
                                            _ = client_cancel.wait_for(|v| *v) => {},
                                            _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => {},
                                        }
                                    }
                                });
                            }
                        }
                    }
                    clients.abort_all();
                    while clients.join_next().await.is_some() {}
                });
            }
            while accept_tasks.join_next().await.is_some() {}
        });

        Ok(Some(Self {
            port: first_port,
            lan_addresses,
            cancel,
            task,
        }))
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn lan_addresses(&self) -> &[String] {
        &self.lan_addresses
    }

    pub async fn stop(self) {
        self.cancel.send_replace(true);
        let _ = self.task.await;
    }
}

pub fn is_allowed_lan_peer(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mapped.is_loopback() || mapped.is_private() || mapped.is_link_local();
            }
            v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local()
        }
    }
}

pub fn is_lan_interface_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    !(lower == "lo"
        || lower.starts_with("spodpi")
        || lower.starts_with("tun")
        || lower.starts_with("tap")
        || lower.starts_with("wg")
        || lower.starts_with("awg")
        || lower.starts_with("docker")
        || lower.starts_with("veth")
        || lower.starts_with("virbr")
        || lower.starts_with("tailscale")
        || lower.starts_with("zt"))
}

pub fn discover_lan_ipv4_addrs() -> Vec<Ipv4Addr> {
    let mut addrs = BTreeSet::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 {
        return Vec::new();
    }
    let mut cur = ifap;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
            let is_up = (ifa.ifa_flags as i32 & libc::IFF_UP) != 0
                && (ifa.ifa_flags as i32 & libc::IFF_LOOPBACK) == 0;
            let family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
            if is_up && family == libc::AF_INET {
                let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
                if is_lan_interface_name(&name) {
                    let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    if ip.is_private() {
                        addrs.insert(ip);
                    }
                }
            }
        }
        cur = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(ifap) };
    addrs.into_iter().collect()
}

fn format_pac_host(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

fn ipv4_prefix_to_mask(prefix: u8) -> Ipv4Addr {
    let mask = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix.min(32))
    };
    Ipv4Addr::from(mask)
}

/// Güvenli PAC betiği: tüm JS dizgelerini JSON ile serileştirir, güvenilmeyen Host başlığını asla kullanmaz (Y01, Y12).
pub fn build_pac_script(
    local_ip: IpAddr,
    http_port: u16,
    socks_port: u16,
    policy: &PacPolicy,
) -> String {
    let host = format_pac_host(local_ip);
    let https_expr = serde_json::to_string(&format!(
        "PROXY {host}:{http_port}; SOCKS5 {host}:{socks_port}"
    ))
    .expect("json string");
    let http_expr = serde_json::to_string(&format!(
        "SOCKS5 {host}:{socks_port}; PROXY {host}:{http_port}"
    ))
    .expect("json string");

    let mut script = String::from(
        "function FindProxyForURL(url, host) {\n\
         \x20 var h = String(host || \"\").toLowerCase();\n\
         \x20 var isHttp = String(url || \"\").toLowerCase().indexOf(\"http://\") === 0;\n\
         \x20 var selectedProxy = isHttp ? ",
    );
    script.push_str(&http_expr);
    script.push_str(" : ");
    script.push_str(&https_expr);
    script.push_str(";\n");

    // Loopback her zaman DIRECT
    script.push_str(
        "  if (h === \"localhost\" || h === \"127.0.0.1\" || h === \"::1\") return \"DIRECT\";\n",
    );

    match policy {
        PacPolicy::System => {
            script.push_str("  return selectedProxy;\n}\n");
        }
        PacPolicy::Split { domains, ips } => {
            for domain in domains {
                let exact = serde_json::to_string(&domain.to_ascii_lowercase()).expect("json");
                let suffix = serde_json::to_string(&format!(".{}", domain.to_ascii_lowercase()))
                    .expect("json");
                script.push_str(&format!(
                    "  if (h === {exact} || dnsDomainIs(h, {suffix})) return selectedProxy;\n"
                ));
            }
            for target in ips {
                match *target {
                    IpOrCidr::V4 { addr, prefix: 32 } => {
                        let ip_js = serde_json::to_string(&addr.to_string()).expect("json");
                        script.push_str(&format!("  if (h === {ip_js}) return selectedProxy;\n"));
                    }
                    IpOrCidr::V4 { addr, prefix } => {
                        let net_js = serde_json::to_string(&addr.to_string()).expect("json");
                        let mask_js =
                            serde_json::to_string(&ipv4_prefix_to_mask(prefix).to_string())
                                .expect("json");
                        script.push_str(&format!(
                            "  if (isInNet(h, {net_js}, {mask_js})) return selectedProxy;\n"
                        ));
                    }
                    IpOrCidr::V6 { addr, prefix: 128 } => {
                        let ip_js = serde_json::to_string(&addr.to_string()).expect("json");
                        let bracket_js = serde_json::to_string(&format!("[{addr}]")).expect("json");
                        script.push_str(&format!(
                            "  if (h === {ip_js} || h === {bracket_js}) return selectedProxy;\n"
                        ));
                    }
                    IpOrCidr::V6 { .. } => {
                        // PAC standardı IPv6 CIDR için taşınabilir isInNetEx desteği garanti etmez;
                        // eşleşmeyenler güvenli biçimde DIRECT kalır.
                    }
                }
            }
            script.push_str("  return \"DIRECT\";\n}\n");
        }
    }
    script
}

#[derive(Debug, Eq, PartialEq)]
enum ReadLineOutcome {
    Line(Vec<u8>),
    Eof,
    TooLarge,
}

/// Ayırma yapmadan önce kesin bayt ve toplam süre sınırını uygulayan satır okuyucu (Y11).
async fn read_line_limited<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    deadline: Instant,
) -> Result<ReadLineOutcome> {
    let mut out = Vec::new();
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .context("HTTP başlık okuma zaman aşımı")?;
        let buf = timeout(remaining, reader.fill_buf())
            .await
            .context("HTTP başlık okuma zaman aşımı")??;
        if buf.is_empty() {
            return if out.is_empty() {
                Ok(ReadLineOutcome::Eof)
            } else {
                // Satır sonu olmadan kesilen başlık -> eksik EOF reddedilir.
                Ok(ReadLineOutcome::Eof)
            };
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len().saturating_add(take) > max_bytes {
                return Ok(ReadLineOutcome::TooLarge);
            }
            out.extend_from_slice(&buf[..take]);
            reader.consume(take);
            return Ok(ReadLineOutcome::Line(out));
        }
        let len = buf.len();
        if out.len().saturating_add(len) > max_bytes {
            return Ok(ReadLineOutcome::TooLarge);
        }
        out.extend_from_slice(buf);
        reader.consume(len);
    }
}

fn is_exact_pac_path(target: &str) -> bool {
    target == "/proxy.pac" || target.starts_with("/proxy.pac?")
}

fn parse_host_port_target(target: &str, default_port: Option<u16>) -> Result<(String, u16)> {
    let trimmed = target.trim();
    ensure!(!trimmed.is_empty(), "Hedef adresi boş");
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ipv6, after) = rest.split_once(']').context("IPv6 parantezi kapanmamış")?;
        ensure!(ipv6.parse::<Ipv6Addr>().is_ok(), "Geçersiz IPv6 hedefi");
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().context("Geçersiz port")?
        } else {
            default_port.context("Hedef port eksik")?
        };
        ensure!(port != 0, "Port 0 olamaz");
        return Ok((ipv6.to_owned(), port));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        ensure!(!host.is_empty() && !host.contains(':'), "Geçersiz hedef");
        let port: u16 = port_str.parse().context("Geçersiz port")?;
        ensure!(port != 0, "Port 0 olamaz");
        Ok((host.to_owned(), port))
    } else {
        let port = default_port.context("CONNECT hedefinde port eksik")?;
        ensure!(port != 0, "Port 0 olamaz");
        Ok((trimmed.to_owned(), port))
    }
}

fn parse_http_proxy_uri(uri: &str) -> Result<(String, u16, String)> {
    let rest = uri
        .strip_prefix("http://")
        .or_else(|| uri.strip_prefix("HTTP://"))
        .context("Desteklenen düz HTTP proxy URI'si değil")?;
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let (host, port) = parse_host_port_target(host_port, Some(80))?;
    Ok((host, port, path_and_query.to_owned()))
}

async fn handle_client(
    stream: TcpStream,
    loopback_socks_port: u16,
    advertised_socks_port: u16,
    http_port: u16,
    pac_policy: &PacPolicy,
) -> Result<()> {
    let local_ip = stream
        .local_addr()
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let deadline = Instant::now() + HEADER_TOTAL_TIMEOUT;
    let mut reader = BufReader::new(stream);

    let req_bytes = match read_line_limited(&mut reader, MAX_REQUEST_LINE_BYTES, deadline).await? {
        ReadLineOutcome::Line(line) => line,
        ReadLineOutcome::TooLarge => {
            let mut client = reader.into_inner();
            let _ = client
                .write_all(b"HTTP/1.1 414 URI Too Long\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
        ReadLineOutcome::Eof => return Ok(()),
    };
    let request_line = std::str::from_utf8(&req_bytes).context("Geçersiz UTF-8 istek satırı")?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_owned();
    let target = parts.next().unwrap_or("").to_owned();
    let version = parts.next().unwrap_or("HTTP/1.1").to_owned();
    if method.is_empty() || target.is_empty() {
        let mut client = reader.into_inner();
        let _ = client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    }

    let mut total_bytes = req_bytes.len();
    let mut header_lines = Vec::new();
    loop {
        let remaining_budget = MAX_TOTAL_HEADERS_BYTES.saturating_sub(total_bytes);
        if remaining_budget == 0 {
            let mut client = reader.into_inner();
            let _ = client
                .write_all(
                    b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        }
        match read_line_limited(&mut reader, remaining_budget, deadline).await? {
            ReadLineOutcome::Line(line) => {
                total_bytes += line.len();
                if line == b"\r\n" || line == b"\n" {
                    break;
                }
                header_lines.push(line);
            }
            ReadLineOutcome::TooLarge => {
                let mut client = reader.into_inner();
                let _ = client
                    .write_all(
                        b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                return Ok(());
            }
            ReadLineOutcome::Eof => {
                let mut client = reader.into_inner();
                let _ = client
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    .await;
                return Ok(());
            }
        }
    }

    // Tam PAC yolu eşleşmesi: Host başlığını asla kullanmaz, doğrulanmış yerel soket IP'sini kullanır (Y12).
    if method.eq_ignore_ascii_case("GET") && is_exact_pac_path(&target) {
        let pac = build_pac_script(local_ip, http_port, advertised_socks_port, pac_policy);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
            pac.len(),
            pac
        );
        let mut client = reader.into_inner();
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = match parse_host_port_target(&target, None) {
            Ok(parsed) => parsed,
            Err(_) => {
                let mut client = reader.into_inner();
                let _ = client
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    .await;
                return Ok(());
            }
        };
        let mut upstream = match socks5_connect(loopback_socks_port, &host, port).await {
            Ok(stream) => stream,
            Err(_) => {
                let mut client = reader.into_inner();
                let _ = client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    .await;
                return Ok(());
            }
        };
        // BufReader içinde önceden okunan erken istemci baytlarını koru (Y11)!
        let leftover = reader.buffer().to_vec();
        let mut client = reader.into_inner();
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        if !leftover.is_empty() {
            upstream.write_all(&leftover).await?;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        return Ok(());
    }

    // Düz HTTP proxy isteklerini (mutlak http:// URI) SOCKS5 üzerinden ilet (Y12).
    if let Ok((host, port, origin_path)) = parse_http_proxy_uri(&target) {
        let mut upstream = match socks5_connect(loopback_socks_port, &host, port).await {
            Ok(stream) => stream,
            Err(_) => {
                let mut client = reader.into_inner();
                let _ = client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    .await;
                return Ok(());
            }
        };
        let leftover = reader.buffer().to_vec();
        let mut client = reader.into_inner();
        let mut forward_req = format!("{method} {origin_path} {version}\r\n").into_bytes();
        let mut has_host = false;
        for line in header_lines {
            let lower = String::from_utf8_lossy(&line).to_ascii_lowercase();
            if lower.starts_with("proxy-connection:") {
                continue;
            }
            if lower.starts_with("host:") {
                has_host = true;
            }
            forward_req.extend_from_slice(&line);
        }
        if !has_host {
            let host_hdr = if port == 80 {
                format!("Host: {host}\r\n")
            } else {
                format!("Host: {host}:{port}\r\n")
            };
            forward_req.extend_from_slice(host_hdr.as_bytes());
        }
        forward_req.extend_from_slice(b"Connection: close\r\n\r\n");
        upstream.write_all(&forward_req).await?;
        if !leftover.is_empty() {
            upstream.write_all(&leftover).await?;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        return Ok(());
    }

    let mut client = reader.into_inner();
    let _ = client
        .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
        .await;
    Ok(())
}

/// SOCKS5 CONNECT isteğini IPv4 (0x01), IPv6 (0x04) veya alan adına (0x03) göre doğru kodlar (Y12).
pub fn encode_socks5_connect_request(host: &str, port: u16) -> Result<Vec<u8>> {
    let mut req = Vec::with_capacity(22);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let host_bytes = host.as_bytes();
        ensure!(
            !host_bytes.is_empty() && host_bytes.len() <= 255,
            "Hedef alan adı uzunluğu geçersiz"
        );
        req.push(0x03);
        req.push(host_bytes.len() as u8);
        req.extend_from_slice(host_bytes);
    }
    req.extend_from_slice(&port.to_be_bytes());
    Ok(req)
}

async fn socks5_connect(socks_port: u16, host: &str, port: u16) -> Result<TcpStream> {
    timeout(SOCKS_CONNECT_TIMEOUT, async {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)).await?;
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut greeting = [0u8; 2];
        stream.read_exact(&mut greeting).await?;
        if greeting != [0x05, 0x00] {
            bail!("SOCKS5 el sıkışması başarısız");
        }
        let req = encode_socks5_connect_request(host, port)?;
        stream.write_all(&req).await?;

        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await?;
        if head[0] != 0x05 || head[1] != 0x00 {
            bail!("SOCKS5 bağlantı isteği reddedildi");
        }
        match head[3] {
            0x01 => {
                let mut skip = [0u8; 6];
                stream.read_exact(&mut skip).await?;
            }
            0x03 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                let mut skip = vec![0u8; usize::from(len[0]) + 2];
                stream.read_exact(&mut skip).await?;
            }
            0x04 => {
                let mut skip = [0u8; 18];
                stream.read_exact(&mut skip).await?;
            }
            _ => bail!("Bilinmeyen SOCKS5 adres türü"),
        }
        Ok(stream)
    })
    .await
    .context("SOCKS5 bağlantısı zaman aşımına uğradı")?
}

/// Gerçek SOCKS5 el sıkışması yaparak yabancı bir dinleyiciyi hazır sanmayı önler (Y13, O12).
pub async fn probe_socks5_ready(addr: SocketAddr) -> bool {
    timeout(Duration::from_millis(250), async {
        let mut stream = TcpStream::connect(addr).await.ok()?;
        stream.write_all(&[0x05, 0x01, 0x00]).await.ok()?;
        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await.ok()?;
        (resp == [0x05, 0x00]).then_some(())
    })
    .await
    .ok()
    .flatten()
    .is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn spawn_mock_socks5_echo() -> (u16, JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut g = [0u8; 3];
                    if s.read_exact(&mut g).await.is_err() {
                        return;
                    }
                    let _ = s.write_all(&[0x05, 0x00]).await;
                    let mut head = [0u8; 4];
                    if s.read_exact(&mut head).await.is_err() {
                        return;
                    }
                    match head[3] {
                        0x01 => {
                            let mut b = [0u8; 6];
                            let _ = s.read_exact(&mut b).await;
                        }
                        0x03 => {
                            let mut l = [0u8; 1];
                            let _ = s.read_exact(&mut l).await;
                            let mut b = vec![0u8; usize::from(l[0]) + 2];
                            let _ = s.read_exact(&mut b).await;
                        }
                        0x04 => {
                            let mut b = [0u8; 18];
                            let _ = s.read_exact(&mut b).await;
                        }
                        _ => return,
                    }
                    let _ = s
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
                        .await;
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (port, task)
    }

    #[test]
    fn pac_ignores_untrusted_host_handles_ip_only_split_and_separates_http_https() {
        let policy = PacPolicy::Split {
            domains: vec![],
            ips: vec!["162.159.128.0/24".parse().unwrap()],
        };
        let pac = build_pac_script(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            8080,
            1080,
            &policy,
        );
        assert!(pac.contains("isInNet(h, \"162.159.128.0\", \"255.255.255.0\")"));
        assert!(pac.contains("return \"DIRECT\";"));
        assert!(pac.contains("SOCKS5 192.168.1.20:1080; PROXY 192.168.1.20:8080"));
        assert!(pac.contains("PROXY 192.168.1.20:8080; SOCKS5 192.168.1.20:1080"));
        // Selected targets must NOT fall back to DIRECT inside proxy expression
        assert!(!pac.contains("SOCKS5 192.168.1.20:1080; DIRECT"));
    }

    #[test]
    fn socks5_request_encodes_ipv4_ipv6_and_domain_atyp_properly() {
        let v4 = encode_socks5_connect_request("1.2.3.4", 443).unwrap();
        assert_eq!(v4[3], 0x01);
        assert_eq!(&v4[4..8], &[1, 2, 3, 4]);

        let v6 = encode_socks5_connect_request("2001:db8::1", 443).unwrap();
        assert_eq!(v6[3], 0x04);
        assert_eq!(v6.len(), 4 + 16 + 2);

        let dom = encode_socks5_connect_request("example.com", 443).unwrap();
        assert_eq!(dom[3], 0x03);
        assert_eq!(dom[4], 11);
    }

    #[tokio::test]
    async fn http_bridge_enforces_header_limits_preserves_early_data_and_reaps_clients_on_stop() {
        let (socks_port, socks_task) = spawn_mock_socks5_echo().await;
        let bridge = HttpProxyBridge::start(
            socks_port,
            false,
            None,
            PacPolicy::Split {
                domains: vec!["example.com".into()],
                ips: vec![],
            },
        )
        .await
        .unwrap();
        let port = bridge.port();

        // 1. PAC ignores malicious Host header and only matches exact /proxy.pac
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        s.write_all(b"GET /proxy.pac HTTP/1.1\r\nHost: evil\";alert(1);//\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("127.0.0.1"));
        assert!(!resp.contains("alert(1)"));

        // Non-exact /proxy.pac.evil must NOT return PAC
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        s.write_all(b"GET /proxy.pac.evil HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 405"));

        // 2. Request line > 8192 bytes is rejected with 414 before unbounded allocation
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        let huge_line = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(8200));
        s.write_all(huge_line.as_bytes()).await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 414"), "{resp}");

        // 3. Total headers > 16384 bytes is rejected with 431
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        let mut req = String::from("CONNECT example.com:443 HTTP/1.1\r\n");
        for i in 0..20 {
            req.push_str(&format!("X-H{i}: {}\r\n", "v".repeat(900)));
        }
        req.push_str("\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 431"), "{resp}");

        // 4. CONNECT with pipelined early data preserves early bytes
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        s.write_all(
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\nHELLO-EARLY",
        )
        .await
        .unwrap();
        let mut buf = [0u8; 64];
        let mut collected = Vec::new();
        while !collected.windows(11).any(|w| w == b"HELLO-EARLY") {
            let n = timeout(Duration::from_secs(2), s.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0);
            collected.extend_from_slice(&buf[..n]);
        }
        assert!(String::from_utf8_lossy(&collected).contains("200 Connection Established"));

        // 5. Plain HTTP request forwarded through SOCKS5
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        s.write_all(b"GET http://example.com/hello HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 256];
        let n = timeout(Duration::from_secs(2), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let forwarded = String::from_utf8_lossy(&buf[..n]);
        assert!(forwarded.starts_with("GET /hello HTTP/1.1"), "{forwarded}");

        // 6. Stop cleanly closes active client tunnel
        let mut active_tunnel = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        active_tunnel
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut ok_buf = [0u8; 64];
        let _ = active_tunnel.read(&mut ok_buf).await.unwrap();
        bridge.stop().await;
        // Connection should now see EOF
        let mut eof_buf = [0u8; 8];
        let n = timeout(Duration::from_secs(2), active_tunnel.read(&mut eof_buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0, "Stop must close active client sockets");

        socks_task.abort();
    }

    #[test]
    fn lan_peer_acl_allows_private_and_rejects_public_ips() {
        assert!(is_allowed_lan_peer("127.0.0.1".parse().unwrap()));
        assert!(is_allowed_lan_peer("192.168.1.55".parse().unwrap()));
        assert!(is_allowed_lan_peer("10.0.0.12".parse().unwrap()));
        assert!(is_allowed_lan_peer("fe80::1".parse().unwrap()));
        assert!(!is_allowed_lan_peer("8.8.8.8".parse().unwrap()));
        assert!(!is_allowed_lan_peer("2606:4700::1111".parse().unwrap()));
        assert!(!is_allowed_lan_peer("::ffff:8.8.8.8".parse().unwrap()));
    }
}
