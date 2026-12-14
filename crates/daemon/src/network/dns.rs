use crate::process;
use anyhow::{Context, Result, bail, ensure};
use spodpi_core::{
    config::{DnsMode, DnsProvider},
    domain::Domain,
    ipc::DnsEnvironment,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Semaphore,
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
    let mut pool = idle.lock().unwrap();
    if pool.len() < 8 {
        pool.push((std::time::Instant::now(), stream));
    }
    Ok(reply)
}

fn validate_reply(data: &[u8], response: Vec<u8>) -> Result<Vec<u8>> {
    ensure!(
        data.len() >= 2
            && response.len() >= 12
            && response[..2] == data[..2]
            && response[2] & 0x80 != 0,
        "Geçersiz DNS yanıtı"
    );
    ensure!(response[3] & 15 != 2, "DNS sağlayıcısı SERVFAIL döndürdü");
    Ok(response)
}

impl Upstream {
    fn new(mode: DnsMode, provider: DnsProvider) -> Result<Self> {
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

    async fn query(&self, data: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Doh { clients, url } => {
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
                    let mut pool = idle.lock().unwrap();
                    pool.retain(|(time, _)| time.elapsed() < DOT_IDLE);
                    pool.pop().map(|(_, stream)| stream)
                };
                // A stale pooled socket must not consume the primary endpoint's
                // fresh connection attempt. Fall back even after a failed TLS handshake.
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

pub struct Dns {
    tasks: JoinSet<()>,
    bus: zbus::Connection,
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
    pub async fn start(
        bus: &zbus::Connection,
        mode: DnsMode,
        provider: DnsProvider,
        domains: Option<&BTreeSet<Domain>>,
    ) -> Result<Self> {
        let upstream = Upstream::new(mode, provider)?;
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
            process::run(
                "ip",
                &["addr", "add", &format!("{ADDRESS}/32"), "dev", LINK],
            )
            .await?;
            process::run("ip", &["link", "set", "dev", LINK, "up"]).await?;
            let udp = Arc::new(UdpSocket::bind((ADDRESS, 53)).await?);
            let tcp = TcpListener::bind((ADDRESS, 53)).await?;
            let index = super::link_index(LINK).await?;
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
                            .unwrap()
                            .retain(|(time, _)| time.elapsed() < DOT_IDLE);
                    }
                });
            }
            tasks.spawn(serve_udp(
                udp,
                upstream.clone(),
                scope.clone(),
                limit.clone(),
            ));
            tasks.spawn(serve_tcp(tcp, upstream, scope, limit));
            let dns = vec![(libc::AF_INET, ADDRESS.octets().to_vec())];
            let default_route = domains.is_none();
            let routes: Vec<(&str, bool)> = match domains {
                Some(selected) => selected
                    .iter()
                    .map(|domain| (domain.as_str(), true))
                    .collect(),
                None => vec![(".", true)],
            };
            manager
                .call::<_, _, ()>("SetLinkDefaultRoute", &(index, default_route))
                .await?;
            // Only the local stub hop uses plain DNS. Upstream queries use the selected TLS transport.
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
            })
        }
        .await;
        if result.is_err() {
            let _ = process::run("ip", &["link", "delete", "dev", LINK]).await;
        }
        result
    }

    pub async fn stop(&mut self) -> Result<()> {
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

fn local_client(address: IpAddr) -> bool {
    address.is_loopback() || address == IpAddr::V4(ADDRESS)
}

async fn serve_udp(
    socket: Arc<UdpSocket>,
    upstream: Upstream,
    scope: DnsScope,
    limit: Arc<Semaphore>,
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
        tasks.spawn(async move {
            let _permit = permit;
            if let Some(reply) = answer(&upstream, &scope, &request).await {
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
}

async fn serve_tcp(
    socket: TcpListener,
    upstream: Upstream,
    scope: DnsScope,
    limit: Arc<Semaphore>,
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
        tasks.spawn(async move {
            let _permit = permit;
            loop {
                let Ok(Ok(size)) = timeout(Duration::from_secs(10), stream.read_u16()).await else {
                    break;
                };
                let result = timeout(TIMEOUT * 4, async {
                    let mut request = vec![0; usize::from(size)];
                    stream.read_exact(&mut request).await?;
                    if let Some(reply) = answer(&upstream, &scope, &request).await {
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
}

async fn answer(upstream: &Upstream, scope: &DnsScope, request: &[u8]) -> Option<Vec<u8>> {
    let (raw_name, _) = raw_question(request)?;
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
    match upstream.query(request).await {
        Ok(reply) => Some(reply),
        Err(error) => {
            tracing::debug!(%error, "Şifreli DNS sorgusu başarısız");
            reply_with_code(request, 2, false)
        }
    }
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
    super::remove_link(LINK, ALIAS).await
}

#[cfg(test)]
mod tests {
    use super::{DnsScope, Upstream, answer, question, reply_with_code};
    use spodpi_core::domain::Domain;
    use std::{collections::BTreeSet, sync::Arc};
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
        };
        let fallback = Upstream::Doh {
            clients: [http.client(false), http.client(true)],
            url: "https://github.com/dns-query".into(),
        };
        assert!(fallback.query(DNS_QUERY).await.is_ok());
        for (name, good, bad) in [
            ("DoH", doh(true), doh(false)),
            ("DoT", dot(&tcp, true), dot(&tcp, false)),
        ] {
            let reply = answer(&good, &selected, DNS_QUERY).await.unwrap();
            assert_eq!(reply[0..2], DNS_QUERY[0..2]);
            assert_eq!(reply[3] & 0x0f, 0);
            let svcb_reply = answer(&good, &selected, SVCB_QUERY).await.unwrap();
            assert_eq!(svcb_reply[3] & 0x0f, 0);
            assert_eq!(answer(&good, &empty, DNS_QUERY).await.unwrap()[3] & 0x0f, 5);
            assert_eq!(
                answer(&good, &selected, OTHER_QUERY).await.unwrap()[3] & 0x0f,
                5
            );
            let system_reply = answer(&good, &system, OTHER_QUERY).await.unwrap();
            assert_eq!(system_reply[3] & 0x0f, 0);
            assert!(bad.query(DNS_QUERY).await.is_err());
            println!(
                "{name}: trusted TLS accepted, system-wide and SVCB resolved, unselected name refused, untrusted CA rejected"
            );
        }
    }

    #[tokio::test]
    async fn tcp_client_reuses_tls_and_recovers_from_a_closed_upstream() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
        let server = tokio::spawn(super::serve_tcp(
            listener,
            upstream,
            DnsScope::SystemWide,
            Arc::new(tokio::sync::Semaphore::new(1)),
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
            // Fixture closes after two replies on the same TLS connection.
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
        )
        .unwrap();
        let listener = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(super::serve_udp(
            listener,
            upstream,
            DnsScope::SystemWide,
            Arc::new(tokio::sync::Semaphore::new(0)),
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
}
