//! ShrimpNG patch: the local proxy of proxy-only mode.
//!
//! Upstream runs `rv-desktop/src/proxy.rs` when it gets no tun: SOCKS5 CONNECT and HTTP on one
//! loopback port, without a login and without UDP. ShrimpNG's proxy-only mode offers what its Xray
//! inbound does: an optional login (SOCKS5 username/password, HTTP Basic), UDP ASSOCIATE, and a
//! listening address of the user's choice (loopback, or every interface to share the proxy on the
//! local network). The HTTP side and the stream helpers follow proxy.rs (GPL-3.0-or-later,
//! github.com/yzewe/ryNet).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};
use std::time::Duration;

use rv_core::engine::Engine;
use rv_host::EngineHandler;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot};

/// How the proxy listens, from the start options (`proxyListen`, `proxyPort`, `proxyUser`,
/// `proxyPass`, `proxyUdp`).
#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    pub listen: IpAddr,
    pub port: u16,
    pub auth: Option<(String, String)>,
    pub udp: bool,
}

impl Settings {
    pub fn from_options(o: &serde_json::Value) -> Self {
        let text = |k: &str| o.get(k).and_then(|v| v.as_str()).unwrap_or_default().to_string();
        let listen = text("proxyListen").parse().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let port = o.get("proxyPort").and_then(|v| v.as_u64()).and_then(|p| u16::try_from(p).ok()).unwrap_or(10808);
        let (user, pass) = (text("proxyUser"), text("proxyPass"));
        let auth = (!user.is_empty() && !pass.is_empty()).then_some((user, pass));
        let udp = o.get("proxyUdp").and_then(|v| v.as_bool()).unwrap_or(true);
        Settings { listen, port, auth, udp }
    }
}

const MAX_CONNS: usize = 512;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

pub async fn serve(
    h: Rc<EngineHandler>,
    settings: Settings,
    mut stop: oneshot::Receiver<()>,
    ready: impl FnOnce(io::Result<()>),
) -> io::Result<()> {
    let listener = match TcpListener::bind((settings.listen, settings.port)).await {
        Ok(l) => {
            ready(Ok(()));
            l
        }
        Err(e) => {
            ready(Err(io::Error::new(e.kind(), e.to_string())));
            return Err(e);
        }
    };
    tracing::info!(
        target: "rv::core",
        "proxy listening on {}:{} login={} udp={}",
        settings.listen, settings.port, settings.auth.is_some(), settings.udp,
    );
    let settings = Rc::new(settings);
    let mut conns = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = &mut stop => return Ok(()),
            a = listener.accept() => {
                let Ok((s, src)) = a else { continue };
                while conns.try_join_next().is_some() {}
                if conns.len() >= MAX_CONNS {
                    tracing::warn!(target: "rv::core", "proxy conn limit ({MAX_CONNS}) reached, dropping {src}");
                    continue;
                }
                let engine = h.current();
                let settings = settings.clone();
                conns.spawn_local(async move {
                    if let Err(e) = handle(engine, &settings, s, src).await {
                        tracing::debug!(target: "rv::core", "proxy conn: {e}");
                    }
                });
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
        }
    }
}

async fn relay<S: AsyncRead + AsyncWrite + Unpin>(engine: &Engine, s: S, src: SocketAddr, dst: SocketAddr) -> io::Result<()> {
    rv_stats::add(rv_stats::Slot::TcpTotal, 1);
    let _active = rv_stats::Active::new(rv_stats::Slot::TcpActive);
    engine.tcp_from(rv_host::Counted(rv_host::Plain(s)), Some(src), dst).await.map_err(|e| {
        rv_host::count_error(&e);
        io::Error::other(e)
    })
}

/// A name becomes the core's fake address for it, so that the core routes and resolves by name.
fn dest(host: &str, port: u16) -> io::Result<SocketAddr> {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    let h = h.strip_suffix('.').unwrap_or(h);
    match h.parse::<IpAddr>() {
        Ok(ip) => Ok(SocketAddr::new(ip, port)),
        Err(_) if rv_core::dns::fake::valid(h) => Ok(SocketAddr::new(IpAddr::V4(rv_core::dns::fake::ip_for(h)), port)),
        Err(_) => Err(io::Error::new(io::ErrorKind::InvalidInput, "proxy: bad host name")),
    }
}

async fn handle(engine: Rc<Engine>, settings: &Settings, mut s: TcpStream, src: SocketAddr) -> io::Result<()> {
    s.set_nodelay(true)?;
    let mut first = [0u8; 1];
    let peeked = tokio::time::timeout(HANDSHAKE_TIMEOUT, s.peek(&mut first))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "proxy: handshake timeout"))??;
    if peeked == 0 {
        return Ok(());
    }
    if first[0] == 5 {
        return match tokio::time::timeout(HANDSHAKE_TIMEOUT, socks5(&mut s, settings))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks: handshake timeout"))?? {
            Request::Connect(dst) => relay(&engine, s, src, dst).await,
            Request::Udp => udp_associate(engine, s, src).await,
        };
    }
    http(&engine, settings, s, src).await
}

async fn http(engine: &Engine, settings: &Settings, mut s: TcpStream, src: SocketAddr) -> io::Result<()> {
    let mut head = Vec::with_capacity(1024);
    let mut buf = [0u8; 4096];
    let end = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        loop {
            let n = s.read(&mut buf).await?;
            if n == 0 {
                return Ok(0);
            }
            head.extend_from_slice(&buf[..n]);
            if let Some(i) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok(i + 4);
            }
            if head.len() > 64 * 1024 {
                return Err(io::Error::other("http: header too large"));
            }
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "http: header timeout"))??;
    if end == 0 {
        return Ok(());
    }
    let text = String::from_utf8_lossy(&head[..end]).into_owned();
    let mut lines = text.split("\r\n");
    let request = lines.next().unwrap_or("");
    let headers: Vec<&str> = lines.filter(|l| !l.is_empty()).collect();
    if let Some((user, pass)) = &settings.auth {
        let expected = base64(format!("{user}:{pass}").as_bytes());
        let given = headers.iter().find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.trim().eq_ignore_ascii_case("proxy-authorization").then(|| value.trim())
        });
        let ok = given
            .and_then(|v| v.split_once(' '))
            .is_some_and(|(scheme, cred)| scheme.eq_ignore_ascii_case("basic") && cred.trim() == expected);
        if !ok {
            s.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?;
            return Ok(());
        }
    }
    let mut parts = request.split_whitespace();
    let (method, target, version) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or("HTTP/1.1"));
    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_host_port(target, 443);
        let dst = dest(&host, port)?;
        s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?;
        let rest = head[end..].to_vec();
        return relay(engine, Prefixed { prefix: rest, at: 0, inner: s }, src, dst).await;
    }
    let Some(url) = target.strip_prefix("http://") else {
        s.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n").await?;
        return Ok(());
    };
    let (authority, path) = url.split_once('/').map_or((url, "/".to_string()), |(a, p)| (a, format!("/{p}")));
    let (host, port) = split_host_port(authority, 80);
    let mut out = format!("{method} {path} {version}\r\n");
    for l in headers {
        let name = l.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
        if name.starts_with("proxy-") || name == "connection" || name == "keep-alive" {
            continue;
        }
        out.push_str(l);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\n\r\n");
    let mut prefix = out.into_bytes();
    prefix.extend_from_slice(&head[end..]);
    relay(engine, Prefixed { prefix, at: 0, inner: s }, src, dest(&host, port)?).await
}

fn split_host_port(s: &str, default: u16) -> (String, u16) {
    if let Some(rest) = s.strip_prefix('[')
        && let Some((h, p)) = rest.split_once(']')
    {
        return (h.to_string(), p.trim_start_matches(':').parse().unwrap_or(default));
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h.to_string(), p.parse().unwrap_or(default)),
        _ => (s.to_string(), default),
    }
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

enum Request {
    Connect(SocketAddr),
    Udp,
}

const SOCKS_OK: u8 = 0;
const SOCKS_NOT_ALLOWED: u8 = 2;
const SOCKS_BAD_COMMAND: u8 = 7;

async fn socks_reply(s: &mut TcpStream, code: u8, bound: SocketAddr) -> io::Result<()> {
    let mut r = vec![5, code, 0];
    put_addr(&mut r, bound);
    s.write_all(&r).await
}

fn put_addr(out: &mut Vec<u8>, a: SocketAddr) {
    match a.ip() {
        IpAddr::V4(v4) => {
            out.push(1);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(4);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&a.port().to_be_bytes());
}

const UNSPECIFIED: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

async fn socks5(s: &mut TcpStream, settings: &Settings) -> io::Result<Request> {
    let mut hdr = [0u8; 2];
    s.read_exact(&mut hdr).await?;
    let mut methods = vec![0u8; hdr[1] as usize];
    s.read_exact(&mut methods).await?;
    let method = if settings.auth.is_some() { 2 } else { 0 };
    if !methods.contains(&method) {
        s.write_all(&[5, 0xff]).await?;
        return Err(io::Error::other(if method == 2 { "socks: client offers no login" } else { "socks: client wants a login" }));
    }
    s.write_all(&[5, method]).await?;
    if let Some((user, pass)) = &settings.auth {
        // RFC 1929.
        let mut v = [0u8; 2];
        s.read_exact(&mut v).await?;
        let mut u = vec![0u8; v[1] as usize];
        s.read_exact(&mut u).await?;
        let mut pl = [0u8; 1];
        s.read_exact(&mut pl).await?;
        let mut p = vec![0u8; pl[0] as usize];
        s.read_exact(&mut p).await?;
        let ok = v[0] == 1 && u == user.as_bytes() && p == pass.as_bytes();
        s.write_all(&[1, if ok { 0 } else { 1 }]).await?;
        if !ok {
            return Err(io::Error::other("socks: wrong login"));
        }
    }
    let mut req = [0u8; 4];
    s.read_exact(&mut req).await?;
    let dst = read_addr(s, req[3]).await?;
    match req[1] {
        1 => {
            let dst = dest(&dst.0, dst.1)?;
            socks_reply(s, SOCKS_OK, UNSPECIFIED).await?;
            Ok(Request::Connect(dst))
        }
        3 if settings.udp => Ok(Request::Udp),
        3 => {
            socks_reply(s, SOCKS_NOT_ALLOWED, UNSPECIFIED).await?;
            Err(io::Error::other("socks: UDP is off"))
        }
        c => {
            socks_reply(s, SOCKS_BAD_COMMAND, UNSPECIFIED).await?;
            Err(io::Error::other(format!("socks: command {c} not supported")))
        }
    }
}

async fn read_addr(s: &mut TcpStream, atyp: u8) -> io::Result<(String, u16)> {
    let host = match atyp {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await?;
            IpAddr::from(a).to_string()
        }
        4 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a).await?;
            IpAddr::from(a).to_string()
        }
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            let mut name = vec![0u8; l[0] as usize];
            s.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).into_owned()
        }
        _ => return Err(io::Error::other("socks: bad address")),
    };
    let mut p = [0u8; 2];
    s.read_exact(&mut p).await?;
    Ok((host, u16::from_be_bytes(p)))
}

/// One SOCKS5 UDP datagram: its destination and where its payload starts. Fragments are dropped.
fn parse_udp(pkt: &[u8]) -> Option<(SocketAddr, usize)> {
    if pkt.len() < 4 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
        return None;
    }
    let (host, at) = match pkt[3] {
        1 => (IpAddr::from(<[u8; 4]>::try_from(pkt.get(4..8)?).ok()?).to_string(), 8),
        4 => (IpAddr::from(<[u8; 16]>::try_from(pkt.get(4..20)?).ok()?).to_string(), 20),
        3 => {
            let l = *pkt.get(4)? as usize;
            (String::from_utf8_lossy(pkt.get(5..5 + l)?).into_owned(), 5 + l)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes(<[u8; 2]>::try_from(pkt.get(at..at + 2)?).ok()?);
    Some((dest(&host, port).ok()?, at + 2))
}

/// UDP for one client, alive as long as its control connection: a socket on the address the
/// client reached, and one core session per destination, as the tun has per flow.
async fn udp_associate(engine: Rc<Engine>, mut ctrl: TcpStream, client: SocketAddr) -> io::Result<()> {
    let local = ctrl.local_addr()?;
    let sock = match UdpSocket::bind(SocketAddr::new(local.ip(), 0)).await {
        Ok(s) => Rc::new(s),
        Err(e) => {
            socks_reply(&mut ctrl, 1, UNSPECIFIED).await?;
            return Err(e);
        }
    };
    socks_reply(&mut ctrl, SOCKS_OK, SocketAddr::new(local.ip(), sock.local_addr()?.port())).await?;
    let _active = rv_stats::Active::new(rv_stats::Slot::UdpActive);
    udp_loop(engine, &mut ctrl, client, sock).await
}

async fn udp_loop(engine: Rc<Engine>, ctrl: &mut TcpStream, client: SocketAddr, sock: Rc<UdpSocket>) -> io::Result<()> {
    let mut sessions: HashMap<SocketAddr, mpsc::Sender<(SocketAddr, Vec<u8>)>> = HashMap::new();
    let mut tasks = tokio::task::JoinSet::new();
    let mut buf = vec![0u8; 65536];
    let mut probe = [0u8; 64];
    let idle = tokio::time::sleep(UDP_IDLE_TIMEOUT);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            _ = &mut idle => return Ok(()),
            r = ctrl.read(&mut probe) => {
                if matches!(r, Ok(0) | Err(_)) {
                    return Ok(());
                }
            }
            r = sock.recv_from(&mut buf) => {
                idle.as_mut().reset(tokio::time::Instant::now() + UDP_IDLE_TIMEOUT);
                let (n, from) = r?;
                // Only the client that asked; any other sender is dropped.
                if from.ip() != client.ip() {
                    continue;
                }
                let Some((dst, at)) = parse_udp(&buf[..n]) else { continue };
                let payload = buf[at..n].to_vec();
                rv_stats::add(rv_stats::Slot::Up, payload.len() as u64);
                let mut packet = Some((dst, payload));
                for _ in 0..2 {
                    let tx = sessions.entry(dst).or_insert_with(|| {
                        let (tx, mut rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(256);
                        let (engine, sock) = (engine.clone(), sock.clone());
                        tasks.spawn_local(async move {
                            let reply = |src: SocketAddr, data: &[u8]| {
                                let mut out = Vec::with_capacity(data.len() + 22);
                                out.extend_from_slice(&[0, 0, 0]);
                                put_addr(&mut out, src);
                                out.extend_from_slice(data);
                                rv_stats::add(rv_stats::Slot::Down, data.len() as u64);
                                let _ = sock.try_send_to(&out, from);
                            };
                            if let Err(e) = engine.udp_from(Some(client), &mut rx, &reply).await {
                                tracing::debug!(target: "rv::core", "proxy udp {dst}: {e}");
                            }
                            dst
                        });
                        tx
                    });
                    match tx.try_send(packet.take().expect("packet")) {
                        Ok(()) => break,
                        Err(mpsc::error::TrySendError::Full(_)) => break,
                        Err(mpsc::error::TrySendError::Closed(p)) => {
                            // The session ended (idle or failed) before its task was reaped.
                            sessions.remove(&dst);
                            packet = Some(p);
                        }
                    }
                }
            }
            Some(done) = tasks.join_next(), if !tasks.is_empty() => {
                if let Ok(dst) = done
                    && sessions.get(&dst).is_some_and(|tx| tx.is_closed())
                {
                    sessions.remove(&dst);
                }
            }
        }
    }
}

struct Prefixed {
    prefix: Vec<u8>,
    at: usize,
    inner: TcpStream,
}

impl AsyncRead for Prefixed {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.at < self.prefix.len() {
            let n = (self.prefix.len() - self.at).min(buf.remaining());
            let at = self.at;
            buf.put_slice(&self.prefix[at..at + n]);
            self.at += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Prefixed {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_from_options() {
        let s = Settings::from_options(&serde_json::json!({}));
        assert_eq!(s, Settings { listen: IpAddr::V4(Ipv4Addr::LOCALHOST), port: 10808, auth: None, udp: true });
        let s = Settings::from_options(&serde_json::json!({
            "proxyListen": "0.0.0.0", "proxyPort": 1080, "proxyUser": "u", "proxyPass": "p", "proxyUdp": false
        }));
        assert_eq!(s, Settings { listen: IpAddr::V4(Ipv4Addr::UNSPECIFIED), port: 1080, auth: Some(("u".into(), "p".into())), udp: false });
        // A login needs both halves, as in Xray.
        assert_eq!(Settings::from_options(&serde_json::json!({"proxyUser": "u"})).auth, None);
    }

    #[test]
    fn basic_credentials() {
        assert_eq!(base64(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(base64(b"a"), "YQ==");
        assert_eq!(base64(b"ab"), "YWI=");
        assert_eq!(base64(b""), "");
    }

    #[test]
    fn udp_header() {
        let mut p = vec![0, 0, 0, 1, 1, 1, 1, 1, 0, 53];
        p.extend_from_slice(b"query");
        let (dst, at) = parse_udp(&p).unwrap();
        assert_eq!(dst, "1.1.1.1:53".parse().unwrap());
        assert_eq!(&p[at..], b"query");
        // Fragments are not reassembled.
        p[2] = 1;
        assert!(parse_udp(&p).is_none());
        assert!(parse_udp(&[0, 0, 0, 1, 1]).is_none());
        let mut out = Vec::new();
        put_addr(&mut out, "[::1]:443".parse().unwrap());
        assert_eq!(out.len(), 19);
        assert_eq!(out[0], 4);
    }

    #[test]
    fn host_port() {
        assert_eq!(split_host_port("example.com:8443", 443), ("example.com".to_string(), 8443));
        assert_eq!(split_host_port("[::1]:80", 443), ("::1".to_string(), 80));
        assert_eq!(split_host_port("example.com", 443), ("example.com".to_string(), 443));
    }
}
