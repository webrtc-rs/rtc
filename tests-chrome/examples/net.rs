//! Local network fixtures for the ICE examples: a STUN service whose mapped
//! address is a real one-peer NAT, so a server reflexive route can be proven on
//! a single host without any public service.
use anyhow::Result;
use rtc::stun::{
    message::{BINDING_REQUEST, BINDING_SUCCESS, Message, Setter},
    xoraddr::XorMappedAddress,
};
use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::{net::UdpSocket, task::JoinHandle};

/// A STUN server plus a NAT. The first host to send a Binding request becomes
/// the host behind the NAT and is told its mapped address is `public`.
///
/// Traffic reaching `public` is forwarded to that host from `inside`. Traffic
/// the host sends to `inside` leaves `public` toward the last outside sender.
/// Point the host's remote candidates at `inside` and the outside peer at
/// `public`, and every byte between them crosses the NAT.
pub struct MappedStun {
    pub stun: SocketAddr,
    pub public: SocketAddr,
    pub inside: SocketAddr,
    pub requests: Arc<AtomicU64>,
    pub to_host: Arc<AtomicU64>,
    pub from_host: Arc<AtomicU64>,
    tasks: Vec<JoinHandle<()>>,
}

impl MappedStun {
    pub async fn start() -> Result<Self> {
        let stun = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
        let public = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
        let inside = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
        let host: Arc<Mutex<Option<SocketAddr>>> = Arc::default();
        let outside: Arc<Mutex<Option<SocketAddr>>> = Arc::default();
        let (requests, to_host, from_host) = (Arc::default(), Arc::default(), Arc::default());
        let mut me = Self {
            stun: stun.local_addr()?,
            public: public.local_addr()?,
            inside: inside.local_addr()?,
            requests: Arc::clone(&requests),
            to_host: Arc::clone(&to_host),
            from_host: Arc::clone(&from_host),
            tasks: vec![],
        };
        let mapped = me.public;
        let mut tasks = vec![];
        {
            let host = host.clone();
            tasks.push(tokio::spawn(async move {
                let mut buf = vec![0; 2048];
                while let Ok((n, from)) = stun.recv_from(&mut buf).await {
                    let Some(reply) = binding_reply(&buf[..n], mapped) else {
                        continue;
                    };
                    requests.fetch_add(1, Ordering::Relaxed);
                    // Both 0.0.0.0 and 127.0.0.1 sockets reach us from loopback.
                    host.lock().unwrap().get_or_insert(from);
                    let _ = stun.send_to(&reply, from).await;
                }
            }));
        }
        {
            let (public, inside, host, outside) = (
                public.clone(),
                inside.clone(),
                host.clone(),
                outside.clone(),
            );
            tasks.push(tokio::spawn(async move {
                let mut buf = vec![0; 2048];
                while let Ok((n, from)) = public.recv_from(&mut buf).await {
                    *outside.lock().unwrap() = Some(from);
                    let to = *host.lock().unwrap();
                    if let Some(to) = to {
                        to_host.fetch_add(n as u64, Ordering::Relaxed);
                        let _ = inside.send_to(&buf[..n], to).await;
                    }
                }
            }));
        }
        tasks.push(tokio::spawn(async move {
            let mut buf = vec![0; 2048];
            while let Ok((n, from)) = inside.recv_from(&mut buf).await {
                let (expected, to) = (*host.lock().unwrap(), *outside.lock().unwrap());
                if expected.map(|h| h.port()) == Some(from.port())
                    && let Some(to) = to
                {
                    from_host.fetch_add(n as u64, Ordering::Relaxed);
                    let _ = public.send_to(&buf[..n], to).await;
                }
            }
        }));
        me.tasks = tasks;
        Ok(me)
    }

    pub fn bytes(&self) -> (u64, u64) {
        (
            self.to_host.load(Ordering::Relaxed),
            self.from_host.load(Ordering::Relaxed),
        )
    }
}

impl Drop for MappedStun {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// A Binding success for a Binding request, reporting `mapped`.
fn binding_reply(request: &[u8], mapped: SocketAddr) -> Option<Vec<u8>> {
    let mut req = Message::new();
    req.raw = request.to_vec();
    req.decode().ok()?;
    if req.typ != BINDING_REQUEST {
        return None;
    }
    let xor = XorMappedAddress::default()
        .with_ip(mapped.ip())
        .with_port(mapped.port());
    let mut res = Message::new();
    let setters: [Box<dyn Setter>; 3] = [
        Box::new(req.transaction_id),
        Box::new(BINDING_SUCCESS),
        Box::new(xor),
    ];
    res.build(&setters).ok()?;
    Some(res.raw)
}

/// One mDNS message seen on 224.0.0.251:5353.
#[derive(Clone, Debug)]
pub struct MdnsPacket {
    pub at: std::time::Instant,
    pub response: bool,
    pub questions: Vec<String>,
    /// Answer names and, for A and AAAA records, their addresses.
    pub answers: Vec<(String, Option<std::net::IpAddr>)>,
}

/// Records every mDNS message on the local segment, joining the group the
/// same way the examples do (address and port reuse).
pub struct MdnsSniffer {
    seen: Arc<Mutex<Vec<MdnsPacket>>>,
    task: JoinHandle<()>,
}

impl MdnsSniffer {
    pub fn start() -> Result<Self> {
        let socket = UdpSocket::from_std(rtc::mdns::MulticastSocket::new().into_std()?)?;
        let seen: Arc<Mutex<Vec<MdnsPacket>>> = Arc::default();
        let log = seen.clone();
        let task = tokio::spawn(async move {
            let mut buf = vec![0; 9000];
            while let Ok((n, _)) = socket.recv_from(&mut buf).await {
                if let Some(p) = parse_dns(&buf[..n]) {
                    log.lock().unwrap().push(p);
                }
            }
        });
        Ok(Self { seen, task })
    }

    pub fn packets(&self) -> Vec<MdnsPacket> {
        self.seen.lock().unwrap().clone()
    }

    pub fn queried(&self, name: &str) -> Vec<MdnsPacket> {
        let name = name.trim_end_matches('.');
        self.packets()
            .into_iter()
            .filter(|p| !p.response && p.questions.iter().any(|q| q == name))
            .collect()
    }

    pub fn answered(&self, name: &str) -> Vec<std::net::IpAddr> {
        let name = name.trim_end_matches('.');
        self.packets()
            .into_iter()
            .filter(|p| p.response)
            .flat_map(|p| p.answers)
            .filter(|(n, _)| n == name)
            .filter_map(|(_, ip)| ip)
            .collect()
    }
}

impl Drop for MdnsSniffer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A DNS name at `at`, following compression pointers.
fn dns_name(msg: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut labels = vec![];
    let mut end = None;
    for _ in 0..64 {
        let len = *msg.get(at)? as usize;
        if len & 0xC0 == 0xC0 {
            let ptr = ((len & 0x3F) << 8) | *msg.get(at + 1)? as usize;
            end.get_or_insert(at + 2);
            at = ptr;
            continue;
        }
        if len == 0 {
            let next = end.unwrap_or(at + 1);
            return Some((labels.join("."), next));
        }
        labels.push(String::from_utf8_lossy(msg.get(at + 1..at + 1 + len)?).into_owned());
        at += 1 + len;
    }
    None
}

fn parse_dns(msg: &[u8]) -> Option<MdnsPacket> {
    let word = |i: usize| Some(u16::from_be_bytes([*msg.get(i)?, *msg.get(i + 1)?]));
    let response = word(2)? & 0x8000 != 0;
    let (qd, an) = (word(4)?, word(6)?);
    let mut at = 12;
    let mut questions = vec![];
    for _ in 0..qd {
        let (name, next) = dns_name(msg, at)?;
        questions.push(name);
        at = next + 4;
    }
    let mut answers = vec![];
    for _ in 0..an {
        let (name, next) = dns_name(msg, at)?;
        let typ = word(next)?;
        let len = word(next + 8)? as usize;
        let data = msg.get(next + 10..next + 10 + len)?;
        let ip = match (typ, len) {
            (1, 4) => Some(std::net::IpAddr::from(<[u8; 4]>::try_from(data).ok()?)),
            (28, 16) => Some(std::net::IpAddr::from(<[u8; 16]>::try_from(data).ok()?)),
            _ => None,
        };
        answers.push((name, ip));
        at = next + 10 + len;
    }
    Some(MdnsPacket {
        at: std::time::Instant::now(),
        response,
        questions,
        answers,
    })
}

/// A TCP proxy that re-chunks the byte stream in both directions: each read
/// is written back in pieces of random size with short pauses, so framed
/// packets arrive split across reads and several packets share one read.
pub struct Rechunk {
    pub addr: SocketAddr,
    pub accepted: Arc<AtomicU64>,
    /// Writes made, and bytes carried, in both directions.
    pub writes: Arc<AtomicU64>,
    pub bytes: Arc<AtomicU64>,
    /// Connections whose browser side reached end of stream.
    pub eofs: Arc<AtomicU64>,
    task: JoinHandle<()>,
}

impl Rechunk {
    pub async fn start(upstream: SocketAddr) -> Result<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (accepted, writes, bytes, eofs): (
            Arc<AtomicU64>,
            Arc<AtomicU64>,
            Arc<AtomicU64>,
            Arc<AtomicU64>,
        ) = Default::default();
        let counters = (writes.clone(), bytes.clone(), eofs.clone());
        let count = accepted.clone();
        let task = tokio::spawn(async move {
            while let Ok((inbound, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::Relaxed);
                let Ok(outbound) = tokio::net::TcpStream::connect(upstream).await else {
                    continue;
                };
                let (ri, wi) = inbound.into_split();
                let (ro, wo) = outbound.into_split();
                let (w, b, e) = counters.clone();
                tokio::spawn(pump(ri, wo, w.clone(), b.clone(), Some(e)));
                tokio::spawn(pump(ro, wi, w, b, None));
            }
        });
        Ok(Self {
            addr,
            accepted,
            writes,
            bytes,
            eofs,
            task,
        })
    }
}

impl Drop for Rechunk {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn pump(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    writes: Arc<AtomicU64>,
    bytes: Arc<AtomicU64>,
    eof: Option<Arc<AtomicU64>>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf = vec![0; 8192];
    loop {
        // Let several packets accumulate so one read spans them.
        tokio::time::sleep(std::time::Duration::from_millis(3)).await;
        let n = match from.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let mut at = 0;
        while at < n {
            let piece = (1 + rand::random::<u32>() as usize % 97).min(n - at);
            if to.write_all(&buf[at..at + piece]).await.is_err() {
                return;
            }
            let _ = to.flush().await;
            writes.fetch_add(1, Ordering::Relaxed);
            bytes.fetch_add(piece as u64, Ordering::Relaxed);
            at += piece;
            if rand::random::<u8>() < 32 {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        }
    }
    if let Some(eof) = eof {
        eof.fetch_add(1, Ordering::Relaxed);
    }
    let _ = to.shutdown().await;
}
