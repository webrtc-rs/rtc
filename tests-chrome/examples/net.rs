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
    let xor = XorMappedAddress {
        ip: mapped.ip(),
        port: mapped.port(),
    };
    let mut res = Message::new();
    let setters: [Box<dyn Setter>; 3] = [
        Box::new(req.transaction_id),
        Box::new(BINDING_SUCCESS),
        Box::new(xor),
    ];
    res.build(&setters).ok()?;
    Some(res.raw)
}
