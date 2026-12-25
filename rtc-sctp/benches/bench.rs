//! Transfers messages between two endpoints in memory, through the public API: no sockets, a virtual
//! clock, no latency and no loss.
//!
//! This is the full path on both sides: fragmentation, queues, congestion control, bundling, marshal,
//! demultiplexing, unmarshal, SACKs and reassembly.

use std::collections::VecDeque;
use std::hint::black_box;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use rtc_sctp::{
    Association, AssociationHandle, ClientConfig, DatagramEvent, Endpoint, EndpointConfig, Event,
    PayloadProtocolIdentifier, ServerConfig, TransportConfig,
};
use shared::TransportProtocol;

/// The number of bytes that one iteration transfers.
const TRANSFER_LEN: usize = 1 << 20;

struct Node {
    endpoint: Endpoint,
    peer_addr: SocketAddr,
    handle: Option<AssociationHandle>,
    assoc: Option<Association>,
    timeout: Option<Instant>,
    connected: bool,
}

impl Node {
    fn new(endpoint: Endpoint, peer_addr: SocketAddr) -> Self {
        Self {
            endpoint,
            peer_addr,
            handle: None,
            assoc: None,
            timeout: None,
            connected: false,
        }
    }

    /// Deliver queued inbound datagrams, fire due timers, drain events and
    /// transmits. Returns true if any packet was consumed or produced.
    fn drive(
        &mut self,
        now: Instant,
        inbound: &mut VecDeque<Bytes>,
        outbound: &mut VecDeque<Bytes>,
    ) -> bool {
        let mut did_work = false;

        while let Some(data) = inbound.pop_front() {
            did_work = true;
            if let Some((ch, event)) = self.endpoint.handle(now, self.peer_addr, None, data) {
                match event {
                    DatagramEvent::NewAssociation(assoc) => {
                        self.handle = Some(ch);
                        self.assoc = Some(assoc);
                    }
                    DatagramEvent::AssociationEvent(event) => {
                        if let Some(assoc) = self.assoc.as_mut() {
                            assoc.handle_event(event);
                        }
                    }
                    _ => {}
                }
            }
        }

        let Some(assoc) = self.assoc.as_mut() else {
            return did_work;
        };

        if let Some(t) = self.timeout
            && t <= now
        {
            self.timeout = None;
            assoc.handle_timeout(now);
        }

        while let Some(event) = assoc.poll() {
            if matches!(event, Event::Connected) {
                self.connected = true;
            }
        }

        while let Some(event) = assoc.poll_endpoint_event() {
            if let Some(ch) = self.handle {
                self.endpoint.handle_event(ch, event);
            }
        }

        while let Some(transmit) = assoc.poll_transmit(now) {
            for content in transmit.message {
                outbound.push_back(content);
                did_work = true;
            }
        }
        self.timeout = assoc.poll_timeout();

        did_work
    }
}

fn min_opt<T: Ord>(x: Option<T>, y: Option<T>) -> Option<T> {
    match (x, y) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, None) => x,
        (None, y) => y,
    }
}

/// A connected client and server, with one stream from the client to the server.
struct Pair {
    client: Node,
    server: Node,
    client_to_server: VecDeque<Bytes>,
    server_to_client: VecDeque<Bytes>,
    now: Instant,
}

impl Pair {
    fn connect() -> Self {
        let client_addr: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let server_addr: SocketAddr = "127.0.0.1:5001".parse().unwrap();
        let config = Arc::new(EndpointConfig::default());
        let server_config = Arc::new(ServerConfig::new(TransportConfig::default()));
        let client = Endpoint::new(client_addr, TransportProtocol::UDP, config.clone(), None);
        let server = Endpoint::new(
            server_addr,
            TransportProtocol::UDP,
            config,
            Some(server_config),
        );

        let mut pair = Self {
            client: Node::new(client, server_addr),
            server: Node::new(server, client_addr),
            client_to_server: VecDeque::new(),
            server_to_client: VecDeque::new(),
            now: Instant::now(),
        };
        let config = ClientConfig::new(TransportConfig::default());
        let (handle, association) = pair
            .client
            .endpoint
            .connect(pair.now, config, server_addr)
            .unwrap();
        pair.client.handle = Some(handle);
        pair.client.assoc = Some(association);
        while !(pair.client.connected && pair.server.connected) {
            pair.step();
        }

        let client = pair.client.assoc.as_mut().unwrap();
        client
            .open_stream(0, PayloadProtocolIdentifier::Binary)
            .unwrap();
        // The server has the stream once a message arrived.
        pair.transfer(&Bytes::from_static(b"first"), 1);
        pair
    }

    /// Exchanges the packets that are waiting. Without any, the time goes on to the next timer.
    fn step(&mut self) {
        let Self {
            client,
            server,
            client_to_server,
            server_to_client,
            now,
        } = self;
        let worked = client.drive(*now, server_to_client, client_to_server)
            | server.drive(*now, client_to_server, server_to_client);
        if !worked && client_to_server.is_empty() && server_to_client.is_empty() {
            let timer = min_opt(client.timeout, server.timeout).expect("nothing left to do");
            *now = (*now).max(timer);
        }
    }

    /// Sends `count` messages, and returns when the server has read them all.
    fn transfer(&mut self, message: &Bytes, count: usize) {
        let client = self.client.assoc.as_mut().unwrap();
        let mut stream = client.stream(0).unwrap();
        for _ in 0..count {
            stream
                .write_sctp(self.now, message, PayloadProtocolIdentifier::Binary)
                .unwrap();
        }

        let mut buf = vec![0; message.len()];
        let mut received = 0;
        while received < count {
            self.step();
            let Some(server) = self.server.assoc.as_mut() else {
                continue;
            };
            while server.accept_stream().is_some() {}
            let Ok(mut stream) = server.stream(0) else {
                continue;
            };
            while let Ok(Some(chunks)) = stream.read_sctp() {
                assert_eq!(chunks.read(&mut buf).unwrap(), message.len());
                black_box(&buf);
                received += 1;
            }
        }
    }
}

fn benchmark_transfer(c: &mut Criterion) {
    let mut group = c.benchmark_group("Benchmark Transfer");
    group.throughput(Throughput::Bytes(TRANSFER_LEN as u64));
    // A message in a packet with others, one in a packet of its own, and a fragmented one.
    for message_len in [128, 1024, 16 * 1024] {
        let message = Bytes::from(vec![0x5a; message_len]);
        let mut pair = Pair::connect();
        group.bench_function(BenchmarkId::from_parameter(message_len), |b| {
            b.iter(|| pair.transfer(&message, TRANSFER_LEN / message_len))
        });
    }
    group.finish();
}

criterion_group!(benches, benchmark_transfer);
criterion_main!(benches);
