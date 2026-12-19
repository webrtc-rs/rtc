use super::*;
use crate::{AssociationHandle, ClientConfig, DatagramEvent, Endpoint, EndpointConfig};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

/// 100 Mbit/s, in bytes per second.
const LINE_RATE: u64 = 12_500_000;
const ONE_WAY: Duration = Duration::from_millis(20);
const PIECE: usize = 16 * 1024;
const HIGH_WATER: usize = 1024 * 1024;
const STREAM: u16 = 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fate {
    Deliver,
    /// Skips the propagation delay, as a reordering router sends a displaced packet ahead.
    Early,
    /// Skips the bottleneck's queue and the propagation delay, as `tc netem reorder` sends a
    /// packet to the head of its queue.
    Ahead,
    Drop,
}

/// One packet as the impairment sees it: its place among the packets impaired on its path, and
/// the DATA TSNs it carries.
struct Sent {
    index: u64,
    tsns: Vec<u32>,
}

/// One direction of the link: a bottleneck of `rate` bytes per second, then `delay`.
struct Path {
    rate: u64,
    delay: Duration,
    busy_until: Instant,
    queued: BTreeMap<(Instant, u64), Bytes>,
    seq: u64,
}

impl Path {
    fn new(now: Instant) -> Self {
        Self {
            rate: LINE_RATE,
            delay: ONE_WAY,
            busy_until: now,
            queued: BTreeMap::new(),
            seq: 0,
        }
    }

    fn send(&mut self, now: Instant, packet: Bytes, fate: Fate) {
        if fate == Fate::Drop {
            return;
        }
        let wire = Duration::from_nanos(packet.len() as u64 * 1_000_000_000 / self.rate);
        let arrival = if fate == Fate::Ahead {
            now + wire
        } else {
            let start = self.busy_until.max(now);
            self.busy_until = start + wire;
            match fate {
                Fate::Early => self.busy_until,
                _ => self.busy_until + self.delay,
            }
        };
        self.seq += 1;
        self.queued.insert((arrival, self.seq), packet);
    }

    fn next_arrival(&self) -> Option<Instant> {
        self.queued.keys().next().map(|(at, _)| *at)
    }

    fn take_due(&mut self, now: Instant) -> Vec<Bytes> {
        let later = self.queued.split_off(&(now, u64::MAX));
        std::mem::replace(&mut self.queued, later)
            .into_values()
            .collect()
    }
}

struct Peer {
    endpoint: Endpoint,
    addr: SocketAddr,
    handle: Option<AssociationHandle>,
    association: Option<Association>,
}

impl Peer {
    fn new(endpoint: Endpoint, addr: SocketAddr) -> Self {
        Self {
            endpoint,
            addr,
            handle: None,
            association: None,
        }
    }

    fn receive(&mut self, now: Instant, from: SocketAddr, packet: Bytes) {
        match self.endpoint.handle(now, from, None, packet) {
            Some((handle, DatagramEvent::NewAssociation(association))) => {
                self.handle = Some(handle);
                self.association = Some(association);
            }
            Some((_, DatagramEvent::AssociationEvent(event))) => {
                if let Some(association) = self.association.as_mut() {
                    association.handle_event(event);
                }
            }
            None => {}
        }
    }

    fn settle(&mut self, now: Instant) {
        let Some(association) = self.association.as_mut() else {
            return;
        };
        if association.poll_timeout().is_some_and(|at| at <= now) {
            association.handle_timeout(now);
        }
        while association.poll().is_some() {}
        if let Some(handle) = self.handle {
            while let Some(event) = association.poll_endpoint_event() {
                self.endpoint.handle_event(handle, event);
            }
        }
    }

    fn transmit(&mut self, now: Instant) -> Vec<Bytes> {
        let mut packets = vec![];
        if let Some(association) = self.association.as_mut() {
            while let Some(transmit) = association.poll_transmit(now) {
                if let Payload::RawEncode(contents) = transmit.message {
                    packets.extend(contents);
                }
            }
        }
        packets
    }

    fn association(&mut self) -> &mut Association {
        self.association.as_mut().expect("association established")
    }

    fn timeout(&self) -> Option<Instant> {
        self.association
            .as_ref()
            .and_then(Association::poll_timeout)
    }
}

/// Counters read off the sender at one instant.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Reading {
    cuts: u64,
    undone: u64,
    probes: u64,
    t3: u64,
    cwnd: u32,
    bytes_read: usize,
}

/// A client sending messages on one stream to a server, over a link the test impairs.
struct Sim {
    now: Instant,
    client: Peer,
    server: Peer,
    forward: Path,
    reverse: Path,
    fate: Box<dyn FnMut(&Sent) -> Fate>,
    /// The fate of each packet the server sends back.
    reverse_fate: Box<dyn FnMut(&Sent) -> Fate>,
    impaired: bool,
    data_packets: u64,
    reverse_packets: u64,
    to_write: usize,
    written: usize,
    messages_written: usize,
    messages_read: usize,
    bytes_read: usize,
}

fn message(index: usize, len: usize) -> Bytes {
    Bytes::from(vec![(index % 251) as u8; len])
}

fn data_tsns(packet: &Bytes) -> Vec<u32> {
    Packet::unmarshal(packet)
        .map(|p| {
            p.chunks
                .iter()
                .filter_map(|c| c.as_any().downcast_ref::<ChunkPayloadData>())
                .map(|d| d.tsn)
                .collect()
        })
        .unwrap_or_default()
}

impl Sim {
    fn connect(config: TransportConfig, fate: Box<dyn FnMut(&Sent) -> Fate>) -> Self {
        let now = Instant::now();
        let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5001);
        let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5002);
        let endpoint_config = Arc::new(EndpointConfig::default());
        let server = Endpoint::new(
            server_addr,
            TransportProtocol::UDP,
            Arc::clone(&endpoint_config),
            Some(Arc::new(ServerConfig::new(config.clone()))),
        );
        let mut client = Endpoint::new(client_addr, TransportProtocol::UDP, endpoint_config, None);
        let (handle, association) = client
            .connect(now, ClientConfig::new(config), server_addr)
            .expect("connect");
        let mut client = Peer::new(client, client_addr);
        client.handle = Some(handle);
        client.association = Some(association);
        let mut sim = Self {
            now,
            client,
            server: Peer::new(server, server_addr),
            forward: Path::new(now),
            reverse: Path::new(now),
            fate,
            reverse_fate: Box::new(|_| Fate::Deliver),
            impaired: false,
            data_packets: 0,
            reverse_packets: 0,
            to_write: 0,
            written: 0,
            messages_written: 0,
            messages_read: 0,
            bytes_read: 0,
        };
        sim.run_until(Duration::from_secs(5), |s| {
            s.server
                .association
                .as_ref()
                .is_some_and(|a| !a.is_handshaking())
                && !s.client.association().is_handshaking()
        });
        sim.client
            .association()
            .open_stream(STREAM, PayloadProtocolIdentifier::Binary)
            .expect("open stream");
        sim.impaired = true;
        sim
    }

    fn step(&mut self) {
        let now = self.now;
        for packet in self.forward.take_due(now) {
            self.server.receive(now, self.client.addr, packet);
        }
        for packet in self.reverse.take_due(now) {
            self.client.receive(now, self.server.addr, packet);
        }
        self.client.settle(now);
        self.server.settle(now);
        self.read();
        self.write();
        for packet in self.client.transmit(now) {
            let tsns = data_tsns(&packet);
            let fate = if self.impaired && !tsns.is_empty() {
                self.data_packets += 1;
                (self.fate)(&Sent {
                    index: self.data_packets,
                    tsns,
                })
            } else {
                Fate::Deliver
            };
            self.forward.send(now, packet, fate);
        }
        for packet in self.server.transmit(now) {
            let fate = if self.impaired {
                self.reverse_packets += 1;
                (self.reverse_fate)(&Sent {
                    index: self.reverse_packets,
                    tsns: vec![],
                })
            } else {
                Fate::Deliver
            };
            self.reverse.send(now, packet, fate);
        }
        self.client.settle(now);
        self.server.settle(now);
    }

    fn next_event(&self) -> Option<Instant> {
        [
            self.forward.next_arrival(),
            self.reverse.next_arrival(),
            self.client.timeout(),
            self.server.timeout(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn run_until(&mut self, limit: Duration, mut done: impl FnMut(&mut Self) -> bool) -> bool {
        let end = self.now + limit;
        loop {
            self.step();
            if done(self) {
                return true;
            }
            match self.next_event() {
                Some(at) if at <= end => self.now = self.now.max(at),
                _ => {
                    self.now = end;
                    self.step();
                    return done(self);
                }
            }
        }
    }

    fn run_for(&mut self, span: Duration) {
        self.run_until(span, |_| false);
    }

    fn send(&mut self, bytes: usize) {
        self.to_write += bytes;
    }

    fn write(&mut self) {
        let now = self.now;
        while self.written < self.to_write {
            let Some(association) = self.client.association.as_mut() else {
                return;
            };
            let mut stream = association.stream(STREAM).expect("client stream");
            if stream.buffered_amount().expect("buffered amount") >= HIGH_WATER {
                return;
            }
            let len = PIECE.min(self.to_write - self.written);
            stream
                .write_sctp(
                    now,
                    &message(self.messages_written, len),
                    PayloadProtocolIdentifier::Binary,
                )
                .expect("write");
            self.written += len;
            self.messages_written += 1;
        }
    }

    fn read(&mut self) {
        let Some(association) = self.server.association.as_mut() else {
            return;
        };
        while association.accept_stream().is_some() {}
        while let Ok(Some(chunks)) = association.stream(STREAM).and_then(|mut s| s.read_sctp()) {
            let payload = chunks.to_payload(PIECE).expect("message fits a piece");
            assert!(
                payload
                    .iter()
                    .all(|b| *b == (self.messages_read % 251) as u8),
                "message {} arrived out of order or corrupted",
                self.messages_read
            );
            self.messages_read += 1;
            self.bytes_read += payload.len();
        }
    }

    fn reading(&mut self) -> Reading {
        let association = self.client.association.as_mut().expect("association");
        let mut stats = association.stats;
        Reading {
            cuts: stats.get_num_cwnd_cuts(),
            undone: stats.get_num_cwnd_cuts_undone(),
            probes: stats.get_num_loss_probes(),
            t3: stats.get_num_t3timeouts(),
            cwnd: association.cwnd,
            bytes_read: self.bytes_read,
        }
    }

    fn delivered_all(&mut self) -> bool {
        self.bytes_read == self.written && self.written == self.to_write
    }
}

fn rack_tlp() -> TransportConfig {
    TransportConfig::default().with_rack_tlp(true)
}

/// Gives `fate` to `per_mille` of each thousand packets, picked by a xorshift from `seed`.
fn random(seed: u64, per_mille: u64, fate: Fate) -> Box<dyn FnMut(&Sent) -> Fate> {
    let mut x = seed;
    Box::new(move |_| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        if x % 1000 < per_mille {
            fate
        } else {
            Fate::Deliver
        }
    })
}

fn every(period: u64, offset: u64, fate: Fate) -> Box<dyn FnMut(&Sent) -> Fate> {
    Box::new(move |sent| {
        if sent.index % period == offset {
            fate
        } else {
            Fate::Deliver
        }
    })
}

#[test]
fn batched_sacks_preserve_the_credit_of_a_full_flight() {
    for interval in [0, 1, 5, 10] {
        let mut simulation = Sim::connect(TransportConfig::default(), Box::new(|_| Fate::Deliver));
        simulation.send(usize::MAX / 2);
        let duration = Duration::from_secs(2);
        if interval == 0 {
            simulation.run_for(duration);
        } else {
            // A driver can process several incoming SACKs before it polls for writes.
            let end = simulation.now + duration;
            while simulation.now < end {
                simulation.step();
                simulation.now += Duration::from_millis(interval);
            }
            simulation.step();
        }
        let reading = simulation.reading();
        println!("poll interval {interval} ms: {reading:?}");
        assert_eq!(reading.t3, 0);
        // Allow for slow start and the extra latency of polling both peers.
        assert!(
            reading.bytes_read >= LINE_RATE as usize,
            "poll interval {interval} ms: {reading:?}"
        );
    }
}

#[test]
fn reordering_alone_leaves_no_cut_standing() {
    let mut sim = Sim::connect(rack_tlp(), every(100, 37, Fate::Early));
    sim.send(usize::MAX / 2);
    sim.run_for(Duration::from_secs(2));
    let settled = sim.reading();
    sim.run_for(Duration::from_secs(1));
    let end = sim.reading();

    assert!(
        settled.cuts > 0,
        "a 20 ms displacement outruns the starting allowance: {settled:?}"
    );
    assert_eq!(
        settled.cuts, end.cuts,
        "the grown allowance covers the displacement"
    );
    assert_eq!(end.cuts, end.undone, "every cut is undone: {end:?}");
    assert_eq!(0, end.t3, "no retransmission timeout: {end:?}");
}

#[test]
fn reordering_without_rack_tlp_keeps_its_cuts() {
    let mut sim = Sim::connect(TransportConfig::default(), every(100, 37, Fate::Early));
    sim.send(usize::MAX / 2);
    sim.run_for(Duration::from_secs(3));
    let end = sim.reading();

    assert!(
        end.cuts > 0,
        "the three-report rule fires on reordering: {end:?}"
    );
    assert_eq!(
        0, end.undone,
        "nothing undoes a cut with the setting off: {end:?}"
    );
    assert_eq!(0, end.probes, "no loss probe with the setting off: {end:?}");
}

#[test]
fn real_loss_keeps_its_cuts() {
    let mut sim = Sim::connect(rack_tlp(), every(500, 37, Fate::Drop));
    sim.send(4 * 1024 * 1024);
    let arrived = sim.run_until(Duration::from_secs(20), Sim::delivered_all);
    assert!(arrived, "every message arrives: {:?}", sim.reading());
    let end = sim.reading();

    assert!(end.cuts > 0, "a loss cuts the window: {end:?}");
    assert_eq!(
        0, end.undone,
        "a needed retransmission is never undone: {end:?}"
    );
    assert_eq!(
        0, end.t3,
        "loss is found by time, before the timer: {end:?}"
    );
}

#[test]
fn tail_loss_is_recovered_by_the_probe_before_the_timer() {
    let mut sim = Sim::connect(rack_tlp(), Box::new(|_| Fate::Deliver));
    sim.send(64 * 1024);
    assert!(sim.run_until(Duration::from_secs(2), Sim::delivered_all));
    sim.run_for(Duration::from_millis(500));

    let association = sim.client.association();
    let chunks_per_piece = PIECE.div_ceil(association.max_payload_size as usize) as u32;
    let tail = association
        .my_next_tsn
        .wrapping_add(4 * chunks_per_piece - 1);
    let mut dropped = false;
    sim.fate = Box::new(move |sent| {
        if !dropped && sent.tsns.contains(&tail) {
            dropped = true;
            Fate::Drop
        } else {
            Fate::Deliver
        }
    });
    let start = sim.now;
    sim.send(4 * PIECE);
    let arrived = sim.run_until(Duration::from_secs(3), Sim::delivered_all);
    let end = sim.reading();

    assert!(arrived, "every message arrives: {end:?}");
    assert!(
        end.probes > 0,
        "a probe goes out at the end of the burst: {end:?}"
    );
    assert_eq!(
        0, end.t3,
        "the probe recovers the tail before the timer: {end:?}"
    );
    assert!(
        sim.now - start < Duration::from_millis(500),
        "recovered within a few round trips, took {:?}",
        sim.now - start
    );
}

#[test]
fn a_round_trip_moving_40_20_40_ms_leaves_no_cut_standing() {
    let mut sim = Sim::connect(rack_tlp(), every(100, 37, Fate::Early));
    sim.send(usize::MAX / 2);
    sim.run_for(Duration::from_secs(2));
    for one_way in [10, 20] {
        sim.forward.delay = Duration::from_millis(one_way);
        sim.reverse.delay = Duration::from_millis(one_way);
        sim.run_for(Duration::from_secs(2));
    }
    let end = sim.reading();

    assert_eq!(end.cuts, end.undone, "every cut is undone: {end:?}");
    assert_eq!(0, end.t3, "no retransmission timeout: {end:?}");
}

#[test]
fn delayed_acknowledgements_draw_no_probe() {
    let mut sim = Sim::connect(rack_tlp(), Box::new(|_| Fate::Deliver));
    for _ in 0..10 {
        sim.send(1000);
        sim.run_for(Duration::from_millis(700));
    }
    let end = sim.reading();

    assert!(sim.delivered_all());
    assert_eq!(
        0, end.probes,
        "a lone chunk waits out the delayed SACK: {end:?}"
    );
    assert_eq!(0, end.cuts, "nothing was lost: {end:?}");
}

#[test]
fn reordering_and_loss_together_undo_only_the_needless_cuts() {
    let mut reorder = every(100, 37, Fate::Early);
    let mut lose = every(500, 91, Fate::Drop);
    let mut sim = Sim::connect(
        rack_tlp(),
        Box::new(move |sent| match lose(sent) {
            Fate::Drop => Fate::Drop,
            _ => reorder(sent),
        }),
    );
    sim.send(4 * 1024 * 1024);
    let arrived = sim.run_until(Duration::from_secs(20), Sim::delivered_all);
    let end = sim.reading();

    assert!(arrived, "every message arrives: {end:?}");

    assert!(end.undone > 0, "the needless cuts are undone: {end:?}");
    assert!(
        end.cuts > end.undone,
        "the cuts for real loss stand: {end:?}"
    );
    assert_eq!(0, end.t3, "no retransmission timeout: {end:?}");
}

#[test]
fn packets_jumping_the_queue_both_ways_leave_most_of_the_line_in_use() {
    let mut sim = Sim::connect(rack_tlp(), random(0x9e37_79b9_7f4a_7c15, 10, Fate::Ahead));
    sim.reverse_fate = random(0x2545_f491_4f6c_dd1d, 10, Fate::Ahead);
    sim.send(usize::MAX / 2);
    sim.run_for(Duration::from_secs(3));
    let settled = sim.reading();
    sim.run_for(Duration::from_secs(12));
    let end = sim.reading();

    let mbit = (end.bytes_read - settled.bytes_read) as f64 * 8.0 / 1e6 / 12.0;
    assert!(mbit >= 80.0, "{mbit:.1} Mbit/s over 12 s: {end:?}");
    assert_eq!(0, end.t3, "no retransmission timeout: {end:?}");
}

fn sack(
    cumulative_tsn_ack: u32,
    gap: Option<(u16, u16)>,
    duplicate_tsn: Vec<u32>,
) -> ChunkSelectiveAck {
    ChunkSelectiveAck {
        cumulative_tsn_ack,
        advertised_receiver_window_credit: 1024 * 1024,
        gap_ack_blocks: gap
            .map(|(start, end)| vec![crate::chunk::chunk_selective_ack::GapAckBlock { start, end }])
            .unwrap_or_default(),
        duplicate_tsn,
    }
}

fn established_sender(t0: Instant) -> Association {
    let any = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    let mut a = Association::new(
        None,
        Arc::new(rack_tlp()),
        1400,
        0,
        any,
        any,
        TransportProtocol::UDP,
        t0,
    );
    a.control_queue.clear();
    a.timers.stop(Timer::T1Init);
    a.set_state(AssociationState::Established);
    a.rwnd = 1024 * 1024;
    a.cwnd = 100_000;
    a.rto_mgr.set_rto(1000, true);
    a
}

fn sender_waiting_for_duplicate(t0: Instant) -> Result<(Association, u32)> {
    let mut a = established_sender(t0);
    let ppi = PayloadProtocolIdentifier::Binary;
    let first = a.my_next_tsn;
    let mut stream = a.open_stream(STREAM, ppi)?;
    for _ in 0..6 {
        stream.write_sctp(t0, &Bytes::from(vec![0; 1000]), ppi)?;
    }
    a.gather_outbound(t0);

    a.handle_sack(
        &sack(first.wrapping_sub(1), Some((2, 6)), vec![]),
        t0 + ms(40),
    )?;
    a.gather_outbound(t0 + ms(40));
    assert_eq!(1, a.stats.get_num_cwnd_cuts(), "the gap reads as a loss");
    let mut stream = a.stream(STREAM)?;
    for _ in 0..2 {
        stream.write_sctp(t0 + ms(40), &Bytes::from(vec![0; 1000]), ppi)?;
    }
    a.gather_outbound(t0 + ms(40));

    a.handle_sack(&sack(first.wrapping_add(7), None, vec![]), t0 + ms(90))?;
    assert!(a.cwnd < 100_000, "the cut stands until the repeat is read");
    Ok((a, first))
}

#[test]
fn a_repeat_in_a_sack_older_than_the_ack_point_proves_the_resend_needless() -> Result<()> {
    let t0 = Instant::now();
    let (mut a, first) = sender_waiting_for_duplicate(t0)?;
    // The SACK naming the repeat left the peer before the newer one, which overtook it.
    a.handle_sack(&sack(first.wrapping_add(5), None, vec![first]), t0 + ms(91))?;
    assert_eq!(1, a.stats.get_num_cwnd_cuts_undone());
    assert!(a.cwnd >= 100_000, "the window is back: {}", a.cwnd);
    Ok(())
}

#[test]
fn late_duplicates_cannot_undo_a_cut_on_current_or_stale_sacks() -> Result<()> {
    let t0 = Instant::now();
    for offset in [7, 5] {
        let (mut a, first) = sender_waiting_for_duplicate(t0)?;
        // The resend was at 40 ms, the cumulative ACK at 90 ms, and the RTO is 1 s.
        a.handle_sack(
            &sack(first.wrapping_add(offset), None, vec![first]),
            t0 + ms(2091),
        )?;
        assert_eq!(a.stats.get_num_cwnd_cuts_undone(), 0, "offset {offset}");
        assert!(a.cwnd < 100_000);
    }
    Ok(())
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

#[test]
fn filling_a_gap_cancels_the_retry_but_probes_wait_for_the_flight() -> Result<()> {
    let start = Instant::now();
    let mut sender = established_sender(start);
    let protocol = PayloadProtocolIdentifier::Binary;
    // Give RACK an RTT sample so that it waits for reordering on the first gap.
    let initial = sender.my_next_tsn;
    sender.open_stream(STREAM, protocol)?.write_sctp(
        start,
        &Bytes::from_static(b"initial"),
        protocol,
    )?;
    sender.gather_outbound(start);
    sender.handle_sack(&sack(initial, None, vec![]), start + ms(40))?;

    let now = start + ms(50);
    let first = sender.my_next_tsn;
    let mut stream = sender.stream(STREAM)?;
    for _ in 0..5 {
        stream.write_sctp(now, &Bytes::from_static(b"data"), protocol)?;
    }
    sender.gather_outbound(now);
    let arrival = now + ms(40);
    for end in 2..=4 {
        sender.handle_sack(
            &sack(first.wrapping_sub(1), Some((2, end)), vec![]),
            arrival,
        )?;
    }
    assert_eq!(sender.inflight_queue.first_retry(), Some(first));
    sender.handle_sack(&sack(first.wrapping_add(3), None, vec![]), arrival)?;
    assert_eq!(sender.inflight_queue.first_retry(), None);
    assert!(
        sender.in_fast_recovery,
        "the last chunk is still outstanding"
    );
    assert!(sender.timers.get(Timer::Probe).is_none());
    sender
        .stream(STREAM)?
        .write_sctp(arrival, &Bytes::from_static(b"tail"), protocol)?;
    let sent = transmitted_data(&sender.gather_outbound(arrival).0);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].tsn, first.wrapping_add(5));
    sender.handle_sack(&sack(first.wrapping_add(4), None, vec![]), arrival)?;
    assert!(!sender.in_fast_recovery);
    assert!(sender.timers.get(Timer::Probe).is_some());
    Ok(())
}

#[test]
fn rack_and_gap_reports_share_the_first_recovery_packet() -> Result<()> {
    let start = Instant::now();
    let mut sender = established_sender(start);
    let initial = sender.my_next_tsn;
    let protocol = PayloadProtocolIdentifier::Binary;
    sender.open_stream(STREAM, protocol)?.write_sctp(
        start,
        &Bytes::from_static(b"sample"),
        protocol,
    )?;
    sender.gather_outbound(start);
    sender.handle_sack(&sack(initial, None, vec![]), start + ms(40))?;

    sender.cwnd = 12 * (1024 + DATA_CHUNK_HEADER_SIZE);
    let now = start + ms(50);
    for _ in 0..12 {
        sender
            .stream(STREAM)?
            .write_sctp(now, &Bytes::from_static(&[0; 1024]), protocol)?;
    }
    sender.gather_outbound(now);
    let arrival = now + ms(40);
    for end in 2..=3 {
        sender.handle_sack(&sack(initial, Some((2, end)), vec![]), arrival)?;
    }
    // The third SACK marks the first hole by gap reports and the second by time.
    let mut report = sack(initial, Some((2, 3)), vec![]);
    report
        .gap_ack_blocks
        .push(crate::chunk::chunk_selective_ack::GapAckBlock { start: 5, end: 5 });
    sender.handle_sack(&report, arrival)?;
    let first = transmitted_data(&sender.gather_outbound(arrival).0);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].tsn, initial.wrapping_add(1));
    assert_eq!(
        sender.inflight_queue.first_retry(),
        Some(initial.wrapping_add(4))
    );
    assert!(sender.gather_outbound(arrival).0.is_empty());
    sender.handle_sack(
        &sack(initial.wrapping_add(3), Some((2, 6)), vec![]),
        arrival,
    )?;
    let second = transmitted_data(&sender.gather_outbound(arrival).0);
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].tsn, initial.wrapping_add(4));
    assert_eq!(
        sender.stats.get_num_fast_retrans(),
        1,
        "RACK retries are counted separately"
    );
    Ok(())
}

#[test]
fn fast_recovery_ends_the_probe_without_a_second_window_cut() -> Result<()> {
    let t0 = Instant::now();
    let mut a = established_sender(t0);
    let first = a.my_next_tsn;
    let ppi = PayloadProtocolIdentifier::Binary;
    let data = Bytes::from(vec![0; 1000]);
    a.open_stream(STREAM, ppi)?.write_sctp(t0, &data, ppi)?;
    a.gather_outbound(t0);
    a.handle_sack(&sack(first, None, vec![]), t0 + ms(40))?;

    // Lose both tail chunks. Only the probe of the second one arrives.
    for _ in 0..2 {
        a.stream(STREAM)?.write_sctp(t0 + ms(50), &data, ppi)?;
    }
    a.gather_outbound(t0 + ms(50));
    let at = a.timers.get(Timer::Probe).unwrap();
    a.handle_timeout(at);
    a.gather_outbound(at);
    assert_eq!(a.stats.get_num_loss_probes(), 1);
    a.handle_sack(&sack(first, Some((2, 2)), vec![]), at + ms(40))?;
    a.gather_outbound(at + ms(40));
    assert_eq!(a.stats.get_num_cwnd_cuts(), 1);
    a.handle_sack(&sack(first.wrapping_add(2), None, vec![]), at + ms(80))?;
    assert!(!a.in_fast_recovery);

    // A clean ACK beyond the probe cannot signal another loss.
    a.stream(STREAM)?.write_sctp(at + ms(90), &data, ppi)?;
    a.gather_outbound(at + ms(90));
    a.handle_sack(&sack(first.wrapping_add(3), None, vec![]), at + ms(130))?;
    assert_eq!(a.stats.get_num_cwnd_cuts(), 1);
    Ok(())
}

#[test]
fn a_probe_needs_an_rtt_sample_and_skipping_it_rearms_t3() -> Result<()> {
    let t0 = Instant::now();
    let mut a = established_sender(t0);
    a.rto_mgr.set_rto(1000, false);
    let ppi = PayloadProtocolIdentifier::Binary;
    let data = Bytes::from(vec![0; 1000]);
    let first = a.my_next_tsn;
    a.open_stream(STREAM, ppi)?.write_sctp(t0, &data, ppi)?;
    a.gather_outbound(t0);

    // The first DATA times out. Its retransmission's ACK cannot supply an RTT sample.
    a.handle_timeout(t0 + ms(1000));
    a.gather_outbound(t0 + ms(1000));
    a.handle_sack(&sack(first, None, vec![]), t0 + ms(1040))?;
    assert_eq!(a.rto_mgr.get_rto(), 2000);

    // Backoff puts the initial one-second PTO before T3.
    a.stream(STREAM)?.write_sctp(t0 + ms(1050), &data, ppi)?;
    a.gather_outbound(t0 + ms(1050));
    let at = a.timers.get(Timer::Probe).unwrap();
    // A repeated SACK must neither push back a scheduled PTO nor start another
    // one after the skipped probe has handed recovery over to T3.
    let duplicate = sack(first, None, vec![]);
    a.handle_sack(&duplicate, t0 + ms(1060))?;
    assert_eq!(a.timers.get(Timer::Probe), Some(at));
    a.handle_timeout(at);
    a.gather_outbound(at);
    assert_eq!(a.stats.get_num_loss_probes(), 0);
    let deadline = at + ms(2000);
    for elapsed in [0, 10, 500, 1500] {
        a.handle_sack(&duplicate, at + ms(elapsed))?;
        assert_eq!(a.timers.get(Timer::Probe), None);
        assert_eq!(a.timers.get(Timer::T3RTX), Some(deadline));
    }
    a.handle_timeout(deadline);
    a.gather_outbound(deadline);
    assert_eq!(
        a.inflight_queue.get(first.wrapping_add(1)).unwrap().nsent,
        2
    );
    Ok(())
}

#[test]
fn a_due_probe_cannot_retransmit_new_data_in_the_same_poll() -> Result<()> {
    // The WebRTC handler batches input and timers before polling for output.
    // Test both a completed flight and new DATA joining the original flight.
    for ack_received in [true, false] {
        let t0 = Instant::now();
        let mut a = established_sender(t0);
        let ppi = PayloadProtocolIdentifier::Binary;
        let data = Bytes::from(vec![0; 1000]);
        let first = a.my_next_tsn;
        a.open_stream(STREAM, ppi)?.write_sctp(t0, &data, ppi)?;
        a.gather_outbound(t0);
        a.handle_sack(&sack(first, None, vec![]), t0 + ms(40))?;
        a.stream(STREAM)?.write_sctp(t0 + ms(50), &data, ppi)?;
        a.gather_outbound(t0 + ms(50));
        let at = a.timers.get(Timer::Probe).unwrap();
        a.handle_timeout(at);
        if ack_received {
            a.handle_sack(&sack(first.wrapping_add(1), None, vec![]), at)?;
        }
        a.stream(STREAM)?.write_sctp(at, &data, ppi)?;
        a.gather_outbound(at);
        assert_eq!(
            a.inflight_queue.get(first.wrapping_add(2)).unwrap().nsent,
            1
        );
        assert_eq!(a.stats.get_num_loss_probes(), 0);
        // A fresh timeout must still be able to probe the new flight.
        let next = a.timers.get(Timer::Probe).unwrap();
        assert!(next > at);
        a.handle_timeout(next);
        a.gather_outbound(next);
        assert_eq!(a.stats.get_num_loss_probes(), 1);
    }
    Ok(())
}

#[test]
fn a_duplicate_after_both_a_probe_and_a_rack_resend_cannot_undo_loss() -> Result<()> {
    let t0 = Instant::now();
    let mut a = established_sender(t0);
    let ppi = PayloadProtocolIdentifier::Binary;
    let data = Bytes::from(vec![0; 1000]);
    let first = a.my_next_tsn;
    let lost = first.wrapping_add(1);
    a.open_stream(STREAM, ppi)?.write_sctp(t0, &data, ppi)?;
    a.gather_outbound(t0);
    a.handle_sack(&sack(first, None, vec![]), t0 + ms(40))?;
    // Lose the original and delay the probe until after a second retransmission.
    a.stream(STREAM)?.write_sctp(t0 + ms(50), &data, ppi)?;
    a.gather_outbound(t0 + ms(50));
    let at = a.timers.get(Timer::Probe).unwrap();
    a.handle_timeout(at);
    a.gather_outbound(at);
    assert_eq!(a.inflight_queue.get(lost).unwrap().nsent, 2);
    a.stream(STREAM)?.write_sctp(at + ms(20), &data, ppi)?;
    a.gather_outbound(at + ms(20));
    a.handle_sack(&sack(first, Some((2, 2)), vec![]), at + ms(60))?;
    a.gather_outbound(at + ms(60));
    assert_eq!(a.inflight_queue.get(lost).unwrap().nsent, 3);
    assert_eq!(a.stats.get_num_cwnd_cuts(), 1);
    // Both resends arrive. Their duplicate is not evidence that the original arrived.
    a.handle_sack(&sack(first.wrapping_add(2), None, vec![]), at + ms(100))?;
    a.handle_sack(&sack(first.wrapping_add(2), None, vec![lost]), at + ms(110))?;
    assert!(a.cwnd < 100_000);
    assert_eq!(a.stats.get_num_cwnd_cuts_undone(), 0);
    Ok(())
}

fn sender_with_duplicate_during_recovery(t0: Instant) -> Result<(Association, u32)> {
    let mut a = established_sender(t0);
    let ppi = PayloadProtocolIdentifier::Binary;
    let data = Bytes::from(vec![0; 1000]);
    let first = a.my_next_tsn;
    a.open_stream(STREAM, ppi)?.write_sctp(t0, &data, ppi)?;
    a.gather_outbound(t0);
    a.handle_sack(&sack(first, None, vec![]), t0 + ms(40))?;
    // A is delayed and B arrives before C and D.
    for t in [50, 70, 75, 100] {
        a.stream(STREAM)?.write_sctp(t0 + ms(t), &data, ppi)?;
        a.gather_outbound(t0 + ms(t));
    }
    a.handle_sack(&sack(first, Some((2, 2)), vec![]), t0 + ms(110))?;
    a.gather_outbound(t0 + ms(110));
    assert_eq!(a.stats.get_num_cwnd_cuts(), 1);
    assert_eq!(
        a.inflight_queue.get(first.wrapping_add(1)).unwrap().nsent,
        2
    );
    // A arrives and its retransmission is reported as a duplicate. C and D
    // are still outstanding, so we cannot yet conclude the cut was needless.
    a.handle_sack(&sack(first.wrapping_add(2), None, vec![]), t0 + ms(125))?;
    a.handle_sack(
        &sack(first.wrapping_add(2), None, vec![first.wrapping_add(1)]),
        t0 + ms(150),
    )?;
    assert!(a.in_fast_recovery);
    assert_eq!(a.stats.get_num_cwnd_cuts_undone(), 0);
    assert!(a.cwnd < 100_000);

    Ok((a, first))
}

#[test]
fn a_later_loss_in_the_same_recovery_blocks_undo() -> Result<()> {
    let t0 = Instant::now();
    let (mut a, first) = sender_with_duplicate_during_recovery(t0)?;
    // D exposes the loss of C. Only C's retransmission arrives.
    a.handle_sack(
        &sack(first.wrapping_add(2), Some((2, 2)), vec![]),
        t0 + ms(155),
    )?;
    a.gather_outbound(t0 + ms(155));
    assert_eq!(
        a.inflight_queue.get(first.wrapping_add(3)).unwrap().nsent,
        2
    );
    a.handle_sack(&sack(first.wrapping_add(4), None, vec![]), t0 + ms(195))?;
    assert!(!a.in_fast_recovery);
    assert_eq!(a.stats.get_num_cwnd_cuts_undone(), 0);
    assert!(a.cwnd < 100_000);
    Ok(())
}

#[test]
fn early_duplicate_evidence_still_counts_when_recovery_ends() -> Result<()> {
    let t0 = Instant::now();
    let (mut a, first) = sender_with_duplicate_during_recovery(t0)?;
    // Both C and D arrived without retransmission. The only resend was A.
    a.handle_sack(&sack(first.wrapping_add(4), None, vec![]), t0 + ms(155))?;
    assert!(!a.in_fast_recovery);
    assert_eq!(a.stats.get_num_cwnd_cuts_undone(), 1);
    assert!(a.cwnd >= 100_000);
    Ok(())
}
