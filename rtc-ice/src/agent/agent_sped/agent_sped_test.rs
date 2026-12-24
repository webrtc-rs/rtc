use super::*;
use crate::Role;
use crate::agent::agent_config::AgentConfig;
use crate::attributes::control::{AttrControlled, AttrControlling};
use crate::attributes::priority::PriorityAttr;
use crate::attributes::use_candidate::UseCandidateAttr;
use crate::candidate::candidate_host::CandidateHostConfig;
use crate::candidate::candidate_pair::CandidatePairState;
use crate::candidate::{Candidate, CandidateConfig};
use crate::sped::{PendingAtConclusion, SpedMode, SpedStatus};
use bytes::{Bytes, BytesMut};
use sansio::Protocol;
use shared::error::Result;
use shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use stun::attributes::{
    ATTR_DTLS_IN_STUN, ATTR_DTLS_IN_STUN_ACK, ATTR_FINGERPRINT, ATTR_MESSAGE_INTEGRITY,
    ATTR_USE_CANDIDATE, ATTR_USERNAME,
};
use stun::dtls_in_stun::{AckList, EmbeddedAck, PacketDigest};
use stun::fingerprint::FINGERPRINT;
use stun::integrity::MessageIntegrity;
use stun::message::{
    BINDING_REQUEST, BINDING_SUCCESS, CLASS_REQUEST, CLASS_SUCCESS_RESPONSE, Getter, MessageClass,
    Setter, is_stun_message,
};
use stun::textattrs::Username;
use stun::xoraddr::XorMappedAddress;

const MAX_TURNS: usize = 400;
const DEADLINE: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Controlling,
    Controlled,
}

/// What one shuttled datagram was.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    Stun {
        class: MessageClass,
        acks: Option<Vec<PacketDigest>>,
        data: Option<Vec<u8>>,
    },
    Dtls(Vec<u8>),
}

#[derive(Debug, Clone)]
struct Wire {
    from: Side,
    at: Instant,
    kind: Kind,
    sender_selected: bool,
    raw: Vec<u8>,
}

fn classify(raw: &[u8]) -> Kind {
    if !is_stun_message(raw) {
        return Kind::Dtls(raw.to_vec());
    }
    let mut m = Message::new();
    m.unmarshal_binary(raw)
        .expect("a STUN message the agent wrote decodes");
    let acks = match EmbeddedAck::from_message(&m) {
        EmbeddedAck::Absent => None,
        EmbeddedAck::List(acks) => Some(acks.iter().collect()),
        _ => panic!("acks the agent wrote are well formed"),
    };
    let data = m.get(ATTR_DTLS_IN_STUN).ok();
    Kind::Stun {
        class: m.typ.class,
        acks,
        data,
    }
}

fn packet(tag: u8, len: usize) -> DtlsPacket {
    let mut bytes = vec![tag; len];
    bytes[0] = 22;
    DtlsPacket::new(Bytes::from(bytes)).expect("a valid DTLS packet")
}

fn host(address: &str, port: u16) -> Candidate {
    CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: address.to_owned(),
            port,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()
    .expect("a host candidate")
}

/// One agent and the stand-in for its DTLS: each DTLS packet it receives, embedded or
/// direct, is answered with the next of `replies`.
struct Peer {
    agent: Agent,
    addr: SocketAddr,
    replies: VecDeque<Vec<DtlsPacket>>,
    received_embedded: Vec<DtlsPacket>,
    received_direct: Vec<Vec<u8>>,
    conclusion: Option<PendingAtConclusion>,
}

impl Peer {
    fn new(now: Instant, address: &str, port: u16, remote: (&str, u16)) -> Self {
        let mut agent = Agent::new(
            now,
            Arc::new(AgentConfig {
                multicast_dns_mode: crate::mdns::MulticastDnsMode::Disabled,
                ..Default::default()
            }),
            crypto::default_provider().expect("a crypto provider for tests"),
        )
        .expect("an agent");
        agent
            .add_local_candidate(host(address, port))
            .expect("local");
        agent
            .add_remote_candidate(host(remote.0, remote.1))
            .expect("remote");
        Self {
            agent,
            addr: format!("{address}:{port}").parse().expect("an address"),
            replies: VecDeque::new(),
            received_embedded: vec![],
            received_direct: vec![],
            conclusion: None,
        }
    }

    fn reply(&mut self, now: Instant) {
        if let Some(flight) = self.replies.pop_front() {
            self.agent.send_handshake_flight(now, flight);
            if let (Some(leftover), true) = (self.conclusion, self.replies.is_empty()) {
                self.agent.conclude_sped(now, leftover);
            }
        }
    }

    fn turn(&mut self, now: Instant) {
        while let Some(event) = self.agent.poll_event() {
            if let Event::EmbeddedDtlsPacket(packet) = event.event {
                self.received_embedded.push(packet);
                self.reply(now);
            }
        }
    }
}

/// Two agents over an in-memory link, recording every datagram they exchange.
struct Call {
    now: Instant,
    controlling: Peer,
    controlled: Peer,
    wire: Vec<Wire>,
    /// Sides whose datagrams are recorded but never arrive.
    lost: Vec<Side>,
}

impl Call {
    /// Two agents; `None` leaves that side's SPED unstarted, as master.
    fn new(controlling: Option<SpedMode>, controlled: Option<SpedMode>) -> Self {
        let now = Instant::now();
        let mut a = Peer::new(now, "10.0.0.1", 1000, ("10.0.0.2", 2000));
        let mut b = Peer::new(now, "10.0.0.2", 2000, ("10.0.0.1", 1000));
        for (peer, mode) in [(&mut a, controlling), (&mut b, controlled)] {
            if let Some(mode) = mode {
                peer.agent.start_sped(now, mode);
            }
        }
        Self {
            now,
            controlling: a,
            controlled: b,
            wire: vec![],
            lost: vec![],
        }
    }

    fn negotiate(&mut self) {
        let a = self.controlling.agent.get_local_credentials().clone();
        let b = self.controlled.agent.get_local_credentials().clone();
        self.controlling
            .agent
            .start_connectivity_checks(self.now, Role::Controlling, b.ufrag, b.pwd)
            .expect("start controlling");
        self.controlled
            .agent
            .start_connectivity_checks(self.now, Role::Controlled, a.ufrag, a.pwd)
            .expect("start controlled");
    }

    fn peer(&mut self, side: Side) -> (&mut Peer, &mut Peer) {
        match side {
            Side::Controlling => (&mut self.controlling, &mut self.controlled),
            Side::Controlled => (&mut self.controlled, &mut self.controlling),
        }
    }

    fn deliver(&mut self, from: Side) {
        let now = self.now;
        let mut sent = vec![];
        let lost = self.lost.contains(&from);
        {
            let (sender, receiver) = self.peer(from);
            sender.turn(now);
            while let Some(out) = sender.agent.poll_write() {
                sent.push((out, sender.agent.get_selected_candidate_pair().is_some()));
            }
            for (out, _) in sent.iter().filter(|_| !lost) {
                deliver_to(receiver, now, out);
            }
            receiver.turn(now);
        }
        for (out, sender_selected) in sent {
            self.wire.push(Wire {
                from,
                at: now,
                kind: classify(&out.message),
                sender_selected,
                raw: out.message.to_vec(),
            });
        }
    }

    fn step(&mut self) {
        self.deliver(Side::Controlling);
        self.deliver(Side::Controlled);
        let next = [
            self.controlling.agent.poll_timeout(),
            self.controlled.agent.poll_timeout(),
        ]
        .into_iter()
        .flatten()
        .min();
        if let Some(next) = next {
            self.now = self.now.max(next);
        }
        let now = self.now;
        self.controlling.agent.handle_timeout(now).expect("timeout");
        self.controlled.agent.handle_timeout(now).expect("timeout");
    }

    /// Runs until `done` holds, on a virtual clock.
    fn run(&mut self, done: impl Fn(&Call) -> bool) {
        let start = self.now;
        for _ in 0..MAX_TURNS {
            if done(self) {
                return;
            }
            assert!(
                self.now - start < DEADLINE,
                "the call did not settle in time"
            );
            self.step();
        }
        panic!("the call did not settle in {MAX_TURNS} turns");
    }

    fn selected(&self) -> bool {
        self.controlling
            .agent
            .get_selected_candidate_pair()
            .is_some()
            && self
                .controlled
                .agent
                .get_selected_candidate_pair()
                .is_some()
    }

    fn stun_from(&self, side: Side) -> impl Iterator<Item = &Wire> {
        self.wire
            .iter()
            .filter(move |w| w.from == side && matches!(w.kind, Kind::Stun { .. }))
    }
}

fn deliver_to(receiver: &mut Peer, now: Instant, out: &TaggedBytesMut) {
    if !is_stun_message(&out.message) {
        receiver.received_direct.push(out.message.to_vec());
        let packet = DtlsPacket::new(Bytes::copy_from_slice(&out.message))
            .expect("only DTLS packets go direct here");
        receiver.agent.acknowledge_direct_dtls_packet(now, &packet);
        receiver.reply(now);
        return;
    }
    let _ = receiver.agent.handle_read(TaggedBytesMut::new(
        now,
        TransportContext::new(
            receiver.addr,
            out.transport.local_addr,
            TransportProtocol::UDP,
        ),
        BytesMut::from(&out.message[..]),
    ));
}

fn embedded(wire: &Wire) -> Option<&[u8]> {
    match &wire.kind {
        Kind::Stun { data, .. } => data.as_deref(),
        Kind::Dtls(_) => None,
    }
}

fn wire_class(wire: &Wire) -> MessageClass {
    match wire.kind {
        Kind::Stun { class, .. } => class,
        Kind::Dtls(_) => panic!("not STUN"),
    }
}

/// Disabled is master: requests and responses carry exactly the attributes they always have,
/// byte for byte.
#[test]
fn test_disabled_messages_are_unchanged() -> Result<()> {
    let mut call = Call::new(None, None);
    call.controlling
        .agent
        .send_handshake_flight(call.now, vec![packet(1, 150)]);
    call.negotiate();
    call.run(|c| c.selected() && !c.controlled.received_direct.is_empty());

    assert_eq!(
        call.controlled.received_direct,
        vec![packet(1, 150).as_bytes().to_vec()],
        "a flight handed over before selection goes direct once a pair is selected"
    );
    let mut compared = 0;
    for wire in call.wire.clone() {
        if let Kind::Dtls(_) = wire.kind {
            continue;
        }
        let (sender, receiver) = match wire.from {
            Side::Controlling => (&call.controlling.agent, &call.controlled.agent),
            Side::Controlled => (&call.controlled.agent, &call.controlling.agent),
        };
        let mut sent = Message::new();
        sent.unmarshal_binary(&wire.raw)?;
        let rebuilt = master_message(&sent, sender, receiver)?;
        assert_eq!(rebuilt.raw, sent.raw, "{wire:?}");
        compared += 1;
    }
    assert!(compared >= 4);
    assert_eq!(call.controlling.agent.sped_status(), SpedStatus::NotStarted);
    Ok(())
}

/// The message master's setter lists produce for the same transaction.
fn master_message(sent: &Message, sender: &Agent, receiver: &Agent) -> Result<Message> {
    let provider = crypto::default_provider().expect("a crypto provider for tests");
    let mut out = Message::new();
    if sent.typ.class == CLASS_SUCCESS_RESPONSE {
        let mut mapped = XorMappedAddress::default();
        mapped.get_from(sent)?;
        out.build(&[
            Box::new(sent.transaction_id),
            Box::new(BINDING_SUCCESS),
            Box::new(mapped),
            Box::new(MessageIntegrity::new_short_term_integrity_with_provider(
                sender.ufrag_pwd.local_credentials.pwd.clone(),
                provider.crypto(),
            )),
            Box::new(FINGERPRINT),
        ])?;
        return Ok(out);
    }
    let mut priority = PriorityAttr::default();
    priority.get_from(sent)?;
    let username = receiver.ufrag_pwd.local_credentials.ufrag.clone()
        + ":"
        + sender.ufrag_pwd.local_credentials.ufrag.as_str();
    let mut setters: Vec<Box<dyn Setter>> = vec![
        Box::new(BINDING_REQUEST),
        Box::new(sent.transaction_id),
        Box::new(Username::new(ATTR_USERNAME, username)),
    ];
    if sent.contains(stun::attributes::ATTR_USE_CANDIDATE) {
        setters.push(Box::<UseCandidateAttr>::default());
    }
    if sender.is_controlling {
        setters.push(Box::new(AttrControlling(sender.tie_breaker)));
    } else {
        setters.push(Box::new(AttrControlled(sender.tie_breaker)));
    }
    setters.push(Box::new(priority));
    setters.push(Box::new(
        MessageIntegrity::new_short_term_integrity_with_provider(
            receiver.ufrag_pwd.local_credentials.pwd.clone(),
            provider.crypto(),
        ),
    ));
    setters.push(Box::new(FINGERPRINT));
    out.build(&setters)?;
    Ok(out)
}

/// Agreed: a peer's message without SPED attributes does not turn SPED off; the flight is still
/// sent direct at selection, and nothing is reported carried.
#[test]
fn test_agreed_ignores_absence_and_sends_pending_direct_at_selection() {
    let mut call = Call::new(Some(SpedMode::Agreed), None);
    let hello = packet(1, 150);
    call.controlling
        .agent
        .send_handshake_flight(call.now, vec![hello.clone()]);
    call.negotiate();
    call.run(|c| c.selected() && !c.controlled.received_direct.is_empty());

    let requests: Vec<_> = call
        .wire
        .iter()
        .filter(|w| w.from == Side::Controlling && !w.sender_selected)
        .filter(|w| matches!(w.kind, Kind::Stun { .. }))
        .collect();
    assert!(requests.len() >= 2);
    assert!(
        requests
            .iter()
            .all(|w| embedded(w) == Some(hello.as_bytes()))
    );
    assert_eq!(
        call.controlled.received_direct,
        vec![hello.as_bytes().to_vec()]
    );
    assert_eq!(
        call.controlling.agent.sped_status(),
        SpedStatus::NothingEmbedded
    );
}

/// The packets of a flight take turns, also while the peer's messages acknowledge nothing
/// new, and one too large for the 1200-byte budget is skipped while the acknowledgement still
/// goes.
#[test]
fn test_rotation_and_size_budget() {
    let mut call = Call::new(Some(SpedMode::Agreed), Some(SpedMode::Agreed));
    let flight = vec![packet(1, 300), packet(2, 1150), packet(3, 300)];
    call.controlling
        .agent
        .send_handshake_flight(call.now, flight);
    call.lost.push(Side::Controlling);
    call.negotiate();
    call.run(|c| c.stun_from(Side::Controlling).count() >= 12);

    for wire in call.stun_from(Side::Controlling) {
        assert!(wire.raw.len() <= 1200, "{} bytes", wire.raw.len());
        assert!(matches!(wire.kind, Kind::Stun { acks: Some(_), .. }));
    }
    let tags: Vec<u8> = call
        .stun_from(Side::Controlling)
        .filter_map(embedded)
        .take(3)
        .map(|bytes| bytes[1])
        .collect();
    assert_eq!(
        tags,
        [1, 3, 3],
        "round robin from the next packet each time; the oversized one falls back to the next"
    );
}

/// A DTLS 1.2 client's handshake ends with `Discard`: its last packets stop riding checks at
/// once, and nothing is reported embedded.
#[test]
fn test_conclusion_with_discard_stops_embedding() -> Result<()> {
    let now = Instant::now();
    let mut agent = Peer::new(now, "10.0.0.1", 1000, ("10.0.0.2", 2000)).agent;
    agent.start_sped(now, SpedMode::Agreed);
    agent.start_connectivity_checks(now, Role::Controlling, "ufrag".into(), "pwd".into())?;
    agent.send_handshake_flight(now, vec![packet(6, 80)]);
    agent.conclude_sped(now, PendingAtConclusion::Discard);
    agent.handle_timeout(now + Duration::from_secs(1))?;
    let out = agent.poll_write().expect("a check");
    assert_eq!(
        classify(&out.message),
        Kind::Stun {
            class: CLASS_REQUEST,
            acks: None,
            data: None,
        }
    );
    assert_eq!(agent.sped_status(), SpedStatus::NothingEmbedded);
    Ok(())
}

/// A controlled agent with SPED started in `mode`, its first checks already taken.
fn controlled_agent(now: Instant, mode: SpedMode) -> Result<Agent> {
    let mut agent = Peer::new(now, "10.0.0.1", 1000, ("10.0.0.2", 2000)).agent;
    agent.start_sped(now, mode);
    agent.start_connectivity_checks(now, Role::Controlled, "remote".into(), "remote_pwd".into())?;
    while agent.poll_write().is_some() {}
    Ok(agent)
}

/// An authenticated Binding request from the peer to `agent`, with `sped` adding the SPED
/// attributes.
fn request_to(agent: &Agent, sped: impl FnOnce(&mut Message) -> Result<()>) -> Result<Message> {
    let local = agent.get_local_credentials().clone();
    let mut request = Message::new();
    request.build(&[
        Box::new(BINDING_REQUEST),
        Box::new(TransactionId::new()),
        Box::new(Username::new(ATTR_USERNAME, local.ufrag + ":remote")),
        Box::new(AttrControlling(7)),
        Box::new(PriorityAttr(1000)),
    ])?;
    sped(&mut request)?;
    MessageIntegrity::new_short_term_integrity_with_provider(
        local.pwd,
        crypto::default_provider().unwrap().crypto(),
    )
    .add_to(&mut request)?;
    FINGERPRINT.add_to(&mut request)?;
    Ok(request)
}

fn inbound(now: Instant, m: &Message) -> TaggedBytesMut {
    TaggedBytesMut::new(
        now,
        TransportContext::new(
            "10.0.0.1:1000".parse().unwrap(),
            "10.0.0.2:2000".parse().unwrap(),
            TransportProtocol::UDP,
        ),
        BytesMut::from(&m.raw[..]),
    )
}

fn embedded_events(agent: &mut Agent) -> Vec<DtlsPacket> {
    std::iter::from_fn(|| agent.poll_event())
        .filter_map(|e| match e.event {
            Event::EmbeddedDtlsPacket(packet) => Some(packet),
            _ => None,
        })
        .collect()
}

fn wire_class_of(raw: &[u8]) -> MessageClass {
    let mut m = Message::new();
    m.unmarshal_binary(raw).unwrap();
    m.typ.class
}

/// The response to a check that delivered a packet waits for the caller to take that packet,
/// then carries the caller's reply; a forged check's packet is never surfaced.
#[test]
fn test_response_waits_for_the_caller() -> Result<()> {
    let now = Instant::now();
    let mut agent = controlled_agent(now, SpedMode::Agreed)?;
    let hello = packet(1, 150);
    let request = request_to(&agent, |m| hello.add_to(m))?;
    let mut forged = request.clone();
    let last_integrity_byte = forged.raw.len() - 9;
    forged.raw[last_integrity_byte] ^= 1;
    let _ = agent.handle_read(inbound(now, &forged));
    assert!(
        embedded_events(&mut agent).is_empty(),
        "a forged check's packet surfaced"
    );
    agent.handle_read(inbound(now, &request))?;

    let responses_before = std::iter::from_fn(|| agent.poll_write())
        .filter(|out| wire_class_of(&out.message) == CLASS_SUCCESS_RESPONSE)
        .count();
    assert_eq!(
        responses_before, 0,
        "answered before the caller took the packet"
    );

    assert_eq!(embedded_events(&mut agent), vec![hello.clone()]);
    let reply = packet(2, 300);
    agent.send_handshake_flight(now, vec![reply.clone()]);
    let response = std::iter::from_fn(|| agent.poll_write())
        .find(|out| wire_class_of(&out.message) == CLASS_SUCCESS_RESPONSE)
        .expect("the held response");
    assert_eq!(
        classify(&response.message),
        Kind::Stun {
            class: CLASS_SUCCESS_RESPONSE,
            acks: Some(vec![hello.digest()]),
            data: Some(reply.as_bytes().to_vec()),
        }
    );
    let mut m = Message::new();
    m.unmarshal_binary(&response.message)?;
    assert_eq!(m.transaction_id, request.transaction_id);
    let order: Vec<_> = m.attributes.0.iter().map(|a| a.typ).collect();
    assert_eq!(
        &order[order.len() - 4..],
        &[
            ATTR_DTLS_IN_STUN_ACK,
            ATTR_DTLS_IN_STUN,
            ATTR_MESSAGE_INTEGRITY,
            ATTR_FINGERPRINT
        ]
    );
    Ok(())
}

/// In-band: a malformed acknowledgement still shows the peer speaks SPED, alone or beside a
/// packet, which is still taken.
#[test]
fn test_malformed_acknowledgement_is_not_absence() -> Result<()> {
    let now = Instant::now();
    let hello = packet(1, 150);
    for (packet, status) in [
        (Some(hello), SpedStatus::Embedded),
        (None, SpedStatus::NothingEmbedded),
    ] {
        let mut agent = controlled_agent(now, SpedMode::InBand)?;
        let request = request_to(&agent, |m| {
            m.add(ATTR_DTLS_IN_STUN_ACK, &[1, 2, 3]);
            packet.as_ref().map_or(Ok(()), |packet| packet.add_to(m))
        })?;
        agent.handle_read(inbound(now, &request))?;
        assert_eq!(embedded_events(&mut agent), Vec::from_iter(packet));
        assert_eq!(agent.sped_status(), status);
    }
    Ok(())
}

/// A packet embedded in a success response is surfaced only once the response is
/// authenticated: signed by the peer and answering a check of ours.
#[test]
fn test_response_packet_needs_authentication() -> Result<()> {
    let now = Instant::now();
    let mut agent = Peer::new(now, "10.0.0.1", 1000, ("10.0.0.2", 2000)).agent;
    agent.start_sped(now, SpedMode::Agreed);
    agent.start_connectivity_checks(
        now,
        Role::Controlling,
        "remote".into(),
        "remote_pwd".into(),
    )?;
    agent.handle_timeout(now)?;
    let check = agent.poll_write().expect("a check");
    let mut request = Message::new();
    request.unmarshal_binary(&check.message)?;
    let server = packet(2, 300);
    let response = |id: TransactionId, pwd: &str| -> Result<Message> {
        let mut m = Message::new();
        m.build(&[
            Box::new(id),
            Box::new(BINDING_SUCCESS),
            Box::new(
                XorMappedAddress::default()
                    .with_ip("10.0.0.1".parse().unwrap())
                    .with_port(1000),
            ),
            Box::new(AckList::default()),
            Box::new(server.clone()),
            Box::new(MessageIntegrity::new_short_term_integrity_with_provider(
                pwd.to_owned(),
                crypto::default_provider().unwrap().crypto(),
            )),
            Box::new(FINGERPRINT),
        ])?;
        Ok(m)
    };

    let _ = agent.handle_read(inbound(now, &response(request.transaction_id, "wrong")?));
    let _ = agent.handle_read(inbound(now, &response(TransactionId::new(), "remote_pwd")?));
    assert!(
        embedded_events(&mut agent).is_empty(),
        "an unauthenticated packet surfaced"
    );

    agent.handle_read(inbound(
        now,
        &response(request.transaction_id, "remote_pwd")?,
    ))?;
    assert_eq!(embedded_events(&mut agent), vec![server]);
    Ok(())
}

/// A DTLS 1.2 client that concludes on the server's last flight still acknowledges it
/// (draft -01 §4.3, §4.5), so the server stops embedding it and never resends it directly.
#[test]
fn test_a_concluded_client_acknowledges_the_last_flight() {
    let mut call = Call::new(Some(SpedMode::Agreed), Some(SpedMode::Agreed));
    let (hello, last) = (packet(1, 150), packet(2, 300));
    call.controlling
        .agent
        .send_handshake_flight(call.now, vec![hello]);
    call.controlling.replies.push_back(vec![]);
    call.controlling.conclusion = Some(PendingAtConclusion::Discard);
    call.controlled.replies.push_back(vec![last.clone()]);
    call.controlled.conclusion = Some(PendingAtConclusion::Deliver);
    call.negotiate();

    call.run(|c| c.selected() && !c.controlling.received_embedded.is_empty() && c.wire.len() > 24);

    assert_eq!(call.controlling.received_embedded[0], last);
    assert!(
        call.stun_from(Side::Controlling).any(|w| matches!(
            &w.kind,
            Kind::Stun { acks: Some(acks), .. } if acks.contains(&last.digest())
        )),
        "the client acknowledges the last flight after concluding"
    );
    assert!(
        call.controlling.received_direct.is_empty(),
        "the last flight is not resent directly"
    );
}

/// Whether a shuttled Binding request nominates its pair.
fn nominates(wire: &Wire) -> bool {
    let mut m = Message::new();
    m.unmarshal_binary(&wire.raw).is_ok() && m.contains(ATTR_USE_CANDIDATE)
}

/// The acknowledgement on the response that completes a nomination is read before the pair
/// is selected (draft -01 §4.3 step 1), so a packet it acknowledges is not sent again
/// directly.
#[test]
fn test_acknowledgement_on_the_nominating_response_is_read_first() {
    let mut call = Call::new(Some(SpedMode::Agreed), Some(SpedMode::Agreed));
    call.negotiate();
    // The first checks and their answers cross; the flight is handed over before the timeout
    // that builds the nominating check, so that check is the first to carry it.
    call.step();
    call.deliver(Side::Controlling);
    call.deliver(Side::Controlled);
    let flight = packet(1, 150);
    call.controlling
        .agent
        .send_handshake_flight(call.now, vec![flight.clone()]);

    call.run(|c| c.selected() && c.wire.len() > 24);

    let first_carrier = call
        .stun_from(Side::Controlling)
        .filter(|w| wire_class(w) == CLASS_REQUEST)
        .find(|w| embedded(w) == Some(flight.as_bytes()))
        .expect("a check carries the flight");
    assert!(
        nominates(first_carrier),
        "the nominating check is the first check to carry it"
    );
    assert!(
        call.controlled.received_direct.is_empty(),
        "an acknowledged packet was sent again directly"
    );
}

/// What the caller does around the in-band fallback, before a pair is selected.
#[derive(Debug, Clone, Copy)]
enum AroundFallback {
    /// The handshake completes after the fallback.
    ConcludeAfter,
    /// The handshake completes before the verdict, which then ends SPED as the verdict would.
    ConcludeBefore,
    /// A newer flight is handed over after the fallback.
    NewerFlightAfter,
}

/// In-band against a peer without SPED, the latest flight the caller handed over is sent
/// direct once a pair is selected, whatever the caller does before that, and the peer is
/// reported silent.
#[test]
fn test_the_in_band_fallback_sends_the_latest_flight_at_selection() {
    for around in [
        AroundFallback::ConcludeAfter,
        AroundFallback::ConcludeBefore,
        AroundFallback::NewerFlightAfter,
    ] {
        let mut call = Call::new(Some(SpedMode::InBand), None);
        let (hello, newer) = (packet(1, 150), packet(2, 150));
        call.controlling
            .agent
            .send_handshake_flight(call.now, vec![hello.clone()]);
        call.negotiate();
        let fell_back =
            |c: &Call| c.controlling.agent.sped_status() == SpedStatus::PeerDidNotRespond;
        let latest = match around {
            AroundFallback::ConcludeBefore => {
                call.controlling
                    .agent
                    .conclude_sped(call.now, PendingAtConclusion::Deliver);
                hello
            }
            AroundFallback::ConcludeAfter => {
                call.run(fell_back);
                assert!(!call.selected(), "{around:?}");
                call.controlling
                    .agent
                    .conclude_sped(call.now, PendingAtConclusion::Deliver);
                hello
            }
            AroundFallback::NewerFlightAfter => {
                call.run(fell_back);
                call.controlling
                    .agent
                    .send_handshake_flight(call.now, vec![newer.clone()]);
                newer
            }
        };
        call.run(|c| c.selected() && !c.controlled.received_direct.is_empty());

        assert_eq!(
            call.controlled.received_direct,
            vec![latest.as_bytes().to_vec()],
            "{around:?}"
        );
        assert!(fell_back(&call), "{around:?}");
        if let AroundFallback::ConcludeBefore = around {
            assert!(
                call.stun_from(Side::Controlling).all(|w| matches!(
                    w.kind,
                    Kind::Stun {
                        acks: None,
                        data: None,
                        ..
                    }
                )),
                "a SPED attribute after concluding before the verdict"
            );
        }
    }
}

/// Learning that the peer completed while draining drops the rest of the flight: it is neither
/// embedded again nor sent direct at selection.
#[test]
fn test_discarding_while_draining_concludes() {
    let mut call = Call::new(Some(SpedMode::Agreed), None);
    let hello = packet(1, 150);
    call.controlling
        .agent
        .send_handshake_flight(call.now, vec![hello.clone()]);
    call.controlling
        .agent
        .conclude_sped(call.now, PendingAtConclusion::Deliver);
    call.negotiate();
    call.run(|c| {
        c.stun_from(Side::Controlling)
            .any(|w| embedded(w) == Some(hello.as_bytes()))
    });
    // Messages already built go first; everything built after the discard must be clean.
    call.deliver(Side::Controlling);
    call.controlling.agent.discard_handshake_flight(call.now);
    let discarded = call.wire.len();
    call.run(|c| c.selected() && c.wire.len() > discarded + 8);

    assert!(
        call.wire[discarded..]
            .iter()
            .all(|w| w.from == Side::Controlled || embedded(w).is_none()),
        "embedded after the peer completed"
    );
    assert!(call.controlled.received_direct.is_empty());
}

/// A flight handed over while embedding, once a check has succeeded, rides a check at that
/// instant rather than at the next pacing slot.
#[test]
fn test_a_flight_while_embedding_is_checked_at_once() {
    let mut call = Call::new(Some(SpedMode::Agreed), Some(SpedMode::Agreed));
    call.negotiate();
    call.run(|c| {
        c.controlling
            .agent
            .candidate_pairs
            .iter()
            .any(|p| p.state == CandidatePairState::Succeeded)
    });
    assert!(
        call.controlling
            .agent
            .get_selected_candidate_pair()
            .is_none()
    );
    let (handed, flight) = (call.now, packet(1, 150));
    call.controlling
        .agent
        .send_handshake_flight(handed, vec![flight.clone()]);
    call.run(|c| {
        c.stun_from(Side::Controlling)
            .any(|w| embedded(w) == Some(flight.as_bytes()))
    });
    let first = call
        .stun_from(Side::Controlling)
        .find(|w| embedded(w) == Some(flight.as_bytes()))
        .expect("carried");
    assert_eq!(first.at, handed);
}

/// An ICE restart drops the responses held for the caller: a response to a check of the old
/// session is never sent.
#[test]
fn test_restart_drops_held_responses() -> Result<()> {
    let now = Instant::now();
    let mut agent = controlled_agent(now, SpedMode::Agreed)?;
    let request = request_to(&agent, |m| packet(1, 150).add_to(m))?;
    agent.handle_read(inbound(now, &request))?;

    agent.restart(
        now,
        "restartufrag".into(),
        "restartpasswordrestartpwd".into(),
        true,
    )?;
    agent.add_remote_candidate(host("10.0.0.2", 2000))?;
    assert!(
        embedded_events(&mut agent).is_empty(),
        "old DTLS input must not cross ICE generations"
    );
    agent.start_connectivity_checks(now, Role::Controlled, "remote".into(), "remote_pwd".into())?;
    agent.handle_timeout(now)?;
    let stale = std::iter::from_fn(|| agent.poll_write()).any(|out| {
        let mut m = Message::new();
        if m.unmarshal_binary(&out.message).is_err() {
            return false;
        }
        if let EmbeddedAck::List(acks) = EmbeddedAck::from_message(&m) {
            assert!(acks.iter().next().is_none(), "stale SPED acknowledgement");
        }
        m.transaction_id == request.transaction_id
    });
    assert!(!stale, "a response to a check from before the restart");
    Ok(())
}

#[test]
fn early_checks_are_deduplicated_and_bound_to_the_answer() -> Result<()> {
    for remote in ["remote", "other"] {
        let now = Instant::now();
        let mut agent = Peer::new(now, "10.0.0.1", 1000, ("10.0.0.2", 2000)).agent;
        agent.begin_sped_offer();
        let hello = packet(1, 120);
        let request = request_to(&agent, |m| hello.add_to(m))?;
        for _ in 0..2 {
            agent.handle_read(inbound(now, &request))?;
            let response = agent.poll_write().expect("answer each retransmission");
            let mut msg = Message::new();
            msg.unmarshal_binary(&response.message)?;
            assert_eq!(msg.transaction_id, request.transaction_id);
            assert!(
                !matches!(EmbeddedAck::from_message(&msg), EmbeddedAck::List(acks) if acks.iter().any(|d| d == hello.digest()))
            );
            MessageIntegrity::check(
                &mut msg,
                agent.get_local_credentials().pwd.as_bytes(),
                crypto::default_provider().unwrap().crypto(),
            )?;
        }
        assert!(embedded_events(&mut agent).is_empty());
        agent.start_sped(now, SpedMode::Agreed);
        agent.start_connectivity_checks(
            now,
            Role::Controlled,
            remote.into(),
            "remote_pwd".into(),
        )?;
        assert!(agent.finish_sped_offer(now));
        assert!(
            agent.poll_write().is_none(),
            "no triggered ACK before DTLS handoff"
        );
        let packets = embedded_events(&mut agent);
        if remote == "remote" {
            assert_eq!(packets, vec![hello.clone()]);
        } else {
            assert!(packets.is_empty());
        }
        agent.ping_candidate(now, 0, 0);
        let acked = std::iter::from_fn(|| agent.poll_write()).any(|out| {
            matches!(classify(&out.message), Kind::Stun {acks: Some(acks), ..} if acks.contains(&hello.digest()))
        });
        assert_eq!(acked, remote == "remote");
    }
    Ok(())
}

#[test]
fn restart_forgets_unanswered_offer_and_its_provisional_checks() -> Result<()> {
    let now = Instant::now();
    let mut agent = Peer::new(now, "10.0.0.1", 1000, ("10.0.0.2", 2000)).agent;
    agent.begin_sped_offer();
    let request = request_to(&agent, |m| packet(1, 150).add_to(m))?;
    agent.handle_read(inbound(now, &request))?;
    agent.apply_restart(now, true)?;
    assert!(agent.poll_write().is_none(), "stale early Binding response");
    agent.start_sped(now, SpedMode::Agreed);
    agent.start_connectivity_checks(now, Role::Controlled, "remote".into(), "remote_pwd".into())?;
    assert!(!agent.finish_sped_offer(now));
    assert!(embedded_events(&mut agent).is_empty());
    Ok(())
}

#[test]
fn embedding_budget_is_shared_across_pairs_and_reopens_on_response_or_timeout() -> Result<()> {
    let now = Instant::now();
    let mut agent = controlled_agent(now, SpedMode::Agreed)?;
    agent.add_remote_candidate(host("10.0.0.3", 3000))?;
    agent.send_handshake_flight(now, vec![packet(5, 900)]);
    let mut bytes = 0;
    let mut first = None;
    for n in 0..20 {
        agent.ping_candidate(now, 0, n % 2);
        let check = agent
            .poll_write()
            .expect("ICE must continue even when over budget");
        let mut m = Message::new();
        m.unmarshal_binary(&check.message)?;
        first.get_or_insert(m.transaction_id);
        if !m.contains(ATTR_DTLS_IN_STUN) {
            assert!(bytes + check.message.len() + 904 > 14_600);
            break;
        }
        bytes += check.message.len();
        assert!(bytes <= 14_600, "embedded past the aggregate check budget");
    }
    assert!(
        agent
            .handle_inbound_binding_success(now, first.unwrap())
            .is_some()
    );
    for (time, expected) in [
        (now, true),
        (now, false),
        (now + Duration::from_secs(5), true),
    ] {
        agent.ping_candidate(time, 0, 1);
        let out = agent.poll_write().expect("check");
        assert_eq!(
            matches!(classify(&out.message), Kind::Stun { data: Some(_), .. }),
            expected
        );
    }
    Ok(())
}

#[test]
fn remote_credentials_end_early_handling_even_if_setup_stops() -> Result<()> {
    let now = Instant::now();
    let mut agent = Peer::new(now, "10.0.0.1", 1000, ("10.0.0.2", 2000)).agent;
    agent.begin_sped_offer();
    agent.start_sped(now, SpedMode::Agreed);
    agent.start_connectivity_checks(now, Role::Controlled, "remote".into(), "remote_pwd".into())?;
    // Simulate a setup failure before finish_sped_offer. New traffic must
    // use both fragments and reach the normal ICE selector immediately.
    let hello = packet(1, 120);
    let check = request_to(&agent, |m| hello.add_to(m))?;
    agent.handle_read(inbound(now, &check))?;
    assert!(agent.is_authenticated_remote("10.0.0.2:2000".parse().unwrap()));
    assert_eq!(embedded_events(&mut agent), vec![hello]);
    assert!(!agent.finish_sped_offer(now));
    Ok(())
}

#[test]
fn restart_keeps_selected_dtls_flight_but_drops_old_binding_traffic() -> Result<()> {
    let now = Instant::now();
    let mut agent = controlled_agent(now, SpedMode::Agreed)?;
    let hello = packet(5, 150);
    agent.send_handshake_flight(now, vec![hello.clone()]);
    agent.ping_candidate(now, 0, 0);
    agent.set_selected_pair(now, Some(0));
    // The selected pair already owns the direct transmit. The check ahead
    // of it belongs to the old ICE credentials.
    agent.apply_restart(now, true)?;
    let direct = agent.poll_write().expect("direct flight survives restart");
    assert_eq!(&direct.message[..], hello.as_bytes());
    assert_eq!(direct.transport.peer_addr, "10.0.0.2:2000".parse().unwrap());
    assert!(agent.poll_write().is_none());
    Ok(())
}
