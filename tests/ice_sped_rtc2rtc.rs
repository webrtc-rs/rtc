//! SPED: two peers that both advertise the `sped` ICE option carry the DTLS handshake inside
//! their ICE connectivity checks, and a peer that meets one without SPED handshakes as before.
//!
//! The peers exchange datagrams in memory, on a virtual clock. Every datagram a peer writes is
//! classified as it is handed over: a STUN message (and which SPED attributes it carries), a
//! bare DTLS record, or something else. Each is stamped with whether the writer had selected a
//! candidate pair when it wrote it, so the tests can say what went inside STUN and what went
//! direct before ICE had a pair to send it on.

use anyhow::Result;
use bytes::Bytes;
use rtc::crypto::{self, SignatureScheme};
use rtc::data_channel::{RTCDataChannelId, RTCDataChannelInit};
use rtc::dtls::config::DtlsVersion;
use rtc::dtls::content::ContentType;
use rtc::dtls::handshake::HandshakeType;
use rtc::dtls::record_layer::record_layer_header::RECORD_LAYER_HEADER_SIZE;
use rtc::peer_connection::certificate::{CertificateParams, RTCCertificate};
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::setting_engine::{IceSpedMode, SettingEngineBuilder};
use rtc::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtc::peer_connection::message::RTCMessage;
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCDtlsTransportState, RTCIceCandidate,
    RTCIceSpedOutcome, RTCIceSpedUnusedReason,
};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::sansio::Protocol;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtc::statistics::StatsSelector;
use rtc::stun::attributes::ATTR_USE_CANDIDATE;
use rtc::stun::dtls_in_stun::{DtlsPacket, EmbeddedAck, EmbeddedDtls, PacketDigest};
use rtc::stun::message::{Message, TransactionId, is_stun_message};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// The stream id both peers agree on out-of-band.
const NEGOTIATED_ID: u16 = 0;

/// How far the virtual clock may run before the test gives up.
const DEADLINE: Duration = Duration::from_secs(30);

/// A bound on the turns, should a timer keep firing without the clock moving.
const MAX_TURNS: usize = 10_000;

const ONLY_12: (DtlsVersion, DtlsVersion) = (DtlsVersion::V1_2, DtlsVersion::V1_2);
const ONLY_13: (DtlsVersion, DtlsVersion) = (DtlsVersion::V1_3, DtlsVersion::V1_3);
const BOTH: (DtlsVersion, DtlsVersion) = (DtlsVersion::V1_2, DtlsVersion::V1_3);

/// The handshake MTU while SPED may embed (draft-hancke-webrtc-sped-01 §6.1).
const SPED_DTLS_MTU: usize = 900;

const RSA_OFFERER_KEY: &str = include_str!("testdata/rsa_2048_offerer_key.pem");
const RSA_ANSWERER_KEY: &str = include_str!("testdata/rsa_2048_answerer_key.pem");

const SPED_ICE_OPTION: &str = "a=ice-options:sped";

/// How a handshake datagram travelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Carried {
    InStun,
    Bare,
}

/// What a datagram on the wire is, read without decrypting anything.
#[derive(Debug, Clone)]
enum Wire {
    /// A STUN message; `data` is the DTLS packet its DTLS-IN-STUN carries, if any, and `acks`
    /// the digests its DTLS-IN-STUN-ACKNOWLEDGEMENT lists, if it has one.
    Stun {
        data: Option<DtlsPacket>,
        acks: Option<Vec<PacketDigest>>,
        nominates: bool,
        transaction_id: TransactionId,
    },
    /// A DTLS handshake or ChangeCipherSpec datagram sent outside STUN.
    BareHandshake(Vec<u8>),
    /// Any other datagram: DTLS application data or alerts.
    Other,
}

impl Wire {
    fn classify(datagram: &[u8]) -> Self {
        if is_stun_message(datagram) {
            let mut m = Message::new();
            m.unmarshal_binary(datagram)
                .expect("a STUN message a peer wrote decodes");
            let data = match EmbeddedDtls::from_message(&m) {
                EmbeddedDtls::Packet(packet) => Some(packet),
                _ => None,
            };
            let acks = match EmbeddedAck::from_message(&m) {
                EmbeddedAck::List(acks) => Some(acks.iter().collect()),
                _ => None,
            };
            return Self::Stun {
                data,
                acks,
                nominates: m.contains(ATTR_USE_CANDIDATE),
                transaction_id: m.transaction_id,
            };
        }
        match content_type(datagram) {
            Some(ContentType::ChangeCipherSpec | ContentType::Handshake) => {
                Self::BareHandshake(datagram.to_vec())
            }
            // DTLS 1.3 with the handshake keys, epoch 2 (RFC 9147 §4 and §6.1).
            _ if datagram[0] & 0b1110_0011 == 0b0010_0010 => Self::BareHandshake(datagram.to_vec()),
            _ => Self::Other,
        }
    }

    fn carries_sped(&self) -> bool {
        matches!(
            self,
            Self::Stun { data: Some(_), .. } | Self::Stun { acks: Some(_), .. }
        )
    }
}

fn content_type(datagram: &[u8]) -> Option<ContentType> {
    datagram.first().copied().map(ContentType::from)
}

/// The handshake message type of the first record of a plaintext DTLS datagram.
fn first_handshake_type(datagram: &[u8]) -> Option<HandshakeType> {
    let epoch = u16::from_be_bytes([*datagram.get(3)?, *datagram.get(4)?]);
    (content_type(datagram) == Some(ContentType::Handshake) && epoch == 0)
        .then(|| datagram.get(RECORD_LAYER_HEADER_SIZE).copied())
        .flatten()
        .map(HandshakeType::from)
}

/// The digest SPED acknowledges a datagram sent outside STUN by.
fn digest(datagram: &[u8]) -> PacketDigest {
    DtlsPacket::new(Bytes::copy_from_slice(datagram))
        .expect("a handshake datagram is a DTLS packet")
        .digest()
}

/// One datagram a peer wrote, in which of its turns, whether it had a selected pair when it
/// wrote it, and whether its DTLS handshake had completed.
#[derive(Debug, Clone)]
struct Sent {
    wire: Wire,
    turn: usize,
    selected: bool,
    connected: bool,
}

/// A datagram the link loses on its way between the peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Loss {
    /// Deliver everything.
    None,
    /// The STUN messages the answerer sends alongside its first handshake datagram outside
    /// STUN, so that datagram reaches a peer that has not yet selected the pair.
    StunBesideAnswerersFirstBareHandshake,
    /// The answerer's responses to the offerer's nominating checks, until both handshakes
    /// have completed, so the offerer completes DTLS before it selects a pair.
    NominationResponsesUntilBothConnected,
    /// As `NominationResponsesUntilBothConnected`, and also every STUN message acknowledging
    /// DTLS the answerer sends once its handshake completed: an offerer that is the DTLS server
    /// completes before it selects a pair and never learns its last flight arrived.
    NominationResponsesAndAnswerersAcknowledgements,
    /// Any datagram of either side, with a probability of a quarter, for this seed, until both
    /// handshakes have completed.
    Random(u32),
}

impl Loss {
    fn stop_at_random(&mut self) {
        if matches!(self, Self::Random(_)) {
            *self = Self::None;
        }
    }

    /// Whether the next datagram is lost at random.
    fn hits(&mut self) -> bool {
        let Self::Random(state) = self else {
            return false;
        };
        *state ^= *state << 13;
        *state ^= *state >> 17;
        *state ^= *state << 5;
        (*state >> 8).is_multiple_of(4)
    }
}

/// The transaction id of a STUN message, and whether it nominates.
fn stun_transaction(datagram: &[u8]) -> Option<(TransactionId, bool)> {
    match Wire::classify(datagram) {
        Wire::Stun {
            transaction_id,
            nominates,
            ..
        } => Some((transaction_id, nominates)),
        Wire::BareHandshake(_) | Wire::Other => None,
    }
}

struct Peer {
    name: &'static str,
    pc: RTCPeerConnection,
    addr: SocketAddr,
    channel: RTCDataChannelId,
    inbox: Vec<TaggedBytesMut>,
    greeting: Option<&'static str>,
    reply: Option<&'static str>,
    opened: bool,
    received: Vec<String>,
    sent: Vec<Sent>,
    turns: usize,
    selection_turn: Option<usize>,
}

impl Peer {
    fn new(
        name: &'static str,
        addr: SocketAddr,
        sped: Option<IceSpedMode>,
        answering_dtls_role: RTCDtlsRole,
        certificate: Option<RTCCertificate>,
        (min, max): (DtlsVersion, DtlsVersion),
        now: Instant,
    ) -> Result<Self> {
        let configuration = RTCConfigurationBuilder::new();
        let configuration = match certificate {
            Some(certificate) => configuration.with_certificates(vec![certificate]),
            None => configuration,
        };
        let setting_engine = SettingEngineBuilder::new()
            .with_answering_dtls_role(answering_dtls_role)
            .with_dtls_version_range(min, max);
        // `None` leaves the setting untouched, as a caller that has never heard of SPED does.
        let setting_engine = match sped {
            Some(mode) => setting_engine.with_ice_sped(mode),
            None => setting_engine,
        };
        let mut pc = RTCPeerConnectionBuilder::new()
            .with_configuration(configuration.build())
            .with_setting_engine(setting_engine.build())
            .build(now)?;
        let host = CandidateHostConfig::default()
            .with_base_config(
                CandidateConfig::default()
                    .with_network("udp".to_owned())
                    .with_address(addr.ip().to_string())
                    .with_port(addr.port())
                    .with_component(1),
            )
            .new_candidate_host()?;
        pc.add_local_candidate(RTCIceCandidate::from(&host).to_json()?)?;
        let channel = pc
            .create_data_channel(
                "negotiated",
                Some(RTCDataChannelInit::default().with_negotiated(NEGOTIATED_ID)),
            )?
            .id();
        Ok(Self {
            name,
            pc,
            addr,
            channel,
            inbox: Vec::new(),
            greeting: None,
            reply: None,
            opened: false,
            received: Vec::new(),
            sent: Vec::new(),
            turns: 0,
            selection_turn: None,
        })
    }

    /// One turn: everything that reached this peer, then its events, then its reads. Returns
    /// the datagrams it wrote.
    fn turn(&mut self, now: Instant) -> Result<Vec<TaggedBytesMut>> {
        self.turns += 1;
        for datagram in self.inbox.drain(..) {
            self.pc.handle_read(datagram)?;
        }
        while let Some(event) = self.pc.poll_event() {
            if let RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(_)) = event {
                self.opened = true;
                if let Some(greeting) = self.greeting {
                    self.send(now, greeting)?;
                }
            }
        }
        while let Some(read) = self.pc.poll_read() {
            if let RTCMessage::DataChannelMessage(_, message) = read.message {
                self.received
                    .push(String::from_utf8_lossy(&message.data).into_owned());
                if let Some(reply) = self.reply {
                    self.send(now, reply)?;
                }
            }
        }
        let selected = self.has_selected_pair();
        // Selection can occur in a turn with no outbound datagrams.
        if selected {
            self.selection_turn.get_or_insert(self.turns);
        }
        let connected = self.handshake_completed();
        let mut written = Vec::new();
        while let Some(datagram) = self.pc.poll_write() {
            self.sent.push(Sent {
                wire: Wire::classify(&datagram.message),
                turn: self.turns,
                selected,
                connected,
            });
            written.push(datagram);
        }
        Ok(written)
    }

    fn send(&mut self, now: Instant, text: &str) -> Result<()> {
        self.pc
            .data_channel(self.channel)
            .expect("an open channel exists")
            .send_text(now, text.to_owned())?;
        Ok(())
    }

    fn deliver(&mut self, from: SocketAddr, datagrams: Vec<TaggedBytesMut>, now: Instant) {
        for datagram in datagrams {
            assert_eq!(
                datagram.transport.peer_addr, self.addr,
                "{from} misaddressed"
            );
            self.inbox.push(TaggedBytesMut::new(
                now,
                TransportContext::new(self.addr, from, TransportProtocol::UDP),
                datagram.message,
            ));
        }
    }

    fn handshake_completed(&self) -> bool {
        self.pc.sctp().is_some() && self.dtls_state() == RTCDtlsTransportState::Connected
    }

    fn has_selected_pair(&self) -> bool {
        self.pc.sctp().is_some_and(|sctp| {
            sctp.transport()
                .ice_transport()
                .get_selected_candidate_pair()
                .is_some()
        })
    }

    fn sped_outcome(&self) -> RTCIceSpedOutcome {
        self.pc
            .sctp()
            .expect("a negotiated data section starts the SCTP transport")
            .transport()
            .ice_sped_outcome()
    }

    fn dtls_state(&self) -> RTCDtlsTransportState {
        self.pc
            .sctp()
            .expect("a negotiated data section starts the SCTP transport")
            .transport()
            .state()
    }

    /// The version in the statistics, after some handshake.
    fn version(&mut self, now: Instant) -> String {
        let report = self.pc.get_stats(now, StatsSelector::None);
        let transport = report.transport().expect("transport statistics");
        transport.tls_version.clone().unwrap_or_default()
    }

    /// The handshake datagrams this peer sent outside STUN while it had no selected pair.
    fn bare_handshakes_before_selection(&self) -> usize {
        self.sent
            .iter()
            .filter(|sent| !sent.selected && matches!(sent.wire, Wire::BareHandshake(_)))
            .count()
    }

    /// Every digest this peer acknowledged in STUN.
    fn acknowledged(&self) -> Vec<PacketDigest> {
        self.sent
            .iter()
            .filter_map(|sent| match &sent.wire {
                Wire::Stun {
                    acks: Some(acks), ..
                } => Some(acks.clone()),
                Wire::Stun { acks: None, .. } | Wire::BareHandshake(_) | Wire::Other => None,
            })
            .flatten()
            .collect()
    }

    /// The handshake datagrams this peer sent outside STUN.
    fn bare_handshakes(&self) -> Vec<&[u8]> {
        self.sent
            .iter()
            .filter_map(|sent| match &sent.wire {
                Wire::BareHandshake(data) => Some(data.as_slice()),
                Wire::Stun { .. } | Wire::Other => None,
            })
            .collect()
    }

    /// The STUN messages this peer sent after its handshake completed that still carried a
    /// SPED attribute.
    fn sped_attributes_after_completion(&self) -> usize {
        self.sent
            .iter()
            .filter(|sent| sent.connected && sent.wire.carries_sped())
            .count()
    }

    fn sent_any_sped_attribute(&self) -> bool {
        self.sent.iter().any(|sent| sent.wire.carries_sped())
    }

    /// How this peer's first handshake datagram travelled, and its handshake message type.
    fn first_handshake_flight(&self) -> Option<(Carried, HandshakeType)> {
        self.sent.iter().find_map(|sent| match &sent.wire {
            Wire::Stun {
                data: Some(data), ..
            } => Some((Carried::InStun, first_handshake_type(data.as_bytes())?)),
            Wire::BareHandshake(data) => Some((Carried::Bare, first_handshake_type(data)?)),
            Wire::Stun { data: None, .. } | Wire::Other => None,
        })
    }

    fn assert_client_hello_on_selection(&self, case: &str) {
        let hello = self.sent.iter().find(|sent| match &sent.wire {
            Wire::BareHandshake(data) => {
                first_handshake_type(data) == Some(HandshakeType::ClientHello)
            }
            Wire::Stun { .. } | Wire::Other => false,
        });
        assert_eq!(
            hello.map(|sent| sent.turn),
            Some(self.selection_turn.expect("ICE selected a pair")),
            "{case}: the first bare ClientHello must leave in the same turn as pair selection"
        );
    }
}

/// An offerer that sends `ping` when its channel opens and an answerer that replies `pong`.
struct Call {
    start: Instant,
    now: Instant,
    offerer: Peer,
    answerer: Peer,
    loss: Loss,
}

impl Call {
    fn new(
        offerer_sped: Option<IceSpedMode>,
        answerer_sped: Option<IceSpedMode>,
        answering_dtls_role: RTCDtlsRole,
    ) -> Result<Self> {
        Self::with_certificates(
            offerer_sped,
            answerer_sped,
            answering_dtls_role,
            [None, None],
        )
    }

    /// A call whose peers authenticate with `certificates` (offerer's, then answerer's), or
    /// with a generated one where it is `None`.
    fn with_certificates(
        offerer_sped: Option<IceSpedMode>,
        answerer_sped: Option<IceSpedMode>,
        answering_dtls_role: RTCDtlsRole,
        certificates: [Option<RTCCertificate>; 2],
    ) -> Result<Self> {
        Self::with_versions(
            offerer_sped,
            answerer_sped,
            answering_dtls_role,
            certificates,
            [ONLY_12; 2],
        )
    }

    /// A call between peers that negotiate SPED and allow these versions (the offerer's, then the
    /// answerer's).
    fn embedding(
        answering_dtls_role: RTCDtlsRole,
        versions: [(DtlsVersion, DtlsVersion); 2],
    ) -> Result<Self> {
        let mode = Some(IceSpedMode::Negotiated);
        Self::with_versions(mode, mode, answering_dtls_role, [None, None], versions)
    }

    fn with_versions(
        offerer_sped: Option<IceSpedMode>,
        answerer_sped: Option<IceSpedMode>,
        answering_dtls_role: RTCDtlsRole,
        [offerer_certificate, answerer_certificate]: [Option<RTCCertificate>; 2],
        [offerer_versions, answerer_versions]: [(DtlsVersion, DtlsVersion); 2],
    ) -> Result<Self> {
        let start = Instant::now();
        let mut offerer = Peer::new(
            "offerer",
            "127.0.0.1:50000".parse()?,
            offerer_sped,
            // Unused: only the answerer picks a role.
            RTCDtlsRole::Server,
            offerer_certificate,
            offerer_versions,
            start,
        )?;
        offerer.greeting = Some("ping");
        let mut answerer = Peer::new(
            "answerer",
            "127.0.0.1:50001".parse()?,
            answerer_sped,
            answering_dtls_role,
            answerer_certificate,
            answerer_versions,
            start,
        )?;
        answerer.reply = Some("pong");
        Ok(Self {
            start,
            now: start,
            offerer,
            answerer,
            loss: Loss::None,
        })
    }

    /// Runs offer/answer, passing the answer through `edit_answer` on its way to the offerer,
    /// and returns both descriptions as each peer created them.
    fn negotiate_with(
        &mut self,
        edit_answer: impl FnOnce(&RTCSessionDescription) -> Result<RTCSessionDescription>,
    ) -> Result<(RTCSessionDescription, RTCSessionDescription)> {
        let now = self.start;
        let offer = self.offerer.pc.create_offer(None)?;
        self.offerer.pc.set_local_description(now, offer.clone())?;
        self.answerer
            .pc
            .set_remote_description(now, offer.clone())?;
        let answer = self.answerer.pc.create_answer(None)?;
        self.answerer
            .pc
            .set_local_description(now, answer.clone())?;
        self.offerer
            .pc
            .set_remote_description(now, edit_answer(&answer)?)?;
        Ok((offer, answer))
    }

    fn negotiate(&mut self) -> Result<(RTCSessionDescription, RTCSessionDescription)> {
        self.negotiate_with(|answer| Ok(answer.clone()))
    }

    /// Exchanges datagrams until the offerer has its reply, or the deadline passes.
    fn run(&mut self) -> Result<()> {
        self.run_while(|offerer, _| offerer.received.is_empty())
    }

    /// Keeps the call going until `duration` more of virtual time has passed, so the
    /// connectivity checks that follow the handshake are on the wire too.
    fn run_on(&mut self, duration: Duration) -> Result<()> {
        let until = self.now + duration;
        self.run_while(move |_, now| now < until)
    }

    /// Exchanges datagrams while `more(offerer, now)` holds, up to the deadline.
    fn run_while(&mut self, mut more: impl FnMut(&Peer, Instant) -> bool) -> Result<()> {
        let (offerer, answerer) = (&mut self.offerer, &mut self.answerer);
        let mut now = self.now;
        let mut turns = 0;
        let mut lost = false;
        let mut nominations = Vec::new();
        while more(offerer, now) && now.duration_since(self.start) < DEADLINE && turns < MAX_TURNS {
            turns += 1;
            let mut written = offerer.turn(now)?;
            if offerer.handshake_completed() && answerer.handshake_completed() {
                self.loss.stop_at_random();
            }
            nominations.extend(
                written
                    .iter()
                    .filter_map(|datagram| stun_transaction(&datagram.message))
                    .filter_map(|(id, nominates)| nominates.then_some(id)),
            );
            written.retain(|_| !self.loss.hits());
            answerer.deliver(offerer.addr, written, now);
            let mut written = answerer.turn(now)?;
            written.retain(|_| !self.loss.hits());
            if self.loss == Loss::NominationResponsesAndAnswerersAcknowledgements
                && answerer.handshake_completed()
            {
                written.retain(|datagram| {
                    !matches!(
                        Wire::classify(&datagram.message),
                        Wire::Stun { acks: Some(acks), .. } if !acks.is_empty()
                    )
                });
            }
            if matches!(
                self.loss,
                Loss::NominationResponsesUntilBothConnected
                    | Loss::NominationResponsesAndAnswerersAcknowledgements
            ) && !(offerer.handshake_completed() && answerer.handshake_completed())
            {
                written.retain(|datagram| {
                    stun_transaction(&datagram.message)
                        .is_none_or(|(id, _)| !nominations.contains(&id))
                });
            }
            if self.loss == Loss::StunBesideAnswerersFirstBareHandshake
                && !lost
                && written.iter().any(|datagram| {
                    matches!(Wire::classify(&datagram.message), Wire::BareHandshake(_))
                })
            {
                written.retain(|datagram| {
                    !matches!(Wire::classify(&datagram.message), Wire::Stun { .. })
                });
                lost = true;
            }
            offerer.deliver(answerer.addr, written, now);

            if offerer.inbox.is_empty() && answerer.inbox.is_empty() {
                let next = [offerer.pc.poll_timeout(), answerer.pc.poll_timeout()]
                    .into_iter()
                    .flatten()
                    .min();
                let Some(next) = next else { break };
                now = now.max(next);
                offerer.pc.handle_timeout(now)?;
                answerer.pc.handle_timeout(now)?;
            }
        }
        self.now = now;
        Ok(())
    }

    fn assert_connected(&self, case: &str) {
        for peer in [&self.offerer, &self.answerer] {
            assert_eq!(
                peer.dtls_state(),
                RTCDtlsTransportState::Connected,
                "{case}: {} DTLS",
                peer.name
            );
        }
        assert!(
            self.offerer.opened && self.answerer.opened,
            "{case}: channels open"
        );
        assert_eq!(self.answerer.received, ["ping"], "{case}: answerer");
        assert_eq!(self.offerer.received, ["pong"], "{case}: offerer");
    }

    /// The DTLS client and server, by the answerer's role.
    fn dtls_client_and_server(&self, answering_dtls_role: RTCDtlsRole) -> (&Peer, &Peer) {
        match answering_dtls_role {
            RTCDtlsRole::Client => (&self.answerer, &self.offerer),
            _ => (&self.offerer, &self.answerer),
        }
    }
}

/// A self-signed certificate for an RSA-2048 fixture key, whose flights are large enough for
/// the handshake MTU to show.
fn rsa_certificate(pem: &str) -> Result<RTCCertificate> {
    let provider = crypto::default_provider()?;
    let der = pem::parse(pem)?.into_contents();
    let signing_key = provider
        .crypto()
        .import_signing_key(SignatureScheme::RsaPkcs1Sha256, &der)?;
    Ok(RTCCertificate::generate_from_signing_key(
        CertificateParams::new(vec!["webrtc.rs".to_owned()])?,
        SignatureScheme::RsaPkcs1Sha256,
        signing_key,
    )?)
}

/// The largest DTLS handshake datagram a peer sent, inside STUN or not.
fn largest_handshake_datagram(peer: &Peer) -> usize {
    peer.sent
        .iter()
        .filter_map(|sent| match &sent.wire {
            Wire::Stun {
                data: Some(data), ..
            } => Some(data.as_bytes().len()),
            Wire::BareHandshake(data) => Some(data.len()),
            Wire::Stun { data: None, .. } | Wire::Other => None,
        })
        .max()
        .unwrap_or(0)
}

fn has_sped_option(description: &RTCSessionDescription) -> bool {
    description.sdp.lines().any(|line| line == SPED_ICE_OPTION)
}

fn without_sped_option(description: &RTCSessionDescription) -> Result<RTCSessionDescription> {
    let sdp = description
        .sdp
        .lines()
        .filter(|line| *line != SPED_ICE_OPTION)
        .collect::<Vec<_>>()
        .join("\r\n")
        + "\r\n";
    Ok(RTCSessionDescription::answer(sdp)?)
}

/// The answer as the offerer applies it.
type AnswerEdit = fn(&RTCSessionDescription) -> Result<RTCSessionDescription>;

/// MUST 1 and SHOULD 5, happy path: both peers Negotiated, or an InBand offerer whose answer
/// arrives without `sped` (a peer that supports it but answered without it) and which then
/// answers in-band. The ClientHello and the server's reply ride connectivity checks, no
/// handshake datagram goes out bare before its sender has a pair, the handshake completes,
/// and both peers report `Embedded`. Both DTLS roles: the answerer as client queues its
/// ClientHello before the offerer has even started, the offerer as client only once it has
/// the answer.
#[test]
fn embedding_peers_carry_the_handshake_in_connectivity_checks() -> Result<()> {
    let unedited: AnswerEdit = |answer| Ok(answer.clone());
    let rows: [(IceSpedMode, AnswerEdit); 2] = [
        (IceSpedMode::Negotiated, unedited),
        (IceSpedMode::InBand, without_sped_option),
    ];
    for (offerer_sped, edit_answer) in rows {
        for answering_dtls_role in [RTCDtlsRole::Client, RTCDtlsRole::Server] {
            let case = format!("offerer {offerer_sped:?}, answerer is DTLS {answering_dtls_role}");
            let mut call = Call::new(
                Some(offerer_sped),
                Some(IceSpedMode::Negotiated),
                answering_dtls_role,
            )?;

            let (offer, answer) = call.negotiate_with(edit_answer)?;
            assert!(has_sped_option(&offer), "{case}: offer");
            assert!(has_sped_option(&answer), "{case}: answer");
            assert_eq!(
                call.offerer.sped_outcome(),
                RTCIceSpedOutcome::Pending,
                "{case}"
            );

            call.run()?;

            call.assert_connected(&case);
            let (client, server) = call.dtls_client_and_server(answering_dtls_role);
            assert_eq!(
                client.first_handshake_flight(),
                Some((Carried::InStun, HandshakeType::ClientHello)),
                "{case}: the first client flight rides a connectivity check"
            );
            // rtc-dtls always answers with a HelloVerifyRequest; whatever the reply, it rides too.
            assert!(
                matches!(
                    server.first_handshake_flight(),
                    Some((
                        Carried::InStun,
                        HandshakeType::HelloVerifyRequest | HandshakeType::ServerHello
                    ))
                ),
                "{case}: the server's reply rides a connectivity check: {:?}",
                server.first_handshake_flight()
            );
            for peer in [&call.offerer, &call.answerer] {
                assert_eq!(
                    peer.bare_handshakes_before_selection(),
                    0,
                    "{case}: {} sent handshake datagrams bare before selecting a pair: {:?}",
                    peer.name,
                    peer.sent
                );
                assert_eq!(
                    peer.sped_outcome(),
                    RTCIceSpedOutcome::Embedded,
                    "{case}: {}",
                    peer.name
                );
            }

            // Once both handshakes are done the SPED attributes stop, while the checks go on. A
            // concluded peer still acknowledges what the other embedded last, until a message from
            // it shows it has stopped embedding (draft -01 §4.3, §4.5).
            call.run_on(Duration::from_secs(10))?;
            let trailing =
                [&call.offerer, &call.answerer].map(Peer::sped_attributes_after_completion);
            assert!(trailing.iter().all(|&n| n <= 2), "{case}: {trailing:?}");
            let before = call.offerer.sent.len() + call.answerer.sent.len();
            call.run_on(Duration::from_secs(10))?;
            assert!(
                call.offerer.sent.len() + call.answerer.sent.len() > before,
                "{case}: checks continue"
            );
            assert_eq!(
                [&call.offerer, &call.answerer].map(Peer::sped_attributes_after_completion),
                trailing,
                "{case}: SPED attributes stop"
            );
            // The outcome is what happened, so it survives the end of the call.
            call.offerer.pc.close(call.now)?;
            call.answerer.pc.close(call.now)?;
            for peer in [&call.offerer, &call.answerer] {
                assert_eq!(
                    peer.sped_outcome(),
                    RTCIceSpedOutcome::Embedded,
                    "{case}: {} after close",
                    peer.name
                );
            }
        }
    }
    Ok(())
}

/// Application data DTLS writes after its handshake but before ICE selects a pair (the SCTP
/// association's first chunks) waits for the pair instead of being lost, so the data channel
/// opens without waiting out the SCTP retransmission timer (RFC 4960 T1-init, 1 s).
#[test]
fn application_data_written_before_selection_waits_for_the_pair() -> Result<()> {
    let mut call = Call::new(
        Some(IceSpedMode::Negotiated),
        Some(IceSpedMode::Negotiated),
        RTCDtlsRole::Server,
    )?;
    call.loss = Loss::NominationResponsesUntilBothConnected;
    call.negotiate()?;

    call.run_while(|offerer, _| !offerer.has_selected_pair())?;
    let selected_at = call.now;
    assert!(
        call.offerer
            .sent
            .iter()
            .any(|sent| sent.connected && !sent.selected),
        "the offerer, the DTLS client, completed its handshake before selecting a pair"
    );
    call.run_while(|offerer, _| !offerer.opened)?;
    assert!(
        call.now - selected_at < Duration::from_millis(100),
        "the channel opened {:?} after selection",
        call.now - selected_at
    );

    call.run()?;
    call.assert_connected("held until selection");
    for peer in [&call.offerer, &call.answerer] {
        assert_eq!(
            peer.sped_outcome(),
            RTCIceSpedOutcome::Embedded,
            "{}",
            peer.name
        );
    }
    Ok(())
}

/// A peer still embedding accepts a handshake datagram sent outside STUN by a peer that has
/// already selected the pair, rather than dropping it and waiting for a retransmission.
#[test]
fn a_handshake_datagram_arriving_before_selection_is_accepted() -> Result<()> {
    let mut call = Call::new(
        Some(IceSpedMode::Negotiated),
        Some(IceSpedMode::Negotiated),
        RTCDtlsRole::Client,
    )?;
    call.loss = Loss::StunBesideAnswerersFirstBareHandshake;
    call.negotiate()?;

    call.run()?;

    call.assert_connected("early bare datagram");
    // The offerer answered the early datagram before selecting, so its reply rode STUN.
    let server_hello_in_stun = call.offerer.sent.iter().any(|sent| match &sent.wire {
        Wire::Stun {
            data: Some(data), ..
        } => first_handshake_type(data.as_bytes()) == Some(HandshakeType::ServerHello),
        Wire::Stun { data: None, .. } | Wire::BareHandshake(_) | Wire::Other => false,
    });
    assert!(
        server_hello_in_stun,
        "the offerer's ServerHello flight rides STUN"
    );
    // It acknowledged the datagram that arrived outside STUN (draft -01 §4.4).
    let early = call.answerer.bare_handshakes()[0];
    assert!(
        call.offerer.acknowledged().contains(&digest(early)),
        "the offerer acknowledges the early datagram"
    );
    let bare = call.answerer.bare_handshakes();
    assert!(
        bare.windows(2)
            .all(|pair| pair[0][RECORD_LAYER_HEADER_SIZE..] != pair[1][RECORD_LAYER_HEADER_SIZE..]),
        "nothing is retransmitted: {:?}",
        bare.iter()
            .map(|d| (d.len(), first_handshake_type(d)))
            .collect::<Vec<_>>()
    );
    for peer in [&call.offerer, &call.answerer] {
        assert_eq!(
            peer.sped_outcome(),
            RTCIceSpedOutcome::Embedded,
            "{}",
            peer.name
        );
    }
    Ok(())
}

/// While SPED may embed, DTLS packs its handshake into datagrams of at most 900 bytes, leaving
/// room for the STUN message around them; without SPED the MTU is what it was. RSA-2048
/// certificates make the server's flight large enough to tell.
#[test]
fn the_handshake_mtu_leaves_room_for_stun_only_with_sped() -> Result<()> {
    for (sped, fits) in [
        (IceSpedMode::Negotiated, true),
        (IceSpedMode::Disabled, false),
    ] {
        let certificates = [
            Some(rsa_certificate(RSA_OFFERER_KEY)?),
            Some(rsa_certificate(RSA_ANSWERER_KEY)?),
        ];
        let mut call =
            Call::with_certificates(Some(sped), Some(sped), RTCDtlsRole::Client, certificates)?;
        call.negotiate()?;

        call.run()?;

        call.assert_connected(&format!("{sped:?}"));
        let largest = largest_handshake_datagram(&call.offerer)
            .max(largest_handshake_datagram(&call.answerer));
        assert_eq!(
            largest <= SPED_DTLS_MTU,
            fits,
            "{sped:?}: largest {largest}"
        );
    }
    Ok(())
}

/// MUST 2 and MUST 3: unless both peers advertise `sped`, an answer never lists it, no SPED
/// attribute is sent by either peer, the handshake runs after selection as before, and each
/// side reports why. The first row leaves the setting untouched.
#[test]
fn a_peer_without_sped_handshakes_as_before() -> Result<()> {
    use IceSpedMode::{Disabled, Negotiated};
    use RTCIceSpedOutcome::NotUsed;
    use RTCIceSpedUnusedReason::{Disabled as Off, PeerDidNotAdvertise};

    for (offerer_sped, answerer_sped, offerer_outcome, answerer_outcome) in [
        (None, None, NotUsed(Off), NotUsed(Off)),
        (Some(Disabled), Some(Disabled), NotUsed(Off), NotUsed(Off)),
        (
            Some(Negotiated),
            Some(Disabled),
            NotUsed(PeerDidNotAdvertise),
            NotUsed(Off),
        ),
        (
            Some(Disabled),
            Some(Negotiated),
            NotUsed(Off),
            NotUsed(PeerDidNotAdvertise),
        ),
    ] {
        for answering_dtls_role in [RTCDtlsRole::Client, RTCDtlsRole::Server] {
            let case = format!(
                "offerer {offerer_sped:?}, answerer {answerer_sped:?}, answerer DTLS {answering_dtls_role}"
            );
            let mut call = Call::new(offerer_sped, answerer_sped, answering_dtls_role)?;

            let (offer, answer) = call.negotiate()?;
            assert_eq!(
                has_sped_option(&offer),
                offerer_sped == Some(Negotiated),
                "{case}: offer"
            );
            assert!(!has_sped_option(&answer), "{case}: answer");
            if offerer_sped != Some(Negotiated) {
                assert!(!offer.sdp.contains("ice-options"), "{case}: offer");
            }
            assert!(!answer.sdp.contains("ice-options"), "{case}: answer");

            call.run()?;

            call.assert_connected(&case);
            let (client, _) = call.dtls_client_and_server(answering_dtls_role);
            assert_eq!(
                client.first_handshake_flight(),
                Some((Carried::Bare, HandshakeType::ClientHello)),
                "{case}: the ClientHello goes bare"
            );
            client.assert_client_hello_on_selection(&case);
            for peer in [&call.offerer, &call.answerer] {
                assert!(
                    !peer.sent_any_sped_attribute(),
                    "{case}: {} sent SPED",
                    peer.name
                );
                assert_eq!(
                    peer.bare_handshakes_before_selection(),
                    0,
                    "{case}: {}",
                    peer.name
                );
            }
            assert_eq!(
                call.offerer.sped_outcome(),
                offerer_outcome,
                "{case}: offerer"
            );
            assert_eq!(
                call.answerer.sped_outcome(),
                answerer_outcome,
                "{case}: answerer"
            );

            call.offerer.pc.close(call.now)?;
            call.answerer.pc.close(call.now)?;
        }
    }
    Ok(())
}

#[test]
fn a_restart_before_the_first_write_discards_the_old_nomination_response() -> Result<()> {
    for mode in [None, Some(IceSpedMode::Negotiated)] {
        for close in [false, true] {
            restart_before_write(mode, close)?;
        }
    }
    Ok(())
}

fn restart_before_write(mode: Option<IceSpedMode>, close: bool) -> Result<()> {
    let mut call = Call::new(mode, mode, RTCDtlsRole::Client)?;
    call.negotiate()?;
    let (offerer, answerer) = (&mut call.offerer, &mut call.answerer);
    let mut now = call.start;
    for _ in 0..MAX_TURNS {
        let checks = offerer.turn(now)?;
        let nomination = checks
            .iter()
            .filter_map(|packet| stun_transaction(&packet.message))
            .find_map(|(id, nominates)| nominates.then_some(id));
        answerer.deliver(offerer.addr, checks, now);
        for packet in answerer.inbox.drain(..) {
            answerer.pc.handle_read(packet)?;
        }
        if let Some(nomination) = nomination
            && answerer.has_selected_pair()
        {
            // A signaling callback can restart ICE after selection but before
            // the driver has polled for the response to the old nomination.
            while answerer.pc.poll_event().is_some() {}
            if close {
                answerer
                    .pc
                    .data_channel(answerer.channel)
                    .expect("negotiated channel")
                    .close()?;
            }
            answerer.pc.restart_ice();
            let restart = answerer.pc.create_offer(None)?;
            answerer.pc.set_local_description(now, restart)?;
            assert!(!answerer.has_selected_pair());
            while let Some(packet) = answerer.pc.poll_write() {
                if let Some((id, _)) = stun_transaction(&packet.message) {
                    assert_ne!(id, nomination, "old nomination response survived restart");
                }
                // SPED may already have handed its DTLS flight to a selected pair.
                if mode.is_none() {
                    assert_ne!(
                        first_handshake_type(&packet.message),
                        Some(HandshakeType::ClientHello),
                        "ClientHello escaped on the previous pair"
                    );
                }
            }
            return Ok(());
        }
        offerer.deliver(answerer.addr, answerer.turn(now)?, now);
        now += Duration::from_millis(1);
        offerer.pc.handle_timeout(now)?;
        answerer.pc.handle_timeout(now)?;
    }
    panic!("the answerer never selected the nominated pair");
}

#[test]
fn a_driver_that_polls_writes_first_gets_client_hello_on_selection() -> Result<()> {
    for role in [RTCDtlsRole::Client, RTCDtlsRole::Server] {
        let mut call = Call::new(None, None, role)?;
        call.negotiate()?;
        let mut now = call.start;
        let (client, server) = if role == RTCDtlsRole::Client {
            (&mut call.answerer, &mut call.offerer)
        } else {
            (&mut call.offerer, &mut call.answerer)
        };
        for _ in 0..MAX_TURNS {
            client.deliver(server.addr, server.turn(now)?, now);
            for packet in client.inbox.drain(..) {
                client.pc.handle_read(packet)?;
            }
            let written: Vec<_> = std::iter::from_fn(|| client.pc.poll_write()).collect();
            if client.has_selected_pair() {
                assert!(
                    written.iter().any(|packet| {
                        first_handshake_type(&packet.message) == Some(HandshakeType::ClientHello)
                    }),
                    "missing ClientHello before the event poll for {role:?}"
                );
                while client.pc.poll_event().is_some() {}
                let report = client.pc.get_stats(now, StatsSelector::None);
                let pair = report
                    .candidate_pairs()
                    .find(|pair| pair.nominated == Some(true))
                    .expect("selected pair");
                assert_eq!(
                    pair.packets_sent,
                    Some(1),
                    "count the first ClientHello once"
                );
                assert!(pair.bytes_sent > Some(0));
                break;
            }
            while client.pc.poll_event().is_some() {}
            server.deliver(client.addr, written, now);
            now += Duration::from_millis(1);
            client.pc.handle_timeout(now)?;
            server.pc.handle_timeout(now)?;
        }
        assert!(client.has_selected_pair(), "ICE never selected a pair");
    }
    Ok(())
}

#[test]
fn the_dtls_client_answers_nomination_before_sending_client_hello() -> Result<()> {
    for mode in [None, Some(IceSpedMode::InBand)] {
        assert_nomination_precedes_client_hello(mode)?;
    }
    Ok(())
}

fn assert_nomination_precedes_client_hello(mode: Option<IceSpedMode>) -> Result<()> {
    let mut call = Call::new(Some(IceSpedMode::Disabled), mode, RTCDtlsRole::Client)?;
    call.negotiate()?;
    call.run()?;
    call.assert_connected("answerer starts DTLS");
    call.answerer
        .assert_client_hello_on_selection("answerer starts DTLS");

    let nomination = call
        .offerer
        .sent
        .iter()
        .find_map(|sent| match sent.wire {
            Wire::Stun {
                nominates: true,
                transaction_id,
                ..
            } => Some(transaction_id),
            _ => None,
        })
        .expect("the offerer nominated a pair");
    // Without SPED, the offerer drops a ClientHello received before it selects the pair.
    let response_first = call
        .answerer
        .sent
        .iter()
        .take_while(|sent| !matches!(sent.wire, Wire::BareHandshake(_)))
        .any(|sent| {
            matches!(sent.wire,
                Wire::Stun { transaction_id, .. } if transaction_id == nomination
            )
        });
    assert!(
        response_first,
        "the answerer sent ClientHello before the nomination response"
    );
    Ok(())
}

/// SHOULD 5, fallback: an InBand peer facing one without SPED learns it from the first
/// authenticated reply, hands its pending packets to the direct path, completes the handshake
/// there and reports `NotUsed(PeerDidNotRespond)`. The peer without SPED never sends a SPED
/// attribute. InBand on either side, in both DTLS roles.
#[test]
fn in_band_falls_back_when_the_peer_does_not_respond() -> Result<()> {
    use IceSpedMode::{Disabled, InBand};
    for (offerer_sped, answerer_sped) in [(InBand, Disabled), (Disabled, InBand)] {
        for answering_dtls_role in [RTCDtlsRole::Client, RTCDtlsRole::Server] {
            let case = format!(
                "offerer {offerer_sped:?}, answerer {answerer_sped:?}, answerer DTLS {answering_dtls_role}"
            );
            let mut call = Call::new(Some(offerer_sped), Some(answerer_sped), answering_dtls_role)?;

            let (_, answer) = call.negotiate()?;
            assert!(!has_sped_option(&answer), "{case}: answer");

            call.run()?;

            call.assert_connected(&case);
            let (in_band, without) = match offerer_sped {
                InBand => (&call.offerer, &call.answerer),
                _ => (&call.answerer, &call.offerer),
            };
            assert!(
                !without.sent_any_sped_attribute(),
                "{case}: peer without SPED"
            );
            assert_eq!(
                in_band.sped_outcome(),
                RTCIceSpedOutcome::NotUsed(RTCIceSpedUnusedReason::PeerDidNotRespond),
                "{case}"
            );
            assert_eq!(
                without.sped_outcome(),
                RTCIceSpedOutcome::NotUsed(RTCIceSpedUnusedReason::Disabled),
                "{case}"
            );
            // An InBand client's first check carries its ClientHello before it can know; the
            // peer ignores it and the fallback sends it directly on pair selection.
            let (client, _) = call.dtls_client_and_server(answering_dtls_role);
            if std::ptr::eq(client, in_band) {
                client.assert_client_hello_on_selection(&case);
            }
            assert_eq!(in_band.bare_handshakes_before_selection(), 0, "{case}");

            call.offerer.pc.close(call.now)?;
            call.answerer.pc.close(call.now)?;
        }
    }
    Ok(())
}

/// A peer whose handshake completed before it selected a pair gives retransmission back to
/// DTLS once it selects: what DTLS writes afterwards still reaches the peer. Here the offerer,
/// the DTLS server, concludes before selecting and the answerer's acknowledgements are lost,
/// so the offerer must also stop embedding its last flight once the answerer's application
/// data arrives (the client sends that only after its handshake completed; libwebrtc's rule),
/// or it would never select the pair. The answerer then closes, and its close_notify must be
/// answered (RFC 5246 §7.2.1) as it is without SPED.
#[test]
fn a_peer_that_concluded_before_selection_answers_close_notify() -> Result<()> {
    let mut call = Call::new(
        Some(IceSpedMode::Negotiated),
        Some(IceSpedMode::Negotiated),
        RTCDtlsRole::Client,
    )?;
    call.loss = Loss::NominationResponsesAndAnswerersAcknowledgements;
    call.negotiate()?;
    call.run()?;
    call.assert_connected("concluded before selection");
    assert!(
        call.offerer
            .sent
            .iter()
            .any(|sent| sent.connected && !sent.selected),
        "the offerer completed its handshake before selecting a pair"
    );

    call.answerer.pc.close(call.now)?;
    let mut close = Vec::new();
    while let Some(datagram) = call.answerer.pc.poll_write() {
        close.push(datagram);
    }
    let (now, from) = (call.now, call.answerer.addr);
    call.offerer.deliver(from, close, now);
    let replies = call.offerer.turn(now)?;
    let alerts = replies
        .iter()
        .filter(|datagram| content_type(&datagram.message) == Some(ContentType::Alert))
        .count();
    assert_eq!(alerts, 1, "the offerer answers the close_notify");
    Ok(())
}

#[test]
fn early_client_hello_is_acknowledged_only_after_the_answer() -> Result<()> {
    let mode = Some(IceSpedMode::Negotiated);
    let mut call = Call::new(mode, mode, RTCDtlsRole::Client)?;
    let now = call.start;
    let (offerer, answerer) = (&mut call.offerer, &mut call.answerer);
    let offer = offerer.pc.create_offer(None)?;
    offerer.pc.set_local_description(now, offer.clone())?;
    answerer.pc.set_remote_description(now, offer)?;
    let answer = answerer.pc.create_answer(None)?;
    answerer.pc.set_local_description(now, answer.clone())?;
    answerer.pc.handle_timeout(now)?;
    let checks = answerer.turn(now)?;
    let (id, digest) = checks
        .iter()
        .find_map(|check| match Wire::classify(&check.message) {
            Wire::Stun {
                transaction_id,
                data: Some(packet),
                ..
            } => Some((transaction_id, packet.digest())),
            _ => None,
        })
        .expect("first check carries ClientHello");

    // Changing the signed transaction ID must not elicit a response.
    let mut invalid: Vec<_> = checks
        .iter()
        .map(|p| TaggedBytesMut::new(now, p.transport, p.message.clone()))
        .collect();
    for packet in &mut invalid {
        packet.message[8] ^= 1;
    }
    offerer.deliver(answerer.addr, invalid, now);
    assert!(offerer.turn(now)?.is_empty());
    offerer.deliver(answerer.addr, checks, now);
    let replies = offerer.turn(now)?;
    assert!(replies.iter().any(|p| matches!(Wire::classify(&p.message),
        Wire::Stun { transaction_id, .. } if transaction_id == id)));
    assert!(!replies.iter().any(|p| matches!(Wire::classify(&p.message),
        Wire::Stun { acks: Some(acks), .. } if acks.contains(&digest))));
    answerer.deliver(offerer.addr, replies, now);
    offerer.pc.set_remote_description(now, answer)?;
    let written = offerer.turn(now)?;
    assert!(written.iter().any(|p| matches!(Wire::classify(&p.message),
        Wire::Stun { acks: Some(acks), .. } if acks.contains(&digest))));
    assert!(!written.iter().any(|p| matches!(Wire::classify(&p.message),
        Wire::Stun { transaction_id, .. } if transaction_id == id)));
    answerer.deliver(offerer.addr, written, now);
    call.run()?;
    assert_eq!(call.offerer.received, ["pong"]);
    Ok(())
}

/// SPED -01 §3.3.2.1 forbids sending attributes after an answer without
/// `sped`. Only the explicit InBand interoperability mode may probe here.
#[test]
fn only_in_band_probes_when_the_answer_omits_sped() -> Result<()> {
    use IceSpedMode::{Disabled, InBand, Negotiated};
    for mode in [Disabled, Negotiated, InBand] {
        let mut call = Call::new(Some(mode), Some(Negotiated), RTCDtlsRole::Server)?;
        // The answerer supports SPED, but the signaling path strips its option.
        call.negotiate_with(without_sped_option)?;
        call.offerer.pc.handle_timeout(call.start)?;
        let checks = call.offerer.turn(call.start)?;
        assert!(!checks.is_empty(), "expected an initial check for {mode:?}");
        assert_eq!(call.offerer.sent_any_sped_attribute(), mode == InBand);
        if mode == Negotiated {
            assert_eq!(
                call.offerer.sped_outcome(),
                RTCIceSpedOutcome::NotUsed(RTCIceSpedUnusedReason::PeerDidNotAdvertise)
            );
        }
    }
    Ok(())
}

/// With DTLS 1.3 the whole server flight answers the ClientHello, without a cookie, and the
/// client sends the last flight. All of it rides connectivity checks until there is a pair.
#[test]
fn dtls13_rides_connectivity_checks() -> Result<()> {
    for (versions, expected) in [
        ([ONLY_13, ONLY_13], "FEFC"),
        ([BOTH, BOTH], "FEFC"),
        ([BOTH, ONLY_13], "FEFC"),
        ([ONLY_13, BOTH], "FEFC"),
        ([BOTH, ONLY_12], "FEFD"),
        ([ONLY_12, BOTH], "FEFD"),
    ] {
        for role in [RTCDtlsRole::Client, RTCDtlsRole::Server] {
            let case = format!("{versions:?}, answerer is DTLS {role}");
            let mut call = Call::embedding(role, versions)?;
            call.negotiate()?;
            call.run()?;
            call.assert_connected(&case);

            let (client, server) = call.dtls_client_and_server(role);
            assert_eq!(
                client.first_handshake_flight(),
                Some((Carried::InStun, HandshakeType::ClientHello)),
                "{case}"
            );
            let (carried, reply) = server.first_handshake_flight().expect("a reply");
            assert_eq!(carried, Carried::InStun, "{case}");
            if expected == "FEFC" {
                assert_eq!(reply, HandshakeType::ServerHello, "{case}");
            }
            for peer in [&call.offerer, &call.answerer] {
                assert_eq!(peer.bare_handshakes_before_selection(), 0, "{case}");
                assert_eq!(peer.sped_outcome(), RTCIceSpedOutcome::Embedded, "{case}");
            }

            call.run_on(Duration::from_secs(10))?;
            let trailing =
                [&call.offerer, &call.answerer].map(Peer::sped_attributes_after_completion);
            call.run_on(Duration::from_secs(10))?;
            assert_eq!(
                [&call.offerer, &call.answerer].map(Peer::sped_attributes_after_completion),
                trailing,
                "{case}: SPED attributes stop"
            );
            let now = call.now;
            for peer in [&mut call.offerer, &mut call.answerer] {
                assert_eq!(peer.version(now), expected, "{case}");
            }
        }
    }
    Ok(())
}

/// A DTLS 1.3 client completes when it sends its last flight, here before it has a pair. The
/// server still needs that flight, so it goes on riding checks, and the server completes.
#[test]
fn the_last_flight_of_a_dtls13_client_is_delivered_after_it_has_completed() -> Result<()> {
    let mut call = Call::embedding(RTCDtlsRole::Server, [ONLY_13; 2])?;
    call.loss = Loss::NominationResponsesUntilBothConnected;
    call.negotiate()?;

    call.run_while(|offerer, _| !offerer.has_selected_pair())?;
    let selected_at = call.now;
    assert!(call.answerer.handshake_completed());
    let after_completion = |sent: &&Sent| sent.connected && !sent.selected;
    let last_flight = call.offerer.sent.iter().filter(after_completion);
    assert!(
        last_flight
            .into_iter()
            .any(|sent| matches!(sent.wire, Wire::Stun { data: Some(_), .. })),
        "the client's last flight rides STUN"
    );
    call.run_while(|offerer, _| !offerer.opened)?;
    assert!(call.now - selected_at < Duration::from_millis(100));

    call.run()?;
    call.assert_connected("completed before selection");
    Ok(())
}

/// The encrypted flight that a DTLS 1.3 client sends outside STUN to a peer without a pair is
/// accepted, and acknowledged like a plaintext one (draft -01 §4.4).
#[test]
fn an_encrypted_flight_arriving_before_selection_is_acknowledged() -> Result<()> {
    let mut call = Call::embedding(RTCDtlsRole::Client, [ONLY_13; 2])?;
    call.loss = Loss::StunBesideAnswerersFirstBareHandshake;
    call.negotiate()?;
    call.run()?;
    call.assert_connected("early encrypted flight");

    let bare = call.answerer.bare_handshakes();
    assert_eq!(bare[0][0] & 0b1110_0011, 0b0010_0010, "it is encrypted");
    assert!(call.offerer.acknowledged().contains(&digest(bare[0])));
    Ok(())
}

#[test]
fn a_bad_network_does_not_stop_the_handshake() -> Result<()> {
    for versions in [ONLY_13, BOTH] {
        for role in [RTCDtlsRole::Client, RTCDtlsRole::Server] {
            for seed in 1..=40u32 {
                let mut call = Call::embedding(role, [versions; 2])?;
                call.loss = Loss::Random(seed.wrapping_mul(0x9E37_79B9) | 1);
                call.negotiate()?;
                call.run()?;
                call.assert_connected(&format!("{versions:?}, {role}, seed {seed}"));
            }
        }
    }
    Ok(())
}
