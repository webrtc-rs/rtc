//! SNAP: two peers that exchange their SCTP INIT chunks in SDP start the association without
//! the SCTP handshake, and a peer that meets one without SNAP falls back to it.
//!
//! The peers exchange datagrams in memory, on a virtual clock. The offerer sends on its
//! negotiated channel the moment it opens and the answerer replies to what it receives, so the
//! first SCTP packet a handshake-free association carries is the offerer's message.
//!
//! SCTP runs inside DTLS, so its chunks cannot be read off the wire. What can be read without
//! decrypting is the record header: every SCTP packet is one DTLS application-data record. A
//! handshake has each peer send two of them (INIT and COOKIE ECHO, or INIT ACK and COOKIE ACK)
//! before any message can arrive; without one, the answerer has sent none when the message
//! arrives in the first it reads. DTLS 1.3 encrypts the content type too (RFC 9147 section 4), so
//! only the cases with DTLS 1.2 count these records.

use anyhow::Result;
use rtc::data_channel::{RTCDataChannelId, RTCDataChannelInit};
use rtc::dtls::config::DtlsVersion;
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::setting_engine::{SctpSnapMode, SettingEngineBuilder};
use rtc::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtc::peer_connection::message::RTCMessage;
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCIceCandidate,
    RTCSctpSnapNotNegotiatedReason, RTCSctpSnapOutcome,
};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::sansio::Protocol;
use rtc::shared::error::Error;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// The stream id both peers agree on out-of-band.
const NEGOTIATED_ID: u16 = 0;

/// How far the virtual clock may run before the test gives up.
const DEADLINE: Duration = Duration::from_secs(30);

/// A bound on the turns, should a timer keep firing without the clock moving.
const MAX_TURNS: usize = 10_000;

const SCTP_INIT_ATTRIBUTE: &str = "a=sctp-init:";

/// The example values of draft-hancke-tsvwg-snap-01 section 7: two valid INIT chunks.
const DRAFT_OFFER_SCTP_INIT: &str = "AQAAHols3R0AUAAA/////+B5ZR3AAAAEgAgABoLA";
const DRAFT_ANSWER_SCTP_INIT: &str = "AQAAHl+zdHQAUAAA/////6Gq3HTAAAAEgAgABoLA";

/// The DTLS role of the answerer, and the highest version of DTLS that both allow.
const ROLES_AND_VERSIONS: [(RTCDtlsRole, DtlsVersion); 4] = [
    (RTCDtlsRole::Client, DtlsVersion::V1_2),
    (RTCDtlsRole::Server, DtlsVersion::V1_2),
    (RTCDtlsRole::Client, DtlsVersion::V1_3),
    (RTCDtlsRole::Server, DtlsVersion::V1_3),
];

/// DTLS 1.2 application-data records a peer has read and written (RFC 6347 section 4.1: the
/// record's first byte is its content type, 23 for application data).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct SctpPackets {
    read: usize,
    written: usize,
}

fn is_application_data_record(datagram: &[u8]) -> bool {
    datagram.first() == Some(&23)
}

struct Peer {
    name: &'static str,
    pc: RTCPeerConnection,
    addr: SocketAddr,
    channel: RTCDataChannelId,
    /// Datagrams that reached this peer and that it has not read yet.
    inbox: Vec<TaggedBytesMut>,
    /// What this peer sends the moment its channel opens, if anything.
    greeting: Option<&'static str>,
    /// What this peer answers each message it receives with, if anything.
    reply: Option<&'static str>,
    opened: bool,
    received: Vec<String>,
    sctp_packets: SctpPackets,
    /// `sctp_packets` as it stood when the first message was received.
    sctp_packets_at_first_message: Option<SctpPackets>,
}

impl Peer {
    fn new(
        name: &'static str,
        addr: SocketAddr,
        snap: SctpSnapMode,
        answering_dtls_role: RTCDtlsRole,
        now: Instant,
    ) -> Result<Self> {
        Self::with_max_inbound_streams(
            name,
            addr,
            snap,
            answering_dtls_role,
            None,
            DtlsVersion::V1_3,
            now,
        )
    }

    /// A peer whose association accepts at most `max_inbound_streams` inbound streams, or the
    /// default when `None`.
    fn with_max_inbound_streams(
        name: &'static str,
        addr: SocketAddr,
        snap: SctpSnapMode,
        answering_dtls_role: RTCDtlsRole,
        max_inbound_streams: Option<u16>,
        highest_dtls: DtlsVersion,
        now: Instant,
    ) -> Result<Self> {
        let mut setting_engine = SettingEngineBuilder::new()
            .with_answering_dtls_role(answering_dtls_role)
            .with_dtls_version_range(DtlsVersion::V1_2, highest_dtls)
            .with_sctp_snap(snap);
        if let Some(streams) = max_inbound_streams {
            setting_engine = setting_engine.with_sctp_max_inbound_streams(streams);
        }
        let mut pc = RTCPeerConnectionBuilder::new()
            .with_configuration(RTCConfigurationBuilder::new().build())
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
            sctp_packets: SctpPackets::default(),
            sctp_packets_at_first_message: None,
        })
    }

    /// One turn: everything that reached this peer, then its events, then its reads. Returns
    /// the datagrams it wrote.
    fn turn(&mut self, now: Instant) -> Result<Vec<TaggedBytesMut>> {
        self.read_inbox()?;
        self.handle_events(now)?;
        self.read_messages(now)?;
        Ok(self.collect_writes())
    }

    fn read_inbox(&mut self) -> Result<()> {
        for datagram in self.inbox.drain(..) {
            if is_application_data_record(&datagram.message) {
                self.sctp_packets.read += 1;
            }
            self.pc.handle_read(datagram)?;
        }
        Ok(())
    }

    fn handle_events(&mut self, now: Instant) -> Result<()> {
        while let Some(event) = self.pc.poll_event() {
            if let RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) = event {
                assert_eq!(
                    id, self.channel,
                    "{}: an unexpected channel opened",
                    self.name
                );
                self.opened = true;
                if let Some(greeting) = self.greeting {
                    self.send(now, greeting)?;
                }
            }
        }
        Ok(())
    }

    fn read_messages(&mut self, now: Instant) -> Result<()> {
        while let Some(read) = self.pc.poll_read() {
            if let RTCMessage::DataChannelMessage(id, message) = read.message {
                assert_eq!(
                    id, self.channel,
                    "{}: a message on another channel",
                    self.name
                );
                self.received
                    .push(String::from_utf8_lossy(&message.data).into_owned());
                self.sctp_packets_at_first_message
                    .get_or_insert(self.sctp_packets);
                if let Some(reply) = self.reply {
                    self.send(now, reply)?;
                }
            }
        }
        Ok(())
    }

    fn collect_writes(&mut self) -> Vec<TaggedBytesMut> {
        let mut written = Vec::new();
        while let Some(datagram) = self.pc.poll_write() {
            if is_application_data_record(&datagram.message) {
                self.sctp_packets.written += 1;
            }
            written.push(datagram);
        }
        written
    }

    fn send(&mut self, now: Instant, text: &str) -> Result<()> {
        self.pc
            .data_channel(self.channel)
            .expect("an open channel exists")
            .send_text(now, text.to_owned())?;
        Ok(())
    }

    /// Hands this peer the datagrams `from` wrote to it, as its socket would.
    fn deliver(&mut self, from: SocketAddr, datagrams: Vec<TaggedBytesMut>, now: Instant) {
        for datagram in datagrams {
            assert_eq!(
                datagram.transport.peer_addr, self.addr,
                "{from} wrote to an address other than its peer's"
            );
            self.inbox.push(TaggedBytesMut::new(
                now,
                TransportContext::new(self.addr, from, TransportProtocol::UDP),
                datagram.message,
            ));
        }
    }

    fn snap_outcome(&self) -> RTCSctpSnapOutcome {
        self.pc
            .sctp()
            .expect("a negotiated data section starts the SCTP transport")
            .snap_outcome()
    }
}

/// The offer and answer as they went over signalling.
struct Descriptions {
    offer: RTCSessionDescription,
    answer: RTCSessionDescription,
}

/// An offerer that sends `ping` when its channel opens and an answerer that replies `pong`.
struct Call {
    start: Instant,
    offerer: Peer,
    answerer: Peer,
}

impl Call {
    fn new(
        offerer_snap: SctpSnapMode,
        answerer_snap: SctpSnapMode,
        answering_dtls_role: RTCDtlsRole,
    ) -> Result<Self> {
        let highest_dtls = DtlsVersion::V1_3;
        Self::with_highest_dtls(
            offerer_snap,
            answerer_snap,
            answering_dtls_role,
            highest_dtls,
        )
    }

    fn with_highest_dtls(
        offerer_snap: SctpSnapMode,
        answerer_snap: SctpSnapMode,
        answering_dtls_role: RTCDtlsRole,
        highest_dtls: DtlsVersion,
    ) -> Result<Self> {
        Self::with_max_inbound_streams(
            offerer_snap,
            answerer_snap,
            answering_dtls_role,
            [None, None],
            highest_dtls,
        )
    }

    /// A call whose offerer and answerer accept at most these inbound streams, in that order.
    fn with_max_inbound_streams(
        offerer_snap: SctpSnapMode,
        answerer_snap: SctpSnapMode,
        answering_dtls_role: RTCDtlsRole,
        [offerer_streams, answerer_streams]: [Option<u16>; 2],
        highest_dtls: DtlsVersion,
    ) -> Result<Self> {
        let start = Instant::now();
        let mut offerer = Peer::with_max_inbound_streams(
            "offerer",
            "127.0.0.1:50000".parse()?,
            offerer_snap,
            // Unused: only the answerer picks a role.
            RTCDtlsRole::Server,
            offerer_streams,
            highest_dtls,
            start,
        )?;
        offerer.greeting = Some("ping");
        let mut answerer = Peer::with_max_inbound_streams(
            "answerer",
            "127.0.0.1:50001".parse()?,
            answerer_snap,
            answering_dtls_role,
            answerer_streams,
            highest_dtls,
            start,
        )?;
        answerer.reply = Some("pong");
        Ok(Self {
            start,
            offerer,
            answerer,
        })
    }

    /// A call whose messages have gone both ways.
    fn connected(offerer_snap: SctpSnapMode, answerer_snap: SctpSnapMode) -> Result<Self> {
        let mut call = Self::new(offerer_snap, answerer_snap, RTCDtlsRole::Client)?;
        call.negotiate()?;
        call.run()?;
        call.assert_messages_round_tripped("connected");
        Ok(call)
    }

    /// Runs offer/answer and returns both descriptions as they went over signalling.
    fn negotiate(&mut self) -> Result<Descriptions> {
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
            .set_remote_description(now, answer.clone())?;
        Ok(Descriptions { offer, answer })
    }

    /// Exchanges datagrams until the offerer has its reply, the deadline passes, or nothing is
    /// left to do.
    fn run(&mut self) -> Result<()> {
        let mut now = self.start;
        for _ in 0..MAX_TURNS {
            if !self.offerer.received.is_empty() || now.duration_since(self.start) >= DEADLINE {
                break;
            }
            self.exchange(now)?;
            if !self.is_idle() {
                continue;
            }
            let Some(next) = self.next_timeout() else {
                break;
            };
            now = now.max(next);
            self.offerer.pc.handle_timeout(now)?;
            self.answerer.pc.handle_timeout(now)?;
        }
        Ok(())
    }

    /// One turn each, the offerer first, with what each wrote handed to the other.
    fn exchange(&mut self, now: Instant) -> Result<()> {
        let written = self.offerer.turn(now)?;
        self.answerer.deliver(self.offerer.addr, written, now);
        let written = self.answerer.turn(now)?;
        self.offerer.deliver(self.answerer.addr, written, now);
        Ok(())
    }

    /// Nothing is in flight, so only a timer can move the call on.
    fn is_idle(&self) -> bool {
        self.offerer.inbox.is_empty() && self.answerer.inbox.is_empty()
    }

    fn next_timeout(&mut self) -> Option<Instant> {
        [
            self.offerer.pc.poll_timeout(),
            self.answerer.pc.poll_timeout(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn assert_messages_round_tripped(&self, case: &str) {
        assert!(
            self.offerer.opened && self.answerer.opened,
            "{case}: both channels should open (offerer={}, answerer={})",
            self.offerer.opened,
            self.answerer.opened
        );
        assert_eq!(self.answerer.received, ["ping"], "{case}: answerer");
        assert_eq!(self.offerer.received, ["pong"], "{case}: offerer");
    }
}

/// The `a=sctp-init` values a description carries.
fn sctp_inits(description: &RTCSessionDescription) -> Vec<&str> {
    description
        .sdp
        .lines()
        .filter_map(|line| line.strip_prefix(SCTP_INIT_ATTRIBUTE))
        .collect()
}

/// `description` with every `a=sctp-init` line replaced by one line per value in `values`.
/// A description that carries none gets them at the end, which is its data section when
/// that is the only section, as it is throughout this file.
fn with_sctp_inits(
    description: &RTCSessionDescription,
    values: &[&str],
) -> Result<RTCSessionDescription> {
    let mut lines: Vec<String> = description
        .sdp
        .lines()
        .filter(|line| !line.starts_with(SCTP_INIT_ATTRIBUTE))
        .map(str::to_owned)
        .collect();
    lines.extend(
        values
            .iter()
            .map(|value| format!("{SCTP_INIT_ATTRIBUTE}{value}")),
    );
    let sdp = lines.join("\r\n") + "\r\n";
    Ok(RTCSessionDescription::offer(sdp)?)
}

/// Both DTLS roles, because without a handshake neither is the SCTP client: the DTLS client
/// finishes last, and the offerer's message can reach it before it has seen its own handshake
/// complete.
#[test]
fn peers_that_both_enable_snap_exchange_messages_with_no_sctp_handshake() -> Result<()> {
    for (answering_dtls_role, highest_dtls) in ROLES_AND_VERSIONS {
        let case = format!("answerer is DTLS {answering_dtls_role}, {highest_dtls:?}");
        let mut call = Call::with_highest_dtls(
            SctpSnapMode::Enabled,
            SctpSnapMode::Enabled,
            answering_dtls_role,
            highest_dtls,
        )?;

        let descriptions = call.negotiate()?;
        assert_eq!(sctp_inits(&descriptions.offer).len(), 1, "{case}: offer");
        assert_eq!(sctp_inits(&descriptions.answer).len(), 1, "{case}: answer");
        assert_eq!(
            call.offerer.snap_outcome(),
            RTCSctpSnapOutcome::Negotiated,
            "{case}: decided once both descriptions are applied, before DTLS finishes"
        );

        call.run()?;

        call.assert_messages_round_tripped(&case);
        assert_eq!(
            call.offerer.snap_outcome(),
            RTCSctpSnapOutcome::Negotiated,
            "{case}"
        );
        assert_eq!(
            call.answerer.snap_outcome(),
            RTCSctpSnapOutcome::Negotiated,
            "{case}"
        );
        if highest_dtls == DtlsVersion::V1_2 {
            assert_eq!(
                call.answerer.sctp_packets_at_first_message,
                Some(SctpPackets {
                    read: 1,
                    written: 0
                }),
                "{case}: the offerer's message must be the first SCTP packet either peer sends"
            );
        }

        call.offerer.pc.close(Instant::now())?;
        call.answerer.pc.close(Instant::now())?;
    }
    Ok(())
}

/// One row of [`a_peer_without_snap_gets_the_sctp_handshake`].
struct Case {
    offerer: SctpSnapMode,
    answerer: SctpSnapMode,
    offerer_outcome: RTCSctpSnapOutcome,
    answerer_outcome: RTCSctpSnapOutcome,
}

/// Unless both peers advertise an INIT, none is used: the answer carries none, the SCTP
/// handshake runs, and each side reports why. The last row is the default configuration.
#[test]
fn a_peer_without_snap_gets_the_sctp_handshake() -> Result<()> {
    use RTCSctpSnapNotNegotiatedReason::{Disabled, RemoteDidNotAdvertise};
    use RTCSctpSnapOutcome::NotNegotiated;

    for Case {
        offerer,
        answerer,
        offerer_outcome,
        answerer_outcome,
    } in [
        Case {
            offerer: SctpSnapMode::Enabled,
            answerer: SctpSnapMode::Disabled,
            offerer_outcome: NotNegotiated(RemoteDidNotAdvertise),
            answerer_outcome: NotNegotiated(Disabled),
        },
        Case {
            offerer: SctpSnapMode::Disabled,
            answerer: SctpSnapMode::Enabled,
            offerer_outcome: NotNegotiated(Disabled),
            answerer_outcome: NotNegotiated(RemoteDidNotAdvertise),
        },
        Case {
            offerer: SctpSnapMode::Disabled,
            answerer: SctpSnapMode::Disabled,
            offerer_outcome: NotNegotiated(Disabled),
            answerer_outcome: NotNegotiated(Disabled),
        },
    ] {
        for (answering_dtls_role, highest_dtls) in ROLES_AND_VERSIONS {
            let case = format!(
                "offerer {offerer:?}, answerer {answerer:?} and DTLS {answering_dtls_role}, \
                 {highest_dtls:?}"
            );
            let mut call =
                Call::with_highest_dtls(offerer, answerer, answering_dtls_role, highest_dtls)?;

            let descriptions = call.negotiate()?;
            assert_eq!(
                sctp_inits(&descriptions.offer).len(),
                usize::from(offerer == SctpSnapMode::Enabled),
                "{case}: offer"
            );
            assert!(
                sctp_inits(&descriptions.answer).is_empty(),
                "{case}: answer"
            );

            call.run()?;

            call.assert_messages_round_tripped(&case);
            assert_eq!(call.offerer.snap_outcome(), offerer_outcome, "{case}");
            assert_eq!(call.answerer.snap_outcome(), answerer_outcome, "{case}");
            let at_first_message = call
                .answerer
                .sctp_packets_at_first_message
                .expect("the answerer received a message");
            assert!(
                highest_dtls != DtlsVersion::V1_2 || at_first_message.written >= 2,
                "{case}: the handshake has the answerer send two SCTP packets before a message \
                 can reach it, and it had sent {}",
                at_first_message.written
            );

            call.offerer.pc.close(Instant::now())?;
            call.answerer.pc.close(Instant::now())?;
        }
    }
    Ok(())
}

/// `maxChannels` on both peers is the lower of the inbound streams one accepts and the
/// outbound streams the other asks for (W3C RTCSctpTransport connected procedure, RFC 9260
/// section 5.1.1). Whether the INITs went over SDP or over the wire, a cap set on either
/// side has to reach the INIT that side advertises.
#[test]
fn a_cap_on_inbound_streams_bounds_max_channels_with_and_without_snap() -> Result<()> {
    const CAP: u16 = 8;
    let modes = [SctpSnapMode::Enabled, SctpSnapMode::Disabled];
    for offerer in modes {
        for answerer in modes {
            for answering_dtls_role in [RTCDtlsRole::Client, RTCDtlsRole::Server] {
                for (capped, streams) in [
                    ("offerer", [Some(CAP), None]),
                    ("answerer", [None, Some(CAP)]),
                ] {
                    let case = format!(
                        "offerer {offerer:?}, answerer {answerer:?}, DTLS {answering_dtls_role}, \
                         {capped} capped"
                    );
                    let mut call = Call::with_max_inbound_streams(
                        offerer,
                        answerer,
                        answering_dtls_role,
                        streams,
                        DtlsVersion::V1_3,
                    )?;
                    call.negotiate()?;
                    call.run()?;

                    call.assert_messages_round_tripped(&case);
                    for peer in [&call.offerer, &call.answerer] {
                        let sctp = peer.pc.sctp().expect("SCTP transport");
                        assert_eq!(
                            sctp.max_channels(),
                            Some(CAP),
                            "{case}: {} maxChannels",
                            peer.name
                        );
                        assert_eq!(
                            sctp.snap_outcome() == RTCSctpSnapOutcome::Negotiated,
                            offerer == SctpSnapMode::Enabled && answerer == SctpSnapMode::Enabled,
                            "{case}: {}",
                            peer.name
                        );
                    }

                    call.offerer.pc.close(Instant::now())?;
                    call.answerer.pc.close(Instant::now())?;
                }
            }
        }
    }
    Ok(())
}

fn answerer(snap: SctpSnapMode) -> Result<Peer> {
    Peer::new(
        "answerer",
        "127.0.0.1:50001".parse()?,
        snap,
        RTCDtlsRole::Client,
        Instant::now(),
    )
}

/// The peer's attribute is untrusted input. A valid INIT is the control: it shows the
/// rewritten offers are refused for their INIT and nothing else.
#[test]
fn an_offer_is_refused_for_an_sctp_init_that_is_not_one_base64_init_chunk() -> Result<()> {
    let now = Instant::now();
    let offer = Call::new(
        SctpSnapMode::Enabled,
        SctpSnapMode::Enabled,
        RTCDtlsRole::Client,
    )?
    .offerer
    .pc
    .create_offer(None)?;

    let mut peer = answerer(SctpSnapMode::Enabled)?;
    peer.pc
        .set_remote_description(now, with_sctp_inits(&offer, &[DRAFT_OFFER_SCTP_INIT])?)?;
    assert_eq!(
        sctp_inits(&peer.pc.create_answer(None)?).len(),
        1,
        "an offer with a valid INIT is answered with one"
    );

    // The draft's chunk with its type changed from INIT (1) to INIT ACK (2).
    let init_ack = "AgAAHols3R0AUAAA/////+B5ZR3AAAAEgAgABoLA";
    for (sctp_inits, error) in [
        (vec!["not base64!"], Error::ErrSDPSctpInitNotBase64),
        (vec![init_ack], Error::ErrChunkTypeNotTypeInit),
        (
            vec![DRAFT_OFFER_SCTP_INIT, DRAFT_OFFER_SCTP_INIT],
            Error::ErrSDPSctpInitDuplicated,
        ),
    ] {
        let bad_offer = with_sctp_inits(&offer, &sctp_inits)?;

        let mut peer = answerer(SctpSnapMode::Enabled)?;
        assert_eq!(
            peer.pc.set_remote_description(now, bad_offer.clone()),
            Err(error),
            "{sctp_inits:?}"
        );

        let mut peer = answerer(SctpSnapMode::Disabled)?;
        peer.pc
            .set_remote_description(now, bad_offer)
            .expect("a peer with SNAP disabled does not read the attribute");
    }
    Ok(())
}

/// Once the association is started from the INITs, both peers stand by them: each repeats
/// its own in every later description and refuses one from the peer that does not.
#[test]
fn later_descriptions_repeat_the_inits_the_association_was_started_from() -> Result<()> {
    let mut call = Call::connected(SctpSnapMode::Enabled, SctpSnapMode::Enabled)?;
    let now = call.start;
    let first_offer = call.offerer.pc.local_description().unwrap().clone();
    let first_answer = call.answerer.pc.local_description().unwrap().clone();

    let reoffer = call.offerer.pc.create_offer(None)?;
    assert_eq!(sctp_inits(&reoffer), sctp_inits(&first_offer));

    for (changed, case) in [
        (vec![DRAFT_OFFER_SCTP_INIT], "another INIT"),
        (vec![], "no INIT"),
    ] {
        assert_eq!(
            call.answerer
                .pc
                .set_remote_description(now, with_sctp_inits(&reoffer, &changed)?),
            Err(Error::ErrSDPSctpInitChanged),
            "{case}"
        );
    }

    call.offerer
        .pc
        .set_local_description(now, reoffer.clone())?;
    call.answerer.pc.set_remote_description(now, reoffer)?;
    let reanswer = call.answerer.pc.create_answer(None)?;
    assert_eq!(sctp_inits(&reanswer), sctp_inits(&first_answer));
    call.answerer
        .pc
        .set_local_description(now, reanswer.clone())?;
    call.offerer.pc.set_remote_description(now, reanswer)?;

    assert_eq!(call.offerer.snap_outcome(), RTCSctpSnapOutcome::Negotiated);
    assert_eq!(call.answerer.snap_outcome(), RTCSctpSnapOutcome::Negotiated);
    Ok(())
}

/// An association that came up by handshake cannot be given an INIT afterwards.
#[test]
fn an_sctp_init_added_after_a_handshake_is_refused() -> Result<()> {
    let mut call = Call::connected(SctpSnapMode::Enabled, SctpSnapMode::Disabled)?;
    let now = call.start;

    // The answerer has SNAP disabled, so its offer carries no INIT until one is put there.
    let reoffer = call.answerer.pc.create_offer(None)?;
    assert!(sctp_inits(&reoffer).is_empty());
    assert_eq!(
        call.offerer
            .pc
            .set_remote_description(now, with_sctp_inits(&reoffer, &[DRAFT_ANSWER_SCTP_INIT])?),
        Err(Error::ErrSDPSctpInitUnexpected)
    );

    call.offerer.pc.set_remote_description(now, reoffer)?;
    assert!(
        sctp_inits(&call.offerer.pc.create_answer(None)?).is_empty(),
        "the handshake association is not advertised an INIT either"
    );
    Ok(())
}

/// A remote rollback carries no description, so once the association is started from the
/// INITs it must not read as one that drops the agreed INIT.
#[test]
fn a_remote_offer_can_be_rolled_back_after_the_association_starts() -> Result<()> {
    let mut call = Call::connected(SctpSnapMode::Enabled, SctpSnapMode::Enabled)?;
    let now = call.start;

    let reoffer = call.offerer.pc.create_offer(None)?;
    call.answerer.pc.set_remote_description(now, reoffer)?;
    call.answerer
        .pc
        .set_remote_description(now, RTCSessionDescription::rollback(None)?)?;
    Ok(())
}
