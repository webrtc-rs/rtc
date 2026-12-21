//! A data channel created as the peer connection reports `Connected` must open on both sides.
//!
//! `Connected` comes once DTLS is up. The SCTP client creates its association then, but the
//! association comes up only after its own handshake. A channel created in between used to be
//! opened at once on the association. An in-band channel's DATA_CHANNEL_OPEN was then dropped as
//! the association was not established yet, and as the channel counted as opened,
//! `SCTPHandshakeComplete` did not open it again: it never opened on either side. A negotiated
//! channel never reported `OnOpen` there.
//!
//! The peers exchange datagrams in memory, on a virtual clock. Each turn, a peer reads everything
//! that reached it, then polls its events, then its reads, then writes.

use anyhow::Result;
use rtc::data_channel::{RTCDataChannelId, RTCDataChannelInit, RTCDataChannelState};
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtc::peer_connection::message::RTCMessage;
use rtc::peer_connection::state::RTCPeerConnectionState;
use rtc::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCDtlsTransportState, RTCIceCandidate,
    RTCSctpTransportState,
};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::sansio::Protocol;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const NEGOTIATED_ID: u16 = 7;
const DEADLINE: Duration = Duration::from_secs(30);
const MAX_TURNS: usize = 10_000;

struct Peer {
    name: &'static str,
    pc: RTCPeerConnection,
    addr: SocketAddr,
    inbox: Vec<TaggedBytesMut>,
    labels: Vec<(RTCDataChannelId, String)>,
    opened: Vec<String>,
    received: Vec<(String, String)>,
}

impl Peer {
    fn new(
        name: &'static str,
        addr: SocketAddr,
        answering_dtls_role: RTCDtlsRole,
        now: Instant,
    ) -> Result<Self> {
        let mut pc = RTCPeerConnectionBuilder::new()
            .with_configuration(RTCConfigurationBuilder::new().build())
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .with_answering_dtls_role(answering_dtls_role)
                    .build(),
            )
            .build(now)?;
        let host = CandidateHostConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: addr.ip().to_string(),
                port: addr.port(),
                component: 1,
                ..Default::default()
            },
            ..Default::default()
        }
        .new_candidate_host()?;
        pc.add_local_candidate(RTCIceCandidate::from(&host).to_json()?)?;
        Ok(Self {
            name,
            pc,
            addr,
            inbox: Vec::new(),
            labels: Vec::new(),
            opened: Vec::new(),
            received: Vec::new(),
        })
    }

    fn create(&mut self, label: &str, negotiated: Option<u16>) -> Result<()> {
        let id = self
            .pc
            .create_data_channel(
                label,
                Some(RTCDataChannelInit {
                    negotiated,
                    ..Default::default()
                }),
            )?
            .id();
        self.labels.push((id, label.to_owned()));
        Ok(())
    }

    fn label(&mut self, id: RTCDataChannelId) -> String {
        if let Some((_, label)) = self.labels.iter().find(|(known, _)| *known == id) {
            return label.clone();
        }
        let label = self
            .pc
            .data_channel(id)
            .map(|dc| dc.label().to_owned())
            .unwrap_or_else(|| format!("gone {id:?}"));
        self.labels.push((id, label.clone()));
        label
    }

    fn turn(&mut self, now: Instant) -> Result<Vec<TaggedBytesMut>> {
        for datagram in self.inbox.drain(..) {
            self.pc.handle_read(datagram)?;
        }
        while let Some(event) = self.pc.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(
                    RTCPeerConnectionState::Connected,
                ) => {
                    let label = format!("created by {} on connected", self.name);
                    self.create(&label, None)?;
                    self.create("negotiated on connected", Some(NEGOTIATED_ID))?;
                }
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) => {
                    let label = self.label(id);
                    self.opened.push(label);
                    // A channel that closed after its OnOpen was queued is gone by now; its
                    // OnClose follows.
                    if let Some(mut dc) = self.pc.data_channel(id) {
                        dc.send_text(now, format!("from {}", self.name))?;
                    }
                }
                _ => {}
            }
        }
        while let Some(read) = self.pc.poll_read() {
            if let RTCMessage::DataChannelMessage(id, message) = read.message {
                let label = self.label(id);
                let text = String::from_utf8_lossy(&message.data).into_owned();
                self.received.push((label, text));
            }
        }
        let mut written = Vec::new();
        while let Some(datagram) = self.pc.poll_write() {
            written.push(datagram);
        }
        Ok(written)
    }

    fn deliver(&mut self, from: SocketAddr, datagrams: Vec<TaggedBytesMut>, now: Instant) {
        for datagram in datagrams {
            self.inbox.push(TaggedBytesMut {
                now,
                transport: TransportContext {
                    local_addr: self.addr,
                    peer_addr: from,
                    ecn: None,
                    transport_protocol: TransportProtocol::UDP,
                },
                message: datagram.message,
            });
        }
    }

    /// Whether the other side's message arrived here on each of the channels.
    fn got_all(&self, labels: &[&str], from: &str) -> bool {
        labels.iter().all(|label| {
            self.received
                .contains(&((*label).to_owned(), format!("from {from}")))
        })
    }
}

/// Two peers that have exchanged an offer, made with one in-band channel, and an answer.
fn negotiated_pair(now: Instant) -> Result<(Peer, Peer)> {
    let mut offerer = Peer::new(
        "offerer",
        "127.0.0.1:50080".parse()?,
        RTCDtlsRole::Server,
        now,
    )?;
    let mut answerer = Peer::new(
        "answerer",
        "127.0.0.1:50081".parse()?,
        RTCDtlsRole::Client,
        now,
    )?;
    // The offer needs a data channel to negotiate SCTP at all.
    offerer.create("created before the offer", None)?;
    let offer = offerer.pc.create_offer(None)?;
    offerer.pc.set_local_description(now, offer.clone())?;
    answerer.pc.set_remote_description(now, offer)?;
    let answer = answerer.pc.create_answer(None)?;
    answerer.pc.set_local_description(now, answer.clone())?;
    offerer.pc.set_remote_description(now, answer)?;
    Ok((offerer, answerer))
}

/// Runs both peers, advancing the clock when neither has anything to read, until `done`, the
/// deadline, or neither has anything left to do.
fn exchange(
    offerer: &mut Peer,
    answerer: &mut Peer,
    start: Instant,
    now: &mut Instant,
    done: impl Fn(&Peer, &Peer) -> bool,
) -> Result<()> {
    let mut turns = 0;
    while !done(offerer, answerer) && now.duration_since(start) < DEADLINE && turns < MAX_TURNS {
        turns += 1;
        let written = offerer.turn(*now)?;
        answerer.deliver(offerer.addr, written, *now);
        let written = answerer.turn(*now)?;
        offerer.deliver(answerer.addr, written, *now);
        if offerer.inbox.is_empty() && answerer.inbox.is_empty() {
            let next = [offerer.pc.poll_timeout(), answerer.pc.poll_timeout()]
                .into_iter()
                .flatten()
                .min();
            let Some(next) = next else { break };
            *now = (*now).max(next);
            offerer.pc.handle_timeout(*now)?;
            answerer.pc.handle_timeout(*now)?;
        }
    }
    Ok(())
}

#[test]
fn channels_created_as_the_connection_comes_up_open_on_both_sides() -> Result<()> {
    let start = Instant::now();
    let mut now = start;
    let (mut offerer, mut answerer) = negotiated_pair(now)?;

    let labels = [
        "created before the offer",
        "created by offerer on connected",
        "created by answerer on connected",
        "negotiated on connected",
    ];
    exchange(
        &mut offerer,
        &mut answerer,
        start,
        &mut now,
        |offerer, answerer| {
            offerer.got_all(&labels, "answerer") && answerer.got_all(&labels, "offerer")
        },
    )?;

    for (peer, from) in [(&offerer, "answerer"), (&answerer, "offerer")] {
        for label in labels {
            assert!(
                peer.opened.iter().any(|opened| opened == label),
                "{}: {label} never opened: opened {:?}",
                peer.name,
                peer.opened
            );
        }
        assert!(
            peer.got_all(&labels, from),
            "{}: a message is missing: {:?}",
            peer.name,
            peer.received
        );
    }
    assert!(
        now.duration_since(start) < Duration::from_secs(5),
        "opening should not wait for a timeout"
    );
    offerer.pc.close(now)?;
    answerer.pc.close(now)?;
    Ok(())
}

/// A channel created once the association has closed, while DTLS is still up, waits for an
/// association rather than opening on the closed one: the SCTP transport is no longer
/// connected, so W3C `createDataChannel` does not open it at once, and a negotiated channel
/// dialed on it would report open with nothing to carry it.
///
/// The answerer's `close()` sends an SCTP ABORT and then a DTLS close_notify; only the ABORT is
/// delivered, so the offerer's association closes and its DTLS transport stays up.
#[test]
fn a_channel_created_after_the_association_closes_does_not_open() -> Result<()> {
    const DTLS_ALERT: u8 = 21;
    const LATE_ID: u16 = 9;

    let start = Instant::now();
    let mut now = start;
    let (mut offerer, mut answerer) = negotiated_pair(now)?;
    exchange(
        &mut offerer,
        &mut answerer,
        start,
        &mut now,
        |offerer, _| {
            offerer
                .opened
                .iter()
                .any(|label| label == "negotiated on connected")
        },
    )?;
    assert_eq!(
        offerer.pc.sctp().map(|sctp| sctp.state()),
        Some(RTCSctpTransportState::Connected)
    );

    answerer.pc.close(now)?;
    let mut aborts = Vec::new();
    while let Some(datagram) = answerer.pc.poll_write() {
        if datagram.message.first() != Some(&DTLS_ALERT) {
            aborts.push(datagram);
        }
    }
    assert!(!aborts.is_empty(), "the answerer sends its SCTP ABORT");
    offerer.deliver(answerer.addr, aborts, now);
    offerer.turn(now)?;
    assert_eq!(
        offerer.pc.sctp().map(|sctp| sctp.transport().state()),
        Some(RTCDtlsTransportState::Connected),
        "DTLS is still up"
    );
    assert_eq!(
        offerer.pc.sctp().map(|sctp| sctp.state()),
        Some(RTCSctpTransportState::Closed),
        "the ABORT closed the association"
    );

    offerer.create("negotiated after the association closed", Some(LATE_ID))?;
    offerer.turn(now)?;
    let (id, _) = offerer.labels.last().cloned().expect("just created");
    let state = offerer
        .pc
        .data_channel(id)
        .map(|dc| dc.ready_state())
        .expect("just created");
    assert_eq!(
        state,
        RTCDataChannelState::Connecting,
        "a negotiated channel opens only on an established association"
    );
    assert!(
        !offerer
            .opened
            .iter()
            .any(|label| label == "negotiated after the association closed"),
        "no OnOpen without an association: {:?}",
        offerer.opened
    );
    offerer.pc.close(now)?;
    Ok(())
}
