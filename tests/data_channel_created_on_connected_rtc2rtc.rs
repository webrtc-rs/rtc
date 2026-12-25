//! A data channel created as the peer connection reports `Connected` must open on both sides.
//!
//! `Connected` comes once DTLS is up. The SCTP client creates its association then, but the
//! association comes up only after its own handshake. A channel created in between used to be
//! opened at once on the association. An in-band channel's DATA_CHANNEL_OPEN was then dropped as
//! the association was not established yet, and as the channel counted as opened,
//! `SCTPHandshakeComplete` did not open it again: it never opened on either side. A negotiated
//! channel never reported `OnOpen` there. With SNAP the association is up before `Connected`, so
//! a channel created on it is opened at once, as one created later.
//!
//! The peers exchange datagrams in memory, on a virtual clock. Each turn, a peer reads everything
//! that reached it, then polls its events, then its reads, then writes.

use anyhow::Result;
use rtc::data_channel::{RTCDataChannelId, RTCDataChannelInit, RTCDataChannelState};
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::setting_engine::{SctpSnapMode, SettingEngineBuilder};
use rtc::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtc::peer_connection::message::RTCMessage;
use rtc::peer_connection::state::RTCPeerConnectionState;
use rtc::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCDtlsTransportState, RTCIceCandidate,
    RTCSctpSnapOutcome, RTCSctpTransportState,
};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::sansio::Protocol;
use rtc::shared::error::Error;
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
        snap: SctpSnapMode,
        now: Instant,
    ) -> Result<Self> {
        let mut pc = RTCPeerConnectionBuilder::new()
            .with_configuration(RTCConfigurationBuilder::new().build())
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .with_answering_dtls_role(answering_dtls_role)
                    .with_sctp_snap(snap)
                    .build(),
            )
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
                Some({
                    let mut init = RTCDataChannelInit::default();
                    init.negotiated = negotiated;
                    init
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
        self.handle_events(now)?;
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

    fn handle_events(&mut self, now: Instant) -> Result<()> {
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
        Ok(())
    }

    fn deliver(&mut self, from: SocketAddr, datagrams: Vec<TaggedBytesMut>, now: Instant) {
        for datagram in datagrams {
            self.inbox.push(TaggedBytesMut::new(
                now,
                TransportContext::new(self.addr, from, TransportProtocol::UDP),
                datagram.message,
            ));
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
fn negotiated_pair(now: Instant, snap: SctpSnapMode) -> Result<(Peer, Peer)> {
    let mut offerer = Peer::new(
        "offerer",
        "127.0.0.1:50080".parse()?,
        RTCDtlsRole::Server,
        snap,
        now,
    )?;
    let mut answerer = Peer::new(
        "answerer",
        "127.0.0.1:50081".parse()?,
        RTCDtlsRole::Client,
        snap,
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
    channels_created_on_connected_open_on_both_sides(SctpSnapMode::Disabled)
}

/// With SNAP the association is up before `Connected`, so the channels created on it are opened
/// at once. A negotiated one used to be opened without `OnOpen` there.
///
/// Its message is not checked. The offerer, the DTLS server, is up first and sends on it at once,
/// before the answerer has created its side, and data on a stream with no channel is dropped.
#[test]
fn channels_created_on_connected_with_snap_open_on_both_sides() -> Result<()> {
    channels_created_on_connected_open_on_both_sides(SctpSnapMode::Enabled)
}

fn channels_created_on_connected_open_on_both_sides(snap: SctpSnapMode) -> Result<()> {
    let start = Instant::now();
    let mut now = start;
    let (mut offerer, mut answerer) = negotiated_pair(now, snap)?;

    let labels = [
        "created before the offer",
        "created by offerer on connected",
        "created by answerer on connected",
        "negotiated on connected",
    ];
    let carried: &[&str] = if snap == SctpSnapMode::Enabled {
        &labels[..3]
    } else {
        &labels
    };
    exchange(
        &mut offerer,
        &mut answerer,
        start,
        &mut now,
        |offerer, answerer| {
            offerer.got_all(carried, "answerer") && answerer.got_all(carried, "offerer")
        },
    )?;

    if snap == SctpSnapMode::Enabled {
        for peer in [&offerer, &answerer] {
            assert_eq!(
                Some(RTCSctpSnapOutcome::Negotiated),
                peer.pc.sctp().map(|sctp| sctp.snap_outcome()),
                "{}: SNAP must bring the association up",
                peer.name
            );
        }
    }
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
            peer.got_all(carried, from),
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
    const LATE_ID: u16 = 9;

    let start = Instant::now();
    let mut now = start;
    let (mut offerer, mut answerer) = negotiated_pair(now, SctpSnapMode::Disabled)?;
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
        aborts.push(datagram);
    }
    aborts
        .pop()
        .expect("the answerer sends a close_notify last");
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

/// Channels created once the association is up open at once on it. A negotiated one has no DCEP
/// handshake, so its data transport is ready at once, and W3C announces it open as soon as that
/// is so. It used to be opened without `OnOpen`, so an application that waits for it never sent
/// on it.
#[test]
fn channels_created_once_the_association_is_up_open_on_both_sides() -> Result<()> {
    const LATE_ID: u16 = 11;

    let start = Instant::now();
    let mut now = start;
    let (mut offerer, mut answerer) = negotiated_pair(now, SctpSnapMode::Disabled)?;
    let up = [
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
        |offerer, answerer| offerer.got_all(&up, "answerer") && answerer.got_all(&up, "offerer"),
    )?;

    let since = now;
    offerer.create("in-band once up", None)?;
    offerer.create("negotiated once up", Some(LATE_ID))?;
    answerer.create("negotiated once up", Some(LATE_ID))?;
    // The open of a negotiated channel is reported by the next `poll_event`, without waiting for
    // a datagram or a `poll_read`.
    for peer in [&mut offerer, &mut answerer] {
        peer.handle_events(now)?;
        assert!(
            peer.opened
                .iter()
                .any(|opened| opened == "negotiated once up"),
            "{}: the negotiated channel is not reported open at once: opened {:?}",
            peer.name,
            peer.opened
        );
    }
    let late = ["in-band once up", "negotiated once up"];
    exchange(
        &mut offerer,
        &mut answerer,
        start,
        &mut now,
        |offerer, answerer| {
            offerer.got_all(&late, "answerer") && answerer.got_all(&late, "offerer")
        },
    )?;

    for (peer, from) in [(&offerer, "answerer"), (&answerer, "offerer")] {
        for label in late {
            assert!(
                peer.opened.iter().any(|opened| opened == label),
                "{}: {label} never opened: opened {:?}",
                peer.name,
                peer.opened
            );
        }
        assert!(
            peer.got_all(&late, from),
            "{}: a message is missing: {:?}",
            peer.name,
            peer.received
        );
    }
    assert!(
        now.duration_since(since) < Duration::from_secs(5),
        "opening should not wait for a timeout"
    );
    offerer.pc.close(now)?;
    answerer.pc.close(now)?;
    Ok(())
}

/// A channel the application closes before it has polled the channel's `OnOpen` does not report it:
/// W3C does not announce a channel open that is closing or closed. `OnClose` still follows.
#[test]
fn a_channel_closed_before_its_open_is_polled_reports_only_its_close() -> Result<()> {
    let start = Instant::now();
    let mut now = start;
    let (mut offerer, mut answerer) = negotiated_pair(now, SctpSnapMode::Disabled)?;
    let up = [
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
        |offerer, answerer| offerer.got_all(&up, "answerer") && answerer.got_all(&up, "offerer"),
    )?;

    // A negotiated channel is open as it is created, and an in-band one once its
    // DATA_CHANNEL_ACK has been read. Another channel's OnOpen, pending too, is still reported.
    for negotiated in [Some(11), None] {
        while offerer.pc.poll_event().is_some() {}
        let mut init = RTCDataChannelInit::default();
        init.negotiated = negotiated;
        let id = offerer.pc.create_data_channel("closed", Some(init))?.id();

        let mut other = None;
        let mut events = Vec::new();
        for _ in 0..100 {
            for datagram in offerer.inbox.drain(..) {
                offerer.pc.handle_read(datagram)?;
            }
            let state = offerer.pc.data_channel(id).map(|dc| dc.ready_state());
            if other.is_none() && state == Some(RTCDataChannelState::Open) {
                let mut init = RTCDataChannelInit::default();
                init.negotiated = Some(if negotiated.is_some() { 13 } else { 15 });
                other = Some(offerer.pc.create_data_channel("kept", Some(init))?.id());
                offerer
                    .pc
                    .data_channel(id)
                    .expect("the channel is open")
                    .close()?;
            }
            // Until then its events stay unpolled.
            while other.is_some()
                && let Some(event) = offerer.pc.poll_event()
            {
                if let RTCPeerConnectionEvent::OnDataChannel(event) = event {
                    events.push(event);
                }
            }
            while offerer.pc.poll_read().is_some() {}
            let mut written = Vec::new();
            while let Some(datagram) = offerer.pc.poll_write() {
                written.push(datagram);
            }
            answerer.deliver(offerer.addr, written, now);
            let written = answerer.turn(now)?;
            offerer.deliver(answerer.addr, written, now);
            now += Duration::from_millis(50);
            offerer.pc.handle_timeout(now)?;
            answerer.pc.handle_timeout(now)?;
        }

        let other = other.expect("the channel never opened");
        let opened: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                RTCDataChannelEvent::OnOpen(id) => Some(*id),
                _ => None,
            })
            .collect();
        assert_eq!(vec![other], opened, "negotiated {negotiated:?}: {events:?}");
        let closed = events
            .iter()
            .filter(|event| matches!(event, RTCDataChannelEvent::OnClose(closed) if *closed == id))
            .count();
        assert_eq!(1, closed, "negotiated {negotiated:?}: {events:?}");
    }
    offerer.pc.close(now)?;
    answerer.pc.close(now)?;
    Ok(())
}

/// W3C createDataChannel throws if another channel has the id. The other channel keeps working,
/// and once it has closed its id can be used again.
#[test]
fn a_negotiated_id_in_use_is_refused_until_its_channel_has_closed() -> Result<()> {
    const ID: u16 = 11;
    let refused = |peer: &mut Peer, id: u16| {
        let mut init = RTCDataChannelInit::default();
        init.negotiated = Some(id);
        let result = peer.pc.create_data_channel("duplicate", Some(init));
        matches!(result.err(), Some(Error::ErrDataChannelIdInUse))
    };

    let start = Instant::now();
    let mut now = start;
    let (mut offerer, mut answerer) = negotiated_pair(now, SctpSnapMode::Disabled)?;
    // Before the association is up, and by either side's channels.
    offerer.create("first", Some(ID))?;
    answerer.create("first", Some(ID))?;
    assert!(refused(&mut offerer, ID));
    let up = [
        "first",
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
        |offerer, answerer| offerer.got_all(&up, "answerer") && answerer.got_all(&up, "offerer"),
    )?;
    // Both sides have the ids of the in-band channels, 0 and 1, and the peer opened one of them.
    for id in [0, 1, NEGOTIATED_ID, ID] {
        assert!(refused(&mut offerer, id), "id {id}");
        assert!(refused(&mut answerer, id), "id {id}");
    }
    assert!(!offerer.labels.iter().any(|(_, label)| label == "duplicate"));

    // The refused channels took nothing from the one that has the id.
    let id_of = |peer: &Peer| {
        let first = peer.labels.iter().find(|(_, label)| label == "first");
        first.expect("created above").0
    };
    let (first, answerers_first) = (id_of(&offerer), id_of(&answerer));
    answerer.received.clear();
    offerer
        .pc
        .data_channel(first)
        .expect("still open")
        .send_text(now, "from offerer")?;
    exchange(
        &mut offerer,
        &mut answerer,
        start,
        &mut now,
        |_, answerer| answerer.got_all(&["first"], "offerer"),
    )?;
    assert!(answerer.got_all(&["first"], "offerer"));

    offerer.pc.data_channel(first).expect("open").close()?;
    assert!(refused(&mut offerer, ID), "closing, so still in use");
    for _ in 0..100 {
        let written = offerer.turn(now)?;
        answerer.deliver(offerer.addr, written, now);
        let written = answerer.turn(now)?;
        offerer.deliver(answerer.addr, written, now);
        now += Duration::from_millis(50);
        offerer.pc.handle_timeout(now)?;
        answerer.pc.handle_timeout(now)?;
    }
    assert!(offerer.pc.data_channel(first).is_none());
    assert!(answerer.pc.data_channel(answerers_first).is_none());
    offerer.create("second", Some(ID))?;
    answerer.create("second", Some(ID))?;
    let since = now;
    exchange(
        &mut offerer,
        &mut answerer,
        since,
        &mut now,
        |offerer, answerer| {
            offerer.got_all(&["second"], "answerer") && answerer.got_all(&["second"], "offerer")
        },
    )?;
    assert!(offerer.got_all(&["second"], "answerer"));
    assert!(answerer.got_all(&["second"], "offerer"));
    offerer.pc.close(now)?;
    answerer.pc.close(now)?;
    Ok(())
}
