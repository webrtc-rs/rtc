//! A data channel closed before the SCTP association is up must close.
//!
//! Until the association is up, a channel has no stream: it is opened on the association when the
//! association comes up. Closing it before then used to only mark it closed. It never reported
//! `OnClose`, it stayed in the peer connection for good, and the association coming up did not
//! open it. For a negotiated channel the peer opens its side of the stream by itself, and that
//! side stayed open, as nothing reset the stream.
//!
//! The peers exchange datagrams in memory, on a virtual clock. Each turn, a peer reads everything
//! that reached it, then polls its events, then its reads, then writes.

use anyhow::Result;
use rtc::data_channel::{RTCDataChannelId, RTCDataChannelInit, RTCDataChannelState};
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtc::peer_connection::state::RTCPeerConnectionState;
use rtc::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCIceCandidate,
};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::sansio::Protocol;
use rtc::shared::error::Error;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtc::statistics::StatsSelector;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const NEGOTIATED_ID: u16 = 1;
const DEADLINE: Duration = Duration::from_secs(30);
const MAX_TURNS: usize = 10_000;

#[derive(Debug, PartialEq)]
enum Seen {
    Open(String),
    Close(String),
}

/// When the closing side closes its channels.
#[derive(Clone, Copy, Debug, PartialEq)]
enum When {
    /// Right after the descriptions are exchanged, before anything is sent.
    BeforeConnecting,
    /// As its peer connection reports `Connected`: DTLS is up, the SCTP association is not yet.
    OnConnected,
}

struct Peer {
    name: &'static str,
    pc: RTCPeerConnection,
    addr: SocketAddr,
    inbox: Vec<TaggedBytesMut>,
    /// Closes its channels on `Connected`.
    close_on_connected: bool,
    labels: Vec<(RTCDataChannelId, String)>,
    seen: Vec<Seen>,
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
            close_on_connected: false,
            labels: Vec::new(),
            seen: Vec::new(),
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

    fn close_all(&mut self) -> Result<()> {
        for (id, _) in self.labels.clone() {
            self.pc
                .data_channel(id)
                .expect("a channel not closed yet")
                .close()?;
        }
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

    fn turn(&mut self) -> Result<Vec<TaggedBytesMut>> {
        for datagram in self.inbox.drain(..) {
            self.pc.handle_read(datagram)?;
        }
        while let Some(event) = self.pc.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(
                    RTCPeerConnectionState::Connected,
                ) if self.close_on_connected => {
                    self.close_all()?;
                }
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) => {
                    let label = self.label(id);
                    self.seen.push(Seen::Open(label));
                }
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnClose(id)) => {
                    let label = self.label(id);
                    self.seen.push(Seen::Close(label));
                }
                _ => {}
            }
        }
        while self.pc.poll_read().is_some() {}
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

    fn count(&self, wanted: Seen) -> usize {
        self.seen.iter().filter(|seen| **seen == wanted).count()
    }
}

fn run(offerer_closes: bool, when: When) -> Result<()> {
    let start = Instant::now();
    let mut now = start;
    let mut offerer = Peer::new(
        "offerer",
        "127.0.0.1:50090".parse()?,
        RTCDtlsRole::Server,
        now,
    )?;
    let mut answerer = Peer::new(
        "answerer",
        "127.0.0.1:50091".parse()?,
        RTCDtlsRole::Client,
        now,
    )?;
    let (closer, other) = if offerer_closes {
        (&mut offerer, &mut answerer)
    } else {
        (&mut answerer, &mut offerer)
    };
    closer.create("in-band", None)?;
    closer.create("negotiated", Some(NEGOTIATED_ID))?;
    other.create("negotiated", Some(NEGOTIATED_ID))?;
    // The offer needs a data channel to negotiate SCTP at all.
    if !offerer_closes {
        offerer.create("keeps the offer", None)?;
    }

    let offer = offerer.pc.create_offer(None)?;
    offerer.pc.set_local_description(now, offer.clone())?;
    answerer.pc.set_remote_description(now, offer)?;
    let answer = answerer.pc.create_answer(None)?;
    answerer.pc.set_local_description(now, answer.clone())?;
    offerer.pc.set_remote_description(now, answer)?;

    let closer = if offerer_closes {
        &mut offerer
    } else {
        &mut answerer
    };
    match when {
        When::BeforeConnecting => closer.close_all()?,
        When::OnConnected => closer.close_on_connected = true,
    }
    let closed = |closer: &Peer, other: &Peer| {
        closer.count(Seen::Close("in-band".into())) == 1
            && closer.count(Seen::Close("negotiated".into())) == 1
            && other.count(Seen::Close("negotiated".into())) == 1
    };

    let mut turns = 0;
    loop {
        let (closer, other) = if offerer_closes {
            (&offerer, &answerer)
        } else {
            (&answerer, &offerer)
        };
        if closed(closer, other) || now.duration_since(start) >= DEADLINE || turns >= MAX_TURNS {
            break;
        }
        turns += 1;
        let written = offerer.turn()?;
        answerer.deliver(offerer.addr, written, now);
        let written = answerer.turn()?;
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

    let (closer, other) = if offerer_closes {
        (&offerer, &answerer)
    } else {
        (&answerer, &offerer)
    };
    for label in ["in-band", "negotiated"] {
        assert_eq!(
            1,
            closer.count(Seen::Close(label.into())),
            "{} ({when:?}): {label} closes once: {:?}",
            closer.name,
            closer.seen
        );
        assert_eq!(
            0,
            closer.count(Seen::Open(label.into())),
            "{} ({when:?}): {label} never opens there: {:?}",
            closer.name,
            closer.seen
        );
    }
    assert!(
        !other
            .seen
            .iter()
            .any(|seen| matches!(seen, Seen::Open(l) | Seen::Close(l) if l == "in-band")),
        "{} ({when:?}): the peer never hears of the in-band channel: {:?}",
        other.name,
        other.seen
    );
    assert_eq!(
        1,
        other.count(Seen::Close("negotiated".into())),
        "{} ({when:?}): the peer's negotiated channel closes: {:?}",
        other.name,
        other.seen
    );
    assert!(
        now.duration_since(start) < Duration::from_secs(5),
        "closing should not wait for a timeout"
    );
    // W3C webrtc-stats counts in `dataChannelsClosed` only the channels that were open, so the
    // closing side's channels, which never open, are not counted. The peer opens its negotiated
    // channel, which then closes. "keeps the offer" opens on both sides and stays open.
    let expected = if offerer_closes {
        [("offerer", 0, 0), ("answerer", 1, 1)]
    } else {
        [("offerer", 2, 1), ("answerer", 1, 0)]
    };
    for (peer, (name, opened, closed)) in [&mut offerer, &mut answerer].into_iter().zip(expected) {
        let stats = peer.pc.get_stats(now, StatsSelector::None);
        let pc = stats.peer_connection().expect("peer connection stats");
        assert_eq!(
            (pc.data_channels_opened, pc.data_channels_closed),
            (opened, closed),
            "{name} ({when:?}): data channels opened and closed"
        );
    }
    offerer.pc.close(now)?;
    answerer.pc.close(now)?;
    Ok(())
}

#[test]
fn channels_the_offerer_closes_before_connecting_close() -> Result<()> {
    run(true, When::BeforeConnecting)
}

#[test]
fn channels_the_answerer_closes_before_connecting_close() -> Result<()> {
    run(false, When::BeforeConnecting)
}

#[test]
fn channels_the_offerer_closes_on_connected_close() -> Result<()> {
    run(true, When::OnConnected)
}

#[test]
fn channels_the_answerer_closes_on_connected_close() -> Result<()> {
    run(false, When::OnConnected)
}

/// The handle a channel is closed through stays usable. A channel closed before it has a stream
/// closes at once, but is removed only as its close is polled; the offer still negotiates SCTP.
#[test]
fn a_channel_closed_before_connecting_stays_registered_until_its_close_is_polled() -> Result<()> {
    let mut pc = RTCPeerConnectionBuilder::new().build(Instant::now())?;
    let mut dc = pc.create_data_channel("closing", Some(RTCDataChannelInit::default()))?;
    let id = dc.id();
    dc.close()?;
    assert_eq!(RTCDataChannelState::Closed, dc.ready_state());
    assert_eq!("closing", dc.label());
    assert_eq!(Ok(()), dc.close(), "closing again changes nothing");
    assert_eq!(
        Err(Error::ErrDataChannelClosed),
        dc.send_text(Instant::now(), "late")
    );

    let mut closes = 0;
    while let Some(event) = pc.poll_event() {
        if matches!(
            event,
            RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnClose(closed))
                if closed == id
        ) {
            closes += 1;
        }
    }
    assert_eq!(1, closes);
    assert!(
        pc.data_channel(id).is_none(),
        "gone once its close is polled"
    );

    let offer = pc.create_offer(None)?;
    assert!(
        offer.sdp.contains("m=application"),
        "a data channel was created, so the offer negotiates SCTP: {}",
        offer.sdp
    );
    Ok(())
}
