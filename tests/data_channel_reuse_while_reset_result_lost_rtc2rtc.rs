//! A channel opened again on a stream id and closed while the reciprocal reset of the id's last
//! close still waits for its result must close on both sides.
//!
//! The offerer closes its in-band channel. The answerer resets its own direction in reply, and the
//! offerer's result for that reset is lost: the answerer keeps the reset pending until it sends it
//! again. Meanwhile the offerer opens its next channel on the freed stream id and closes it at
//! once. The answerer took that close for one its pending reset already answered, so it never
//! reset its direction of the new stream, and the offerer's close of it waited for good.
//!
//! The peers exchange datagrams in memory, on a virtual clock. Each turn, a peer reads everything
//! that reached it, then polls its events, then its reads, then writes.

use anyhow::Result;
use rtc::data_channel::{RTCDataChannelId, RTCDataChannelInit};
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtc::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCIceCandidate,
};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::sansio::Protocol;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const DEADLINE: Duration = Duration::from_secs(60);
const MAX_TURNS: usize = 20_000;

#[derive(Debug, PartialEq)]
enum Seen {
    Open(String),
    Close(String),
}

struct Peer {
    pc: RTCPeerConnection,
    addr: SocketAddr,
    inbox: Vec<TaggedBytesMut>,
    labels: Vec<(RTCDataChannelId, String)>,
    seen: Vec<Seen>,
    /// Channel events by handle: opened (true) or closed (false).
    events: Vec<(RTCDataChannelId, bool)>,
}

impl Peer {
    fn new(addr: SocketAddr, answering_dtls_role: RTCDtlsRole, now: Instant) -> Result<Self> {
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
            pc,
            addr,
            inbox: Vec::new(),
            labels: Vec::new(),
            seen: Vec::new(),
            events: Vec::new(),
        })
    }

    fn create(&mut self, label: &str) -> Result<RTCDataChannelId> {
        let id = self
            .pc
            .create_data_channel(label, Some(RTCDataChannelInit::default()))?
            .id();
        self.labels.push((id, label.to_owned()));
        Ok(id)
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

    fn close(&mut self, label: &str) -> Result<()> {
        let id = self
            .labels
            .iter()
            .find(|(_, known)| known == label)
            .map(|(id, _)| *id)
            .expect("a channel created here");
        self.pc
            .data_channel(id)
            .expect("a channel not closed yet")
            .close()?;
        Ok(())
    }

    fn closed(&self, label: &str) -> bool {
        self.seen.contains(&Seen::Close(label.into()))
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
}

/// What the offerer does when its first channel's close completes.
struct Offerer {
    peer: Peer,
    /// Set in the turn the first channel closed: that turn's datagrams, which carry the result
    /// of the answerer's reset, are lost.
    lose_this_turn: bool,
    /// The turn after, the next channel is closed.
    close_next: bool,
}

impl Offerer {
    fn turn(&mut self) -> Result<Vec<TaggedBytesMut>> {
        for datagram in self.peer.inbox.drain(..) {
            self.peer.pc.handle_read(datagram)?;
        }
        if self.close_next {
            self.close_next = false;
            self.peer.close("next")?;
        }
        while let Some(event) = self.peer.pc.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) => {
                    let label = self.peer.label(id);
                    self.peer.seen.push(Seen::Open(label.clone()));
                    if label == "first" {
                        self.peer.close("first")?;
                    }
                }
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnClose(id)) => {
                    let label = self.peer.label(id);
                    self.peer.seen.push(Seen::Close(label.clone()));
                    if label == "first" {
                        // The freed stream id is the first an in-band channel of this side picks.
                        self.peer.create("next")?;
                        self.lose_this_turn = true;
                        self.close_next = true;
                    }
                }
                _ => {}
            }
        }
        while self.peer.pc.poll_read().is_some() {}
        let mut written = Vec::new();
        while let Some(datagram) = self.peer.pc.poll_write() {
            written.push(datagram);
        }
        if std::mem::take(&mut self.lose_this_turn) {
            written.clear();
        }
        Ok(written)
    }
}

fn answerer_turn(peer: &mut Peer) -> Result<Vec<TaggedBytesMut>> {
    for datagram in peer.inbox.drain(..) {
        peer.pc.handle_read(datagram)?;
    }
    while let Some(event) = peer.pc.poll_event() {
        match event {
            RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) => {
                peer.events.push((id, true));
            }
            RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnClose(id)) => {
                peer.events.push((id, false));
            }
            _ => {}
        }
    }
    while peer.pc.poll_read().is_some() {}
    let mut written = Vec::new();
    while let Some(datagram) = peer.pc.poll_write() {
        written.push(datagram);
    }
    Ok(written)
}

#[test]
fn a_channel_closed_while_the_last_reset_of_its_id_awaits_a_lost_result_closes() -> Result<()> {
    let start = Instant::now();
    let mut now = start;
    let mut offerer = Offerer {
        peer: Peer::new("127.0.0.1:50070".parse()?, RTCDtlsRole::Server, now)?,
        lose_this_turn: false,
        close_next: false,
    };
    let mut answerer = Peer::new("127.0.0.1:50071".parse()?, RTCDtlsRole::Client, now)?;
    offerer.peer.create("first")?;
    let offer = offerer.peer.pc.create_offer(None)?;
    offerer.peer.pc.set_local_description(now, offer.clone())?;
    answerer.pc.set_remote_description(now, offer)?;
    let answer = answerer.pc.create_answer(None)?;
    answerer.pc.set_local_description(now, answer.clone())?;
    offerer.peer.pc.set_remote_description(now, answer)?;

    let mut turns = 0;
    while !(offerer.peer.closed("next")
        && answerer.events.iter().filter(|(_, open)| !*open).count() == 2)
        && now.duration_since(start) < DEADLINE
        && turns < MAX_TURNS
    {
        turns += 1;
        let written = offerer.turn()?;
        answerer.deliver(offerer.peer.addr, written, now);
        let written = answerer_turn(&mut answerer)?;
        offerer.peer.deliver(answerer.addr, written, now);
        if offerer.peer.inbox.is_empty() && answerer.inbox.is_empty() {
            let next = [offerer.peer.pc.poll_timeout(), answerer.pc.poll_timeout()]
                .into_iter()
                .flatten()
                .min();
            let Some(next) = next else { break };
            now = now.max(next);
            offerer.peer.pc.handle_timeout(now)?;
            answerer.pc.handle_timeout(now)?;
        }
    }

    assert!(
        offerer.peer.closed("first"),
        "offerer: the first channel closes: {:?}",
        offerer.peer.seen
    );
    assert!(
        offerer.peer.closed("next"),
        "offerer: the next channel's close completes: {:?}",
        offerer.peer.seen
    );
    // The answerer tells its channels apart by handle: when it hears of the next channel's
    // opening, if it does, the channel may be gone already. Both channels close, and every one
    // it heard open is among them.
    let closed: Vec<RTCDataChannelId> = answerer
        .events
        .iter()
        .filter(|(_, open)| !*open)
        .map(|(id, _)| *id)
        .collect();
    assert_eq!(2, closed.len(), "answerer: {:?}", answerer.events);
    assert_ne!(closed[0], closed[1], "answerer: {:?}", answerer.events);
    assert!(
        answerer
            .events
            .iter()
            .filter(|(_, open)| *open)
            .all(|(id, _)| closed.contains(id)),
        "answerer: a channel opened and never closed: {:?}",
        answerer.events
    );
    offerer.peer.pc.close(now)?;
    answerer.pc.close(now)?;
    Ok(())
}
