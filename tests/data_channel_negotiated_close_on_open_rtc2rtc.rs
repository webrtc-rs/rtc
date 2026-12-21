//! A negotiated data channel closed as it opens must close on both sides, and leave its stream id
//! free for the next channel.
//!
//! The SCTP server comes up first, and its application can close its negotiated channel in the
//! turn the channel opens. The stream reset then reaches the client in the same sweep as the
//! COOKIE-ACK, before the client has opened its own side of the stream. The reset used to be
//! answered without anything else: the client sent no reset of its own direction, so the server's
//! close waited for it for good, and the client then opened its channel on the reset stream and
//! left it open. The same race can come again on the same id, and the server can close the whole
//! connection instead of the channel.
//!
//! The peers exchange datagrams in memory, on a virtual clock. Each turn, a peer reads everything
//! that reached it, then polls its events, then its reads, then writes.

use anyhow::Result;
use rtc::data_channel::{RTCDataChannelId, RTCDataChannelInit};
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtc::peer_connection::message::RTCMessage;
use rtc::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCIceCandidate,
};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::sansio::Protocol;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const NEGOTIATED_ID: u16 = 0;
const DEADLINE: Duration = Duration::from_secs(30);
const MAX_TURNS: usize = 10_000;
/// Turns run after a close, without moving the clock, for anything that would follow it.
const SETTLE_TURNS: usize = 20;

#[derive(Debug, PartialEq)]
enum Seen {
    Open(String),
    Close(String),
    Message(String, String),
}

/// What a peer does in the turn its first negotiated channel opens.
#[derive(Clone, Copy, PartialEq)]
enum OnOpen {
    Nothing,
    CloseChannel,
    CloseConnection,
}

struct Peer {
    name: &'static str,
    pc: RTCPeerConnection,
    addr: SocketAddr,
    inbox: Vec<TaggedBytesMut>,
    on_open: OnOpen,
    /// Set once the peer has closed its connection; it then takes and sends nothing more.
    connection_closed: bool,
    /// What the peer sends in the turn this channel closes is lost.
    lose_turn_of_close: Option<&'static str>,
    /// Set in the turn the peer's datagrams were lost.
    lost_turn: bool,
    /// Channel labels by handle; a handle whose channel is gone keeps its label.
    labels: Vec<(RTCDataChannelId, String)>,
    seen: Vec<Seen>,
}

impl Peer {
    fn new(
        name: &'static str,
        addr: SocketAddr,
        answering_dtls_role: RTCDtlsRole,
        on_open: OnOpen,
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
        let mut peer = Self {
            name,
            pc,
            addr,
            inbox: Vec::new(),
            on_open,
            connection_closed: false,
            lose_turn_of_close: None,
            lost_turn: false,
            labels: Vec::new(),
            seen: Vec::new(),
        };
        peer.create_negotiated("negotiated")?;
        Ok(peer)
    }

    fn create_negotiated(&mut self, label: &str) -> Result<RTCDataChannelId> {
        let id = self
            .pc
            .create_data_channel(
                label,
                Some(RTCDataChannelInit {
                    negotiated: Some(NEGOTIATED_ID),
                    ..Default::default()
                }),
            )?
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

    fn turn(&mut self, now: Instant) -> Result<Vec<TaggedBytesMut>> {
        if self.connection_closed {
            return Ok(Vec::new());
        }
        for datagram in self.inbox.drain(..) {
            self.pc.handle_read(datagram)?;
        }
        let mut lose_turn = false;
        while let Some(event) = self.pc.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) => {
                    let label = self.label(id);
                    self.seen.push(Seen::Open(label.clone()));
                    if label == "negotiated" {
                        match self.on_open {
                            OnOpen::Nothing => {}
                            OnOpen::CloseChannel => self
                                .pc
                                .data_channel(id)
                                .expect("an open channel exists")
                                .close()?,
                            OnOpen::CloseConnection => {
                                self.pc.close(now)?;
                                self.connection_closed = true;
                            }
                        }
                    }
                    if label == "next" {
                        self.pc
                            .data_channel(id)
                            .expect("an open channel exists")
                            .send_text(now, format!("from {}", self.name))?;
                    }
                }
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnClose(id)) => {
                    let label = self.label(id);
                    if self.lose_turn_of_close == Some(label.as_str()) {
                        self.lose_turn_of_close = None;
                        lose_turn = true;
                    }
                    self.seen.push(Seen::Close(label));
                }
                _ => {}
            }
        }
        while let Some(read) = self.pc.poll_read() {
            if let RTCMessage::DataChannelMessage(id, message) = read.message {
                let label = self.label(id);
                let text = String::from_utf8_lossy(&message.data).into_owned();
                self.seen.push(Seen::Message(label, text));
            }
        }
        let mut written = Vec::new();
        while let Some(datagram) = self.pc.poll_write() {
            written.push(datagram);
        }
        if lose_turn {
            written.clear();
            self.lost_turn = true;
        }
        Ok(written)
    }

    fn deliver(&mut self, from: SocketAddr, datagrams: Vec<TaggedBytesMut>, now: Instant) {
        if self.connection_closed {
            return;
        }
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

    fn poll_timeout(&mut self) -> Option<Instant> {
        if self.connection_closed {
            return None;
        }
        self.pc.poll_timeout()
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<()> {
        if !self.connection_closed {
            self.pc.handle_timeout(now)?;
        }
        Ok(())
    }

    fn closed(&self, label: &str) -> bool {
        self.seen.contains(&Seen::Close(label.into()))
    }

    fn got_next_message(&self) -> bool {
        self.seen
            .iter()
            .any(|seen| matches!(seen, Seen::Message(label, _) if label == "next"))
    }

    /// The channel closes once, and does not open after it closed.
    fn assert_closed_once(&self, label: &str) {
        let at = |wanted: Seen| -> Vec<usize> {
            self.seen
                .iter()
                .enumerate()
                .filter(|(_, seen)| **seen == wanted)
                .map(|(at, _)| at)
                .collect()
        };
        let opens = at(Seen::Open(label.into()));
        let closes = at(Seen::Close(label.into()));
        assert_eq!(1, closes.len(), "{}: {:?}", self.name, self.seen);
        assert!(opens.len() <= 1, "{}: {:?}", self.name, self.seen);
        assert!(
            opens.iter().all(|open| *open < closes[0]),
            "{}: the channel opened after it closed: {:?}",
            self.name,
            self.seen
        );
    }
}

struct Pair {
    start: Instant,
    now: Instant,
    turns: usize,
    offerer: Peer,
    answerer: Peer,
}

impl Pair {
    fn new(offerer_on_open: OnOpen, answerer_on_open: OnOpen) -> Result<Self> {
        let now = Instant::now();
        let mut offerer = Peer::new(
            "offerer",
            "127.0.0.1:50030".parse()?,
            RTCDtlsRole::Server,
            offerer_on_open,
            now,
        )?;
        let mut answerer = Peer::new(
            "answerer",
            "127.0.0.1:50031".parse()?,
            RTCDtlsRole::Client,
            answerer_on_open,
            now,
        )?;
        let offer = offerer.pc.create_offer(None)?;
        offerer.pc.set_local_description(now, offer.clone())?;
        answerer.pc.set_remote_description(now, offer)?;
        let answer = answerer.pc.create_answer(None)?;
        answerer.pc.set_local_description(now, answer.clone())?;
        offerer.pc.set_remote_description(now, answer)?;
        Ok(Self {
            start: now,
            now,
            turns: 0,
            offerer,
            answerer,
        })
    }

    /// One turn of each peer.
    fn exchange(&mut self) -> Result<()> {
        self.turns += 1;
        let written = self.offerer.turn(self.now)?;
        self.answerer.deliver(self.offerer.addr, written, self.now);
        let written = self.answerer.turn(self.now)?;
        self.offerer.deliver(self.answerer.addr, written, self.now);
        Ok(())
    }

    /// One turn of each peer, then the clock moves on to the next timeout if no datagram is in
    /// flight. Returns whether there was anything left to do.
    fn step(&mut self) -> Result<bool> {
        self.exchange()?;
        // The clock stays put after a lost turn, so that what follows the loss comes before
        // any retransmission it calls for.
        let lost = std::mem::take(&mut self.offerer.lost_turn)
            | std::mem::take(&mut self.answerer.lost_turn);
        if !lost && self.offerer.inbox.is_empty() && self.answerer.inbox.is_empty() {
            let next = [self.offerer.poll_timeout(), self.answerer.poll_timeout()]
                .into_iter()
                .flatten()
                .min();
            let Some(next) = next else {
                return Ok(false);
            };
            self.now = self.now.max(next);
            self.offerer.handle_timeout(self.now)?;
            self.answerer.handle_timeout(self.now)?;
        }
        Ok(true)
    }

    fn run_until(&mut self, done: impl Fn(&Peer, &Peer) -> bool) -> Result<()> {
        while !done(&self.offerer, &self.answerer)
            && self.now.duration_since(self.start) < DEADLINE
            && self.turns < MAX_TURNS
        {
            if !self.step()? {
                break;
            }
        }
        Ok(())
    }

    fn settle(&mut self) -> Result<()> {
        for _ in 0..SETTLE_TURNS {
            self.exchange()?;
        }
        Ok(())
    }

    /// Runs until both sides have seen the channel close, which must not wait for a timeout.
    fn close_on_both_sides(&mut self, label: &str) -> Result<()> {
        let since = self.now;
        self.run_until(|offerer, answerer| offerer.closed(label) && answerer.closed(label))?;
        self.settle()?;
        for peer in [&self.offerer, &self.answerer] {
            peer.assert_closed_once(label);
        }
        assert!(
            self.now.duration_since(since) < Duration::from_secs(5),
            "closing should not wait for a timeout"
        );
        Ok(())
    }
}

fn run(offerer_closes: bool) -> Result<()> {
    let (offerer, answerer) = if offerer_closes {
        (OnOpen::CloseChannel, OnOpen::Nothing)
    } else {
        (OnOpen::Nothing, OnOpen::CloseChannel)
    };
    let mut pair = Pair::new(offerer, answerer)?;
    pair.close_on_both_sides("negotiated")?;

    // The stream id is free again: the answerer, the DTLS client, opens its next in-band
    // channel on an even id, so the first one it picks is the negotiated channel's.
    let next = pair
        .answerer
        .pc
        .create_data_channel("next", Some(RTCDataChannelInit::default()))?
        .id();
    pair.answerer.labels.push((next, "next".into()));
    pair.run_until(|offerer, answerer| offerer.got_next_message() && answerer.got_next_message())?;
    for (peer, from) in [(&pair.offerer, "answerer"), (&pair.answerer, "offerer")] {
        assert!(
            peer.seen
                .contains(&Seen::Message("next".into(), format!("from {from}"))),
            "{}: the next channel should carry messages: {:?}",
            peer.name,
            peer.seen
        );
    }

    pair.offerer.pc.close(pair.now)?;
    pair.answerer.pc.close(pair.now)?;
    Ok(())
}

#[test]
fn a_negotiated_channel_the_offerer_closes_as_it_opens_closes_on_both_sides() -> Result<()> {
    run(true)
}

#[test]
fn a_negotiated_channel_the_answerer_closes_as_it_opens_closes_on_both_sides() -> Result<()> {
    run(false)
}

/// The race comes again on the same id: both sides create the negotiated channel anew, and the
/// offerer closes it at once, so its reset again reaches the answerer before the answerer has
/// opened the stream. It is a new close, not a repeat of the first.
#[test]
fn a_negotiated_channel_closed_as_it_opens_again_on_its_id_closes_on_both_sides() -> Result<()> {
    run_again(false)
}

/// The same, but what the offerer sent in the turn its first channel closed is lost, with its
/// result for the answerer's reset. The answerer's reset still waits for that result when the new
/// close arrives, which it cannot tell from a repeat of the first, and answers all the same.
#[test]
fn a_negotiated_channel_closed_again_before_the_last_reset_result_closes_on_both_sides()
-> Result<()> {
    run_again(true)
}

fn run_again(lose_result: bool) -> Result<()> {
    let mut pair = Pair::new(OnOpen::CloseChannel, OnOpen::Nothing)?;
    if lose_result {
        pair.offerer.lose_turn_of_close = Some("negotiated");
    }
    pair.close_on_both_sides("negotiated")?;

    pair.answerer.create_negotiated("again")?;
    let again = pair.offerer.create_negotiated("again")?;
    pair.offerer
        .pc
        .data_channel(again)
        .expect("a channel just created exists")
        .close()?;
    pair.close_on_both_sides("again")?;

    pair.offerer.pc.close(pair.now)?;
    pair.answerer.pc.close(pair.now)?;
    Ok(())
}

/// The offerer closes the whole connection in the turn its negotiated channel opens. The
/// answerer's channel, which opens in the same sweep, closes without opening after it.
#[test]
fn a_negotiated_channel_whose_peer_closes_the_connection_as_it_opens_closes_once() -> Result<()> {
    let mut pair = Pair::new(OnOpen::CloseConnection, OnOpen::Nothing)?;
    let since = pair.now;
    pair.run_until(|_, answerer| answerer.closed("negotiated"))?;
    pair.settle()?;
    pair.answerer.assert_closed_once("negotiated");
    assert!(
        pair.now.duration_since(since) < Duration::from_secs(5),
        "closing should not wait for a timeout"
    );

    pair.answerer.pc.close(pair.now)?;
    Ok(())
}
