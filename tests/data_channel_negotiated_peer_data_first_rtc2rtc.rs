//! A negotiated data channel whose stream the peer's data reached first.
//!
//! The peer can send on a negotiated channel as soon as its side opens, and its data can reach
//! SCTP here before this side has opened the stream: before this side has created the channel,
//! or, when both created it before negotiating, together with the end of the SCTP handshake,
//! before the connected procedure here opens the channel. SCTP creates the stream from that data.
//! The channel then failed to open the stream, and sent on it as SCTP had created it, ordered and
//! fully reliable, whatever the channel asked for.
//!
//! The peers exchange datagrams in memory, on a virtual clock. Each turn, a peer reads everything
//! that reached it, then polls its events, then its reads, then writes.

use anyhow::{Result, anyhow};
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

const NEGOTIATED_ID: u16 = 11;
const DEADLINE: Duration = Duration::from_secs(30);
const MAX_TURNS: usize = 10_000;

struct Peer {
    pc: RTCPeerConnection,
    addr: SocketAddr,
    inbox: Vec<TaggedBytesMut>,
    negotiated: Option<RTCDataChannelId>,
    /// Sent on the negotiated channel as soon as it reports open.
    on_open: Option<&'static str>,
    opened: Vec<RTCDataChannelId>,
    received: Vec<String>,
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
            pc,
            addr,
            inbox: Vec::new(),
            negotiated: None,
            on_open: None,
            opened: Vec::new(),
            received: Vec::new(),
        })
    }

    /// Creates the negotiated channel: unordered, and never retransmitted.
    fn create_negotiated(&mut self) -> Result<()> {
        let mut init = RTCDataChannelInit::default();
        init.ordered = false;
        init.max_retransmits = Some(0);
        init.negotiated = Some(NEGOTIATED_ID);
        self.negotiated = Some(self.pc.create_data_channel("negotiated", Some(init))?.id());
        Ok(())
    }

    /// Sends on the negotiated channel.
    fn send(&mut self, now: Instant, text: &str) -> Result<()> {
        let id = self
            .negotiated
            .ok_or_else(|| anyhow!("no negotiated channel"))?;
        self.pc
            .data_channel(id)
            .ok_or_else(|| anyhow!("channel {id:?} is gone"))?
            .send_text(now, text)?;
        Ok(())
    }

    fn turn(&mut self, now: Instant) -> Result<Vec<TaggedBytesMut>> {
        for datagram in self.inbox.drain(..) {
            self.pc.handle_read(datagram)?;
        }
        while let Some(event) = self.pc.poll_event() {
            if let RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) = event {
                self.opened.push(id);
                if Some(id) == self.negotiated
                    && let Some(text) = self.on_open.take()
                {
                    self.send(now, text)?;
                }
            }
        }
        while let Some(read) = self.pc.poll_read() {
            if let RTCMessage::DataChannelMessage(_, message) = read.message {
                self.received
                    .push(String::from_utf8_lossy(&message.data).into_owned());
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
            self.inbox.push(TaggedBytesMut::new(
                now,
                TransportContext::new(self.addr, from, TransportProtocol::UDP),
                datagram.message,
            ));
        }
    }

    fn got(&self, text: &str) -> bool {
        self.received.iter().any(|received| received == text)
    }
}

/// Two peers, the offerer the DTLS and SCTP server.
fn pair(now: Instant) -> Result<(Peer, Peer)> {
    Ok((
        Peer::new("127.0.0.1:50090".parse()?, RTCDtlsRole::Server, now)?,
        Peer::new("127.0.0.1:50091".parse()?, RTCDtlsRole::Client, now)?,
    ))
}

/// Exchanges an offer and an answer. The offer needs a data channel to negotiate SCTP at all.
fn negotiate(offerer: &mut Peer, answerer: &mut Peer, now: Instant) -> Result<()> {
    let offer = offerer.pc.create_offer(None)?;
    offerer.pc.set_local_description(now, offer.clone())?;
    answerer.pc.set_remote_description(now, offer)?;
    let answer = answerer.pc.create_answer(None)?;
    answerer.pc.set_local_description(now, answer.clone())?;
    offerer.pc.set_remote_description(now, answer)?;
    Ok(())
}

/// One turn of each peer. What the answerer writes is lost if `lose_answerer` is set.
fn round(offerer: &mut Peer, answerer: &mut Peer, now: Instant, lose_answerer: bool) -> Result<()> {
    let written = offerer.turn(now)?;
    answerer.deliver(offerer.addr, written, now);
    let written = answerer.turn(now)?;
    if !lose_answerer {
        offerer.deliver(answerer.addr, written, now);
    }
    Ok(())
}

/// Runs both peers, advancing the clock when neither has anything to read, until `done`, the
/// deadline, or neither has anything left to do.
fn exchange(
    offerer: &mut Peer,
    answerer: &mut Peer,
    start: Instant,
    now: &mut Instant,
    done: impl Fn(&Peer, &Peer, Instant) -> bool,
) -> Result<()> {
    let mut turns = 0;
    while !done(offerer, answerer, *now)
        && now.duration_since(start) < DEADLINE
        && turns < MAX_TURNS
    {
        turns += 1;
        round(offerer, answerer, *now, false)?;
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

/// The answerer's first message on the negotiated channel is lost. The channel never
/// retransmits, so the offerer must not receive it, while it receives the next one. A stream left
/// ordered and reliable retransmits it, and holds the next one back until it arrives.
fn the_answerers_channel_keeps_its_settings(
    offerer: &mut Peer,
    answerer: &mut Peer,
    start: Instant,
    now: &mut Instant,
) -> Result<()> {
    answerer.send(*now, "lost")?;
    round(offerer, answerer, *now, true)?;
    answerer.send(*now, "after")?;
    exchange(offerer, answerer, start, now, |offerer, _, _| {
        offerer.got("after")
    })?;
    // Long enough for a retransmission of the lost message to arrive.
    let settled = *now + Duration::from_secs(10);
    exchange(offerer, answerer, start, now, |_, _, now| now >= settled)?;
    assert!(offerer.got("after"), "received: {:?}", offerer.received);
    assert!(
        !offerer.got("lost"),
        "the answerer's side retransmitted its lost message: its stream did not take the channel's \
         settings; received: {:?}",
        offerer.received
    );
    Ok(())
}

/// Both create the negotiated channel before negotiating, as W3C advises. The offerer, the SCTP
/// server, comes up first and sends as its channel opens, so its message reaches the answerer
/// together with the end of the SCTP handshake, before the answerer's channel is opened.
#[test]
fn a_negotiated_channel_created_before_negotiating_keeps_its_settings() -> Result<()> {
    let start = Instant::now();
    let mut now = start;
    let (mut offerer, mut answerer) = pair(now)?;
    offerer.create_negotiated()?;
    answerer.create_negotiated()?;
    offerer.on_open = Some("first");
    negotiate(&mut offerer, &mut answerer, now)?;
    exchange(
        &mut offerer,
        &mut answerer,
        start,
        &mut now,
        |_, answerer, _| answerer.got("first"),
    )?;
    assert!(answerer.got("first"), "received: {:?}", answerer.received);

    the_answerers_channel_keeps_its_settings(&mut offerer, &mut answerer, start, &mut now)?;
    offerer.pc.close(now)?;
    answerer.pc.close(now)?;
    Ok(())
}

/// The offerer creates the negotiated channel once connected, and sends on it at once, before
/// the answerer has created its side. The answerer reads the message with no channel for it. It
/// then creates the channel; the id is free, as no data channel has it, though SCTP has the
/// stream.
#[test]
fn a_negotiated_channel_created_after_the_peer_sent_on_it_keeps_its_settings() -> Result<()> {
    let start = Instant::now();
    let mut now = start;
    let (mut offerer, mut answerer) = pair(now)?;
    offerer.pc.create_data_channel("setup", None)?;
    negotiate(&mut offerer, &mut answerer, now)?;
    exchange(
        &mut offerer,
        &mut answerer,
        start,
        &mut now,
        |offerer, answerer, _| !offerer.opened.is_empty() && !answerer.opened.is_empty(),
    )?;
    assert!(
        !offerer.opened.is_empty() && !answerer.opened.is_empty(),
        "precondition: the peers are connected"
    );

    offerer.create_negotiated()?;
    offerer.send(now, "early")?;
    for _ in 0..2 {
        round(&mut offerer, &mut answerer, now, false)?;
    }
    assert!(
        !answerer.got("early"),
        "precondition: the message reached the answerer before its channel existed"
    );

    answerer.create_negotiated()?;
    the_answerers_channel_keeps_its_settings(&mut offerer, &mut answerer, start, &mut now)?;

    offerer.send(now, "later")?;
    exchange(
        &mut offerer,
        &mut answerer,
        start,
        &mut now,
        |_, answerer, _| answerer.got("later"),
    )?;
    assert!(answerer.got("later"), "received: {:?}", answerer.received);
    offerer.pc.close(now)?;
    answerer.pc.close(now)?;
    Ok(())
}
