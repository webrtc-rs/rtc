//! Messages sent on a data channel right before it is closed must reach the peer.
//!
//! The W3C closing procedure finishes sending the messages queued before `close()`. A `send()`
//! only queues its message until the next `poll_write`, while `close()` used to queue the DCEP
//! close straight away, ahead of them. The SCTP handler then reset the stream first and dropped
//! the messages that followed, after the application had been told they were sent.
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
use rtc::shared::error::Error;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const MESSAGES: usize = 5;
const DEADLINE: Duration = Duration::from_secs(30);
const MAX_TURNS: usize = 10_000;

struct Peer {
    pc: RTCPeerConnection,
    addr: SocketAddr,
    /// The in-band channel, once it has opened on this side.
    channel: Option<RTCDataChannelId>,
    inbox: Vec<TaggedBytesMut>,
    /// Sends its messages and closes the channel in the turn the channel opens.
    closes: bool,
    received: Vec<String>,
    closed: bool,
    /// What a send right after close() returned, once the closing peer has tried one.
    send_after_close: Option<Result<(), Error>>,
}

impl Peer {
    fn new(
        addr: SocketAddr,
        answering_dtls_role: RTCDtlsRole,
        closes: bool,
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
            pc,
            addr,
            channel: None,
            inbox: Vec::new(),
            closes,
            received: Vec::new(),
            closed: false,
            send_after_close: None,
        })
    }

    fn turn(&mut self, now: Instant) -> Result<Vec<TaggedBytesMut>> {
        for datagram in self.inbox.drain(..) {
            self.pc.handle_read(datagram)?;
        }
        while let Some(event) = self.pc.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) => {
                    assert_eq!(None, self.channel, "a second channel opened");
                    self.channel = Some(id);
                    if self.closes {
                        let mut channel = self.pc.data_channel(id).expect("an open channel exists");
                        for i in 0..MESSAGES {
                            channel.send_text(now, format!("message {i}"))?;
                        }
                        // No poll_write between the sends and the close.
                        channel.close()?;
                        self.send_after_close = Some(channel.send_text(now, "after close"));
                    }
                }
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnClose(id)) => {
                    assert_eq!(Some(id), self.channel);
                    self.closed = true;
                }
                _ => {}
            }
        }
        while let Some(read) = self.pc.poll_read() {
            if let RTCMessage::DataChannelMessage(id, message) = read.message {
                assert_eq!(Some(id), self.channel);
                assert!(!self.closed, "a message after the channel closed");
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

fn peers(now: Instant, creator_closes: bool, peer_closes: bool) -> Result<(Peer, Peer)> {
    let mut offerer = Peer::new(
        "127.0.0.1:50010".parse()?,
        RTCDtlsRole::Server,
        creator_closes,
        now,
    )?;
    let mut answerer = Peer::new(
        "127.0.0.1:50011".parse()?,
        RTCDtlsRole::Client,
        peer_closes,
        now,
    )?;
    offerer
        .pc
        .create_data_channel("in-band", Some(RTCDataChannelInit::default()))?;

    let offer = offerer.pc.create_offer(None)?;
    offerer.pc.set_local_description(now, offer.clone())?;
    answerer.pc.set_remote_description(now, offer)?;
    let answer = answerer.pc.create_answer(None)?;
    answerer.pc.set_local_description(now, answer.clone())?;
    offerer.pc.set_remote_description(now, answer)?;
    Ok((offerer, answerer))
}

fn exchange(offerer: &mut Peer, answerer: &mut Peer, now: Instant) -> Result<()> {
    answerer.deliver(offerer.addr, offerer.turn(now)?, now);
    offerer.deliver(answerer.addr, answerer.turn(now)?, now);
    Ok(())
}

/// The offerer creates the channel in-band; `creator_closes` picks which side then closes it.
fn run(creator_closes: bool) -> Result<()> {
    let start = Instant::now();
    let mut now = start;
    let (mut offerer, mut answerer) = peers(now, creator_closes, !creator_closes)?;
    let mut turns = 0;
    while !(offerer.closed && answerer.closed)
        && now.duration_since(start) < DEADLINE
        && turns < MAX_TURNS
    {
        turns += 1;
        exchange(&mut offerer, &mut answerer, now)?;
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

    let (sender, receiver) = if creator_closes {
        (&offerer, &answerer)
    } else {
        (&answerer, &offerer)
    };
    let expected: Vec<String> = (0..MESSAGES).map(|i| format!("message {i}")).collect();
    assert_eq!(
        expected, receiver.received,
        "every message sent before close() must arrive, in order, before the close"
    );
    assert!(receiver.closed, "the peer should see the channel close");
    assert!(
        sender.closed,
        "the closing side should see its channel close"
    );
    assert_eq!(
        Some(Err(Error::ErrDataChannelClosed)),
        sender.send_after_close,
        "a send after close() must fail rather than be dropped"
    );

    offerer.pc.close(now)?;
    answerer.pc.close(now)?;
    Ok(())
}

#[test]
fn messages_sent_right_before_close_reach_the_accepting_peer() -> Result<()> {
    run(true)
}

#[test]
fn messages_sent_right_before_close_reach_the_creating_peer() -> Result<()> {
    run(false)
}

#[test]
fn delayed_ack_for_open_releases_only_application_bytes() -> Result<()> {
    let mut now = Instant::now();
    let (mut offerer, mut answerer) = peers(now, false, false)?;
    for _ in 0..MAX_TURNS {
        exchange(&mut offerer, &mut answerer, now)?;
        if offerer.channel.is_some() {
            break;
        }
        now += Duration::from_millis(1);
        offerer.pc.handle_timeout(now)?;
        answerer.pc.handle_timeout(now)?;
    }
    let id = offerer.channel.expect("the in-band channel opened");
    let mut channel = offerer.pc.data_channel(id).expect("open channel");
    channel.send_text(now, "")?;
    channel.send_text(now, "first")?;
    exchange(&mut offerer, &mut answerer, now)?;

    // The next SACK covers the DCEP OPEN and the first messages. The peer
    // cannot have acknowledged the message queued after it sent the SACK.
    let mut channel = offerer.pc.data_channel(id).expect("open channel");
    channel.send_text(now, "pending")?;
    assert_eq!(channel.outstanding_bytes(), "first".len() + "pending".len());
    offerer.turn(now)?;
    assert_eq!(
        offerer
            .pc
            .data_channel(id)
            .expect("open channel")
            .outstanding_bytes(),
        "pending".len()
    );
    Ok(())
}
