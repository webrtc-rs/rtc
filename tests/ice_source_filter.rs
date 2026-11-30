//! Which source addresses may send DTLS and SRTP to a connected peer (GHSA-g7fj-2gcr-6rrv).
//!
//! Two peers exchange datagrams in memory, on a virtual clock, through a network that can rewrite
//! the offerer's source address.

use anyhow::Result;
use bytes::BytesMut;
use rtc::data_channel::RTCDataChannelInit;
use rtc::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtc::peer_connection::message::RTCMessage;
use rtc::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCIceCandidate, RTCIceCandidateInit,
};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::sansio::Protocol;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const OFFER: &str = "10.0.0.1:5000";
const ANSWER: &str = "10.0.0.2:5000";
const ELSEWHERE: &str = "203.0.113.66:4242";
const STEP: Duration = Duration::from_millis(10);

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn is_stun(datagram: &[u8]) -> bool {
    datagram[0] < 4
}

fn new_peer(now: Instant, local: &str) -> Result<RTCPeerConnection> {
    let mut pc = RTCPeerConnectionBuilder::new().build(now)?;
    let candidate = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: addr(local).ip().to_string(),
            port: addr(local).port(),
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    let init: RTCIceCandidateInit = RTCIceCandidate::from(&candidate).to_json()?;
    pc.add_local_candidate(init)?;
    Ok(pc)
}

struct Net {
    now: Instant,
    offer: RTCPeerConnection,
    answer: RTCPeerConnection,
    /// What the network does with a datagram of the offerer's: the source address it arrives
    /// from, or `None` if it is lost.
    route: Box<dyn Fn(&[u8]) -> Option<SocketAddr>>,
    /// Where datagrams from the answerer have to be addressed to reach the offerer.
    offer_reachable_at: SocketAddr,
    open: usize,
    received: Vec<BytesMut>,
}

fn deliver(to: &mut RTCPeerConnection, now: Instant, local: &str, peer: SocketAddr, bytes: &[u8]) {
    let _ = to.handle_read(TaggedBytesMut {
        now,
        transport: TransportContext {
            local_addr: addr(local),
            peer_addr: peer,
            ecn: None,
            transport_protocol: TransportProtocol::UDP,
        },
        message: BytesMut::from(bytes),
    });
}

impl Net {
    fn connected() -> Result<(Self, usize)> {
        let now = Instant::now();
        let mut net = Net {
            now,
            offer: new_peer(now, OFFER)?,
            answer: new_peer(now, ANSWER)?,
            route: Box::new(|_| Some(addr(OFFER))),
            offer_reachable_at: addr(OFFER),
            open: 0,
            received: vec![],
        };
        let init = RTCDataChannelInit {
            negotiated: Some(1),
            ..Default::default()
        };
        let id = net
            .offer
            .create_data_channel("data", Some(init.clone()))?
            .id();
        net.answer.create_data_channel("data", Some(init))?;

        let sdp = net.offer.create_offer(None)?;
        net.offer.set_local_description(now, sdp.clone())?;
        net.answer.set_remote_description(now, sdp)?;
        let sdp = net.answer.create_answer(None)?;
        net.answer.set_local_description(now, sdp.clone())?;
        net.offer.set_remote_description(now, sdp)?;

        net.run(Duration::from_secs(10));
        assert_eq!(net.open, 2, "the peers never connected");
        Ok((net, id))
    }

    fn send(&mut self, id: usize, text: &str) -> Result<()> {
        let mut channel = self.offer.data_channel(id).expect("the channel");
        channel.send_text(self.now, text)?;
        Ok(())
    }

    fn got(&self, text: &str) -> bool {
        self.received
            .iter()
            .any(|data| &data[..] == text.as_bytes())
    }

    fn run(&mut self, duration: Duration) {
        let end = self.now + duration;
        while self.now < end {
            self.now += STEP;
            let now = self.now;
            while let Some(msg) = self.offer.poll_write() {
                if let Some(source) = (self.route)(&msg.message) {
                    deliver(&mut self.answer, now, ANSWER, source, &msg.message);
                }
            }
            while let Some(msg) = self.answer.poll_write() {
                if msg.transport.peer_addr == self.offer_reachable_at {
                    deliver(&mut self.offer, now, OFFER, addr(ANSWER), &msg.message);
                }
            }
            for pc in [&mut self.offer, &mut self.answer] {
                if pc.poll_timeout().is_some_and(|deadline| deadline <= now) {
                    let _ = pc.handle_timeout(now);
                }
                while let Some(event) = pc.poll_event() {
                    if let RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(_)) =
                        event
                    {
                        self.open += 1;
                    }
                }
            }
            while let Some(message) = self.answer.poll_read() {
                if let RTCMessage::DataChannelMessage(_, message) = message.message {
                    self.received.push(message.data);
                }
            }
            while self.offer.poll_read().is_some() {}
        }
    }
}

/// A DTLS record is not let in because it would decrypt: the address it came from has to have
/// shown that it is the peer's.
#[test]
fn datagrams_from_an_unknown_address_are_dropped() -> Result<()> {
    let (mut net, id) = Net::connected()?;

    // Checks take their usual path, everything else arrives from somewhere else.
    net.route = Box::new(|datagram| {
        Some(if is_stun(datagram) {
            addr(OFFER)
        } else {
            addr(ELSEWHERE)
        })
    });
    net.send(id, "stray")?;
    net.run(Duration::from_secs(5));
    assert!(!net.got("stray"), "accepted from an unknown address");

    net.route = Box::new(|_| Some(addr(OFFER)));
    net.run(Duration::from_secs(30));
    assert!(net.got("stray"), "lost for good");
    Ok(())
}

/// When the peer's NAT mapping changes, its media arrives from the new address. That is accepted
/// once a check has been received from there, without the selected pair having changed.
#[test]
fn media_from_a_rebound_nat_mapping_is_accepted_after_a_check() -> Result<()> {
    let (mut net, id) = Net::connected()?;

    // Rebound, with the checks being lost: nothing vouches for the new address yet.
    net.route = Box::new(|datagram| (!is_stun(datagram)).then(|| addr(ELSEWHERE)));
    net.offer_reachable_at = addr(ELSEWHERE);
    net.send(id, "rebound")?;
    net.run(Duration::from_millis(1500));
    assert!(!net.got("rebound"));

    // The checks get through.
    net.route = Box::new(|_| Some(addr(ELSEWHERE)));
    net.run(Duration::from_secs(10));
    assert!(
        net.got("rebound"),
        "media from the peer's new address was dropped"
    );
    Ok(())
}
