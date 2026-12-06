//! A full offerer connects to an ICE-lite answerer (rtc#348).
//!
//! The lite agent answers the offerer's checks and selects the pair the offerer nominates (RFC 8445
//! section 7.3.2). A data channel opens over it and carries a message both ways.

use anyhow::Result;
use bytes::BytesMut;
use rtc::data_channel::{RTCDataChannelId, RTCDataChannelInit};
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtc::peer_connection::message::{RTCMessage, TaggedRTCMessage};
use rtc::peer_connection::state::RTCPeerConnectionState;
use rtc::peer_connection::transport::{CandidateConfig, CandidateHostConfig, RTCIceCandidate};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::sansio::Protocol;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

const NEGOTIATED_ID: u16 = 1;
const TEST_TIMEOUT: Duration = Duration::from_secs(20);

struct Peer {
    pc: RTCPeerConnection,
    socket: UdpSocket,
    addr: SocketAddr,
    buf: Vec<u8>,
    dc: RTCDataChannelId,
    connected: bool,
    open: bool,
    received: bool,
}

impl Peer {
    async fn new(lite: bool) -> Result<Self> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = socket.local_addr()?;
        let mut pc = RTCPeerConnectionBuilder::new()
            .with_configuration(RTCConfigurationBuilder::new().build())
            .with_setting_engine(SettingEngineBuilder::new().with_lite(lite).build())
            .build(Instant::now())?;
        let candidate = CandidateHostConfig {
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
        pc.add_local_candidate(RTCIceCandidate::from(&candidate).to_json()?)?;
        let init = RTCDataChannelInit {
            negotiated: Some(NEGOTIATED_ID),
            ..Default::default()
        };
        let dc = pc.create_data_channel("lite", Some(init))?.id();
        Ok(Self {
            pc,
            socket,
            addr,
            buf: vec![0u8; 2048],
            dc,
            connected: false,
            open: false,
            received: false,
        })
    }

    async fn flush(&mut self) -> Result<()> {
        while let Some(msg) = self.pc.poll_write() {
            self.socket
                .send_to(&msg.message, msg.transport.peer_addr)
                .await?;
        }
        Ok(())
    }

    fn handle_datagram(&mut self, n: usize, peer_addr: SocketAddr) {
        self.pc
            .handle_read(TaggedBytesMut {
                now: Instant::now(),
                transport: TransportContext {
                    local_addr: self.addr,
                    peer_addr,
                    ecn: None,
                    transport_protocol: TransportProtocol::UDP,
                },
                message: BytesMut::from(&self.buf[..n]),
            })
            .ok();
    }

    fn poll(&mut self) -> Result<()> {
        while let Some(event) = self.pc.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                    assert_ne!(RTCPeerConnectionState::Failed, state);
                    self.connected |= state == RTCPeerConnectionState::Connected;
                }
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id))
                    if id == self.dc =>
                {
                    self.open = true;
                    self.pc
                        .data_channel(id)
                        .expect("the open channel")
                        .send_text(Instant::now(), "hello")?;
                }
                _ => {}
            }
        }
        while let Some(TaggedRTCMessage { message, .. }) = self.pc.poll_read() {
            if let RTCMessage::DataChannelMessage(id, msg) = message {
                self.received |= id == self.dc && msg.data.as_ref() == b"hello";
            }
        }
        Ok(())
    }

    fn done(&self) -> bool {
        self.connected && self.open && self.received
    }
}

async fn pump(a: &mut Peer, b: &mut Peer) -> Result<()> {
    a.flush().await?;
    b.flush().await?;
    let fallback = Instant::now() + Duration::from_millis(50);
    let next =
        a.pc.poll_timeout()
            .unwrap_or(fallback)
            .min(b.pc.poll_timeout().unwrap_or(fallback));
    let delay = next
        .saturating_duration_since(Instant::now())
        .min(Duration::from_millis(5));
    tokio::select! {
        _ = tokio::time::sleep(delay) => {
            a.pc.handle_timeout(Instant::now()).ok();
            b.pc.handle_timeout(Instant::now()).ok();
        }
        Ok((n, peer_addr)) = a.socket.recv_from(&mut a.buf) => a.handle_datagram(n, peer_addr),
        Ok((n, peer_addr)) = b.socket.recv_from(&mut b.buf) => b.handle_datagram(n, peer_addr),
    }
    a.poll()?;
    b.poll()
}

#[tokio::test]
async fn full_offerer_connects_to_lite_answerer() -> Result<()> {
    let mut offer = Peer::new(false).await?;
    let mut answer = Peer::new(true).await?;

    let sdp = offer.pc.create_offer(None)?;
    offer
        .pc
        .set_local_description(Instant::now(), sdp.clone())?;
    answer.pc.set_remote_description(Instant::now(), sdp)?;
    let sdp = answer.pc.create_answer(None)?;
    assert!(sdp.sdp.contains("a=ice-lite"), "the answer must be lite");
    answer
        .pc
        .set_local_description(Instant::now(), sdp.clone())?;
    offer.pc.set_remote_description(Instant::now(), sdp)?;

    let start = Instant::now();
    while start.elapsed() < TEST_TIMEOUT && !(offer.done() && answer.done()) {
        pump(&mut offer, &mut answer).await?;
    }
    for (name, peer) in [("offerer", &offer), ("lite answerer", &answer)] {
        assert!(
            peer.done(),
            "{name}: connected={} open={} received={}",
            peer.connected,
            peer.open,
            peer.received
        );
    }
    Ok(())
}
