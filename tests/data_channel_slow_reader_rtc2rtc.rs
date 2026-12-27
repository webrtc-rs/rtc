//! A receiver that stops reading until its receive window is full, and then reads everything, has
//! to get the next message soon. The sender only probes the closed window, less and less often, so
//! it needs to be told that the window is open again.

use anyhow::Result;
use bytes::BytesMut;
use rtc::data_channel::{RTCDataChannelId, RTCDataChannelInit};
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtc::peer_connection::transport::{CandidateConfig, CandidateHostConfig, RTCIceCandidate};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::sansio::Protocol;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const ONE_WAY_DELAY: Duration = Duration::from_millis(20);

/// Two connected peers on a network without loss, in simulated time.
struct Pair {
    pcs: [RTCPeerConnection; 2],
    channel: RTCDataChannelId,
    addrs: [SocketAddr; 2],
    /// When a datagram arrives, at which peer.
    wire: Vec<(Instant, usize, BytesMut)>,
    now: Instant,
}

impl Pair {
    fn connect(receiver: SettingEngineBuilder) -> Result<Self> {
        let now = Instant::now();
        let addrs: [SocketAddr; 2] = ["10.0.0.1:5000".parse()?, "10.0.0.2:5000".parse()?];
        let mut pcs = [
            RTCPeerConnectionBuilder::new().build(now)?,
            RTCPeerConnectionBuilder::new()
                .with_setting_engine(receiver.build())
                .build(now)?,
        ];
        let mut channel = None;
        for (pc, addr) in pcs.iter_mut().zip(addrs) {
            let candidate = CandidateHostConfig::default()
                .with_base_config(
                    CandidateConfig::default()
                        .with_network("udp".to_owned())
                        .with_address(addr.ip().to_string())
                        .with_port(addr.port())
                        .with_component(1),
                )
                .new_candidate_host()?;
            pc.add_local_candidate(RTCIceCandidate::from(&candidate).to_json()?)?;
            let init = RTCDataChannelInit::default().with_negotiated(1);
            channel = Some(pc.create_data_channel("data", Some(init))?.id());
        }

        let offer = pcs[0].create_offer(None)?;
        pcs[0].set_local_description(now, offer.clone())?;
        pcs[1].set_remote_description(now, offer)?;
        let answer = pcs[1].create_answer(None)?;
        pcs[1].set_local_description(now, answer.clone())?;
        pcs[0].set_remote_description(now, answer)?;

        let mut pair = Self {
            pcs,
            channel: channel.expect("a channel was created"),
            addrs,
            wire: vec![],
            now,
        };
        let mut open = 0;
        while open < 2 {
            assert!(pair.now - now < Duration::from_secs(10), "not connected");
            open += pair.run(Duration::from_millis(10))?;
        }
        Ok(pair)
    }

    /// Runs both peers for `duration` and returns how many channels opened. Reads no messages.
    fn run(&mut self, duration: Duration) -> Result<usize> {
        let end = self.now + duration;
        let mut open = 0;
        loop {
            for (i, pc) in self.pcs.iter_mut().enumerate() {
                while let Some(event) = pc.poll_event() {
                    if let RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(_)) =
                        event
                    {
                        open += 1;
                    }
                }
                while let Some(datagram) = pc.poll_write() {
                    self.wire
                        .push((self.now + ONE_WAY_DELAY, 1 - i, datagram.message));
                }
            }

            let arrivals = self.wire.iter().map(|(at, ..)| *at);
            let timeouts = self.pcs.iter_mut().filter_map(|pc| pc.poll_timeout());
            let next = arrivals.chain(timeouts).fold(end, Instant::min);
            self.now = self.now.max(next);

            let now = self.now;
            let (due, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.wire)
                .into_iter()
                .partition(|(at, ..)| *at <= now);
            self.wire = rest;
            for (_, to, message) in due {
                let transport = TransportContext::new(
                    self.addrs[to],
                    self.addrs[1 - to],
                    TransportProtocol::UDP,
                );
                self.pcs[to].handle_read(TaggedBytesMut::new(now, transport, message))?;
            }
            for pc in &mut self.pcs {
                if pc.poll_timeout().is_some_and(|at| at <= now) {
                    pc.handle_timeout(now)?;
                }
            }
            if now >= end {
                return Ok(open);
            }
        }
    }
}

#[test]
fn a_slow_reader_gets_more_as_soon_as_it_has_caught_up() -> Result<()> {
    for pause in [5, 20, 70].map(Duration::from_secs) {
        check_resume(SettingEngineBuilder::new(), pause, 1500, 16_000)?;
    }
    Ok(())
}

#[test]
fn a_reopened_window_smaller_than_two_mtus_can_fit_a_probe() -> Result<()> {
    for (size, message_size) in [(1500, 1100), (2048, 1100), (2048, 512)] {
        let receiver = SettingEngineBuilder::new().with_sctp_max_receive_buffer_size(size);
        // Fill the peer connection's 256-message backlog as well as the SCTP buffer.
        check_resume(receiver, Duration::from_secs(20), 700, message_size)?;
    }
    Ok(())
}

fn check_resume(
    receiver: SettingEngineBuilder,
    pause: Duration,
    count: usize,
    message_size: usize,
) -> Result<()> {
    let payload = vec![7u8; message_size];
    let mut pair = Pair::connect(receiver)?;
    let (now, channel) = (pair.now, pair.channel);
    for _ in 0..count {
        pair.pcs[0]
            .data_channel(channel)
            .expect("the channel is open")
            .send(now, BytesMut::from(&payload[..]))?;
    }

    pair.run(pause)?;
    let mut read = 0;
    while pair.pcs[1].poll_read().is_some() {
        read += 1;
    }
    assert!(
        (1..count).contains(&read),
        "the window should be full: {read}"
    );

    let caught_up = pair.now;
    while pair.pcs[1].poll_read().is_none() {
        assert!(
            pair.now - caught_up < Duration::from_secs(1),
            "nothing after a pause of {pause:?}"
        );
        pair.run(Duration::from_millis(10))?;
    }
    Ok(())
}
