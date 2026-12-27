//! `RTCPeerConnectionEvent::OnSelectedCandidatePairChangeEvent`
//! (<https://www.w3.org/TR/webrtc/#dom-rtcicetransport-onselectedcandidatepairchange>,
//! webrtc-rs/rtc#494).
//!
//! Two peers exchange datagrams in memory, on a virtual clock. Each reports the pair ICE
//! selected, once, and the pair it reports is the one `RTCIceTransport` writes on.

use anyhow::Result;
use bytes::BytesMut;
use rtc::data_channel::RTCDataChannelInit;
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtc::peer_connection::state::{RTCIceConnectionState, RTCPeerConnectionState};
use rtc::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCIceCandidate, RTCIceCandidateInit, RTCIceCandidatePair,
};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::sansio::Protocol;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const OFFER: &str = "198.51.100.2:5000";
const ANSWER: &str = "203.0.113.1:5000";
const STEP: Duration = Duration::from_millis(10);

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn host(local: &str) -> Result<RTCIceCandidateInit> {
    let candidate = CandidateHostConfig::default()
        .with_base_config(
            CandidateConfig::default()
                .with_network("udp".to_owned())
                .with_address(addr(local).ip().to_string())
                .with_port(addr(local).port())
                .with_component(1),
        )
        .new_candidate_host()?;
    Ok(RTCIceCandidate::from(&candidate).to_json()?)
}

fn peer(now: Instant, local: &str) -> Result<RTCPeerConnection> {
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_setting_engine(SettingEngineBuilder::new().build())
        .build(now)?;
    pc.add_local_candidate(host(local)?)?;
    Ok(pc)
}

fn deliver(to: &mut RTCPeerConnection, now: Instant, local: &str, peer: &str, bytes: &[u8]) {
    let _ = to.handle_read(TaggedBytesMut::new(
        now,
        TransportContext::new(addr(local), addr(peer), TransportProtocol::UDP),
        BytesMut::from(bytes),
    ));
}

#[derive(Default)]
struct Seen {
    open: usize,
    pairs: Vec<RTCIceCandidatePair>,
    /// The selections and the changes to a connected state, in the order they were reported.
    order: Vec<&'static str>,
}

impl Seen {
    fn record(&mut self, event: RTCPeerConnectionEvent) {
        match event {
            RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(_)) => {
                self.open += 1;
            }
            RTCPeerConnectionEvent::OnSelectedCandidatePairChangeEvent(pair) => {
                self.pairs.push(pair);
                self.order.push("pair");
            }
            RTCPeerConnectionEvent::OnIceConnectionStateChangeEvent(
                RTCIceConnectionState::Connected,
            ) => self.order.push("ice connected"),
            RTCPeerConnectionEvent::OnConnectionStateChangeEvent(
                RTCPeerConnectionState::Connected,
            ) => self.order.push("connected"),
            _ => {}
        }
    }
}

/// Runs the virtual network until both data channel ends are open (or `end` passes), then keeps
/// running for `linger` more, so that a spurious second event would show.
fn run(
    offer: &mut RTCPeerConnection,
    answer: &mut RTCPeerConnection,
    now: &mut Instant,
    linger: Duration,
) -> [Seen; 2] {
    let mut seen = [Seen::default(), Seen::default()];
    let end = *now + Duration::from_secs(10);
    let mut opened_at = None;
    while *now < end && opened_at.is_none_or(|at| *now < at + linger) {
        *now += STEP;
        while let Some(msg) = offer.poll_write() {
            deliver(answer, *now, ANSWER, OFFER, &msg.message);
        }
        while let Some(msg) = answer.poll_write() {
            deliver(offer, *now, OFFER, ANSWER, &msg.message);
        }
        for (i, pc) in [&mut *offer, &mut *answer].into_iter().enumerate() {
            if pc.poll_timeout().is_some_and(|deadline| deadline <= *now) {
                let _ = pc.handle_timeout(*now);
            }
            while let Some(event) = pc.poll_event() {
                seen[i].record(event);
            }
            while pc.poll_read().is_some() {}
        }
        if opened_at.is_none() && seen.iter().all(|s| s.open > 0) {
            opened_at = Some(*now);
        }
    }
    seen
}

fn negotiate(
    offer: &mut RTCPeerConnection,
    answer: &mut RTCPeerConnection,
    now: Instant,
) -> Result<()> {
    let sdp = offer.create_offer(None)?;
    offer.set_local_description(now, sdp.clone())?;
    answer.set_remote_description(now, sdp)?;
    let sdp = answer.create_answer(None)?;
    answer.set_local_description(now, sdp.clone())?;
    offer.set_remote_description(now, sdp)?;
    Ok(())
}

fn connected(now: Instant) -> Result<(RTCPeerConnection, RTCPeerConnection)> {
    let mut offer = peer(now, OFFER)?;
    let mut answer = peer(now, ANSWER)?;
    let init = RTCDataChannelInit::default().with_negotiated(1);
    offer.create_data_channel("data", Some(init.clone()))?;
    answer.create_data_channel("data", Some(init))?;
    negotiate(&mut offer, &mut answer, now)?;
    Ok((offer, answer))
}

#[test]
fn each_peer_reports_the_pair_it_selected_once() -> Result<()> {
    let mut now = Instant::now();
    let (mut offer, mut answer) = connected(now)?;
    let seen = run(&mut offer, &mut answer, &mut now, Duration::from_secs(3));

    let local_addrs = [OFFER, ANSWER];
    let remote_addrs = [ANSWER, OFFER];
    for (i, s) in seen.iter().enumerate() {
        assert_eq!(s.open, 1, "peer {i} never connected");
        assert_eq!(s.pairs.len(), 1, "peer {i}: {:?}", s.pairs);
        let pair = &s.pairs[0];
        assert_eq!(pair.local().address, addr(local_addrs[i]).ip().to_string());
        assert_eq!(pair.local().port, addr(local_addrs[i]).port());
        assert_eq!(
            pair.remote().address,
            addr(remote_addrs[i]).ip().to_string()
        );
        assert_eq!(pair.remote().port, addr(remote_addrs[i]).port());
    }
    Ok(())
}

#[test]
fn the_event_names_the_pair_that_the_ice_transport_uses() -> Result<()> {
    let mut now = Instant::now();
    let (mut offer, mut answer) = connected(now)?;
    let seen = run(&mut offer, &mut answer, &mut now, Duration::ZERO);

    let pair = seen[0].pairs.last().expect("an event");
    assert_eq!(
        offer
            .sctp()
            .unwrap()
            .transport()
            .ice_transport()
            .get_selected_candidate_pair()
            .as_ref(),
        Some(pair)
    );
    Ok(())
}

/// An ICE restart discards the selection and selects again, so it is a change again.
#[test]
fn an_ice_restart_reports_the_new_selection() -> Result<()> {
    let mut now = Instant::now();
    let (mut offer, mut answer) = connected(now)?;
    let first = run(&mut offer, &mut answer, &mut now, Duration::from_secs(1));
    assert!(first.iter().all(|s| s.pairs.len() == 1));

    offer.restart_ice();
    negotiate(&mut offer, &mut answer, now)?;
    let second = run_until_pairs(&mut offer, &mut answer, &mut now);
    for (i, s) in second.iter().enumerate() {
        assert_eq!(s.pairs.len(), 1, "peer {i}: {:?}", s.pairs);
    }
    Ok(())
}

/// W3C webrtc-pc, "change the selected candidate pair and state": the pair change fires ahead of the
/// state changes, so an application knows the pair once it is told that it is connected.
#[test]
fn the_pair_is_reported_before_the_state_changes() -> Result<()> {
    let mut now = Instant::now();
    let (mut offer, mut answer) = connected(now)?;
    let first = run(&mut offer, &mut answer, &mut now, Duration::from_secs(1));
    offer.restart_ice();
    negotiate(&mut offer, &mut answer, now)?;
    let second = run_until_pairs(&mut offer, &mut answer, &mut now);

    for (when, seen) in [("first selection", first), ("ICE restart", second)] {
        for (i, s) in seen.iter().enumerate() {
            assert_eq!(
                s.order.first(),
                Some(&"pair"),
                "{when}, peer {i}: {:?}",
                s.order
            );
            for state in ["ice connected", "connected"] {
                assert!(s.order.contains(&state), "{when}, peer {i}: {:?}", s.order);
            }
        }
    }
    Ok(())
}

/// Like `run`, but waits for a pair event rather than for an open data channel (the channel
/// stays open across the restart).
fn run_until_pairs(
    offer: &mut RTCPeerConnection,
    answer: &mut RTCPeerConnection,
    now: &mut Instant,
) -> [Seen; 2] {
    let mut seen = [Seen::default(), Seen::default()];
    let end = *now + Duration::from_secs(10);
    while *now < end && seen.iter().any(|s| s.pairs.is_empty()) {
        *now += STEP;
        while let Some(msg) = offer.poll_write() {
            deliver(answer, *now, ANSWER, OFFER, &msg.message);
        }
        while let Some(msg) = answer.poll_write() {
            deliver(offer, *now, OFFER, ANSWER, &msg.message);
        }
        for (i, pc) in [&mut *offer, &mut *answer].into_iter().enumerate() {
            if pc.poll_timeout().is_some_and(|deadline| deadline <= *now) {
                let _ = pc.handle_timeout(*now);
            }
            while let Some(event) = pc.poll_event() {
                seen[i].record(event);
            }
            while pc.poll_read().is_some() {}
        }
    }
    seen
}
