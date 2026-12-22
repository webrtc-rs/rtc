//! 1:1 NAT IP mapping (webrtc-rs/webrtc#985).
//!
//! The answerer sits at a private address behind a 1:1 NAT that maps it to a public one. Two peers
//! exchange datagrams in memory, on a virtual clock, through a network where only the public
//! address reaches the answerer. The answerer is ICE-lite, so it never sends a check of its own:
//! the offerer can only reach it at an address it advertised.

use anyhow::Result;
use bytes::BytesMut;
use rtc::data_channel::RTCDataChannelInit;
use rtc::peer_connection::configuration::setting_engine::{SettingEngine, SettingEngineBuilder};
use rtc::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtc::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCIceCandidate, RTCIceCandidateInit, RTCIceCandidateType,
};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::sansio::Protocol;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const OFFER: &str = "198.51.100.2:5000";
const PRIVATE: &str = "10.0.0.1:5000";
const PUBLIC: &str = "203.0.113.1:5000";
const STEP: Duration = Duration::from_millis(10);

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn host(local: &str) -> Result<RTCIceCandidateInit> {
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
    Ok(RTCIceCandidate::from(&candidate).to_json()?)
}

fn peer(now: Instant, settings: SettingEngine) -> Result<RTCPeerConnection> {
    Ok(RTCPeerConnectionBuilder::new()
        .with_setting_engine(settings)
        .build(now)?)
}

fn nat(ips: &[&str], candidate_type: RTCIceCandidateType) -> SettingEngineBuilder {
    SettingEngineBuilder::new().with_nat_1to1_ips(
        ips.iter().map(|ip| ip.to_string()).collect(),
        candidate_type,
    )
}

/// The candidates `pc` announced, drained from its events.
fn announced(pc: &mut RTCPeerConnection) -> Vec<RTCIceCandidate> {
    let mut candidates = vec![];
    while let Some(event) = pc.poll_event() {
        if let RTCPeerConnectionEvent::OnIceCandidateEvent(event) = event {
            candidates.push(event.candidate);
        }
    }
    candidates
}

fn deliver(to: &mut RTCPeerConnection, now: Instant, local: &str, peer: &str, bytes: &[u8]) {
    let _ = to.handle_read(TaggedBytesMut {
        now,
        transport: TransportContext {
            local_addr: addr(local),
            peer_addr: addr(peer),
            ecn: None,
            transport_protocol: TransportProtocol::UDP,
        },
        message: BytesMut::from(bytes),
    });
}

/// Runs an offer/answer between a full offerer and `answer`, which has announced its candidates,
/// and returns how many data channel ends opened.
fn connect(now: Instant, mut answer: RTCPeerConnection) -> Result<usize> {
    let mut offer = peer(now, SettingEngineBuilder::new().build())?;
    offer.add_local_candidate(host(OFFER)?)?;
    let init = RTCDataChannelInit {
        negotiated: Some(1),
        ..Default::default()
    };
    offer.create_data_channel("data", Some(init.clone()))?;
    answer.create_data_channel("data", Some(init))?;

    let sdp = offer.create_offer(None)?;
    offer.set_local_description(now, sdp.clone())?;
    answer.set_remote_description(now, sdp)?;
    let sdp = answer.create_answer(None)?;
    answer.set_local_description(now, sdp.clone())?;
    offer.set_remote_description(now, sdp)?;

    let mut open = 0;
    let mut now = now;
    let end = now + Duration::from_secs(10);
    while now < end && open < 2 {
        now += STEP;
        while let Some(msg) = offer.poll_write() {
            // Only the public address reaches the answerer, at its private one.
            if msg.transport.peer_addr == addr(PUBLIC) {
                deliver(&mut answer, now, PRIVATE, OFFER, &msg.message);
            }
        }
        while let Some(msg) = answer.poll_write() {
            // The NAT rewrites the answerer's source address to the public one.
            deliver(&mut offer, now, OFFER, PUBLIC, &msg.message);
        }
        for pc in [&mut offer, &mut answer] {
            if pc.poll_timeout().is_some_and(|deadline| deadline <= now) {
                let _ = pc.handle_timeout(now);
            }
            while let Some(event) = pc.poll_event() {
                if let RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(_)) = event
                {
                    open += 1;
                }
            }
            while pc.poll_read().is_some() {}
        }
    }
    Ok(open)
}

#[test]
fn a_host_candidate_is_advertised_at_the_external_ip() -> Result<()> {
    let now = Instant::now();
    let mut answer = peer(
        now,
        nat(&["203.0.113.1"], RTCIceCandidateType::Host)
            .with_lite(true)
            .build(),
    )?;
    answer.add_local_candidate(host(PRIVATE)?)?;

    let candidates = announced(&mut answer);
    assert_eq!(candidates.len(), 1, "{candidates:?}");
    assert_eq!(candidates[0].typ, RTCIceCandidateType::Host);
    assert_eq!(candidates[0].address, "203.0.113.1");
    assert_eq!(candidates[0].port, 5000);

    assert_eq!(connect(now, answer)?, 2, "the peers never connected");
    Ok(())
}

#[test]
fn the_answer_carries_the_external_ip_only() -> Result<()> {
    let now = Instant::now();
    let mut answer = peer(
        now,
        nat(&["203.0.113.1/10.0.0.1"], RTCIceCandidateType::Host)
            .with_lite(true)
            .build(),
    )?;
    answer.add_local_candidate(host(PRIVATE)?)?;
    let mut offer = peer(now, SettingEngineBuilder::new().build())?;
    offer.create_data_channel("data", None)?;
    let sdp = offer.create_offer(None)?;
    answer.set_remote_description(now, sdp)?;
    let sdp = answer.create_answer(None)?;

    assert!(sdp.sdp.contains("203.0.113.1 5000 typ host"), "{}", sdp.sdp);
    assert!(!sdp.sdp.contains("10.0.0.1"), "{}", sdp.sdp);
    Ok(())
}

/// The baseline the tests above rely on: unmapped, the private address cannot be reached.
#[test]
fn without_a_mapping_the_peers_do_not_connect() -> Result<()> {
    let now = Instant::now();
    let mut answer = peer(now, SettingEngineBuilder::new().with_lite(true).build())?;
    answer.add_local_candidate(host(PRIVATE)?)?;
    assert_eq!(announced(&mut answer)[0].address, "10.0.0.1");

    assert_eq!(connect(now, answer)?, 0);
    Ok(())
}

#[test]
fn a_local_ip_without_a_mapping_keeps_its_address() -> Result<()> {
    let now = Instant::now();
    let mut pc = peer(
        now,
        nat(&["203.0.113.1/10.0.0.9"], RTCIceCandidateType::Host).build(),
    )?;
    pc.add_local_candidate(host(PRIVATE)?)?;
    pc.add_local_candidate(host("[fd00::1]:5000")?)?;

    let addresses: Vec<String> = announced(&mut pc).into_iter().map(|c| c.address).collect();
    assert_eq!(addresses, ["10.0.0.1", "fd00::1"]);
    Ok(())
}

#[test]
fn a_srflx_mapping_adds_a_candidate_based_on_the_host() -> Result<()> {
    let now = Instant::now();
    let mut answer = peer(
        now,
        nat(&["203.0.113.1"], RTCIceCandidateType::Srflx).build(),
    )?;
    answer.add_local_candidate(host(PRIVATE)?)?;

    let candidates = announced(&mut answer);
    assert_eq!(candidates.len(), 2, "{candidates:?}");
    assert_eq!(candidates[0].typ, RTCIceCandidateType::Host);
    assert_eq!(candidates[0].address, "10.0.0.1");
    assert_eq!(candidates[1].typ, RTCIceCandidateType::Srflx);
    assert_eq!(candidates[1].address, "203.0.113.1");
    assert_eq!(candidates[1].port, 5000);
    assert_eq!(candidates[1].related_address, "10.0.0.1");
    assert_eq!(candidates[1].related_port, 5000);

    assert_eq!(connect(now, answer)?, 2, "the peers never connected");
    Ok(())
}

#[test]
fn a_tcp_host_candidate_gets_no_srflx_candidate() -> Result<()> {
    let now = Instant::now();
    let mut pc = peer(
        now,
        nat(&["203.0.113.1"], RTCIceCandidateType::Srflx).build(),
    )?;
    pc.add_local_candidate(RTCIceCandidateInit {
        candidate: "candidate:1 1 tcp 1671430143 10.0.0.1 9 typ host tcptype passive".to_owned(),
        ..Default::default()
    })?;

    let candidates = announced(&mut pc);
    assert_eq!(candidates.len(), 1, "{candidates:?}");
    assert_eq!(candidates[0].typ, RTCIceCandidateType::Host);
    Ok(())
}

#[test]
fn mapping_configurations_that_cannot_work_are_refused() {
    use rtc::ice::mdns::MulticastDnsMode;

    let now = Instant::now();
    for (settings, error) in [
        (
            nat(&["not-an-ip"], RTCIceCandidateType::Host).build(),
            "invalid 1:1 NAT IP mapping",
        ),
        (
            nat(&["203.0.113.1"], RTCIceCandidateType::Relay).build(),
            "unsupported 1:1 NAT IP candidate type",
        ),
        (
            nat(&["203.0.113.1"], RTCIceCandidateType::Host)
                .with_multicast_dns_mode(MulticastDnsMode::QueryAndGather)
                .build(),
            "mDNS gathering cannot be used with 1:1 NAT IP mapping for host candidate",
        ),
        (
            nat(&["203.0.113.1"], RTCIceCandidateType::Srflx)
                .with_lite(true)
                .build(),
            "1:1 NAT IP mapping for srflx candidate ineffective",
        ),
    ] {
        match peer(now, settings) {
            Ok(_) => panic!("built a peer connection that should fail with {error:?}"),
            Err(err) => assert!(err.to_string().contains(error), "{err} vs {error}"),
        }
    }
}

#[test]
fn mdns_conceals_mapped_base_in_events_and_sdp() -> Result<()> {
    let now = Instant::now();
    let mut pc = peer(
        now,
        nat(&["203.0.113.1"], RTCIceCandidateType::Srflx)
            .with_multicast_dns_mode(rtc::ice::mdns::MulticastDnsMode::QueryAndGather)
            .with_multicast_dns_local_ip(Some(addr(PRIVATE).ip()))
            .build(),
    )?;
    pc.add_local_candidate(host(PRIVATE)?)?;
    let candidates = announced(&mut pc);
    assert_eq!(candidates.len(), 2);
    assert!(candidates[0].address.ends_with(".local"));
    assert_eq!(candidates[1].related_address, "0.0.0.0");
    assert_eq!(candidates[1].related_port, 9);
    pc.create_data_channel("test", None)?;
    let sdp = pc.create_offer(None)?.sdp;
    assert!(sdp.contains("typ srflx raddr 0.0.0.0 rport 9"), "{sdp}");
    assert!(!sdp.contains("10.0.0.1"), "{sdp}");
    Ok(())
}

#[test]
fn shared_external_address_is_signaled_once_per_component() -> Result<()> {
    let mut pc = peer(
        Instant::now(),
        nat(&["203.0.113.1"], RTCIceCandidateType::Host).build(),
    )?;
    for base in [PRIVATE, "10.0.0.2:5000", PRIVATE] {
        pc.add_local_candidate(host(base)?)?;
    }
    assert_eq!(announced(&mut pc).len(), 1);
    pc.create_data_channel("test", None)?;
    let sdp = pc.create_offer(None)?.sdp;
    assert_eq!(sdp.matches("203.0.113.1 5000 typ host").count(), 2, "{sdp}");
    Ok(())
}
