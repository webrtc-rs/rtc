//! The selected candidate pair in a stats report names candidates that are in the same report.
//!
//! W3C webrtc-stats: a pair's `localCandidateId` and `remoteCandidateId` are the ids of the
//! `local-candidate` and `remote-candidate` stats objects it joins. This holds however the remote
//! candidate reached the peer: inside the remote description, through `add_remote_candidate`, or
//! discovered by the ICE agent as peer reflexive.
//!
//! The peers exchange datagrams in memory, on a virtual clock.

use anyhow::Result;
use rtc::data_channel::RTCDataChannelInit;
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::event::RTCPeerConnectionEvent;
use rtc::peer_connection::state::RTCPeerConnectionState;
use rtc::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCIceCandidate, RTCIceCandidateInit,
    RTCIceCandidateType,
};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::sansio::Protocol;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtc::statistics::StatsSelector;
use rtc::statistics::report::{RTCStatsReport, RTCStatsReportEntry};
use rtc::statistics::stats::ice_candidate::RTCIceCandidateStats;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const DEADLINE: Duration = Duration::from_secs(30);
const MAX_TURNS: usize = 10_000;

/// How each peer's host candidate reaches the other peer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Delivery {
    /// Inside the offer and the answer.
    Sdp,
    /// Through `add_remote_candidate` after the descriptions are exchanged.
    AddRemoteCandidate,
    /// The answerer gets the offerer's candidate only from the offerer's connectivity checks.
    PeerReflexive,
    /// As `PeerReflexive`, and the offerer's candidate reaches the answerer through
    /// `add_remote_candidate` once both peers are connected.
    PeerReflexiveThenTrickled,
}

struct Peer {
    pc: RTCPeerConnection,
    addr: SocketAddr,
    inbox: Vec<TaggedBytesMut>,
    connected: bool,
}

impl Peer {
    fn new(addr: SocketAddr, answering_dtls_role: RTCDtlsRole, now: Instant) -> Result<Self> {
        let pc = RTCPeerConnectionBuilder::new()
            .with_configuration(RTCConfigurationBuilder::new().build())
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .with_answering_dtls_role(answering_dtls_role)
                    .build(),
            )
            .build(now)?;
        Ok(Self {
            pc,
            addr,
            inbox: Vec::new(),
            connected: false,
        })
    }

    fn host_candidate(&self) -> Result<RTCIceCandidateInit> {
        let host = CandidateHostConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: self.addr.ip().to_string(),
                port: self.addr.port(),
                component: 1,
                ..Default::default()
            },
            ..Default::default()
        }
        .new_candidate_host()?;
        Ok(RTCIceCandidate::from(&host).to_json()?)
    }

    fn turn(&mut self) -> Result<Vec<TaggedBytesMut>> {
        for datagram in self.inbox.drain(..) {
            self.pc.handle_read(datagram)?;
        }
        while let Some(event) = self.pc.poll_event() {
            if let RTCPeerConnectionEvent::OnConnectionStateChangeEvent(
                RTCPeerConnectionState::Connected,
            ) = event
            {
                self.connected = true;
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
}

/// The local and remote candidate stats the selected pair in `report` names.
fn selected_pair_candidates(
    report: &RTCStatsReport,
) -> (&RTCIceCandidateStats, &RTCIceCandidateStats) {
    let pair_id = &report
        .transport()
        .expect("the report has transport stats")
        .selected_candidate_pair_id;
    let Some(RTCStatsReportEntry::IceCandidatePair(pair)) = report.get(pair_id) else {
        panic!("the selected pair {pair_id:?} is not a candidate-pair entry in the report");
    };
    let Some(RTCStatsReportEntry::LocalCandidate(local)) = report.get(&pair.local_candidate_id)
    else {
        panic!(
            "local_candidate_id {:?} is not a local-candidate entry in the report",
            pair.local_candidate_id
        );
    };
    let Some(RTCStatsReportEntry::RemoteCandidate(remote)) = report.get(&pair.remote_candidate_id)
    else {
        panic!(
            "remote_candidate_id {:?} is not a remote-candidate entry in the report",
            pair.remote_candidate_id
        );
    };
    (local, remote)
}

/// Stats reports of both peers, offerer first.
type Reports = (RTCStatsReport, RTCStatsReport);

/// The ports of the remote candidates in `report`.
fn remote_candidate_ports(report: &RTCStatsReport) -> Vec<u16> {
    report
        .iter()
        .filter_map(|entry| match entry {
            RTCStatsReportEntry::RemoteCandidate(candidate) => Some(candidate.port),
            _ => None,
        })
        .collect()
}

/// Runs an offer/answer exchange between connected peers, initiated by the offerer.
fn renegotiate(offerer: &mut Peer, answerer: &mut Peer, now: Instant) -> Result<()> {
    let offer = offerer.pc.create_offer(None)?;
    offerer.pc.set_local_description(now, offer.clone())?;
    answerer.pc.set_remote_description(now, offer)?;
    let answer = answerer.pc.create_answer(None)?;
    answerer.pc.set_local_description(now, answer.clone())?;
    offerer.pc.set_remote_description(now, answer)?;
    Ok(())
}

/// Connects two peers with `delivery` and returns their stats reports taken once the candidates
/// are exchanged, before any datagram, and once both peers are connected.
fn connect(delivery: Delivery) -> Result<(Reports, Reports)> {
    connect_and_renegotiate(delivery, 0)
}

/// As [`connect`], renegotiating `renegotiations` times once connected, before the last reports.
fn connect_and_renegotiate(
    delivery: Delivery,
    renegotiations: usize,
) -> Result<(Reports, Reports)> {
    let start = Instant::now();
    let mut now = start;
    let mut offerer = Peer::new("127.0.0.1:50020".parse()?, RTCDtlsRole::Server, now)?;
    let mut answerer = Peer::new("127.0.0.1:50021".parse()?, RTCDtlsRole::Client, now)?;
    let offerer_candidate = offerer.host_candidate()?;
    let answerer_candidate = answerer.host_candidate()?;
    offerer
        .pc
        .create_data_channel("stats", Some(RTCDataChannelInit::default()))?;

    if delivery == Delivery::Sdp {
        offerer.pc.add_local_candidate(offerer_candidate.clone())?;
    }
    let offer = offerer.pc.create_offer(None)?;
    offerer.pc.set_local_description(now, offer.clone())?;
    answerer.pc.set_remote_description(now, offer)?;
    if delivery == Delivery::Sdp {
        answerer
            .pc
            .add_local_candidate(answerer_candidate.clone())?;
    }
    let answer = answerer.pc.create_answer(None)?;
    answerer.pc.set_local_description(now, answer.clone())?;
    offerer.pc.set_remote_description(now, answer)?;

    if delivery != Delivery::Sdp {
        offerer.pc.add_local_candidate(offerer_candidate.clone())?;
        answerer
            .pc
            .add_local_candidate(answerer_candidate.clone())?;
        offerer.pc.add_remote_candidate(answerer_candidate)?;
        if delivery == Delivery::AddRemoteCandidate {
            answerer
                .pc
                .add_remote_candidate(offerer_candidate.clone())?;
        }
    }

    let signalled = (
        offerer.pc.get_stats(now, StatsSelector::None),
        answerer.pc.get_stats(now, StatsSelector::None),
    );

    let mut turns = 0;
    while !(offerer.connected && answerer.connected)
        && now.duration_since(start) < DEADLINE
        && turns < MAX_TURNS
    {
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
    assert!(
        offerer.connected && answerer.connected,
        "both peers should connect"
    );

    if delivery == Delivery::PeerReflexiveThenTrickled {
        answerer.pc.add_remote_candidate(offerer_candidate)?;
    }
    for _ in 0..renegotiations {
        renegotiate(&mut offerer, &mut answerer, now)?;
    }

    let connected = (
        offerer.pc.get_stats(now, StatsSelector::None),
        answerer.pc.get_stats(now, StatsSelector::None),
    );
    Ok((signalled, connected))
}

#[test]
fn remote_candidates_delivered_in_sdp_are_reported() -> Result<()> {
    let ((offerer, answerer), _) = connect(Delivery::Sdp)?;
    assert_eq!(remote_candidate_ports(&offerer), vec![50021]);
    assert_eq!(remote_candidate_ports(&answerer), vec![50020]);
    Ok(())
}

#[test]
fn remote_candidates_added_with_add_remote_candidate_are_reported() -> Result<()> {
    let ((offerer, answerer), _) = connect(Delivery::AddRemoteCandidate)?;
    assert_eq!(remote_candidate_ports(&offerer), vec![50021]);
    assert_eq!(remote_candidate_ports(&answerer), vec![50020]);
    Ok(())
}

#[test]
fn a_renegotiation_repeating_sdp_candidates_reports_each_once() -> Result<()> {
    let (_, (offerer, answerer)) = connect_and_renegotiate(Delivery::Sdp, 1)?;
    assert_eq!(remote_candidate_ports(&offerer), vec![50021]);
    assert_eq!(remote_candidate_ports(&answerer), vec![50020]);
    Ok(())
}

#[test]
fn a_trickled_candidate_repeated_in_a_later_sdp_is_reported_once() -> Result<()> {
    let (_, (offerer, answerer)) = connect_and_renegotiate(Delivery::AddRemoteCandidate, 1)?;
    assert_eq!(remote_candidate_ports(&offerer), vec![50021]);
    assert_eq!(remote_candidate_ports(&answerer), vec![50020]);
    Ok(())
}

#[test]
fn the_selected_pair_names_candidates_delivered_in_sdp() -> Result<()> {
    let (_, (offerer, answerer)) = connect(Delivery::Sdp)?;
    for report in [&offerer, &answerer] {
        let (local, remote) = selected_pair_candidates(report);
        assert_eq!(local.candidate_type, RTCIceCandidateType::Host);
        assert_eq!(remote.candidate_type, RTCIceCandidateType::Host);
        // The application supplied the remote candidate, so its address may be reported.
        assert_eq!(remote.address.as_deref(), Some("127.0.0.1"));
    }
    Ok(())
}

#[test]
fn the_selected_pair_names_candidates_added_with_add_remote_candidate() -> Result<()> {
    let (_, (offerer, answerer)) = connect(Delivery::AddRemoteCandidate)?;
    for report in [&offerer, &answerer] {
        let (local, remote) = selected_pair_candidates(report);
        assert_eq!(local.candidate_type, RTCIceCandidateType::Host);
        assert_eq!(remote.candidate_type, RTCIceCandidateType::Host);
        // The application supplied the remote candidate, so its address may be reported.
        assert_eq!(remote.address.as_deref(), Some("127.0.0.1"));
    }
    Ok(())
}

#[test]
fn the_selected_pair_names_a_peer_reflexive_remote_candidate() -> Result<()> {
    let (_, (offerer, answerer)) = connect(Delivery::PeerReflexive)?;
    let (_, remote) = selected_pair_candidates(&offerer);
    assert_eq!(remote.candidate_type, RTCIceCandidateType::Host);
    let (local, remote) = selected_pair_candidates(&answerer);
    assert_eq!(local.candidate_type, RTCIceCandidateType::Host);
    assert_eq!(remote.candidate_type, RTCIceCandidateType::Prflx);
    // W3C webrtc-stats: a remote candidate's address MUST be null until the application
    // supplies it; the answerer learned this one from a connectivity check.
    assert_eq!(remote.address, None);
    assert_eq!(remote.port, 50020);
    Ok(())
}

#[test]
fn a_peer_reflexive_address_is_reported_once_the_application_supplies_it() -> Result<()> {
    let (_, (_, answerer)) = connect(Delivery::PeerReflexiveThenTrickled)?;
    let (_, remote) = selected_pair_candidates(&answerer);
    assert_eq!(remote.candidate_type, RTCIceCandidateType::Prflx);
    assert_eq!(remote.address.as_deref(), Some("127.0.0.1"));
    Ok(())
}
