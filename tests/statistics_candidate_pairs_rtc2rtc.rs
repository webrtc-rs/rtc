//! Candidate-pair stats cover every pair of the ICE transport, and an ICE restart deletes the
//! previous generation's pairs and candidates as W3C webrtc-stats specifies:
//!
//! * a pair that is not the current pair is deleted when the transport restarts;
//! * the current pair is deleted once the transport switches to a pair of the new generation;
//! * a candidate is deleted after a restart once it is in no remaining pair.
//!
//! Two peers exchange datagrams in memory. A datagram reaches a peer only if it is addressed to
//! one of that peer's addresses, so a candidate nobody listens on never answers, and it arrives
//! from the address of the local candidate that sent it.

use anyhow::Result;
use rtc::data_channel::RTCDataChannelInit;
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::event::RTCPeerConnectionEvent;
use rtc::peer_connection::state::RTCPeerConnectionState;
use rtc::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCIceCandidate, RTCIceCandidateInit,
};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::sansio::Protocol;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtc::statistics::StatsSelector;
use rtc::statistics::report::{RTCStatsReport, RTCStatsReportEntry};
use rtc::statistics::stats::ice_candidate_pair::{
    RTCIceCandidatePairStats, RTCStatsIceCandidatePairState,
};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const DEADLINE: Duration = Duration::from_secs(30);

/// A port on the offerer's host that nothing listens on.
const UNREACHABLE: &str = "127.0.0.1:50099";

struct Peer {
    pc: RTCPeerConnection,
    /// The addresses this peer listens on; the first is its signalled host candidate.
    addrs: Vec<SocketAddr>,
    inbox: Vec<TaggedBytesMut>,
    connected: bool,
}

impl Peer {
    fn new(addr: &str, answering_dtls_role: RTCDtlsRole, now: Instant) -> Result<Self> {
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
            addrs: vec![addr.parse()?],
            inbox: Vec::new(),
            connected: false,
        })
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

    /// Takes the datagrams addressed to one of this peer's addresses; drops the rest.
    fn deliver(&mut self, datagrams: Vec<TaggedBytesMut>, now: Instant) {
        for datagram in datagrams {
            if !self.addrs.contains(&datagram.transport.peer_addr) {
                continue;
            }
            self.inbox.push(TaggedBytesMut::new(
                now,
                TransportContext::new(
                    datagram.transport.peer_addr,
                    datagram.transport.local_addr,
                    TransportProtocol::UDP,
                ),
                datagram.message,
            ));
        }
    }

    fn report(&mut self, now: Instant) -> RTCStatsReport {
        let report = self.pc.get_stats(now, StatsSelector::None);
        assert_references_resolve(&report);
        report
    }
}

fn host_candidate(addr: &str) -> Result<RTCIceCandidateInit> {
    let addr: SocketAddr = addr.parse()?;
    let host = CandidateHostConfig::default()
        .with_base_config(
            CandidateConfig::default()
                .with_network("udp".to_owned())
                .with_address(addr.ip().to_string())
                .with_port(addr.port())
                .with_component(1),
        )
        .new_candidate_host()?;
    Ok(RTCIceCandidate::from(&host).to_json()?)
}

struct Call {
    start: Instant,
    now: Instant,
    offerer: Peer,
    answerer: Peer,
}

impl Call {
    /// Two peers whose host candidates travel in the offer and the answer.
    fn new() -> Result<Self> {
        let now = Instant::now();
        let mut offerer = Peer::new("127.0.0.1:50020", RTCDtlsRole::Server, now)?;
        let mut answerer = Peer::new("127.0.0.1:50021", RTCDtlsRole::Client, now)?;
        offerer
            .pc
            .create_data_channel("stats", Some(RTCDataChannelInit::default()))?;
        offerer
            .pc
            .add_local_candidate(host_candidate("127.0.0.1:50020")?)?;
        answerer
            .pc
            .add_local_candidate(host_candidate("127.0.0.1:50021")?)?;
        let mut call = Self {
            start: now,
            now,
            offerer,
            answerer,
        };
        call.negotiate()?;
        Ok(call)
    }

    fn negotiate(&mut self) -> Result<()> {
        let now = self.now;
        let offer = self.offerer.pc.create_offer(None)?;
        self.offerer.pc.set_local_description(now, offer.clone())?;
        self.answerer.pc.set_remote_description(now, offer)?;
        let answer = self.answerer.pc.create_answer(None)?;
        self.answerer
            .pc
            .set_local_description(now, answer.clone())?;
        self.offerer.pc.set_remote_description(now, answer)?;
        Ok(())
    }

    /// Runs both peers until `done` holds.
    fn run_until(&mut self, mut done: impl FnMut(&mut Self) -> bool) -> Result<()> {
        while !done(self) {
            assert!(
                self.now.duration_since(self.start) < DEADLINE,
                "the call did not reach the expected state in time"
            );
            let written = self.offerer.turn()?;
            self.answerer.deliver(written, self.now);
            let written = self.answerer.turn()?;
            self.offerer.deliver(written, self.now);
            if self.offerer.inbox.is_empty() && self.answerer.inbox.is_empty() {
                let next = [
                    self.offerer.pc.poll_timeout(),
                    self.answerer.pc.poll_timeout(),
                ]
                .into_iter()
                .flatten()
                .min()
                .unwrap_or(self.now + Duration::from_millis(50));
                self.now = self.now.max(next);
                self.offerer.pc.handle_timeout(self.now)?;
                self.answerer.pc.handle_timeout(self.now)?;
            }
        }
        Ok(())
    }

    fn connect(&mut self) -> Result<()> {
        self.run_until(|call| call.offerer.connected && call.answerer.connected)
    }
}

/// Every id an entry of `report` refers to is an entry of the same report (W3C webrtc-stats:
/// no stats object references a deleted object).
fn assert_references_resolve(report: &RTCStatsReport) {
    let ids: HashSet<&str> = report.iter().map(|entry| entry.id()).collect();
    for pair in pairs(report) {
        for id in [&pair.local_candidate_id, &pair.remote_candidate_id] {
            assert!(
                ids.contains(id.as_str()),
                "pair {} refers to {id}, which is not in the report",
                pair.stats.id
            );
        }
    }
    if let Some(transport) = report.transport()
        && let Some(selected) = &transport.selected_candidate_pair_id
    {
        assert!(
            ids.contains(selected.as_str()),
            "the transport's selected pair {selected} is not in the report"
        );
    }
}

fn pairs(report: &RTCStatsReport) -> Vec<&RTCIceCandidatePairStats> {
    report
        .iter()
        .filter_map(|entry| match entry {
            RTCStatsReportEntry::IceCandidatePair(pair) => Some(pair),
            _ => None,
        })
        .collect()
}

fn ids_of(report: &RTCStatsReport, local: bool) -> HashSet<String> {
    report
        .iter()
        .filter_map(|entry| match entry {
            RTCStatsReportEntry::LocalCandidate(c) if local => Some(c.stats.id.clone()),
            RTCStatsReportEntry::RemoteCandidate(c) if !local => Some(c.stats.id.clone()),
            _ => None,
        })
        .collect()
}

fn selected_pair_id(report: &RTCStatsReport) -> String {
    report
        .transport()
        .expect("the report has transport stats")
        .selected_candidate_pair_id
        .clone()
        .expect("a pair is selected")
}

#[test]
fn every_candidate_pair_is_reported() -> Result<()> {
    let mut call = Call::new()?;
    call.offerer
        .pc
        .add_remote_candidate(host_candidate(UNREACHABLE)?)?;
    call.connect()?;

    let report = call.offerer.report(call.now);
    let pairs = pairs(&report);
    assert_eq!(
        pairs.len(),
        2,
        "a pair for each remote candidate, not only the selected one"
    );
    let selected = selected_pair_id(&report);
    for pair in pairs {
        let remote = match report.get(&pair.remote_candidate_id) {
            Some(RTCStatsReportEntry::RemoteCandidate(remote)) => remote,
            other => panic!(
                "{} is not a remote candidate: {other:?}",
                pair.remote_candidate_id
            ),
        };
        if pair.stats.id == selected {
            assert_eq!(remote.port, Some(50021));
            assert_eq!(pair.nominated, Some(true));
            assert!(pair.current_round_trip_time.is_some());
            assert_eq!(pair.state, RTCStatsIceCandidatePairState::Succeeded);
            assert!(
                pair.responses_received > Some(0),
                "checks are synced from the agent"
            );
        } else {
            assert_eq!(remote.port, Some(50099));
            assert_eq!(pair.nominated, Some(false));
            assert_eq!(pair.current_round_trip_time, None, "no response arrived");
            assert_ne!(pair.state, RTCStatsIceCandidatePairState::Succeeded);
            assert_ne!(pair.state, RTCStatsIceCandidatePairState::Unspecified);
            assert!(
                pair.requests_sent > Some(0),
                "the agent checked the unreachable pair"
            );
            assert_eq!(pair.responses_received, Some(0));
        }
    }
    Ok(())
}

#[test]
fn an_ice_restart_deletes_the_previous_generation() -> Result<()> {
    let mut call = Call::new()?;
    call.offerer
        .pc
        .add_remote_candidate(host_candidate(UNREACHABLE)?)?;
    call.connect()?;

    let before = call.offerer.report(call.now);
    let old_pair = selected_pair_id(&before);
    let old_local = ids_of(&before, true);
    let old_remote = ids_of(&before, false);
    assert_eq!(pairs(&before).len(), 2);
    assert_eq!(old_remote.len(), 2);

    // The offerer restarts: its offer carries new credentials, and applying it restarts ICE.
    call.offerer.pc.restart_ice();
    let offer = call.offerer.pc.create_offer(None)?;
    let new_ufrag = offer
        .sdp
        .lines()
        .find_map(|line| line.strip_prefix("a=ice-ufrag:"))
        .expect("the offer has an ice-ufrag")
        .trim()
        .to_owned();
    call.offerer
        .pc
        .set_local_description(call.now, offer.clone())?;

    // Only the current pair survives the restart, with the candidates it uses.
    let restarted = call.offerer.report(call.now);
    let pair_ids: Vec<_> = pairs(&restarted)
        .iter()
        .map(|p| p.stats.id.clone())
        .collect();
    assert_eq!(
        pair_ids,
        vec![old_pair.clone()],
        "only the current pair remains"
    );
    assert_eq!(selected_pair_id(&restarted), old_pair);
    assert_eq!(
        ids_of(&restarted, false).len(),
        1,
        "the unreachable candidate is deleted"
    );
    assert_eq!(
        ids_of(&restarted, true),
        old_local,
        "local candidates kept across the restart stay"
    );

    call.answerer.pc.set_remote_description(call.now, offer)?;
    let answer = call.answerer.pc.create_answer(None)?;
    call.answerer
        .pc
        .set_local_description(call.now, answer.clone())?;
    call.offerer.pc.set_remote_description(call.now, answer)?;
    call.run_until(|call| {
        let report = call.offerer.pc.get_stats(call.now, StatsSelector::None);
        let selected = selected_pair_id(&report);
        !selected.is_empty() && selected != old_pair
    })?;

    // Once a new pair carries the transport, the old pair and its remote candidate go too.
    let after = call.offerer.report(call.now);
    let new_pair = selected_pair_id(&after);
    assert!(
        pairs(&after).iter().all(|p| p.stats.id != old_pair),
        "the previous generation's current pair is deleted"
    );
    assert!(pairs(&after).iter().any(|p| p.stats.id == new_pair));
    let new_remote = ids_of(&after, false);
    assert!(
        new_remote.is_disjoint(&old_remote),
        "remote candidates of the previous generation are deleted: {new_remote:?}"
    );
    assert!(!new_remote.is_empty());
    assert_eq!(ids_of(&after, true), old_local);
    for entry in after.iter() {
        if let RTCStatsReportEntry::LocalCandidate(local) = entry {
            assert_eq!(
                local.username_fragment.as_ref(),
                Some(&new_ufrag),
                "a kept local candidate belongs to the new generation"
            );
        }
    }
    Ok(())
}

#[test]
fn a_pair_with_an_unselected_peer_reflexive_candidate_names_it() -> Result<()> {
    let mut call = Call::new()?;
    // A second offerer candidate the answerer never hears of: its checks reach the answerer
    // from an address it does not know, so the answerer learns a peer-reflexive candidate.
    call.offerer.addrs.push("127.0.0.1:50022".parse()?);
    call.offerer
        .pc
        .add_local_candidate(host_candidate("127.0.0.1:50022")?)?;
    call.connect()?;
    call.run_until(|call| {
        let report = call.answerer.pc.get_stats(call.now, StatsSelector::None);
        pairs(&report).len() == 2
    })?;

    let report = call.answerer.report(call.now);
    let selected = selected_pair_id(&report);
    let unselected: Vec<_> = pairs(&report)
        .into_iter()
        .filter(|pair| pair.stats.id != selected)
        .collect();
    assert_eq!(unselected.len(), 1);
    let Some(RTCStatsReportEntry::RemoteCandidate(remote)) =
        report.get(&unselected[0].remote_candidate_id)
    else {
        panic!("the unselected pair's remote candidate is not in the report");
    };
    assert_eq!(remote.port, Some(50022));
    assert_eq!(
        remote.candidate_type,
        rtc::peer_connection::transport::RTCIceCandidateType::Prflx
    );
    // The answerer was given 127.0.0.1 for the offerer's other candidate; W3C webrtc-stats
    // matches on the address alone, so this learned candidate may report it.
    assert_eq!(remote.address.as_deref(), Some("127.0.0.1"));
    Ok(())
}
