//! After a pair is selected, ICE keeps checking the pairs that rank above it and moves the
//! connection to the best one that answers (renomination). Each selection raises
//! `OnIceSelectedCandidatePairChangeEvent`, and getStats reports every pair as its checks go.
//!
//! Two peers exchange datagrams in memory, on a virtual clock. Each has a host candidate and a
//! relay candidate, both in its description. A datagram between the two relay candidates always
//! arrives, one between the two host candidates only once the direct path is open, and any other
//! is dropped. Both peers accept a relayed pair at once, so the relay is selected while the
//! direct checks are still running.

use anyhow::Result;
use rtc::data_channel::{RTCDataChannelId, RTCDataChannelInit};
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtc::peer_connection::message::RTCMessage;
use rtc::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, CandidateRelayConfig, RTCDtlsRole, RTCIceCandidate,
    RTCIceCandidateInit, RTCIceCandidatePair,
};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::sansio::Protocol;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtc::statistics::StatsSelector;
use rtc::statistics::report::{RTCStatsReport, RTCStatsReportEntry};
use rtc::statistics::stats::ice_candidate_pair::{
    RTCIceCandidatePairStats, RTCStatsIceCandidatePairState,
};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// How far the virtual clock may run before the test gives up.
const DEADLINE: Duration = Duration::from_secs(60);

/// A bound on the turns, should a timer keep firing without the clock moving.
const MAX_TURNS: usize = 100_000;

/// The stream id both peers agree on out-of-band.
const NEGOTIATED_ID: u16 = 0;

const OFFERER_HOST: &str = "127.0.0.1:50120";
const OFFERER_RELAY: &str = "203.0.113.1:50121";
const ANSWERER_HOST: &str = "127.0.0.1:50122";
const ANSWERER_RELAY: &str = "203.0.113.2:50123";

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("a valid address")
}

fn host_candidate(s: &str) -> Result<RTCIceCandidateInit> {
    let a = addr(s);
    let host = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: a.ip().to_string(),
            port: a.port(),
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    Ok(RTCIceCandidate::from(&host).to_json()?)
}

fn relay_candidate(s: &str) -> Result<RTCIceCandidateInit> {
    let a = addr(s);
    let relay = CandidateRelayConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: a.ip().to_string(),
            port: a.port(),
            component: 1,
            ..Default::default()
        },
        // The address the allocation was made from: no candidate of the test uses it.
        rel_addr: "198.51.100.1".to_owned(),
        rel_port: a.port(),
        url: None,
    }
    .new_candidate_relay()?;
    Ok(RTCIceCandidate::from(&relay).to_json()?)
}

/// The local and remote addresses of `pair`.
fn ends(pair: &RTCIceCandidatePair) -> (SocketAddr, SocketAddr) {
    let at = |c: &RTCIceCandidate| {
        SocketAddr::new(c.address.parse().expect("an IP candidate address"), c.port)
    };
    (at(pair.local()), at(pair.remote()))
}

/// RFC 7983: a datagram whose first byte is 0 to 3 is STUN; DTLS, which carries SCTP, is not.
fn is_stun(datagram: &TaggedBytesMut) -> bool {
    datagram.message.first().is_some_and(|&b| b <= 3)
}

struct Peer {
    name: &'static str,
    pc: RTCPeerConnection,
    host: SocketAddr,
    relay: SocketAddr,
    channel: RTCDataChannelId,
    /// Datagrams that reached this peer and that it has not read yet.
    inbox: Vec<TaggedBytesMut>,
    /// The pairs `OnIceSelectedCandidatePairChangeEvent` carried, in order.
    selections: Vec<RTCIceCandidatePair>,
    open: bool,
    sent: Vec<String>,
    received: Vec<String>,
}

impl Peer {
    fn new(
        name: &'static str,
        host: &str,
        relay: &str,
        answering_dtls_role: RTCDtlsRole,
        max_binding_requests: Option<u16>,
        now: Instant,
    ) -> Result<Self> {
        let mut pc = RTCPeerConnectionBuilder::new()
            .with_configuration(RTCConfigurationBuilder::new().build())
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .with_answering_dtls_role(answering_dtls_role)
                    .with_relay_acceptance_min_wait(Some(Duration::ZERO))
                    .with_ice_connection_attempts(None, max_binding_requests)
                    .build(),
            )
            .build(now)?;
        pc.add_local_candidate(host_candidate(host)?)?;
        pc.add_local_candidate(relay_candidate(relay)?)?;
        let channel = pc
            .create_data_channel(
                "renomination",
                Some(RTCDataChannelInit {
                    negotiated: Some(NEGOTIATED_ID),
                    ..Default::default()
                }),
            )?
            .id();
        Ok(Self {
            name,
            pc,
            host: addr(host),
            relay: addr(relay),
            channel,
            inbox: Vec::new(),
            selections: Vec::new(),
            open: false,
            sent: Vec::new(),
            received: Vec::new(),
        })
    }

    /// One turn: everything that reached this peer, then its events, then its reads. Returns
    /// the datagrams it wrote.
    fn turn(&mut self) -> Result<Vec<TaggedBytesMut>> {
        for datagram in self.inbox.drain(..) {
            self.pc.handle_read(datagram)?;
        }
        while let Some(event) = self.pc.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnIceSelectedCandidatePairChangeEvent(pair) => {
                    self.selections.push(pair);
                }
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id))
                    if id == self.channel =>
                {
                    self.open = true;
                }
                _ => {}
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

    /// Sends the next numbered message on the channel.
    fn send_next(&mut self, now: Instant) -> Result<()> {
        let text = format!("{} {}", self.name, self.sent.len());
        self.pc
            .data_channel(self.channel)
            .expect("the negotiated channel exists")
            .send_text(now, text.clone())?;
        self.sent.push(text);
        Ok(())
    }

    /// The pair the ICE transport reports as selected.
    fn selected_pair(&self) -> Option<RTCIceCandidatePair> {
        self.pc.sctp().and_then(|sctp| {
            sctp.transport()
                .ice_transport()
                .get_selected_candidate_pair()
        })
    }

    fn report(&mut self, now: Instant) -> RTCStatsReport {
        self.pc.get_stats(now, StatsSelector::None)
    }
}

struct Call {
    start: Instant,
    now: Instant,
    turns: usize,
    offerer: Peer,
    answerer: Peer,
    direct_open: bool,
    /// Whether each peer sends a message on its channel every time the clock moves.
    sending: bool,
    /// DTLS datagrams the link dropped.
    dropped: usize,
}

impl Call {
    fn new(max_binding_requests: Option<u16>) -> Result<Self> {
        let now = Instant::now();
        let mut call = Self {
            start: now,
            now,
            turns: 0,
            offerer: Peer::new(
                "offerer",
                OFFERER_HOST,
                OFFERER_RELAY,
                RTCDtlsRole::Server,
                max_binding_requests,
                now,
            )?,
            answerer: Peer::new(
                "answerer",
                ANSWERER_HOST,
                ANSWERER_RELAY,
                RTCDtlsRole::Client,
                max_binding_requests,
                now,
            )?,
            direct_open: false,
            sending: false,
            dropped: 0,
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

    fn carries(&self, from: SocketAddr, to: SocketAddr) -> bool {
        let relays = [self.offerer.relay, self.answerer.relay];
        let hosts = [self.offerer.host, self.answerer.host];
        (relays.contains(&from) && relays.contains(&to))
            || (self.direct_open && hosts.contains(&from) && hosts.contains(&to))
    }

    /// Hands what one peer wrote to the other, as far as the link carries it.
    fn deliver(&mut self, written: Vec<TaggedBytesMut>, to_answerer: bool) {
        for datagram in written {
            let (from, to) = (datagram.transport.local_addr, datagram.transport.peer_addr);
            if !self.carries(from, to) {
                if !is_stun(&datagram) {
                    self.dropped += 1;
                }
                continue;
            }
            let peer = if to_answerer {
                &mut self.answerer
            } else {
                &mut self.offerer
            };
            peer.inbox.push(TaggedBytesMut {
                now: self.now,
                transport: TransportContext {
                    local_addr: to,
                    peer_addr: from,
                    ecn: None,
                    transport_protocol: TransportProtocol::UDP,
                },
                message: datagram.message,
            });
        }
    }

    /// Runs both peers until `done` holds.
    fn run_until(&mut self, mut done: impl FnMut(&mut Self) -> bool) -> Result<()> {
        while !done(self) {
            assert!(
                self.now.duration_since(self.start) < DEADLINE && self.turns < MAX_TURNS,
                "the call did not reach the expected state in time"
            );
            self.turns += 1;
            let written = self.offerer.turn()?;
            self.deliver(written, true);
            let written = self.answerer.turn()?;
            self.deliver(written, false);

            // Nothing in flight: move the clock to the next timer.
            if self.offerer.inbox.is_empty() && self.answerer.inbox.is_empty() {
                let next = [
                    self.offerer.pc.poll_timeout(),
                    self.answerer.pc.poll_timeout(),
                ]
                .into_iter()
                .flatten()
                .min()
                .unwrap_or(self.now + Duration::from_millis(50));
                self.now = next.max(self.now + Duration::from_millis(1));
                self.offerer.pc.handle_timeout(self.now)?;
                self.answerer.pc.handle_timeout(self.now)?;
                if self.sending && self.offerer.open && self.answerer.open {
                    self.offerer.send_next(self.now)?;
                    self.answerer.send_next(self.now)?;
                }
            }
        }
        Ok(())
    }

    /// Runs for `duration` of virtual time.
    fn run_for(&mut self, duration: Duration) -> Result<()> {
        let until = self.now + duration;
        self.run_until(|call| call.now >= until)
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

fn selected_pair_id(report: &RTCStatsReport) -> String {
    report
        .transport()
        .expect("the report has transport stats")
        .selected_candidate_pair_id
        .clone()
}

/// The relayed pair answers first and is selected; the direct path opens afterwards (hole
/// punching finished late, say). Both peers move to the direct pair, raise the event once for
/// each selection, and lose nothing at the move: no DTLS datagram is sent on a path that does
/// not carry it, and every message sent across the move arrives, in order.
#[test]
fn moves_from_the_relay_to_a_direct_pair_that_answers_later() -> Result<()> {
    let mut call = Call::new(None)?;
    call.run_until(|call| call.offerer.open && call.answerer.open)?;
    for (peer, other) in [
        (&call.offerer, &call.answerer),
        (&call.answerer, &call.offerer),
    ] {
        let selected: Vec<_> = peer.selections.iter().map(ends).collect();
        assert_eq!(selected, vec![(peer.relay, other.relay)], "{}", peer.name);
    }

    call.sending = true;
    call.run_for(Duration::from_secs(1))?;
    call.direct_open = true;
    call.run_until(|call| {
        call.offerer.selections.len() == 2 && call.answerer.selections.len() == 2
    })?;
    call.run_for(Duration::from_secs(10))?;

    // Stop sending and let everything in flight arrive.
    call.sending = false;
    call.run_until(|call| {
        call.offerer.received.len() == call.answerer.sent.len()
            && call.answerer.received.len() == call.offerer.sent.len()
    })?;

    for (peer, other) in [
        (&call.offerer, &call.answerer),
        (&call.answerer, &call.offerer),
    ] {
        let selected: Vec<_> = peer.selections.iter().map(ends).collect();
        assert_eq!(
            selected,
            vec![(peer.relay, other.relay), (peer.host, other.host)],
            "{}: one event for each selection, relay first",
            peer.name
        );
        assert_eq!(
            peer.selected_pair().as_ref().map(ends),
            peer.selections.last().map(ends),
            "{}: the last event names the pair the transport reports",
            peer.name
        );
        assert!(
            other.sent.len() > 2,
            "{}: messages were sent across the move",
            other.name
        );
        assert_eq!(peer.received, other.sent, "{}", peer.name);
    }
    assert_eq!(
        call.dropped, 0,
        "no DTLS datagram was sent on a closed path"
    );
    Ok(())
}

/// The direct path never opens. Right after the relay is selected, getStats reports every
/// other pair as still being checked; once each has run out of checks, as failed. The selected
/// pair stays the relayed one, succeeded and nominated.
#[test]
fn get_stats_reports_the_direct_pairs_failing_after_selection() -> Result<()> {
    const MAX_BINDING_REQUESTS: u16 = 3;
    let mut call = Call::new(Some(MAX_BINDING_REQUESTS))?;
    call.run_until(|call| {
        !call.offerer.selections.is_empty() && !call.answerer.selections.is_empty()
    })?;

    let now = call.now;
    for peer in [&mut call.offerer, &mut call.answerer] {
        let report = peer.report(now);
        let selected = selected_pair_id(&report);
        let pairs = pairs(&report);
        assert_eq!(
            pairs.len(),
            4,
            "{}: a pair for each local and remote candidate",
            peer.name
        );
        for pair in pairs.iter().filter(|pair| pair.stats.id != selected) {
            assert!(
                matches!(
                    pair.state,
                    RTCStatsIceCandidatePairState::Waiting
                        | RTCStatsIceCandidatePairState::InProgress
                ),
                "{}: {} is still being checked: {:?}",
                peer.name,
                pair.stats.id,
                pair.state
            );
        }
    }

    call.run_until(|call| {
        let now = call.now;
        [&mut call.offerer, &mut call.answerer]
            .into_iter()
            .all(|peer| {
                let report = peer.report(now);
                let selected = selected_pair_id(&report);
                pairs(&report)
                    .iter()
                    .filter(|pair| pair.stats.id != selected)
                    .all(|pair| pair.state == RTCStatsIceCandidatePairState::Failed)
            })
    })?;

    let now = call.now;
    for peer in [&mut call.offerer, &mut call.answerer] {
        assert_eq!(
            peer.selections.len(),
            1,
            "{}: the relay stays selected",
            peer.name
        );
        let relay = peer.relay;
        let report = peer.report(now);
        let selected = selected_pair_id(&report);
        let pairs = pairs(&report);
        assert_eq!(pairs.len(), 4, "{}", peer.name);
        for pair in pairs {
            if pair.stats.id == selected {
                assert_eq!(pair.state, RTCStatsIceCandidatePairState::Succeeded);
                assert!(
                    pair.nominated,
                    "{}: the selected pair is nominated",
                    peer.name
                );
                let Some(RTCStatsReportEntry::LocalCandidate(local)) =
                    report.get(&pair.local_candidate_id)
                else {
                    panic!(
                        "{}: the selected pair's local candidate is not in the report",
                        peer.name
                    );
                };
                assert_eq!(local.port, relay.port(), "{}: the relayed pair", peer.name);
            } else {
                assert_eq!(pair.state, RTCStatsIceCandidatePairState::Failed);
                assert!(!pair.nominated, "{}: {}", peer.name, pair.stats.id);
                assert!(
                    pair.requests_sent > u64::from(MAX_BINDING_REQUESTS),
                    "{}: {} was checked until it ran out of checks: {} requests",
                    peer.name,
                    pair.stats.id,
                    pair.requests_sent
                );
                assert_eq!(pair.responses_received, 0, "{}", peer.name);
            }
        }
    }
    Ok(())
}
