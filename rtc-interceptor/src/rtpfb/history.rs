//! What was sent, joined with what the receiver said about it.

use super::acknowledgement::{Acknowledgement, PacketReport};
use rtcp::transport_feedbacks::cc_feedback_report::Ecn;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

/// Records outgoing packets and matches incoming feedback against them.
///
/// The two feedback formats identify a packet differently — TWCC by its own transport-wide
/// sequence number, RFC 8888 by the stream's SSRC and RTP sequence number — so both indexes are
/// kept, pointing at one record.
#[derive(Debug, Default)]
pub struct History {
    /// Monotonic id, so reports come out in send order however sequence numbers wrap.
    next_id: u64,
    packets: BTreeMap<u64, PacketReport>,
    twcc_index: HashMap<u16, u64>,
    ssrc_sequence_index: HashMap<(u32, u16), u64>,
    /// Highest id acknowledged in this feedback batch, by either format.
    highest_acknowledged: Option<u64>,
    /// Highest id acknowledged by TWCC in this batch.
    highest_twcc_acknowledged: Option<u64>,
    /// Highest id acknowledged per SSRC in this batch of RFC 8888 feedback.
    highest_ccfb_acknowledged: HashMap<u32, u64>,
    /// Packet ids that were explicitly mentioned in feedback (arrived or explicitly lost).
    feedback_received: HashSet<u64>,
}

impl History {
    /// An empty history.
    pub fn new() -> Self {
        Self::default()
    }

    /// How many packets are being tracked.
    pub fn len(&self) -> usize {
        self.packets.len()
    }

    /// Whether nothing is being tracked.
    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }

    /// Record a packet as it leaves.
    ///
    /// `departure` must be the instant the packet was **released** to the network, not the
    /// instant the application handed it over. A pacer can hold a packet for tens of
    /// milliseconds, and counting that as network delay is exactly the error that makes a
    /// bandwidth estimate collapse (chain contract rule 3).
    pub fn add_outgoing(
        &mut self,
        ssrc: u32,
        rtp_sequence_number: u16,
        twcc_sequence_number: Option<u16>,
        size: usize,
        departure: Instant,
    ) -> u64 {
        let id = self.next_id;
        self.next_id += 1;

        if let Some(twcc) = twcc_sequence_number {
            self.twcc_index.insert(twcc, id);
        }
        self.ssrc_sequence_index
            .insert((ssrc, rtp_sequence_number), id);

        self.packets.insert(
            id,
            PacketReport {
                ssrc,
                id,
                rtp_sequence_number,
                twcc_sequence_number,
                size,
                arrived: false,
                departure,
                arrival: None,
                ecn: Ecn::NotEct,
            },
        );

        id
    }

    /// Apply TWCC feedback, returning the round trip time it implies.
    ///
    /// `None` when the feedback names a packet this endpoint has no record of — which happens
    /// routinely at startup and after the history has been pruned, and is not an error.
    pub fn on_twcc_feedback(
        &mut self,
        received_at: Instant,
        acknowledgement: Acknowledgement,
    ) -> Option<Duration> {
        let id = *self.twcc_index.get(&acknowledgement.sequence_number)?;
        let rtt = self.apply(received_at, id, acknowledgement)?;
        if acknowledgement.arrived {
            raise(&mut self.highest_twcc_acknowledged, id);
        }
        Some(rtt)
    }

    /// Apply RFC 8888 feedback for one stream, returning the round trip time it implies.
    pub fn on_ccfb_feedback(
        &mut self,
        received_at: Instant,
        ssrc: u32,
        acknowledgement: Acknowledgement,
    ) -> Option<Duration> {
        let id = *self
            .ssrc_sequence_index
            .get(&(ssrc, acknowledgement.sequence_number))?;
        let rtt = self.apply(received_at, id, acknowledgement)?;
        if acknowledgement.arrived {
            let highest = self.highest_ccfb_acknowledged.entry(ssrc).or_insert(id);
            *highest = (*highest).max(id);
        }
        Some(rtt)
    }

    fn apply(
        &mut self,
        received_at: Instant,
        id: u64,
        acknowledgement: Acknowledgement,
    ) -> Option<Duration> {
        let packet = self.packets.get_mut(&id)?;

        self.feedback_received.insert(id);
        packet.arrived = acknowledgement.arrived;
        packet.arrival = acknowledgement.arrival;
        packet.ecn = acknowledgement.ecn;

        if packet.arrived {
            raise(&mut self.highest_acknowledged, id);
        }

        // Round trip: this feedback arrived now, and the packet left then. Both instants are on
        // this endpoint's clock, so unlike the arrival times this is a real duration.
        Some(received_at.saturating_duration_since(packet.departure))
    }

    /// Take resolved packets in send order within this batch.
    ///
    /// Under RFC 8888 §3.1 a sender splits feedback too large for the path MTU
    /// into several packets, and may omit the report block of a stream that
    /// received nothing. So a stream's feedback can come in a later packet, or
    /// not at all, and an earlier departure can be resolved in a later batch. Keep
    /// uncovered packets indexed until their own feedback advances or they
    /// expire. A loss alone does not advance either reporting window.
    pub fn take_reports(&mut self) -> Vec<PacketReport> {
        let Some(highest) = self.highest_acknowledged.take() else {
            return Vec::new();
        };

        // Visit only outstanding ids, including gaps left by previous batches.
        let ready: Vec<_> = self
            .packets
            .range(..=highest)
            .filter(|(_, packet)| packet.arrived || self.feedback_passed(packet))
            .map(|(&id, _)| id)
            .collect();
        // All packets covered by these acknowledgements are now in ready.
        // No future departure can fall below these ids. Forget old SSRCs
        // even when unrelated streams still have outstanding packets.
        self.highest_ccfb_acknowledged.clear();
        self.highest_twcc_acknowledged = None;
        ready
            .into_iter()
            .filter_map(|id| {
                let reported = self.feedback_received.remove(&id);
                let pkt = self.remove_packet(id)?;
                if pkt.arrived || reported {
                    Some(pkt)
                } else {
                    None
                }
            })
            .collect()
    }

    fn remove_packet(&mut self, id: u64) -> Option<PacketReport> {
        self.feedback_received.remove(&id);
        let packet = self.packets.remove(&id)?;
        // A newer departure may already own a reused RTP or TWCC sequence.
        if let Some(twcc) = packet.twcc_sequence_number
            && self.twcc_index.get(&twcc) == Some(&id)
        {
            self.twcc_index.remove(&twcc);
        }
        let key = (packet.ssrc, packet.rtp_sequence_number);
        if self.ssrc_sequence_index.get(&key) == Some(&id) {
            self.ssrc_sequence_index.remove(&key);
        }
        Some(packet)
    }

    /// Whether feedback able to acknowledge `packet` has acknowledged a later one.
    fn feedback_passed(&self, packet: &PacketReport) -> bool {
        let twcc = packet.twcc_sequence_number.is_some()
            && self
                .highest_twcc_acknowledged
                .is_some_and(|highest| highest > packet.id);
        let ccfb = self
            .highest_ccfb_acknowledged
            .get(&packet.ssrc)
            .is_some_and(|&highest| highest > packet.id);
        twcc || ccfb
    }

    /// Drop records of packets sent before `cutoff` that were never acknowledged.
    ///
    /// Without this the history grows without bound on a lossy path: an unacknowledged packet is
    /// never reported and never removed, so nothing else would ever release it.
    pub fn prune_before(&mut self, cutoff: Instant) {
        let stale: Vec<u64> = self
            .packets
            .iter()
            .filter(|(_, packet)| packet.departure < cutoff && !packet.arrived)
            .map(|(&id, _)| id)
            .collect();

        for id in stale {
            self.remove_packet(id);
        }
    }
}

/// Raises `highest` to `id`.
fn raise(highest: &mut Option<u64>, id: u64) {
    *highest = Some(highest.map_or(id, |highest| highest.max(id)));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn history_with_three_packets(now: Instant) -> History {
        let mut history = History::new();
        for sequence_number in 0..3u16 {
            history.add_outgoing(1, 100 + sequence_number, Some(sequence_number), 1200, now);
        }
        history
    }

    #[test]
    fn feedback_for_an_unknown_packet_is_ignored() {
        let now = Instant::now();
        let mut history = History::new();

        assert_eq!(
            None,
            history.on_twcc_feedback(now, Acknowledgement::received(5, None, Ecn::NotEct)),
            "nothing was sent with that sequence number"
        );
        assert!(history.take_reports().is_empty());
    }

    #[test]
    fn twcc_feedback_matches_by_transport_wide_sequence_number() {
        let now = Instant::now();
        let mut history = history_with_three_packets(now);

        history.on_twcc_feedback(now + Duration::from_millis(80), Acknowledgement::lost(0));
        let rtt = history.on_twcc_feedback(
            now + Duration::from_millis(80),
            Acknowledgement::received(1, Some(Duration::from_millis(5)), Ecn::NotEct),
        );
        assert_eq!(Some(Duration::from_millis(80)), rtt);

        let reports = history.take_reports();
        assert_eq!(2, reports.len(), "everything up to the acknowledgement");
        assert_eq!(101, reports[1].rtp_sequence_number);
        assert!(reports[1].arrived);
        assert!(!reports[0].arrived, "explicitly reported lost");
    }

    /// RFC 8888 names packets by the stream's own sequence number, so two streams can use the
    /// same one and must not be confused.
    #[test]
    fn ccfb_feedback_matches_by_ssrc_and_sequence_number() {
        let now = Instant::now();
        let mut history = History::new();
        history.add_outgoing(1, 500, None, 1000, now);
        history.add_outgoing(2, 500, None, 1000, now);

        history.on_ccfb_feedback(
            now + Duration::from_millis(50),
            2,
            Acknowledgement::received(500, Some(Duration::from_millis(1)), Ecn::Ce),
        );

        let reports = history.take_reports();
        // Stream 1's packet was not acknowledged, but no feedback covered stream 1, so it is no
        // loss either.
        assert_eq!(1, reports.len());
        assert_eq!(2, reports[0].ssrc);
        assert!(reports[0].arrived, "stream 2's packet was acknowledged");
        assert_eq!(Ecn::Ce, reports[0].ecn);
    }

    /// Feedback naming a stream that never sent that sequence number must not match another
    /// stream that did. RFC 8888 numbers packets per stream, so the same sequence number is in
    /// use on every stream at once — matching on it alone would attribute one stream's arrival to
    /// another and corrupt both their delay estimates.
    ///
    /// Deterministic by construction: only stream 1 ever sent 500, so a lookup that ignores the
    /// SSRC can only match stream 1's packet, and a correct one can only fail.
    #[test]
    fn ccfb_feedback_for_a_sequence_number_another_stream_sent_does_not_match() {
        let now = Instant::now();
        let mut history = History::new();
        history.add_outgoing(1, 500, None, 1000, now);

        assert_eq!(
            None,
            history.on_ccfb_feedback(
                now + Duration::from_millis(50),
                2,
                Acknowledgement::received(500, Some(Duration::from_millis(1)), Ecn::NotEct),
            ),
            "stream 2 never sent sequence 500"
        );
        assert!(
            history.take_reports().is_empty(),
            "and nothing was acknowledged, so stream 1's packet is still outstanding"
        );
    }

    #[test]
    fn nothing_is_reported_until_something_is_acknowledged() {
        let now = Instant::now();
        let mut history = history_with_three_packets(now);

        assert!(
            history.take_reports().is_empty(),
            "sent but not yet acknowledged"
        );
        assert_eq!(3, history.len(), "and still tracked");
    }

    /// A packet reported once must not be reported again: congestion control would count it
    /// twice, and a loss re-reported later looks like a reordered arrival.
    #[test]
    fn packets_are_reported_once() {
        let now = Instant::now();
        let mut history = history_with_three_packets(now);

        history.on_twcc_feedback(now, Acknowledgement::lost(0));
        history.on_twcc_feedback(now, Acknowledgement::lost(1));
        history.on_twcc_feedback(now, Acknowledgement::received(2, None, Ecn::NotEct));
        assert_eq!(3, history.take_reports().len());
        assert!(history.take_reports().is_empty());
        assert!(history.is_empty(), "and released");
    }

    #[test]
    fn later_feedback_reports_only_what_follows() {
        let now = Instant::now();
        let mut history = History::new();
        history.add_outgoing(1, 100, Some(0), 1200, now);
        history.add_outgoing(1, 101, Some(1), 1200, now);

        history.on_twcc_feedback(now, Acknowledgement::received(0, None, Ecn::NotEct));
        assert_eq!(1, history.take_reports().len());

        history.on_twcc_feedback(now, Acknowledgement::received(1, None, Ecn::NotEct));
        let reports = history.take_reports();
        assert_eq!(1, reports.len());
        assert_eq!(101, reports[0].rtp_sequence_number);
    }

    /// A packet reported as lost does not advance the reporting window on its own — otherwise a
    /// long run of losses would flush packets that have not been heard about yet.
    #[test]
    fn a_loss_alone_does_not_advance_the_window() {
        let now = Instant::now();
        let mut history = history_with_three_packets(now);

        history.on_twcc_feedback(now, Acknowledgement::lost(1));
        assert!(
            history.take_reports().is_empty(),
            "nothing has been acknowledged as arrived"
        );
        assert_eq!(3, history.len());
    }

    /// The round trip is measured between two instants on *this* endpoint's clock, unlike the
    /// arrival times, which are on the receiver's.
    #[test]
    fn the_round_trip_is_measured_locally() {
        let now = Instant::now();
        let mut history = History::new();
        history.add_outgoing(1, 100, Some(0), 1200, now);

        assert_eq!(
            Some(Duration::from_millis(120)),
            history.on_twcc_feedback(
                now + Duration::from_millis(120),
                Acknowledgement::received(0, Some(Duration::from_secs(9999)), Ecn::NotEct),
            ),
            "the receiver's arrival clock does not affect it"
        );
    }

    /// Without pruning, an unacknowledged packet is never reported and never removed, so a lossy
    /// path grows the history without bound.
    /// A packet without a transport-wide sequence number is not in the TWCC index. Releasing it must
    /// not touch the entry of another packet, whose feedback could then never match.
    #[test]
    fn releasing_a_non_twcc_packet_does_not_evict_a_twcc_packets_index_entry() {
        let now = Instant::now();
        let mut history = History::new();

        history.add_outgoing(2, 200, None, 1200, now);
        // A real TWCC packet holding transport-wide sequence 0, sent after.
        history.add_outgoing(1, 100, Some(0), 1200, now);

        // Release the non-TWCC packet by reporting it.
        history.on_ccfb_feedback(now, 2, Acknowledgement::received(200, None, Ecn::NotEct));
        history.take_reports();

        assert!(
            history
                .on_twcc_feedback(now, Acknowledgement::received(0, None, Ecn::NotEct))
                .is_some(),
            "the TWCC packet is still matchable by its transport-wide sequence number"
        );
    }

    /// The same hazard on the pruning path.
    #[test]
    fn pruning_a_non_twcc_packet_does_not_evict_a_twcc_packets_index_entry() {
        let now = Instant::now();
        let mut history = History::new();

        // Old, without a transport-wide sequence number.
        history.add_outgoing(2, 200, None, 1200, now);
        // Recent, a real TWCC packet holding transport-wide sequence 0.
        history.add_outgoing(1, 100, Some(0), 1200, now + Duration::from_secs(5));

        history.prune_before(now + Duration::from_secs(1));

        assert!(
            history
                .on_twcc_feedback(
                    now + Duration::from_secs(5),
                    Acknowledgement::received(0, None, Ecn::NotEct)
                )
                .is_some(),
            "pruning the unrelated packet must not take the TWCC index entry with it"
        );
    }

    /// An acknowledged packet that has not been reported yet must survive pruning, or the arrival
    /// is lost and congestion control never hears about it.
    #[test]
    fn an_acknowledged_packet_is_not_pruned_before_it_is_reported() {
        let now = Instant::now();
        let mut history = History::new();
        history.add_outgoing(1, 100, Some(0), 1200, now);

        history.on_twcc_feedback(
            now + Duration::from_millis(50),
            Acknowledgement::received(0, None, Ecn::NotEct),
        );

        // Well past the cutoff, but it has been acknowledged and not yet collected.
        history.prune_before(now + Duration::from_secs(30));

        let reports = history.take_reports();
        assert_eq!(1, reports.len(), "the arrival survived to be reported");
        assert!(reports[0].arrived);
    }

    #[test]
    fn old_unacknowledged_packets_are_pruned() {
        let now = Instant::now();
        let mut history = History::new();
        history.add_outgoing(1, 100, Some(0), 1200, now);
        history.add_outgoing(1, 101, Some(1), 1200, now + Duration::from_secs(5));

        history.prune_before(now + Duration::from_secs(1));

        assert_eq!(1, history.len(), "only the recent one survives");
        assert_eq!(
            None,
            history.on_twcc_feedback(now, Acknowledgement::received(0, None, Ecn::NotEct)),
            "and the pruned one is no longer matchable"
        );
    }

    const VIDEO: u32 = 1;
    const AUDIO: u32 = 2;

    /// Video carrying transport-wide sequence numbers, interleaved with audio that has none.
    fn video_and_audio(now: Instant) -> History {
        let mut history = History::new();
        for i in 0..10u16 {
            history.add_outgoing(VIDEO, 100 + i, Some(i), 1200, now);
            history.add_outgoing(AUDIO, 500 + i, None, 160, now);
        }
        history
    }

    /// TWCC feedback can never acknowledge a packet without a transport-wide sequence number, so
    /// such a packet is no loss when the feedback passes it. Reporting it as one made the
    /// estimator see half the packets lost on a clean path.
    #[test]
    fn twcc_feedback_reports_no_loss_for_packets_it_cannot_cover() {
        let now = Instant::now();
        let mut history = video_and_audio(now);
        for i in 0..10u16 {
            history.on_twcc_feedback(now, Acknowledgement::received(i, None, Ecn::NotEct));
        }

        let reports = history.take_reports();
        assert_eq!(10, reports.len(), "every video packet, and nothing else");
        assert!(reports.iter().all(|r| r.ssrc == VIDEO && r.arrived));
        // TWCC cannot resolve audio. Unreported packets age out silently.
        assert_eq!(10, history.len());
        history.prune_before(now + Duration::from_secs(3));
        assert!(history.is_empty());
        assert!(history.take_reports().is_empty());
    }

    /// RFC 8888 reports per stream, and a receiver need not report every stream. A packet of a
    /// stream the feedback does not cover is no loss either.
    #[test]
    fn ccfb_feedback_reports_no_loss_for_streams_it_does_not_cover() {
        let now = Instant::now();
        let mut history = video_and_audio(now);
        for i in 0..10u16 {
            history.on_ccfb_feedback(
                now,
                VIDEO,
                Acknowledgement::received(100 + i, None, Ecn::NotEct),
            );
        }

        let reports = history.take_reports();
        assert_eq!(10, reports.len());
        assert!(reports.iter().all(|r| r.ssrc == VIDEO && r.arrived));
    }

    /// A packet explicitly reported lost in feedback is emitted as lost, while an unmentioned
    /// gap (e.g. a lost TWCC RTCP report) is cleared without fabricating forward loss.
    #[test]
    fn a_packet_its_own_feedback_skipped_is_still_lost() {
        let now = Instant::now();
        let mut history = video_and_audio(now);
        // Video 3 and audio 3 are explicitly reported lost; everything else arrived.
        for i in (0..10u16).filter(|i| *i != 3) {
            history.on_twcc_feedback(now, Acknowledgement::received(i, None, Ecn::NotEct));
            history.on_ccfb_feedback(
                now,
                AUDIO,
                Acknowledgement::received(500 + i, None, Ecn::NotEct),
            );
        }
        history.on_twcc_feedback(now, Acknowledgement::lost(3));
        history.on_ccfb_feedback(now, AUDIO, Acknowledgement::lost(503));

        let reports = history.take_reports();
        let lost: Vec<(u32, u16)> = reports
            .iter()
            .filter(|r| !r.arrived)
            .map(|r| (r.ssrc, r.rtp_sequence_number))
            .collect();
        assert_eq!(vec![(VIDEO, 103), (AUDIO, 503)], lost);
        assert_eq!(20, reports.len());
    }

    #[test]
    fn split_ccfb_preserves_a_later_arrival_and_ecn_mark() {
        let now = Instant::now();
        let mut history = History::new();
        history.add_outgoing(AUDIO, 101, None, 160, now);
        history.add_outgoing(VIDEO, 201, None, 1200, now);
        history.on_ccfb_feedback(
            now,
            VIDEO,
            Acknowledgement::received(201, None, Ecn::NotEct),
        );
        let video = history.take_reports();
        assert_eq!(video.len(), 1);
        assert_eq!(video[0].ssrc, VIDEO);

        history.on_ccfb_feedback(now, AUDIO, Acknowledgement::received(101, None, Ecn::Ce));
        let audio = history.take_reports();
        assert_eq!(audio.len(), 1);
        assert_eq!(audio[0].ssrc, AUDIO);
        assert!(audio[0].arrived);
        assert_eq!(audio[0].ecn, Ecn::Ce);
        assert!(history.is_empty());
    }

    #[test]
    fn split_ccfb_reports_a_real_gap_only_when_its_stream_advances() {
        let now = Instant::now();
        let mut history = History::new();
        history.add_outgoing(AUDIO, 101, None, 160, now);
        history.add_outgoing(VIDEO, 201, None, 1200, now);
        history.on_ccfb_feedback(
            now,
            VIDEO,
            Acknowledgement::received(201, None, Ecn::NotEct),
        );
        assert_eq!(history.take_reports().len(), 1);

        history.add_outgoing(AUDIO, 102, None, 160, now);
        history.on_ccfb_feedback(now, AUDIO, Acknowledgement::lost(101));
        history.on_ccfb_feedback(
            now,
            AUDIO,
            Acknowledgement::received(102, None, Ecn::NotEct),
        );
        let reports = history.take_reports();
        assert_eq!(reports.len(), 2);
        assert_eq!(reports[0].rtp_sequence_number, 101);
        assert!(!reports[0].arrived);
        assert_eq!(reports[1].rtp_sequence_number, 102);
        assert!(reports[1].arrived);
        assert!(history.take_reports().is_empty());
    }

    #[test]
    fn pruning_an_older_departure_preserves_reused_sequence_numbers() {
        let now = Instant::now();
        let mut history = History::new();
        history.add_outgoing(AUDIO, 101, None, 160, now);
        history.add_outgoing(VIDEO, 201, Some(1), 1200, now);
        let later = now + Duration::from_secs(1);
        history.add_outgoing(AUDIO, 101, None, 160, later);
        history.add_outgoing(VIDEO, 201, Some(1), 1200, later);
        history.prune_before(later);
        history.on_twcc_feedback(later, Acknowledgement::received(1, None, Ecn::NotEct));
        history.on_ccfb_feedback(
            later,
            AUDIO,
            Acknowledgement::received(101, None, Ecn::NotEct),
        );
        let reports = history.take_reports();
        assert_eq!(reports.len(), 2);
        assert!(reports.iter().all(|p| p.arrived && p.departure == later));
    }

    #[test]
    fn completed_feedback_batches_release_per_stream_state() {
        let now = Instant::now();
        let mut history = History::new();
        // Keep an unrelated stream outstanding throughout SSRC churn.
        history.add_outgoing(AUDIO, 101, None, 160, now);
        for ssrc in 10..1010 {
            history.add_outgoing(ssrc, 201, None, 1200, now);
            history.on_ccfb_feedback(now, ssrc, Acknowledgement::received(201, None, Ecn::NotEct));
            assert_eq!(history.take_reports().len(), 1);
        }
        assert_eq!(history.len(), 1);
        assert!(history.highest_ccfb_acknowledged.is_empty());
        history.on_ccfb_feedback(now, AUDIO, Acknowledgement::received(101, None, Ecn::Ce));
        assert_eq!(history.take_reports()[0].ecn, Ecn::Ce);
        assert!(history.is_empty());
    }
}
