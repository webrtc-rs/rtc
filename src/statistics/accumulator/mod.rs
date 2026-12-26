//! Statistics accumulator module.
//!
//! This module provides incremental statistics accumulation for WebRTC
//! peer connections. The accumulators are updated as events occur in the
//! handler pipeline, and snapshots can be taken at any time to produce
//! immutable stats reports.

mod certificate;
mod codec;
mod data_channel;
mod ice_candidate;
mod ice_candidate_pair;
mod media;
mod peer_connection;
mod rtp_stream;
mod transport;

pub(crate) use certificate::CertificateStatsAccumulator;
pub(crate) use codec::{CodecDirection, CodecStatsAccumulator};
pub(crate) use data_channel::DataChannelStatsAccumulator;
pub(crate) use ice_candidate::IceCandidateAccumulator;
pub(crate) use ice_candidate_pair::IceCandidatePairAccumulator;
pub(crate) use media::app_provided::*;
pub(crate) use media::audio_playout::AudioPlayoutStatsAccumulator;
pub(crate) use media::media_source::MediaSourceStatsAccumulator;
pub(crate) use peer_connection::PeerConnectionStatsAccumulator;
pub(crate) use rtp_stream::inbound::InboundRtpStreamAccumulator;
pub(crate) use rtp_stream::outbound::OutboundRtpStreamAccumulator;
pub(crate) use transport::TransportStatsAccumulator;

use crate::data_channel::RTCDataChannelId;
use crate::data_channel::RTCDataChannelState;
use crate::peer_connection::transport::ice::candidate::RTCIceCandidate;
use crate::rtp_transceiver::rtp_sender::{RTCRtpCodec, RtpCodecKind};
use crate::rtp_transceiver::{PayloadType, RTCRtpTransceiverId, SSRC};
use crate::statistics::StatsSelector;
use crate::statistics::report::{RTCStatsReport, RTCStatsReportEntry};
use ice::{Agent, CandidatePairStats};
use sctp::StreamId;
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Instant;

/// How many closed data channels keep their statistics.
pub(crate) const MAX_CLOSED_DATA_CHANNEL_STATS: usize = 64;

/// How much of a closed data channel's label and protocol its statistics keep.
pub(crate) const MAX_CLOSED_DATA_CHANNEL_LABEL: usize = 256;

/// `s` cut to at most `max` bytes, on a character boundary.
fn truncated(s: &str, max: usize) -> String {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// An optional text member of a stats object: `None` while it has not been set.
fn text(value: &str) -> Option<String> {
    (!value.is_empty()).then(|| value.to_owned())
}

/// The interarrival jitter of an RTCP report in seconds, as W3C webrtc-stats has it.
///
/// RTCP has it in RTP timestamp units (RFC 3550 section 6.4.1), so the codec has to be known.
fn jitter_in_seconds(jitter: Option<u32>, clock_rate: Option<u32>) -> Option<f64> {
    let clock_rate = clock_rate.filter(|clock_rate| *clock_rate != 0)?;
    Some(f64::from(jitter?) / f64::from(clock_rate))
}

/// Master statistics accumulator for a peer connection.
///
/// This struct aggregates all category-specific accumulators and provides
/// a unified interface for updating stats and generating snapshots.
///
/// # Design
///
/// The accumulator follows the "incremental accumulation + snapshot" pattern:
/// - Handler code calls methods like `on_rtp_received()` as events occur
/// - The `snapshot()` method produces an immutable `RTCStatsReport`
/// - All timestamps are provided explicitly for deterministic testing
///
/// # Thread Safety
///
/// This struct is not thread-safe. It is designed to be owned by the
/// pipeline context and accessed only from the handler thread.
#[derive(Debug, Default)]
pub(crate) struct RTCStatsAccumulator {
    /// Peer connection level stats.
    pub(crate) peer_connection: PeerConnectionStatsAccumulator,

    /// Transport stats (typically one per peer connection).
    pub(crate) transport: TransportStatsAccumulator,

    /// ICE candidate pairs keyed by pair ID.
    pub(crate) ice_candidate_pairs: HashMap<String, IceCandidatePairAccumulator>,

    /// Local ICE candidates keyed by candidate ID.
    pub(crate) local_candidates: HashMap<String, IceCandidateAccumulator>,

    /// Remote ICE candidates keyed by candidate ID.
    pub(crate) remote_candidates: HashMap<String, IceCandidateAccumulator>,

    /// The selected pair of an ICE generation that a restart replaced. W3C webrtc-stats keeps
    /// it until the transport switches to a pair of the new generation.
    previous_generation_pair: Option<String>,

    /// Certificate stats keyed by fingerprint.
    pub(crate) certificates: HashMap<String, CertificateStatsAccumulator>,

    /// Codec stats keyed by codec ID.
    pub(crate) codecs: HashMap<String, CodecStatsAccumulator>,

    /// Data channel stats keyed by channel ID.
    pub(crate) data_channels: HashMap<RTCDataChannelId, DataChannelStatsAccumulator>,
    /// Closed channels whose statistics are still kept, oldest first.
    pub(crate) closed_data_channels: VecDeque<RTCDataChannelId>,

    /// Inbound RTP stream accumulators keyed by SSRC.
    pub(crate) inbound_rtp_streams: HashMap<SSRC, InboundRtpStreamAccumulator>,

    /// Outbound RTP stream accumulators keyed by SSRC.
    pub(crate) outbound_rtp_streams: HashMap<SSRC, OutboundRtpStreamAccumulator>,

    /// Media source stats keyed by track ID.
    pub(crate) media_sources: HashMap<String, MediaSourceStatsAccumulator>,

    /// Audio playout stats keyed by playout ID.
    pub(crate) audio_playouts: HashMap<String, AudioPlayoutStatsAccumulator>,

    /// Primary SSRC by the RTX SSRC of an inbound stream, for O(1) lookup.
    ///
    /// In these maps an SSRC has the role it was given last. The stats of streams that ended may
    /// name it in another one.
    inbound_rtx_to_primary: HashMap<SSRC, SSRC>,

    /// Primary SSRC by the FEC SSRC of an inbound stream.
    inbound_fec_to_primary: HashMap<SSRC, SSRC>,

    /// Primary SSRC by the RTX SSRC of an outbound stream.
    outbound_rtx_to_primary: HashMap<SSRC, SSRC>,
}

/// Asserts a stats record was stamped with `expected`, ignoring the wall-clock half.
///
/// A [`SystemInstant`] pairs a monotonic instant with a wall-clock reading taken beside it, and
/// `PartialEq` compares both. Rebuilding one in a test — `SystemInstant::now(now)` — reproduces
/// the monotonic half exactly but takes a *fresh* wall-clock reading, so the two are never equal:
/// they differ by however long the test took to get there, typically a few hundred microseconds.
///
/// The monotonic half is the part under test: it says the snapshot stamped the record with the
/// instant the caller supplied rather than one it went and read. Recover it via the round-trip
/// `instant(duration_since_unix_epoch())`, which cancels the anchor and returns the instant the
/// `SystemInstant` was built from.
#[cfg(test)]
pub(crate) fn assert_stamped_at(stamp: shared::time::SystemInstant, expected: Instant) {
    assert_eq!(
        stamp.instant(stamp.duration_since_unix_epoch()),
        expected,
        "stats must be stamped with the caller's instant"
    );
}

impl RTCStatsAccumulator {
    /// Creates a new empty stats accumulator.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Creates a snapshot of all accumulated stats at the given timestamp.
    ///
    /// This method iterates through all accumulators and produces an
    /// immutable `RTCStatsReport` containing all current statistics.
    ///
    /// # Parameters
    ///
    /// * `now` - The timestamp to use for all stats in the report
    ///
    /// # Returns
    ///
    /// An `RTCStatsReport` containing snapshots of all accumulated stats.
    pub(crate) fn snapshot(&self, now: Instant) -> RTCStatsReport {
        let mut entries = Vec::new();

        // Peer connection stats
        entries.push(RTCStatsReportEntry::PeerConnection(
            self.peer_connection.snapshot(now),
        ));

        // Transport stats
        entries.push(RTCStatsReportEntry::Transport(self.transport.snapshot(now)));

        // ICE candidate pair stats
        for (id, pair) in &self.ice_candidate_pairs {
            entries.push(RTCStatsReportEntry::IceCandidatePair(
                pair.snapshot(now, id),
            ));
        }

        // Local ICE candidate stats
        for (id, candidate) in &self.local_candidates {
            entries.push(RTCStatsReportEntry::LocalCandidate(
                candidate.snapshot_local(now, id),
            ));
        }

        // Remote ICE candidate stats
        for (id, candidate) in &self.remote_candidates {
            entries.push(RTCStatsReportEntry::RemoteCandidate(
                candidate.snapshot_remote(now, id),
            ));
        }

        // Certificate stats
        for (id, cert) in &self.certificates {
            entries.push(RTCStatsReportEntry::Certificate(cert.snapshot(now, id)));
        }

        // Codec stats
        for (id, codec) in &self.codecs {
            entries.push(RTCStatsReportEntry::Codec(codec.snapshot(now, id)));
        }

        // Data channel stats
        for (id, channel) in &self.data_channels {
            entries.push(RTCStatsReportEntry::DataChannel(
                channel.snapshot(now, format!("RTCDataChannel_{}", id.0)),
            ));
        }

        // Inbound RTP stream stats
        for (ssrc, stream) in &self.inbound_rtp_streams {
            let id = format!("RTCInboundRTPStream_{}_{}", stream.kind, ssrc);
            entries.push(RTCStatsReportEntry::InboundRtp(stream.snapshot(now, &id)));
            // Also add remote outbound stats derived from RTCP SR
            entries.extend(
                stream
                    .snapshot_remote(now)
                    .map(RTCStatsReportEntry::RemoteOutboundRtp),
            );
        }

        // Outbound RTP stream stats
        for (ssrc, stream) in &self.outbound_rtp_streams {
            let id = format!("RTCOutboundRTPStream_{}_{}", stream.kind, ssrc);
            entries.push(RTCStatsReportEntry::OutboundRtp(stream.snapshot(now, &id)));
            // Also add remote inbound stats derived from RTCP RR
            entries.extend(
                stream
                    .snapshot_remote(now)
                    .map(RTCStatsReportEntry::RemoteInboundRtp),
            );
        }

        // Media source stats
        for (id, source) in &self.media_sources {
            match source.kind {
                RtpCodecKind::Audio => {
                    entries.push(RTCStatsReportEntry::AudioSource(
                        source.snapshot_audio(now, id),
                    ));
                }
                RtpCodecKind::Video => {
                    entries.push(RTCStatsReportEntry::VideoSource(
                        source.snapshot_video(now, id),
                    ));
                }
                _ => {}
            }
        }

        // Audio playout stats
        for (id, playout) in &self.audio_playouts {
            entries.push(RTCStatsReportEntry::AudioPlayout(playout.snapshot(now, id)));
        }

        RTCStatsReport::new(entries)
    }

    /// Creates a snapshot of stats based on the provided selector.
    ///
    /// This method implements the W3C stats selection algorithm:
    /// - If selector is None, returns all stats
    /// - If selector is Sender, returns outbound RTP streams for that sender
    ///   and all stats referenced by those streams
    /// - If selector is Receiver, returns inbound RTP streams for that receiver
    ///   and all stats referenced by those streams
    ///
    /// # Parameters
    ///
    /// * `now` - The timestamp to use for all stats in the report
    /// * `selector` - Controls which statistics are included
    ///
    /// # Returns
    ///
    /// An `RTCStatsReport` containing the selected statistics.
    pub(crate) fn snapshot_with_selector(
        &self,
        now: Instant,
        selector: StatsSelector,
    ) -> RTCStatsReport {
        match selector {
            StatsSelector::None => self.snapshot(now),
            StatsSelector::Sender(sender_id) => self.snapshot_for_sender(now, sender_id.into()),
            StatsSelector::Receiver(receiver_id) => {
                self.snapshot_for_receiver(now, receiver_id.into())
            }
        }
    }

    /// Creates a snapshot for a specific sender (outbound streams).
    fn snapshot_for_sender(
        &self,
        now: Instant,
        transceiver_id: RTCRtpTransceiverId,
    ) -> RTCStatsReport {
        use std::collections::HashSet;

        let mut entries = Vec::new();
        let mut referenced_codec_ids = HashSet::new();
        let mut has_streams = false;

        // Collect outbound RTP streams for this sender
        for (ssrc, stream) in &self.outbound_rtp_streams {
            if stream.transceiver_id == transceiver_id {
                has_streams = true;
                let id = format!("RTCOutboundRTPStream_{}_{}", stream.kind, ssrc);
                entries.push(RTCStatsReportEntry::OutboundRtp(stream.snapshot(now, &id)));
                // Also add remote inbound stats derived from RTCP RR
                entries.extend(
                    stream
                        .snapshot_remote(now)
                        .map(RTCStatsReportEntry::RemoteInboundRtp),
                );
                // Track referenced codec
                if !stream.codec_id.is_empty() {
                    referenced_codec_ids.insert(stream.codec_id.clone());
                }
            }
        }

        // Add referenced stats if we have any streams
        if has_streams {
            // Transport stats (always included as streams reference it)
            entries.push(RTCStatsReportEntry::Transport(self.transport.snapshot(now)));

            // Referenced codec stats
            for (id, codec) in &self.codecs {
                if referenced_codec_ids.contains(id) {
                    entries.push(RTCStatsReportEntry::Codec(codec.snapshot(now, id)));
                }
            }

            // ICE candidate pair stats (referenced by transport)
            for (id, pair) in &self.ice_candidate_pairs {
                entries.push(RTCStatsReportEntry::IceCandidatePair(
                    pair.snapshot(now, id),
                ));
            }

            // Local ICE candidate stats
            for (id, candidate) in &self.local_candidates {
                entries.push(RTCStatsReportEntry::LocalCandidate(
                    candidate.snapshot_local(now, id),
                ));
            }

            // Remote ICE candidate stats
            for (id, candidate) in &self.remote_candidates {
                entries.push(RTCStatsReportEntry::RemoteCandidate(
                    candidate.snapshot_remote(now, id),
                ));
            }

            // Certificate stats (referenced by transport)
            for (id, cert) in &self.certificates {
                entries.push(RTCStatsReportEntry::Certificate(cert.snapshot(now, id)));
            }
        }

        RTCStatsReport::new(entries)
    }

    /// Creates a snapshot for a specific receiver (inbound streams).
    fn snapshot_for_receiver(
        &self,
        now: Instant,
        transceiver_id: RTCRtpTransceiverId,
    ) -> RTCStatsReport {
        use std::collections::HashSet;

        let mut entries = Vec::new();
        let mut referenced_codec_ids = HashSet::new();
        let mut has_streams = false;

        // Collect inbound RTP streams for this receiver
        for (ssrc, stream) in &self.inbound_rtp_streams {
            if stream.transceiver_id == transceiver_id {
                has_streams = true;
                let id = format!("RTCInboundRTPStream_{}_{}", stream.kind, ssrc);
                entries.push(RTCStatsReportEntry::InboundRtp(stream.snapshot(now, &id)));
                // Also add remote outbound stats derived from RTCP SR
                entries.extend(
                    stream
                        .snapshot_remote(now)
                        .map(RTCStatsReportEntry::RemoteOutboundRtp),
                );
                // Track referenced codec
                if !stream.codec_id.is_empty() {
                    referenced_codec_ids.insert(stream.codec_id.clone());
                }
            }
        }

        // Add referenced stats if we have any streams
        if has_streams {
            // Transport stats (always included as streams reference it)
            entries.push(RTCStatsReportEntry::Transport(self.transport.snapshot(now)));

            // Referenced codec stats
            for (id, codec) in &self.codecs {
                if referenced_codec_ids.contains(id) {
                    entries.push(RTCStatsReportEntry::Codec(codec.snapshot(now, id)));
                }
            }

            // ICE candidate pair stats (referenced by transport)
            for (id, pair) in &self.ice_candidate_pairs {
                entries.push(RTCStatsReportEntry::IceCandidatePair(
                    pair.snapshot(now, id),
                ));
            }

            // Local ICE candidate stats
            for (id, candidate) in &self.local_candidates {
                entries.push(RTCStatsReportEntry::LocalCandidate(
                    candidate.snapshot_local(now, id),
                ));
            }

            // Remote ICE candidate stats
            for (id, candidate) in &self.remote_candidates {
                entries.push(RTCStatsReportEntry::RemoteCandidate(
                    candidate.snapshot_remote(now, id),
                ));
            }

            // Certificate stats (referenced by transport)
            for (id, cert) in &self.certificates {
                entries.push(RTCStatsReportEntry::Certificate(cert.snapshot(now, id)));
            }
        }

        RTCStatsReport::new(entries)
    }

    // ========================================================================
    // Convenience methods for updating stats
    // ========================================================================

    /// Gets or creates an inbound stream accumulator for the given SSRC.
    ///
    /// # Parameters
    ///
    /// * `ssrc` - The SSRC identifier for this stream
    /// * `kind` - The media kind (audio/video)
    /// * `track_identifier` - The track identifier from MediaStreamTrack
    /// * `mid` - The media stream identification tag from SDP
    /// * `rtx_ssrc` - The RTX SSRC for retransmissions (if available)
    /// * `fec_ssrc` - The FEC SSRC for forward error correction (if available)
    /// * `transceiver_id` - The transceiver ID that owns this stream
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn get_or_create_inbound_rtp_streams(
        &mut self,
        ssrc: SSRC,
        kind: RtpCodecKind,
        track_identifier: &str,
        mid: &str,
        rtx_ssrc: Option<u32>,
        fec_ssrc: Option<u32>,
        transceiver_id: RTCRtpTransceiverId,
    ) -> &mut InboundRtpStreamAccumulator {
        self.set_inbound_roles(ssrc, rtx_ssrc, fec_ssrc);

        let transport_id = self.transport.transport_id.clone();
        self.inbound_rtp_streams
            .entry(ssrc)
            .and_modify(|stream| {
                // The stream may have been given to another track. Its counters go on.
                stream.kind = kind;
                stream.track_identifier = track_identifier.to_string();
                stream.mid = mid.to_string();
                stream.rtx_ssrc = rtx_ssrc;
                stream.fec_ssrc = fec_ssrc;
                stream.transceiver_id = transceiver_id;
            })
            .or_insert_with(|| InboundRtpStreamAccumulator {
                ssrc,
                kind,
                transport_id,
                track_identifier: track_identifier.to_string(),
                mid: mid.to_string(),
                rtx_ssrc,
                fec_ssrc,
                transceiver_id,
                ..Default::default()
            })
    }

    /// Describes an inbound stream as the last negotiation has it, if the stream has an accumulator:
    /// the track it now belongs to and the streams that repair it.
    pub(crate) fn update_inbound_rtp_stream(
        &mut self,
        ssrc: SSRC,
        track_identifier: &str,
        rtx_ssrc: Option<SSRC>,
        fec_ssrc: Option<SSRC>,
    ) {
        let Some(stream) = self.inbound_rtp_streams.get_mut(&ssrc) else {
            return;
        };
        stream.track_identifier = track_identifier.to_string();
        stream.rtx_ssrc = rtx_ssrc;
        stream.fec_ssrc = fec_ssrc;
        self.set_inbound_roles(ssrc, rtx_ssrc, fec_ssrc);
    }

    /// Records what the SSRCs of an inbound stream are for, in place of what they were for before.
    fn set_inbound_roles(&mut self, ssrc: SSRC, rtx_ssrc: Option<SSRC>, fec_ssrc: Option<SSRC>) {
        for ssrc in [Some(ssrc), rtx_ssrc, fec_ssrc].into_iter().flatten() {
            self.inbound_rtx_to_primary.remove(&ssrc);
            self.inbound_fec_to_primary.remove(&ssrc);
        }
        if let Some(rtx) = rtx_ssrc {
            self.inbound_rtx_to_primary.insert(rtx, ssrc);
        }
        if let Some(fec) = fec_ssrc {
            self.inbound_fec_to_primary.insert(fec, ssrc);
        }
    }

    /// Removes the accumulator of an inbound stream whose SSRC another one replaced.
    pub(crate) fn remove_inbound_rtp_stream(&mut self, ssrc: SSRC) {
        self.inbound_rtp_streams.remove(&ssrc);
        self.inbound_rtx_to_primary
            .retain(|_, primary| *primary != ssrc);
        self.inbound_fec_to_primary
            .retain(|_, primary| *primary != ssrc);
    }

    /// Removes the accumulators of the streams that are neither received nor sent any more.
    pub(crate) fn retain_rtp_streams(
        &mut self,
        is_received: impl Fn(SSRC) -> bool,
        is_sent: impl Fn(RTCRtpTransceiverId, SSRC) -> bool,
    ) {
        let (inbound, outbound) = (
            &mut self.inbound_rtp_streams,
            &mut self.outbound_rtp_streams,
        );
        inbound.retain(|ssrc, _| is_received(*ssrc));
        outbound.retain(|ssrc, stream| is_sent(stream.transceiver_id, *ssrc));
        // A stream that stays may have another repair stream now.
        self.inbound_rtx_to_primary.retain(|rtx, primary| {
            let received = inbound.get(primary).and_then(|stream| stream.rtx_ssrc);
            received == Some(*rtx)
        });
        self.outbound_rtx_to_primary.retain(|rtx, primary| {
            let sent = outbound.get(primary).and_then(|stream| stream.rtx_ssrc);
            sent == Some(*rtx)
        });
        self.inbound_fec_to_primary.retain(|fec, primary| {
            let received = inbound.get(primary).and_then(|stream| stream.fec_ssrc);
            received == Some(*fec)
        });
    }

    /// Gets or creates an outbound stream accumulator for the given SSRC.
    ///
    /// # Parameters
    ///
    /// * `ssrc` - The SSRC identifier for this stream
    /// * `kind` - The media kind (audio/video)
    /// * `mid` - The media stream identification tag from SDP
    /// * `rid` - The RTP stream ID for simulcast (if there is one)
    /// * `encoding_index` - The index of this encoding in the simulcast layer order
    /// * `rtx_ssrc` - The RTX SSRC for retransmissions (if available)
    /// * `transceiver_id` - The transceiver ID that owns this stream
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn get_or_create_outbound_rtp_streams(
        &mut self,
        ssrc: SSRC,
        kind: RtpCodecKind,
        mid: &str,
        rid: Option<&str>,
        encoding_index: u32,
        rtx_ssrc: Option<u32>,
        transceiver_id: RTCRtpTransceiverId,
    ) -> &mut OutboundRtpStreamAccumulator {
        // It is media now, also if it was the RTX stream of one that still has stats.
        self.outbound_rtx_to_primary.remove(&ssrc);
        if let Some(rtx) = rtx_ssrc {
            self.outbound_rtx_to_primary.insert(rtx, ssrc);
        }

        self.outbound_rtp_streams
            .entry(ssrc)
            .and_modify(|stream| {
                // The stream may have been given to another sender. Its counters go on.
                stream.kind = kind;
                stream.mid = mid.to_string();
                stream.rid = rid.unwrap_or_default().to_string();
                stream.encoding_index = encoding_index;
                stream.rtx_ssrc = rtx_ssrc;
                stream.transceiver_id = transceiver_id;
            })
            .or_insert_with(|| OutboundRtpStreamAccumulator {
                ssrc,
                kind,
                transport_id: self.transport.transport_id.clone(),
                mid: mid.to_string(),
                rid: rid.unwrap_or_default().to_string(),
                encoding_index,
                rtx_ssrc,
                transceiver_id,
                active: true,
                ..Default::default()
            })
    }

    /// Gets or creates a data channel accumulator.
    ///
    /// # Parameters
    ///
    /// * `id` - The data channel identifier
    /// * `label` - The label assigned to the data channel
    /// * `protocol` - The sub-protocol name
    pub(crate) fn get_or_create_data_channel(
        &mut self,
        id: RTCDataChannelId,
        label: &str,
        protocol: &str,
    ) -> &mut DataChannelStatsAccumulator {
        self.data_channels
            .entry(id)
            .or_insert_with(|| DataChannelStatsAccumulator {
                // The wire value is filled in by `set_data_channel_stream_id` once the SCTP
                // connected procedure assigns one; the map itself is keyed by handle, so an
                // accumulator can exist before then.
                data_channel_identifier: None,
                label: label.to_string(),
                protocol: protocol.to_string(),
                ..Default::default()
            })
    }

    /// Records that a data channel closed, and counts it in the peer connection's
    /// `dataChannelsClosed` if it was open: W3C webrtc-stats counts only the channels that left
    /// the "open" state, so `dataChannelsOpened - dataChannelsClosed` is the number still open.
    /// A channel closed before it opened, or whose DCEP handshake timed out, is not counted.
    ///
    /// Keeps the channel's final statistics for
    /// [`MAX_CLOSED_DATA_CHANNEL_STATS`] channels at most: a peer can open and close channels
    /// without end, each with a label and protocol of up to 64 KiB. Label and protocol are cut to
    /// [`MAX_CLOSED_DATA_CHANNEL_LABEL`] bytes.
    pub(crate) fn on_data_channel_closed(
        &mut self,
        id: RTCDataChannelId,
        label: &str,
        protocol: &str,
    ) {
        let dc = self.get_or_create_data_channel(id, "", "");
        if dc.state == RTCDataChannelState::Closed {
            return;
        }
        let was_open = dc.state == RTCDataChannelState::Open;
        dc.on_state_changed(RTCDataChannelState::Closed);
        dc.label = truncated(label, MAX_CLOSED_DATA_CHANNEL_LABEL);
        dc.protocol = truncated(protocol, MAX_CLOSED_DATA_CHANNEL_LABEL);
        if was_open {
            self.peer_connection.on_data_channel_closed();
        }
        self.closed_data_channels.push_back(id);
        while self.closed_data_channels.len() > MAX_CLOSED_DATA_CHANNEL_STATS {
            if let Some(oldest) = self.closed_data_channels.pop_front() {
                self.data_channels.remove(&oldest);
            }
        }
    }

    /// Records the SCTP stream identifier a data channel was assigned.
    ///
    /// The accumulator is keyed by the channel's handle, which exists from creation, but
    /// `data_channel_identifier` is the W3C-defined *wire* value and is only known once the
    /// SCTP connected procedure assigns one (RFC 8832 section 6). This fills it in at that
    /// point; until then it is `None`.
    pub(crate) fn set_data_channel_stream_id(&mut self, id: RTCDataChannelId, stream_id: StreamId) {
        if let Some(dc) = self.data_channels.get_mut(&id) {
            dc.data_channel_identifier = Some(stream_id);
        }
    }

    /// Gets or creates an ICE candidate pair accumulator.
    pub(crate) fn get_or_create_candidate_pair(
        &mut self,
        local_id: &str,
        remote_id: &str,
    ) -> &mut IceCandidatePairAccumulator {
        self.ice_candidate_pairs
            .entry(format!("RTCIceCandidatePair_{}_{}", local_id, remote_id))
            .or_insert_with(|| IceCandidatePairAccumulator {
                transport_id: self.transport.transport_id.clone(),
                local_candidate_id: IceCandidateAccumulator::generate_local_id(local_id),
                remote_candidate_id: IceCandidateAccumulator::generate_remote_id(remote_id),
                ..Default::default()
            })
    }

    /// Registers a local ICE candidate, gathered from `url` if it came from a STUN or TURN server.
    pub(crate) fn register_local_candidate(
        &mut self,
        candidate: &RTCIceCandidate,
        username_fragment: &str,
        url: Option<&str>,
    ) {
        let accumulator = IceCandidateAccumulator::new(
            self.transport.transport_id.clone(),
            candidate,
            username_fragment,
            url,
        );
        self.local_candidates.insert(
            IceCandidateAccumulator::generate_local_id(&candidate.id),
            accumulator,
        );
    }

    /// Registers a remote ICE candidate the application supplied, in a remote description or
    /// with `add_remote_candidate`, unless it is already registered.
    ///
    /// The application now knows the candidate's address, so remote candidates learned from the
    /// network with the same address report it from here on (W3C webrtc-stats, `address`).
    pub(crate) fn register_remote_candidate(
        &mut self,
        candidate: &RTCIceCandidate,
        username_fragment: &str,
    ) {
        if !candidate.address.is_empty() {
            for learned in self.remote_candidates.values_mut() {
                if learned.learned_address.as_deref() == Some(candidate.address.as_str()) {
                    learned.address = learned.learned_address.take();
                }
            }
        }
        self.insert_remote_candidate(candidate, username_fragment, false);
    }

    /// Registers a remote ICE candidate the ICE agent learned from the network, such as a
    /// peer-reflexive candidate, unless it is already registered.
    ///
    /// Its address stays out of stats until the application supplies a candidate with that
    /// address: by default a remote candidate's address MUST be null (W3C webrtc-stats,
    /// `address`), which matters most for peer-reflexive candidates.
    pub(crate) fn register_learned_remote_candidate(
        &mut self,
        candidate: &RTCIceCandidate,
        username_fragment: &str,
    ) {
        let supplied = self
            .remote_candidates
            .values()
            .any(|known| known.address.as_deref() == Some(candidate.address.as_str()));
        self.insert_remote_candidate(candidate, username_fragment, !supplied);
    }

    fn insert_remote_candidate(
        &mut self,
        candidate: &RTCIceCandidate,
        username_fragment: &str,
        hide_address: bool,
    ) {
        let transport_id = &self.transport.transport_id;
        self.remote_candidates
            .entry(IceCandidateAccumulator::generate_remote_id(&candidate.id))
            .or_insert_with(|| {
                let mut accumulator = IceCandidateAccumulator::new(
                    transport_id.clone(),
                    candidate,
                    username_fragment,
                    None,
                );
                if hide_address {
                    accumulator.learned_address = accumulator.address.take();
                }
                accumulator
            });
    }

    /// Applies an ICE restart to the candidate and pair stats (W3C webrtc-stats, lifetimes of
    /// `candidate-pair`, `local-candidate` and `remote-candidate`).
    ///
    /// Every pair but `current_pair` is deleted now; `current_pair` is deleted once a pair of
    /// the new generation is selected. A candidate is deleted once it is no longer one of the
    /// agent's candidates (`live_local` and `live_remote`, by stats id) nor in a remaining pair.
    /// Local candidates the restart keeps take the new `local_username_fragment`.
    pub(crate) fn on_ice_restart(
        &mut self,
        current_pair: Option<&str>,
        live_local: &HashSet<String>,
        live_remote: &HashSet<String>,
        local_username_fragment: &str,
    ) {
        self.ice_candidate_pairs
            .retain(|key, _| Some(key.as_str()) == current_pair);
        self.previous_generation_pair = current_pair
            .filter(|key| self.ice_candidate_pairs.contains_key(*key))
            .map(str::to_owned);
        self.delete_unused_candidates(live_local, live_remote);
        for (id, candidate) in &mut self.local_candidates {
            if live_local.contains(id) {
                candidate.username_fragment = local_username_fragment.to_owned();
            }
        }
    }

    /// Deletes the previous generation's selected pair, if any, now that `selected_pair` of the
    /// new generation carries the transport, and the candidates that only it still used.
    pub(crate) fn on_new_generation_pair_selected(
        &mut self,
        selected_pair: &str,
        live_local: &HashSet<String>,
        live_remote: &HashSet<String>,
    ) {
        let Some(previous) = self.previous_generation_pair.take() else {
            return;
        };
        if previous != selected_pair {
            self.ice_candidate_pairs.remove(&previous);
            self.delete_unused_candidates(live_local, live_remote);
        }
    }

    /// The stats ids of `agent`'s current local and remote candidates.
    pub(crate) fn live_candidate_ids(agent: &Agent) -> (HashSet<String>, HashSet<String>) {
        (
            agent
                .get_local_candidates()
                .iter()
                .map(|c| IceCandidateAccumulator::generate_local_id(c.id()))
                .collect(),
            agent
                .get_remote_candidates()
                .iter()
                .map(|c| IceCandidateAccumulator::generate_remote_id(c.id()))
                .collect(),
        )
    }

    fn delete_unused_candidates(
        &mut self,
        live_local: &HashSet<String>,
        live_remote: &HashSet<String>,
    ) {
        let (used_local, used_remote): (HashSet<String>, HashSet<String>) = self
            .ice_candidate_pairs
            .values()
            .map(|pair| {
                (
                    pair.local_candidate_id.clone(),
                    pair.remote_candidate_id.clone(),
                )
            })
            .unzip();
        self.local_candidates
            .retain(|id, _| live_local.contains(id) || used_local.contains(id));
        self.remote_candidates
            .retain(|id, _| live_remote.contains(id) || used_remote.contains(id));
    }

    /// Registers a certificate.
    pub(crate) fn register_certificate(
        &mut self,
        fingerprint: String,
        cert: CertificateStatsAccumulator,
    ) {
        self.certificates.insert(fingerprint, cert);
    }

    /// Gets or creates a media source accumulator.
    pub(crate) fn get_or_create_media_source(
        &mut self,
        track_id: &str,
        kind: RtpCodecKind,
    ) -> &mut MediaSourceStatsAccumulator {
        self.media_sources
            .entry(track_id.to_string())
            .or_insert_with(|| MediaSourceStatsAccumulator {
                track_identifier: track_id.to_string(),
                kind,
                ..Default::default()
            })
    }

    /// Gets or creates an audio playout accumulator.
    pub(crate) fn get_or_create_audio_playout(
        &mut self,
        playout_id: &str,
    ) -> &mut AudioPlayoutStatsAccumulator {
        self.audio_playouts
            .entry(playout_id.to_string())
            .or_insert_with(|| AudioPlayoutStatsAccumulator {
                kind: RtpCodecKind::Audio,
                ..Default::default()
            })
    }

    /// Tracks an RTX packet sent for an outbound stream.
    ///
    /// It counts as sent by the stream it repairs: W3C webrtc-stats has retransmissions be a subset
    /// of `packetsSent` and `bytesSent`, also those with an SSRC of their own.
    ///
    /// Returns `true` if the RTX packet was tracked, `false` if no matching stream found.
    pub(crate) fn on_rtx_packet_sent_if_rtx(
        &mut self,
        rtx_ssrc: SSRC,
        header_bytes: usize,
        payload_bytes: usize,
        now: Instant,
    ) -> bool {
        if let Some(primary_ssrc) = self.outbound_rtx_to_primary.get(&rtx_ssrc)
            && let Some(stream) = self.outbound_rtp_streams.get_mut(primary_ssrc)
            && stream.rtx_ssrc == Some(rtx_ssrc)
        {
            stream.on_rtp_sent(header_bytes, payload_bytes, now);
            stream.on_rtx_sent(payload_bytes);
            return true;
        }
        false
    }

    /// Tracks an RTX packet received for an inbound stream.
    ///
    /// Call this when an RTP packet is received with an SSRC that matches
    /// a stream's `rtx_ssrc`. This updates the retransmission stats.
    ///
    /// Returns `true` if the RTX packet was tracked, `false` if no matching stream found.
    pub(crate) fn on_rtx_packet_received_if_rtx(
        &mut self,
        rtx_ssrc: SSRC,
        payload_bytes: usize,
    ) -> bool {
        if let Some(primary_ssrc) = self.inbound_rtx_to_primary.get(&rtx_ssrc)
            && let Some(stream) = self.inbound_rtp_streams.get_mut(primary_ssrc)
            && stream.rtx_ssrc == Some(rtx_ssrc)
        {
            stream.on_rtx_received(payload_bytes);
            return true;
        }
        false
    }

    /// Tracks a FEC packet received for an inbound stream.
    ///
    /// Call this when an RTP packet is received with an SSRC that matches
    /// a stream's `fec_ssrc`. This updates the FEC stats.
    ///
    /// Returns `true` if the FEC packet was tracked, `false` if no matching stream found.
    pub(crate) fn on_fec_packet_received_if_fec(
        &mut self,
        fec_ssrc: SSRC,
        payload_bytes: usize,
    ) -> bool {
        if let Some(primary_ssrc) = self.inbound_fec_to_primary.get(&fec_ssrc)
            && let Some(stream) = self.inbound_rtp_streams.get_mut(primary_ssrc)
            && stream.fec_ssrc == Some(fec_ssrc)
        {
            stream.on_fec_received(payload_bytes);
            return true;
        }
        false
    }

    // ========================================================================
    // Application-provided stats updates
    // ========================================================================

    /// Updates decoder stats for an inbound video stream.
    pub(crate) fn update_decoder_stats(&mut self, ssrc: SSRC, stats: DecoderStatsUpdate) {
        if let Some(stream) = self.inbound_rtp_streams.get_mut(&ssrc) {
            stream.decoder_stats = Some(stats);
        }
    }

    /// Updates encoder stats for an outbound video stream.
    pub(crate) fn update_encoder_stats(&mut self, ssrc: SSRC, stats: EncoderStatsUpdate) {
        if let Some(stream) = self.outbound_rtp_streams.get_mut(&ssrc) {
            stream.encoder_stats = Some(stats);
        }
    }

    /// Updates audio receiver stats for an inbound audio stream.
    pub(crate) fn update_audio_receiver_stats(
        &mut self,
        ssrc: SSRC,
        stats: AudioReceiverStatsUpdate,
    ) {
        if let Some(stream) = self.inbound_rtp_streams.get_mut(&ssrc) {
            stream.audio_receiver_stats = Some(stats);
        }
    }

    /// Updates audio source stats.
    pub(crate) fn update_audio_source_stats(
        &mut self,
        track_id: &str,
        stats: AudioSourceStatsUpdate,
    ) {
        if let Some(source) = self.media_sources.get_mut(track_id) {
            source.audio_level = Some(stats.audio_level);
            source.total_audio_energy = Some(stats.total_audio_energy);
            source.total_samples_duration = Some(stats.total_samples_duration);
            source.echo_return_loss = Some(stats.echo_return_loss);
            source.echo_return_loss_enhancement = Some(stats.echo_return_loss_enhancement);
        }
    }

    /// Updates video source stats.
    pub(crate) fn update_video_source_stats(
        &mut self,
        track_id: &str,
        stats: VideoSourceStatsUpdate,
    ) {
        if let Some(source) = self.media_sources.get_mut(track_id) {
            source.width = Some(stats.width);
            source.height = Some(stats.height);
            source.frames = Some(stats.frames);
            source.frames_per_second = Some(stats.frames_per_second);
        }
    }

    /// Updates audio playout stats.
    pub(crate) fn update_audio_playout_stats(
        &mut self,
        playout_id: &str,
        stats: AudioPlayoutStatsUpdate,
    ) {
        if let Some(playout) = self.audio_playouts.get_mut(playout_id) {
            playout.synthesized_samples_duration = stats.synthesized_samples_duration;
            playout.synthesized_samples_events = stats.synthesized_samples_events;
            playout.total_samples_duration = stats.total_samples_duration;
            playout.total_playout_delay = stats.total_playout_delay;
            playout.total_samples_count = stats.total_samples_count;
        }
    }

    /// Updates STUN transaction stats from the ice agent's CandidatePairStats to the RTC accumulator.
    ///
    /// This method merges the STUN-level stats (requests, responses, RTT) from the ice agent
    /// with the application-level stats (packets, bytes) tracked at the RTC layer.
    ///
    /// # Parameters
    ///
    /// * `local_id` - The local candidate ID of the pair to sync
    /// * `remote_id` - The remote candidate ID of the pair to sync
    /// * `cp_stats` - The ice agent's stats for that candidate pair
    pub(crate) fn update_ice_agent_stats(
        &mut self,
        local_id: &str,
        remote_id: &str,
        cp_stats: &CandidatePairStats,
    ) {
        let pair = self.get_or_create_candidate_pair(local_id, remote_id);
        pair.state = cp_stats.state.into();
        // The selected pair is marked nominated when it is selected; keep that.
        pair.nominated |= cp_stats.nominated;
        pair.requests_sent = cp_stats.requests_sent;
        pair.requests_received = cp_stats.requests_received;
        pair.responses_sent = cp_stats.responses_sent;
        pair.responses_received = cp_stats.responses_received;
        pair.consent_requests_sent = cp_stats.consent_requests_sent;
        pair.total_round_trip_time = cp_stats.total_round_trip_time;
        pair.current_round_trip_time =
            (cp_stats.responses_received != 0).then_some(cp_stats.current_round_trip_time);
    }

    // ========================================================================
    // Codec stats methods
    // ========================================================================

    /// Registers a codec for an inbound RTP stream and sets the codec_id.
    ///
    /// Per W3C spec, codecs are only exposed when referenced by an RTP stream.
    /// This method registers the codec (if not already registered) and links it
    /// to the inbound RTP stream.
    ///
    /// # Parameters
    ///
    /// * `ssrc` - The SSRC of the inbound RTP stream
    /// * `codec` - The codec information
    /// * `payload_type` - The payload type for this codec
    pub(crate) fn register_inbound_codec(
        &mut self,
        ssrc: SSRC,
        codec: &RTCRtpCodec,
        payload_type: PayloadType,
    ) {
        let transport_id = self.transport.transport_id.clone();
        let codec_id = CodecStatsAccumulator::generate_id(
            &transport_id,
            CodecDirection::Receive,
            payload_type,
        );

        // Register the codec if not already present
        self.codecs.entry(codec_id.clone()).or_insert_with(|| {
            CodecStatsAccumulator::from_codec(&transport_id, codec, payload_type)
        });

        // Link the codec to the inbound RTP stream
        if let Some(stream) = self.inbound_rtp_streams.get_mut(&ssrc) {
            stream.codec_id = codec_id;
            stream.clock_rate = Some(codec.clock_rate);
        }
    }

    /// Registers a codec for an outbound RTP stream and sets the codec_id.
    ///
    /// Per W3C spec, codecs are only exposed when referenced by an RTP stream.
    /// This method registers the codec (if not already registered) and links it
    /// to the outbound RTP stream.
    ///
    /// # Parameters
    ///
    /// * `ssrc` - The SSRC of the outbound RTP stream
    /// * `codec` - The codec information
    /// * `payload_type` - The payload type for this codec
    pub(crate) fn register_outbound_codec(
        &mut self,
        ssrc: SSRC,
        codec: &RTCRtpCodec,
        payload_type: PayloadType,
    ) {
        let transport_id = self.transport.transport_id.clone();
        let codec_id =
            CodecStatsAccumulator::generate_id(&transport_id, CodecDirection::Send, payload_type);

        // Register the codec if not already present
        self.codecs.entry(codec_id.clone()).or_insert_with(|| {
            CodecStatsAccumulator::from_codec(&transport_id, codec, payload_type)
        });

        // Link the codec to the outbound RTP stream
        if let Some(stream) = self.outbound_rtp_streams.get_mut(&ssrc) {
            stream.codec_id = codec_id;
            stream.clock_rate = Some(codec.clock_rate);
        }
    }

    /// Removes codecs that are no longer referenced by any RTP stream.
    ///
    /// Per W3C spec, when there is no longer any reference to an RTCCodecStats,
    /// the stats object should be deleted.
    pub(crate) fn cleanup_unreferenced_codecs(&mut self) {
        // Collect all referenced codec IDs
        let mut referenced: std::collections::HashSet<String> = std::collections::HashSet::new();

        for stream in self.inbound_rtp_streams.values() {
            if !stream.codec_id.is_empty() {
                referenced.insert(stream.codec_id.clone());
            }
        }

        for stream in self.outbound_rtp_streams.values() {
            if !stream.codec_id.is_empty() {
                referenced.insert(stream.codec_id.clone());
            }
        }

        // Remove codecs that are not referenced
        self.codecs.retain(|id, _| referenced.contains(id));
    }
}
