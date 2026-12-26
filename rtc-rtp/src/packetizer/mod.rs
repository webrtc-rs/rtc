#[cfg(test)]
mod packetizer_test;

use crate::{extension::abs_send_time_extension::*, header::*, packet::*, sequence::*};
use shared::{
    error::{Error, Result},
    marshal::Marshal,
    time::SystemInstant,
};

use bytes::Bytes;
use std::fmt;
use std::time::Instant;

/// One encoded frame, as [`Payloader::payload_frames`] takes it and
/// [`Depacketizer::depacketize_frames`] returns it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Frame {
    /// The encoded data.
    pub data: Bytes,
    /// The units of the RTP clock from this frame to the next one.
    pub samples: u32,
}

impl Frame {
    /// A frame that the next one follows after `samples` units of the RTP clock.
    pub fn new(data: Bytes, samples: u32) -> Self {
        Self { data, samples }
    }
}

/// Payloader payloads a byte array for use as rtp.Packet payloads
pub trait Payloader: Send + Sync + fmt::Debug {
    /// Splits one encoded frame into payloads no larger than `mtu`.
    ///
    /// # Errors
    ///
    /// Fails if the frame is malformed for this codec, or `mtu` is too small to make progress.
    fn payload(&mut self, mtu: usize, b: &Bytes) -> Result<Vec<Bytes>>;
    /// Makes payloads no larger than `mtu` from the first of `frames`, and returns how many
    /// frames they hold: either one payload with one or more whole frames, or the fragments of
    /// one frame.
    ///
    /// All of the payloads are sent with the timestamp of the first frame, so a payloader that
    /// puts several frames in one has to stop where the format can't carry their timing. The
    /// caller calls this again for the frames that are left.
    ///
    /// By default every frame has payloads of its own, from [`payload`](Self::payload).
    ///
    /// # Errors
    ///
    /// Fails like [`payload`](Self::payload).
    fn payload_frames(&mut self, mtu: usize, frames: &[Frame]) -> Result<(usize, Vec<Bytes>)> {
        match frames.first() {
            Some(frame) => Ok((1, self.payload(mtu, &frame.data)?)),
            None => Ok((0, vec![])),
        }
    }
    /// Like [`payload_frames`](Self::payload_frames), with the RTP `timestamp` of the first frame
    /// in `frames`.
    ///
    /// Formats whose wire headers carry timestamp offsets relative to the packet timestamp (such
    /// as RFC 2198 RED) override this so offsets stay aligned with the packetizer's clock across
    /// [`Packetizer::skip_samples`] and multi-frame batches. By default this delegates to
    /// [`payload_frames`](Self::payload_frames).
    ///
    /// # Errors
    ///
    /// Fails like [`payload_frames`](Self::payload_frames).
    fn payload_frames_at(
        &mut self,
        mtu: usize,
        _timestamp: u32,
        frames: &[Frame],
    ) -> Result<(usize, Vec<Bytes>)> {
        self.payload_frames(mtu, frames)
    }
    /// Clones this payloader behind a trait object.
    fn clone_to(&self) -> Box<dyn Payloader>;
}

impl Clone for Box<dyn Payloader> {
    fn clone(&self) -> Box<dyn Payloader> {
        self.clone_to()
    }
}

/// Packetizer packetizes a payload
pub trait Packetizer: Send + Sync + fmt::Debug {
    /// Attaches the absolute-send-time header extension under id `value`.
    fn enable_abs_send_time(&mut self, value: u8);
    /// Packetizes one frame, advancing the timestamp by `samples`.
    ///
    /// Assigns sequence numbers, sets the marker bit on the final packet, and applies any
    /// enabled header extensions. `now` is the instant the frame is being sent at; it is what
    /// the absolute-send-time extension is derived from, so the caller supplies it rather than
    /// the packetizer sampling a clock of its own.
    ///
    /// # Errors
    ///
    /// Propagates payloader failures.
    fn packetize(&mut self, now: Instant, payload: &Bytes, samples: u32) -> Result<Vec<Packet>>;
    /// Packetizes consecutive frames that are sent together, advancing the timestamp by the
    /// `samples` of each.
    ///
    /// If the codec's payload format allows it, a packet carries as many whole frames as fit. The
    /// packet has the timestamp of the first one. Otherwise this is the same as calling
    /// [`packetize`](Self::packetize) for each frame, which is what it does by default.
    ///
    /// # Errors
    ///
    /// Propagates payloader failures.
    fn packetize_frames(&mut self, now: Instant, frames: &[Frame]) -> Result<Vec<Packet>> {
        let mut packets = vec![];
        for frame in frames {
            packets.extend(self.packetize(now, &frame.data, frame.samples)?);
        }
        Ok(packets)
    }
    /// Advances the timestamp without sending anything, for dropped or silent frames.
    fn skip_samples(&mut self, skipped_samples: u32);
    /// Clones this packetizer behind a trait object.
    fn clone_to(&self) -> Box<dyn Packetizer>;
}

impl Clone for Box<dyn Packetizer> {
    fn clone(&self) -> Box<dyn Packetizer> {
        self.clone_to()
    }
}

/// Depacketizer depacketizes a RTP payload, removing any RTP specific data from the payload
pub trait Depacketizer: Send + Sync + fmt::Debug {
    /// Reassembles a frame from one RTP payload, buffering fragments as needed.
    ///
    /// # Errors
    ///
    /// Fails if the payload is malformed for this codec.
    fn depacketize(&mut self, b: &Bytes) -> Result<Bytes>;

    /// Returns the frames in one RTP payload, for formats that can carry several.
    ///
    /// The first frame has the timestamp of the packet, and each other one follows the frame
    /// before it by that frame's `samples`. They are 0 for the last frame if the payload doesn't
    /// tell. A payload with a fragment gives one frame, which the first frame of the next payload
    /// with the same timestamp continues.
    ///
    /// By default this is the one frame that [`depacketize`](Self::depacketize) returns.
    ///
    /// # Errors
    ///
    /// Fails if the payload is malformed for this codec.
    fn depacketize_frames(&mut self, b: &Bytes) -> Result<Vec<Frame>> {
        Ok(vec![Frame::new(self.depacketize(b)?, 0)])
    }

    /// Ends the sample that the payloads so far belong to.
    ///
    /// Call this after the last payload of a sample, and also if one of them failed. In either case
    /// no fragment is left that the next sample could continue.
    ///
    /// By default this does nothing, for formats that don't keep fragments.
    ///
    /// # Errors
    ///
    /// Fails if the last fragment of a unit is missing, so the sample is incomplete.
    fn finish_sample(&mut self) -> Result<()> {
        Ok(())
    }

    /// Checks if the packet is at the beginning of a partition.  This
    /// should return false if the result could not be determined, in
    /// which case the caller will detect timestamp discontinuities.
    fn is_partition_head(&self, payload: &Bytes) -> bool;

    /// Checks if the packet is at the end of a partition.  This should
    /// return false if the result could not be determined.
    fn is_partition_tail(&self, marker: bool, payload: &Bytes) -> bool;
}

#[derive(Clone)]
pub(crate) struct PacketizerImpl {
    pub(crate) mtu: usize,
    pub(crate) payload_type: u8,
    pub(crate) ssrc: u32,
    pub(crate) payloader: Box<dyn Payloader>,
    pub(crate) sequencer: Box<dyn Sequencer>,
    pub(crate) timestamp: u32,
    pub(crate) clock_rate: u32,
    pub(crate) abs_send_time_ext_id: u8, //http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time
    pub(crate) time_baseline: SystemInstant,
}

impl fmt::Debug for PacketizerImpl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacketizerImpl")
            .field("mtu", &self.mtu)
            .field("payload_type", &self.payload_type)
            .field("ssrc", &self.ssrc)
            .field("timestamp", &self.timestamp)
            .field("clock_rate", &self.clock_rate)
            .field("abs_send_time_ext_id", &self.abs_send_time_ext_id)
            .finish()
    }
}

/// Builds a packetizer for one outbound stream.
///
/// Ties together the codec's payloader, a sequencer, and the SSRC, payload type, MTU and clock
/// rate the stream was negotiated with.
pub fn new_packetizer(
    now: Instant,
    mtu: usize,
    payload_type: u8,
    ssrc: u32,
    payloader: Box<dyn Payloader>,
    sequencer: Box<dyn Sequencer>,
    clock_rate: u32,
) -> impl Packetizer {
    PacketizerImpl {
        mtu,
        payload_type,
        ssrc,
        payloader,
        sequencer,
        timestamp: rand::random::<u32>(),
        clock_rate,
        abs_send_time_ext_id: 0,
        time_baseline: SystemInstant::now(now),
    }
}

impl Packetizer for PacketizerImpl {
    fn enable_abs_send_time(&mut self, id: u8) {
        self.abs_send_time_ext_id = id
    }

    fn packetize(&mut self, now: Instant, payload: &Bytes, samples: u32) -> Result<Vec<Packet>> {
        self.packetize_frames(now, &[Frame::new(payload.clone(), samples)])
    }

    fn packetize_frames(&mut self, now: Instant, frames: &[Frame]) -> Result<Vec<Packet>> {
        // Nothing is numbered or committed before all payloads are made, so an error leaves
        // neither a sequence/timestamp gap nor partially mutated payloader state.
        let mut staged = (frames.len() > 1).then(|| self.payloader.clone_to());
        let payloader: &mut dyn Payloader = match staged.as_deref_mut() {
            Some(p) => p,
            None => &mut *self.payloader,
        };
        let mut groups = vec![];
        let mut rest = frames;
        let mut elapsed: u32 = 0;
        while !rest.is_empty() {
            let timestamp = self.timestamp.wrapping_add(elapsed);
            let (count, payloads) = payloader.payload_frames_at(self.mtu - 12, timestamp, rest)?;
            // Payloads with one timestamp can only be the fragments of one frame.
            let several = count > 1 && payloads.len() > 1;
            if count == 0 || count > rest.len() || several {
                return Err(Error::Other(format!(
                    "payloader made {} payloads from {count} of {} frames",
                    payloads.len(),
                    rest.len()
                )));
            }
            let (taken, left) = rest.split_at(count);
            let samples = taken.iter().fold(0u32, |n, f| n.wrapping_add(f.samples));
            groups.push((payloads, samples));
            elapsed = elapsed.wrapping_add(samples);
            rest = left;
        }
        if let Some(committed) = staged {
            self.payloader = committed;
        }

        let send_time = if self.abs_send_time_ext_id != 0 {
            let send_time = AbsSendTimeExtension::new(self.time_baseline.ntp(now));
            Some(send_time.marshal()?.freeze())
        } else {
            None
        };

        let mut packets = Vec::with_capacity(groups.iter().map(|(p, _)| p.len()).sum());
        for (payloads, samples) in groups {
            let payloads_len = payloads.len();
            for (i, payload) in payloads.into_iter().enumerate() {
                packets.push(Packet {
                    header: Header {
                        version: 2,
                        padding: false,
                        extension: false,
                        marker: i == payloads_len - 1,
                        payload_type: self.payload_type,
                        sequence_number: self.sequencer.next_sequence_number(),
                        timestamp: self.timestamp, //TODO: Figure out how to do timestamps
                        ssrc: self.ssrc,
                        ..Default::default()
                    },
                    payload,
                });
            }

            self.timestamp = self.timestamp.wrapping_add(samples);

            if payloads_len != 0
                && let Some(send_time) = &send_time
                && let Some(last) = packets.last_mut()
            {
                //apply http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time
                last.header
                    .set_extension(self.abs_send_time_ext_id, send_time.clone())?;
            }
        }

        Ok(packets)
    }

    /// skip_samples causes a gap in sample count between Packetize requests so the
    /// RTP payloads produced have a gap in timestamps
    fn skip_samples(&mut self, skipped_samples: u32) {
        self.timestamp = self.timestamp.wrapping_add(skipped_samples);
    }

    fn clone_to(&self) -> Box<dyn Packetizer> {
        Box::new(self.clone())
    }
}
