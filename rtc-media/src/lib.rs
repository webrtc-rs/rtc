#![warn(rust_2018_idioms)]
#![warn(missing_docs)]
#![allow(dead_code)]

//! Media samples and container I/O.
//!
//! The bridge between encoded media and RTP: a codec-agnostic [`Sample`] type, and readers
//! and writers for the container formats the examples and tests use.
//!
//! # Structure
//!
//! * [`Sample`] — one encoded unit of media (a video frame, an audio frame) with its
//!   duration, timestamp and packet metadata. Hand these to a sample-based local track and
//!   the RTP packetizer does the rest.
//! * [`io`] — the [`Writer`](io::Writer) trait plus concrete readers and writers for IVF
//!   (VP8/VP9), Ogg (Opus) and H.264/H.265 Annex B — [`IVFReader`](io::ivf_reader::IVFReader),
//!   [`OggReader`](io::ogg_reader::OggReader) and friends — enough to play media from disk or
//!   record it to disk. [`SampleBuilder`](io::sample_builder::SampleBuilder) goes the other
//!   way, reassembling inbound RTP into [`Sample`]s.
//! * [`audio`], [`video`] — per-codec helpers, including audio buffering and frame
//!   inspection.
//!
//! # Example
//!
//! ```
//! use bytes::Bytes;
//! use rtc_media::Sample;
//! use std::time::{Duration, Instant};
//!
//! // The caller supplies the instant; `Sample` resolves no clock of its own.
//! let now = Instant::now();
//!
//! // One encoded frame, ready to hand to a sample-based local track.
//! let sample = Sample::new(now)
//!     .with_data(Bytes::from_static(&[0u8; 128]))
//!     .with_duration(Duration::from_millis(33)); // ~30 fps
//! assert_eq!(sample.data.len(), 128);
//! ```
//!
//! Most applications do not depend on this crate directly — the
//! [`rtc`](https://docs.rs/rtc) crate re-exports it as `rtc::media`.

/// Audio sample types and multi-channel buffers.
pub mod audio;
/// Container readers and writers, plus RTP sample reassembly.
pub mod io;
/// Video frame helpers.
pub mod video;

use bytes::Bytes;
use std::time::{Duration, Instant};

/// A Sample contains encoded media and timing information
#[derive(Debug)]
#[non_exhaustive]
pub struct Sample {
    /// The assembled data in the sample, as a bitstream.
    ///
    /// The format is Codec dependant, but is always a bitstream format
    /// rather than the packetized format used when carried over RTP.
    ///
    /// See: [`rtp::packetizer::Depacketizer`] and implementations of it for more details.
    pub data: Bytes,

    /// The time when this sample was generated.
    pub timestamp: Instant,

    /// The duration of this sample
    pub duration: Duration,

    /// The RTP packet timestamp of this sample.
    ///
    /// For all RTP packets that contributed to a single sample the timestamp is the same. If a
    /// packet carried several samples, this is the timestamp of this one, not of the packet.
    pub packet_timestamp: u32,

    /// The number of packets that were dropped prior to building this sample.
    ///
    /// Packets being dropped doesn't necessarily indicate something wrong, e.g., packets are sometimes
    /// dropped because they aren't relevant for sample building.
    pub prev_dropped_packets: u16,

    /// The number of packets that were identified as padding prior to building this sample.
    ///
    /// Some implementations, notably libWebRTC, send padding packets to keep the send rate steady.
    /// These packets don't carry media and aren't useful for building samples.
    ///
    /// This field can be combined with [`Sample::prev_dropped_packets`] to determine if any
    /// dropped packets are likely to have detrimental impact on the steadiness of the RTP stream.
    ///
    /// ## Example adjustment
    ///
    /// ```rust
    /// # use bytes::Bytes;
    /// # use std::time::{Instant, Duration};
    /// # use rtc_media::Sample;
    /// # let sample = Sample::new(Instant::now())
    /// #     .with_data(Bytes::new())
    /// #     .with_duration(Duration::from_secs(0))
    /// #     .with_packet_timestamp(0)
    /// #     .with_prev_dropped_packets(10)
    /// #     .with_prev_padding_packets(15);
    /// #
    /// let adjusted_dropped =
    /// sample.prev_dropped_packets.saturating_sub(sample.prev_padding_packets);
    /// ```
    pub prev_padding_packets: u16,
}

impl Sample {
    /// Sets [`data`](Self::data).
    pub fn with_data(mut self, data: Bytes) -> Self {
        self.data = data;
        self
    }

    /// Sets [`duration`](Self::duration).
    pub fn with_duration(mut self, duration: Duration) -> Self {
        self.duration = duration;
        self
    }

    /// Sets [`packet_timestamp`](Self::packet_timestamp).
    pub fn with_packet_timestamp(mut self, packet_timestamp: u32) -> Self {
        self.packet_timestamp = packet_timestamp;
        self
    }

    /// Sets [`prev_dropped_packets`](Self::prev_dropped_packets).
    pub fn with_prev_dropped_packets(mut self, prev_dropped_packets: u16) -> Self {
        self.prev_dropped_packets = prev_dropped_packets;
        self
    }

    /// Sets [`prev_padding_packets`](Self::prev_padding_packets).
    pub fn with_prev_padding_packets(mut self, prev_padding_packets: u16) -> Self {
        self.prev_padding_packets = prev_padding_packets;
        self
    }
}

impl Sample {
    /// An empty sample stamped at `now`.
    ///
    /// This replaces `Default`: the timestamp is a real-world observation the caller supplies,
    /// not something the constructor may reach for.
    pub fn new(now: Instant) -> Self {
        Sample {
            data: Bytes::new(),
            timestamp: now,
            duration: Duration::from_secs(0),
            packet_timestamp: 0,
            prev_dropped_packets: 0,
            prev_padding_packets: 0,
        }
    }
}

impl PartialEq for Sample {
    fn eq(&self, other: &Self) -> bool {
        let mut equal: bool = true;
        if self.data != other.data {
            equal = false;
        }
        if self.timestamp != other.timestamp {
            equal = false;
        }
        if self.duration != other.duration {
            equal = false;
        }
        if self.packet_timestamp != other.packet_timestamp {
            equal = false;
        }
        if self.prev_dropped_packets != other.prev_dropped_packets {
            equal = false;
        }
        if self.prev_padding_packets != other.prev_padding_packets {
            equal = false;
        }

        equal
    }
}
