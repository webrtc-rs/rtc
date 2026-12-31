//! H.264 RTP payload format ([RFC 6184]).
//!
//! A NAL unit that fits the MTU is sent as-is. Larger ones are split into FU-A fragments, and
//! several small ones (typically SPS and PPS) may be combined into one STAP-A aggregate. The
//! `*_NALU_TYPE` constants name the types this payloader recognises, and the `*_BITMASK`
//! constants describe how the NAL header and FU header pack their fields.
//!
//! [RFC 6184]: https://datatracker.ietf.org/doc/html/rfc6184
#[cfg(test)]
mod h264_test;

use crate::codec::MAX_REASSEMBLED_UNIT_SIZE;
use crate::packetizer::{Depacketizer, Payloader};
use shared::error::{Error, Result};

use bytes::{BufMut, Bytes, BytesMut};

/// H264Payloader payloads H264 packets
#[derive(Default, Debug, Clone)]
pub struct H264Payloader {
    /// See [`H264Payloader::with_preserve_nalus`].
    preserve_nalus: bool,
    sps_nalu: Option<Bytes>,
    pps_nalu: Option<Bytes>,
}

/// NAL type 24: STAP-A, which aggregates several small NAL units into one payload.
pub const STAPA_NALU_TYPE: u8 = 24;
/// NAL type 28: FU-A, which fragments one NAL unit across several payloads.
pub const FUA_NALU_TYPE: u8 = 28;
/// NAL type 29: FU-B, FU-A with a decoding-order number. Not used by WebRTC.
pub const FUB_NALU_TYPE: u8 = 29;
/// NAL type 7: sequence parameter set.
pub const SPS_NALU_TYPE: u8 = 7;
/// NAL type 8: picture parameter set.
pub const PPS_NALU_TYPE: u8 = 8;
/// NAL type 9: access unit delimiter.
pub const AUD_NALU_TYPE: u8 = 9;
/// NAL type 12: filler data, which is dropped rather than sent.
pub const FILLER_NALU_TYPE: u8 = 12;

/// Bytes of FU-A header prefixed to each fragment.
pub const FUA_HEADER_SIZE: usize = 2;
/// Bytes of STAP-A header prefixed to an aggregate.
pub const STAPA_HEADER_SIZE: usize = 1;
/// Bytes of length prefix before each NAL unit inside a STAP-A.
pub const STAPA_NALU_LENGTH_SIZE: usize = 2;

/// Mask selecting the NAL type from a NAL header byte.
pub const NALU_TYPE_BITMASK: u8 = 0x1F;
/// Mask selecting `nal_ref_idc` from a NAL header byte.
pub const NALU_REF_IDC_BITMASK: u8 = 0x60;
/// FU header start bit: this fragment begins a NAL unit.
pub const FU_START_BITMASK: u8 = 0x80;
/// FU header end bit: this fragment completes a NAL unit.
pub const FU_END_BITMASK: u8 = 0x40;
/// FU header reserved bit, which RFC 6184 section 5.8 sets to 0.
pub const FU_RESERVED_BITMASK: u8 = 0x20;

/// The STAP-A header byte this payloader emits.
pub const OUTPUT_STAP_AHEADER: u8 = 0x78;

/// The Annex B start code (`00 00 00 01`) that delimits NAL units in a byte stream.
pub static ANNEXB_NALUSTART_CODE: Bytes = Bytes::from_static(&[0x00, 0x00, 0x00, 0x01]);

impl H264Payloader {
    /// Sends every NAL unit on its own, in the order it was given.
    ///
    /// By default the payloader drops access unit delimiters and filler data, and holds SPS
    /// and PPS back to send them together as one STAP-A in front of the next NAL unit. With
    /// this set, those NAL units are sent like any other one: as a single NAL unit packet, or
    /// as FU-A fragments when larger than the MTU. A depacketizer then rebuilds the access
    /// unit exactly as it was given, which a receiver needs when it checks the access unit as
    /// a whole, or when it relies on AUDs or the position of in-band parameter sets.
    ///
    /// Chosen when the payloader is built, so a stream is packetized one way throughout.
    ///
    /// ```
    /// use rtc_rtp::codec::h264::H264Payloader;
    ///
    /// let payloader = H264Payloader::default().with_preserve_nalus(true);
    /// ```
    pub fn with_preserve_nalus(mut self, preserve_nalus: bool) -> Self {
        self.preserve_nalus = preserve_nalus;
        self
    }

    fn next_ind(finder: &memchr::memmem::Finder<'_>, nalu: &Bytes, start: usize) -> (isize, isize) {
        let data = &nalu[start..];
        if let Some(pos) = finder.find(data) {
            // The start code also takes any zeros right before `00 00 01`.
            let zero_count = 2 + data[..pos].iter().rev().take_while(|&&b| b == 0).count();
            return (
                (start + pos + 2 - zero_count) as isize,
                zero_count as isize + 1,
            );
        }
        (-1, -1)
    }

    fn emit(&mut self, nalu: &Bytes, mtu: usize, payloads: &mut Vec<Bytes>) {
        if nalu.is_empty() {
            return;
        }

        let nalu_type = nalu[0] & NALU_TYPE_BITMASK;
        let nalu_ref_idc = nalu[0] & NALU_REF_IDC_BITMASK;

        if !self.preserve_nalus {
            if nalu_type == AUD_NALU_TYPE || nalu_type == FILLER_NALU_TYPE {
                return;
            } else if nalu_type == SPS_NALU_TYPE {
                self.sps_nalu = Some(nalu.clone());
                return;
            } else if nalu_type == PPS_NALU_TYPE {
                self.pps_nalu = Some(nalu.clone());
                return;
            } else if let (Some(sps_nalu), Some(pps_nalu)) = (&self.sps_nalu, &self.pps_nalu) {
                // Pack current NALU with SPS and PPS as STAP-A
                let sps_len = (sps_nalu.len() as u16).to_be_bytes();
                let pps_len = (pps_nalu.len() as u16).to_be_bytes();

                let mut stap_a_nalu =
                    Vec::with_capacity(1 + 2 + sps_nalu.len() + 2 + pps_nalu.len());
                stap_a_nalu.push(OUTPUT_STAP_AHEADER);
                stap_a_nalu.extend(sps_len);
                stap_a_nalu.extend_from_slice(sps_nalu);
                stap_a_nalu.extend(pps_len);
                stap_a_nalu.extend_from_slice(pps_nalu);
                if stap_a_nalu.len() <= mtu {
                    payloads.push(Bytes::from(stap_a_nalu));
                }
            }
        }

        if self.sps_nalu.is_some() && self.pps_nalu.is_some() {
            self.sps_nalu = None;
            self.pps_nalu = None;
        }

        // Single NALU
        if nalu.len() <= mtu {
            payloads.push(nalu.clone());
            return;
        }

        // FU-A
        let max_fragment_size = mtu as isize - FUA_HEADER_SIZE as isize;

        // The FU payload consists of fragments of the payload of the fragmented
        // NAL unit so that if the fragmentation unit payloads of consecutive
        // FUs are sequentially concatenated, the payload of the fragmented NAL
        // unit can be reconstructed.  The NAL unit type octet of the fragmented
        // NAL unit is not included as such in the fragmentation unit payload,
        // 	but rather the information of the NAL unit type octet of the
        // fragmented NAL unit is conveyed in the F and NRI fields of the FU
        // indicator octet of the fragmentation unit and in the type field of
        // the FU header.  An FU payload MAY have any number of octets and MAY
        // be empty.

        let nalu_data = nalu;
        // According to the RFC, the first octet is skipped due to redundant information
        let mut nalu_data_index = 1;
        let nalu_data_length = nalu.len() as isize - nalu_data_index;
        let mut nalu_data_remaining = nalu_data_length;

        if std::cmp::min(max_fragment_size, nalu_data_remaining) <= 0 {
            return;
        }

        while nalu_data_remaining > 0 {
            let current_fragment_size = std::cmp::min(max_fragment_size, nalu_data_remaining);
            //out: = make([]byte, fuaHeaderSize + currentFragmentSize)
            let mut out = BytesMut::with_capacity(FUA_HEADER_SIZE + current_fragment_size as usize);
            // +---------------+
            // |0|1|2|3|4|5|6|7|
            // +-+-+-+-+-+-+-+-+
            // |F|NRI|  Type   |
            // +---------------+
            let b0 = FUA_NALU_TYPE | nalu_ref_idc;
            out.put_u8(b0);

            // +---------------+
            //|0|1|2|3|4|5|6|7|
            //+-+-+-+-+-+-+-+-+
            //|S|E|R|  Type   |
            //+---------------+

            let mut b1 = nalu_type;
            if nalu_data_remaining == nalu_data_length {
                // Set start bit
                b1 |= 1 << 7;
            } else if nalu_data_remaining - current_fragment_size == 0 {
                // Set end bit
                b1 |= 1 << 6;
            }
            out.put_u8(b1);

            out.put(
                &nalu_data
                    [nalu_data_index as usize..(nalu_data_index + current_fragment_size) as usize],
            );
            payloads.push(out.freeze());

            nalu_data_remaining -= current_fragment_size;
            nalu_data_index += current_fragment_size;
        }
    }
}

impl Payloader for H264Payloader {
    /// Payload fragments a H264 packet across one or more byte arrays
    fn payload(&mut self, mtu: usize, payload: &Bytes) -> Result<Vec<Bytes>> {
        if payload.is_empty() || mtu == 0 {
            return Ok(vec![]);
        }

        let mut payloads = vec![];

        let finder = memchr::memmem::Finder::new(&[0, 0, 1]);
        let (mut next_ind_start, mut next_ind_len) = H264Payloader::next_ind(&finder, payload, 0);
        if next_ind_start == -1 {
            self.emit(payload, mtu, &mut payloads);
        } else {
            while next_ind_start != -1 {
                let prev_start = (next_ind_start + next_ind_len) as usize;
                let (next_ind_start2, next_ind_len2) =
                    H264Payloader::next_ind(&finder, payload, prev_start);
                next_ind_start = next_ind_start2;
                next_ind_len = next_ind_len2;
                if next_ind_start != -1 {
                    self.emit(
                        &payload.slice(prev_start..next_ind_start as usize),
                        mtu,
                        &mut payloads,
                    );
                } else {
                    // Emit until end of stream, no end indicator found
                    self.emit(&payload.slice(prev_start..), mtu, &mut payloads);
                }
            }
        }

        Ok(payloads)
    }

    fn clone_to(&self) -> Box<dyn Payloader> {
        Box::new(self.clone())
    }
}

/// H264Packet represents the H264 header that is stored in the payload of an RTP Packet
#[derive(PartialEq, Eq, Debug, Default, Clone)]
pub struct H264Packet {
    /// Whether to emit AVCC length-prefixed output instead of Annex B start codes.
    pub is_avc: bool,
    fua_buffer: Option<BytesMut>,
    /// Reconstructed `(nal_ref_idc | type)` header of the currently open FU-A unit.
    fua_header: Option<u8>,
    /// Whether another NAL unit started before the last fragment of one in this sample.
    fragment_lost: bool,
    /// See [`H264Packet::with_max_access_unit_size`].
    max_access_unit_size: Option<usize>,
    /// Bytes charged so far in the current access unit.
    access_unit_bytes: usize,
    /// See [`H264Packet::with_strict_fua`].
    strict_fua: bool,
}

impl H264Packet {
    /// Bounds the total output bytes emitted for one access unit, start codes or 4-byte AVC length
    /// prefixes included.
    ///
    /// Every single-NAL, STAP-A and FU-A append is charged against `max_size` before allocating or
    /// extending internal buffers, returning [`Error::ErrAccessUnitTooLarge`] when exceeded. The
    /// counter resets in [`Depacketizer::finish_sample`] and on error.
    ///
    /// ```
    /// use rtc_rtp::codec::h264::H264Packet;
    ///
    /// let packet = H264Packet::default().with_max_access_unit_size(73_000);
    /// ```
    pub fn with_max_access_unit_size(mut self, max_size: usize) -> Self {
        self.max_access_unit_size = Some(max_size);
        self
    }

    /// Rejects malformed or incomplete FU-A fragment sequences as errors instead of skipping them.
    ///
    /// When enabled, FU-A packets must carry payload bytes after the 2-byte FU-A header, leave the
    /// reserved bit (`0x20`) clear, fragment a single NAL unit type (`1..=23`), never set both `S`
    /// and `E` on one packet, start only when no FU-A unit is already open, and continue or end an
    /// open FU-A unit with matching `nal_ref_idc` and NAL type. Single-NAL (`1..=23`) and STAP-A
    /// (`24`) packets while an FU-A unit is open are also rejected. Open fragment state is cleared
    /// on error.
    ///
    /// ```
    /// use rtc_rtp::codec::h264::H264Packet;
    ///
    /// let packet = H264Packet::default().with_strict_fua(true);
    /// ```
    pub fn with_strict_fua(mut self, strict_fua: bool) -> Self {
        self.strict_fua = strict_fua;
        self
    }

    fn prefix_len(&self) -> usize {
        if self.is_avc {
            4
        } else {
            ANNEXB_NALUSTART_CODE.len()
        }
    }

    fn reset_sample_state(&mut self) {
        self.fua_buffer = None;
        self.fua_header = None;
        self.fragment_lost = false;
        self.access_unit_bytes = 0;
    }

    fn charge(&mut self, bytes: usize) -> Result<()> {
        if let Some(max_size) = self.max_access_unit_size {
            let next = self
                .access_unit_bytes
                .checked_add(bytes)
                .ok_or(Error::ErrAccessUnitTooLarge)?;
            if next > max_size {
                return Err(Error::ErrAccessUnitTooLarge);
            }
            self.access_unit_bytes = next;
        }
        Ok(())
    }

    fn depacketize_inner(&mut self, packet: &Bytes) -> Result<Bytes> {
        if packet.len() <= 1 {
            return Err(Error::ErrShortPacket);
        }

        // NALU Types
        // https://tools.ietf.org/html/rfc6184#section-5.4
        let b0 = packet[0];
        let nalu_type = b0 & NALU_TYPE_BITMASK;

        // The AUD NALU can be size 2 (1 byte header, 1 byte payload)
        if packet.len() <= 2 && nalu_type != AUD_NALU_TYPE {
            return Err(Error::ErrShortPacket);
        }

        let prefix_len = self.prefix_len();

        match nalu_type {
            1..=23 => {
                if self.strict_fua && self.fua_buffer.is_some() {
                    return Err(Error::ErrUnfinishedFragment);
                }
                let out_len = prefix_len
                    .checked_add(packet.len())
                    .ok_or(Error::ErrAccessUnitTooLarge)?;
                self.charge(out_len)?;

                let mut payload = BytesMut::with_capacity(out_len);
                if self.is_avc {
                    payload.put_u32(packet.len() as u32);
                } else {
                    payload.put(&*ANNEXB_NALUSTART_CODE);
                }
                payload.put(packet.as_ref());
                Ok(payload.freeze())
            }
            STAPA_NALU_TYPE => {
                if self.strict_fua && self.fua_buffer.is_some() {
                    return Err(Error::ErrUnfinishedFragment);
                }
                let mut curr_offset = STAPA_HEADER_SIZE;
                let mut out_len = 0usize;
                while curr_offset < packet.len() {
                    if packet.len() - curr_offset < STAPA_NALU_LENGTH_SIZE {
                        return Err(Error::ErrShortPacket);
                    }
                    let nalu_size =
                        ((packet[curr_offset] as usize) << 8) | packet[curr_offset + 1] as usize;
                    curr_offset += STAPA_NALU_LENGTH_SIZE;

                    if packet.len() < curr_offset + nalu_size {
                        return Err(Error::StapASizeLargerThanBuffer(
                            nalu_size,
                            packet.len() - curr_offset,
                        ));
                    }
                    let entry_len = prefix_len
                        .checked_add(nalu_size)
                        .ok_or(Error::ErrAccessUnitTooLarge)?;
                    out_len = out_len
                        .checked_add(entry_len)
                        .ok_or(Error::ErrAccessUnitTooLarge)?;
                    curr_offset += nalu_size;
                }
                self.charge(out_len)?;

                let mut payload = BytesMut::with_capacity(out_len);
                let mut curr_offset = STAPA_HEADER_SIZE;
                while curr_offset < packet.len() {
                    let nalu_size =
                        ((packet[curr_offset] as usize) << 8) | packet[curr_offset + 1] as usize;
                    curr_offset += STAPA_NALU_LENGTH_SIZE;
                    if self.is_avc {
                        payload.put_u32(nalu_size as u32);
                    } else {
                        payload.put(&*ANNEXB_NALUSTART_CODE);
                    }
                    payload.put(&packet[curr_offset..curr_offset + nalu_size]);
                    curr_offset += nalu_size;
                }

                Ok(payload.freeze())
            }
            FUA_NALU_TYPE => {
                let b1 = packet[1];
                let start = b1 & FU_START_BITMASK != 0;
                let end = b1 & FU_END_BITMASK != 0;
                let nalu_ref_idc = b0 & NALU_REF_IDC_BITMASK;
                let fragmented_nalu_type = b1 & NALU_TYPE_BITMASK;
                let nal_header = nalu_ref_idc | fragmented_nalu_type;

                if self.strict_fua {
                    if (start && end)
                        || (b1 & FU_RESERVED_BITMASK != 0)
                        || !(1..=23).contains(&fragmented_nalu_type)
                    {
                        return Err(Error::ErrH264CorruptedPacket);
                    }
                    if start {
                        if self.fua_buffer.is_some() {
                            return Err(Error::ErrUnfinishedFragment);
                        }
                    } else if self.fua_buffer.is_none() || self.fua_header != Some(nal_header) {
                        return Err(Error::ErrH264CorruptedPacket);
                    }
                }

                let fragment = &packet[FUA_HEADER_SIZE..];
                if start {
                    // Fragments of a NAL unit are consecutive (RFC 6184 section 5.8), so the end of
                    // one that is still open is missing.
                    if let Some(discarded) = self.fua_buffer.take() {
                        self.fragment_lost = true;
                        self.access_unit_bytes = self
                            .access_unit_bytes
                            .saturating_sub(prefix_len + 1 + discarded.len());
                    }
                    if fragment.len() > MAX_REASSEMBLED_UNIT_SIZE {
                        return Err(Error::ErrReassembledUnitTooLarge);
                    }
                    let initial_charge = (prefix_len + 1)
                        .checked_add(fragment.len())
                        .ok_or(Error::ErrAccessUnitTooLarge)?;
                    self.charge(initial_charge)?;
                    let mut buf = BytesMut::with_capacity(fragment.len());
                    buf.put(fragment);
                    self.fua_buffer = Some(buf);
                    self.fua_header = Some(nal_header);
                } else if let Some(mut fua_buffer) = self.fua_buffer.take() {
                    // Without its start, the NAL unit can't be reassembled, and the rest of it is
                    // skipped when `strict_fua` is off.
                    if fua_buffer.len() + fragment.len() > MAX_REASSEMBLED_UNIT_SIZE {
                        self.fua_header = None;
                        return Err(Error::ErrReassembledUnitTooLarge);
                    }
                    if let Err(err) = self.charge(fragment.len()) {
                        self.fua_header = None;
                        return Err(err);
                    }
                    fua_buffer.put(fragment);
                    self.fua_buffer = Some(fua_buffer);
                }

                if end {
                    self.fua_header = None;
                    if let Some(fua_buffer) = self.fua_buffer.take() {
                        let out_len = prefix_len + 1 + fua_buffer.len();
                        let mut payload = BytesMut::with_capacity(out_len);
                        if self.is_avc {
                            payload.put_u32((fua_buffer.len() + 1) as u32);
                        } else {
                            payload.put(&*ANNEXB_NALUSTART_CODE);
                        }
                        payload.put_u8(nal_header);
                        payload.put(fua_buffer);
                        Ok(payload.freeze())
                    } else {
                        Ok(Bytes::new())
                    }
                } else {
                    Ok(Bytes::new())
                }
            }
            _ => Err(Error::NaluTypeIsNotHandled(nalu_type)),
        }
    }
}

impl Depacketizer for H264Packet {
    /// depacketize parses the passed byte slice and stores the result in the H264Packet this method is called upon
    fn depacketize(&mut self, packet: &Bytes) -> Result<Bytes> {
        let result = self.depacketize_inner(packet);
        if result.is_err() && (self.strict_fua || self.max_access_unit_size.is_some()) {
            self.reset_sample_state();
        }
        result
    }

    fn finish_sample(&mut self) -> Result<()> {
        let open = self.fua_buffer.take().is_some();
        self.fua_header = None;
        let lost = std::mem::take(&mut self.fragment_lost);
        self.access_unit_bytes = 0;
        if open || lost {
            Err(Error::ErrUnfinishedFragment)
        } else {
            Ok(())
        }
    }

    /// is_partition_head checks if this is the head of a packetized nalu stream.
    fn is_partition_head(&self, payload: &Bytes) -> bool {
        if payload.len() < 2 {
            return false;
        }

        if payload[0] & NALU_TYPE_BITMASK == FUA_NALU_TYPE
            || payload[0] & NALU_TYPE_BITMASK == FUB_NALU_TYPE
        {
            (payload[1] & FU_START_BITMASK) != 0
        } else {
            true
        }
    }

    fn is_partition_tail(&self, marker: bool, _payload: &Bytes) -> bool {
        marker
    }
}
