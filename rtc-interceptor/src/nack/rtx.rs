//! Turns inbound RTX packets back into the packets they carry.

use crate::stream_info::StreamInfo;
use crate::{Attribute, Interceptor, Packet, Role, TaggedInterceptorEvent, TaggedPacket};
use sansio::Protocol;
use shared::error::Error;
use std::collections::{HashMap, VecDeque};
use std::time::Instant;

/// What an RTX stream repairs.
struct RtxStream {
    payload_type: u8,
    media_ssrc: u32,
    media_payload_type: u8,
}

/// Turns inbound RTX packets back into the packets they carry (RFC 4588).
///
/// A packet that was lost and sent again is then like any other for the interceptors that follow:
/// [`NackGeneratorInterceptor`](crate::NackGeneratorInterceptor) stops requesting it, and
/// [`JitterBufferInterceptor`](crate::JitterBufferInterceptor) puts it in its place. It carries
/// [`Attribute::Retransmission`].
///
/// # Where this belongs in the chain
///
/// At [`Slot::RtxReceiver`](crate::Slot::RtxReceiver), after the FEC decoder, which needs packets
/// as they were protected, and before the two above.
///
/// # What it does not turn back
///
/// An RTX packet that carries no packet, which senders use to probe the bandwidth, ends here.
///
/// The streams are learned from [`StreamInfo::ssrc_rtx`] and [`StreamInfo::payload_type_rtx`]. RTX
/// with another payload type passes unchanged, as it belongs to another codec.
///
/// # Example
///
/// ```
/// use rtc_interceptor::{NackGeneratorBuilder, Registry, RtxReceiverInterceptor, Slot};
///
/// let chain = Registry::new()
///     .with(Slot::RtxReceiver, RtxReceiverInterceptor::new())
///     .with(Slot::NackGenerator, NackGeneratorBuilder::new().build())
///     .build()
///     .unwrap();
/// ```
#[derive(Default)]
pub struct RtxReceiverInterceptor {
    /// By the SSRC of the RTX stream.
    streams: HashMap<u32, RtxStream>,
    read_queue: VecDeque<TaggedPacket>,
    write_queue: VecDeque<TaggedPacket>,
}

impl RtxReceiverInterceptor {
    /// An interceptor with no streams bound yet.
    pub fn new() -> Self {
        Self::default()
    }
}

impl RtxStream {
    /// Turn `packet` into the one it carries. Returns `false` if there is none.
    fn unwrap(&self, packet: &mut rtp::Packet) -> bool {
        // RFC 4588 section 4: the payload starts with the original sequence number, and the rest of
        // it and of the header is that of the original packet.
        let Some(&[high, low]) = packet.payload.first_chunk() else {
            return false;
        };
        packet.payload = packet.payload.slice(2..);
        packet.header.sequence_number = u16::from_be_bytes([high, low]);
        packet.header.ssrc = self.media_ssrc;
        packet.header.payload_type = self.media_payload_type;
        packet.header.padding = false;
        packet.header.padding_size = 0;
        true
    }
}

impl Protocol<TaggedPacket, TaggedPacket, TaggedInterceptorEvent> for RtxReceiverInterceptor {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = TaggedInterceptorEvent;
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, mut msg: TaggedPacket) -> Result<(), Self::Error> {
        if let Packet::Rtp(packet) = &mut msg.message.packet
            && let Some(stream) = self.streams.get(&packet.header.ssrc)
            && stream.payload_type == packet.header.payload_type
        {
            if !stream.unwrap(packet) {
                return Ok(());
            }
            msg.message.add(Attribute::Retransmission);
        }
        self.read_queue.push_back(msg);
        Ok(())
    }

    fn poll_read(&mut self) -> Option<Self::Rout> {
        self.read_queue.pop_front()
    }

    fn handle_write(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
        self.write_queue.push_back(msg);
        Ok(())
    }

    fn poll_write(&mut self) -> Option<Self::Wout> {
        self.write_queue.pop_front()
    }
}

impl Interceptor for RtxReceiverInterceptor {
    fn roles(&self) -> &'static [Role] {
        &[Role::UnwrapsRetransmissions]
    }

    fn bind_remote_stream(&mut self, info: &StreamInfo) {
        self.unbind_remote_stream(info);
        if let (Some(ssrc_rtx), Some(payload_type)) = (info.ssrc_rtx, info.payload_type_rtx) {
            self.streams.insert(
                ssrc_rtx,
                RtxStream {
                    payload_type,
                    media_ssrc: info.ssrc,
                    media_payload_type: info.payload_type,
                },
            );
        }
    }

    fn unbind_remote_stream(&mut self, info: &StreamInfo) {
        self.streams
            .retain(|_, stream| stream.media_ssrc != info.ssrc);
    }

    fn bind_local_stream(&mut self, _info: &StreamInfo) {}

    fn unbind_local_stream(&mut self, _info: &StreamInfo) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AttributedPacket;

    fn read(interceptor: &mut RtxReceiverInterceptor, packet: rtp::Packet) -> Option<TaggedPacket> {
        let msg = TaggedPacket::new(
            Instant::now(),
            Default::default(),
            AttributedPacket::new(Packet::Rtp(packet)),
        );
        interceptor.handle_read(msg).unwrap();
        interceptor.poll_read()
    }

    fn rtx(payload_type: u8, payload: &'static [u8]) -> rtp::Packet {
        rtp::Packet::new(
            rtp::Header::default()
                .with_version(2)
                .with_padding(true)
                .with_padding_size(4)
                .with_marker(true)
                .with_payload_type(payload_type)
                .with_sequence_number(7)
                .with_timestamp(3000)
                .with_ssrc(2),
            payload.into(),
        )
    }

    #[test]
    fn rtx_becomes_the_packet_it_carries() {
        let info = StreamInfo {
            ssrc: 1,
            ssrc_rtx: Some(2),
            payload_type: 96,
            payload_type_rtx: Some(97),
            ..Default::default()
        };
        let mut interceptor = RtxReceiverInterceptor::new();
        interceptor.bind_remote_stream(&info);

        let received = read(&mut interceptor, rtx(97, &[1, 2, 0xAA])).unwrap();
        assert!(received.message.has(&Attribute::Retransmission));
        let expected = rtp::Packet::new(
            rtp::Header::default()
                .with_version(2)
                .with_marker(true)
                .with_payload_type(96)
                .with_sequence_number(0x0102)
                .with_timestamp(3000)
                .with_ssrc(1),
            [0xAA].as_slice().into(),
        );
        let Packet::Rtp(packet) = received.message.packet else {
            panic!("not RTP");
        };
        assert_eq!(expected, packet);

        // Nothing to unwrap.
        assert!(read(&mut interceptor, rtx(97, &[])).is_none());
        assert!(read(&mut interceptor, rtx(97, &[1])).is_none());

        // Of another codec, and once the stream has no RTX any more.
        let unchanged = |interceptor: &mut _, payload_type| {
            let received = read(interceptor, rtx(payload_type, &[1, 2, 3])).unwrap();
            assert!(!received.message.has(&Attribute::Retransmission));
            assert!(
                matches!(received.message.packet, Packet::Rtp(p) if p == rtx(payload_type, &[1, 2, 3]))
            );
        };
        unchanged(&mut interceptor, 99);
        interceptor.bind_remote_stream(&StreamInfo {
            ssrc_rtx: None,
            ..info.clone()
        });
        unchanged(&mut interceptor, 97);
        interceptor.bind_remote_stream(&info);
        interceptor.unbind_remote_stream(&info);
        unchanged(&mut interceptor, 97);
    }
}
