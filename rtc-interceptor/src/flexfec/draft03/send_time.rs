//! The header extensions that are written as a packet is sent, after FEC has protected it.

use crate::stream_info::StreamInfo;
use crate::twcc::TRANSPORT_CC_URI;

/// The extensions of a stream that hold when, or as which packet of the transport, one is sent.
///
/// The sender does not know them yet when it computes a repair packet, so it takes them as zero. A
/// receiver sets them to zero as well before it rebuilds a packet, as libwebrtc does
/// (`RtpPacket::ZeroMutableExtensions`). One that does not gets a wrong value for them in a rebuilt
/// packet, but the rest is right.
#[derive(Debug, Default)]
pub(super) struct SendTimeExtensions {
    /// Their ids, and where the part starts that is written late.
    extensions: Vec<(u8, usize)>,
}

impl SendTimeExtensions {
    pub(super) fn new(info: &StreamInfo) -> Self {
        let extensions = info.rtp_header_extensions.iter().filter_map(|extension| {
            let start = match extension.uri.as_str() {
                TRANSPORT_CC_URI
                | "http://www.webrtc.org/experiments/rtp-hdrext/transport-wide-cc-02"
                | "http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time"
                | "urn:ietf:params:rtp-hdrext:toffset" => 0,
                // From the time the packet leaves the pacer.
                "http://www.webrtc.org/experiments/rtp-hdrext/video-timing" => 7,
                _ => return None,
            };
            Some((u8::try_from(extension.id).ok()?, start))
        });
        Self {
            extensions: extensions.collect(),
        }
    }

    /// Set those that `header` has to zero.
    pub(super) fn clear(&self, header: &mut rtp::Header) {
        for extension in &mut header.extensions {
            let Some(&(_, start)) = self.extensions.iter().find(|(id, _)| *id == extension.id)
            else {
                continue;
            };
            let mut payload = extension.payload.to_vec();
            payload.iter_mut().skip(start).for_each(|byte| *byte = 0);
            extension.payload = payload.into();
        }
    }
}
