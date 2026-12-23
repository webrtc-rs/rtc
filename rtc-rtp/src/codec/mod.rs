/// Most bytes of a NAL unit or OBU that are reassembled from fragments.
///
/// Without a bound, a peer that never sends the last fragment could make the buffer grow forever.
/// Browsers don't accept frames even close to this size.
pub const MAX_REASSEMBLED_UNIT_SIZE: usize = 4 * 1024 * 1024;

/// AV1 payload format ([RFC 9628]).
pub mod av1;
/// G.711 and G.722 payload formats, which need no fragmentation.
pub mod g7xx;
/// H.264 payload format ([RFC 6184]): STAP-A aggregation and FU-A fragmentation.
pub mod h264;
/// H.265/HEVC payload format ([RFC 7798]).
pub mod h265;
/// Opus payload format ([RFC 7587]), one packet per frame.
pub mod opus;
pub mod red;
/// SMPTE ST 336 (KLV) payload ([RFC 6597]).
pub mod smpte336m;
/// VP8 payload format ([RFC 7741]).
pub mod vp8;
/// VP9 payload format (draft-ietf-payload-vp9).
pub mod vp9;
