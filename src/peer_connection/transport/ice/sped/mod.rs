//! SPED for the peer connection ([draft-hancke-webrtc-sped]): the `sped` ICE option in the
//! session descriptions, the decision both descriptions lead to, the DTLS handshake handed to
//! ICE, and the outcome reported on the DTLS transport.
//!
//! [draft-hancke-webrtc-sped]: https://datatracker.ietf.org/doc/draft-hancke-webrtc-sped/

mod handshake;
mod negotiation;
mod outcome;

pub(crate) use handshake::{
    carry_handshake, read_before_selection, read_direct, start, start_handshake_with_ice,
    take_agent_events, write_before_selection,
};
pub(crate) use negotiation::{
    DescriptionRole, IceSped, record_remote_description, write_local_ice_options,
};
pub use outcome::{RTCIceSpedOutcome, RTCIceSpedUnusedReason};
