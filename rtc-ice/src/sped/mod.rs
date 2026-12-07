//! Implements draft-hancke-webrtc-sped.
//!
//! The agent embeds the caller's pending DTLS packets in the Binding messages it builds,
//! acknowledges the ones it receives, and surfaces received packets as
//! [`Event::EmbeddedDtlsPacket`](crate::agent::Event::EmbeddedDtlsPacket). The packets are
//! opaque here: this module does not know what DTLS is.

mod incoming;
mod outgoing;
mod pending;
mod state;

pub(crate) use incoming::Received;
pub(crate) use outgoing::SpedAttributes;
pub(crate) use state::{Effect, Input, SpedState};
pub use state::{PendingAtConclusion, SpedMode, SpedStatus};
