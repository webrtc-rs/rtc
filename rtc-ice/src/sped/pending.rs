use stun::dtls_in_stun::{AckList, DtlsPacket};

/// Whether [`PendingPackets::remove_acked`] dropped any packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Removed {
    Any,
    None,
}

/// The packets of the caller's latest flight that the peer has not acknowledged, offered for
/// embedding in rotation.
#[derive(Debug, Default)]
pub(crate) struct PendingPackets {
    packets: Vec<DtlsPacket>,
    next: usize,
}

impl PendingPackets {
    /// A new flight, replacing whatever was pending.
    pub(crate) fn new(packets: Vec<DtlsPacket>) -> Self {
        Self { packets, next: 0 }
    }

    /// Drops every packet `acks` lists. The rotation restarts only when a packet was dropped.
    pub(crate) fn remove_acked(&mut self, acks: &AckList) -> Removed {
        let before = self.packets.len();
        self.packets.retain(|packet| {
            let digest = packet.digest();
            !acks.iter().any(|acked| acked == digest)
        });
        if self.packets.len() < before {
            self.next = 0;
            Removed::Any
        } else {
            Removed::None
        }
    }

    /// The packets in embedding preference for the next message, starting one further along
    /// on each call.
    pub(crate) fn rotation(&mut self) -> Vec<DtlsPacket> {
        if self.packets.is_empty() {
            return vec![];
        }
        let start = self.next % self.packets.len();
        self.next = start + 1;
        self.packets[start..]
            .iter()
            .chain(&self.packets[..start])
            .cloned()
            .collect()
    }

    /// Whether every packet has been acknowledged.
    pub(crate) fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }

    /// The packets still pending, for the direct path.
    pub(crate) fn into_packets(self) -> Vec<DtlsPacket> {
        self.packets
    }
}
