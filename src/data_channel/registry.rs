use crate::data_channel::RTCDataChannelId;
use crate::data_channel::internal::RTCDataChannelInternal;
use crate::peer_connection::transport::dtls::role::RTCDtlsRole;
use crate::peer_connection::transport::sctp::SCTP_MAX_CHANNELS;
use sctp::StreamId;
use shared::error::{Error, Result};
use std::collections::HashMap;

/// Every data channel on a peer connection, indexed by both of its identifiers.
///
/// A channel has two: the [`RTCDataChannelId`] handle the application uses to address it, and
/// the SCTP [`StreamId`] it occupies on the wire. They are deliberately different things.
///
/// The handle is allocated when the channel is created and never changes. The stream id cannot
/// be, because RFC 8832 §6 makes its parity depend on the DTLS role — even for the client, odd
/// for the server — and that role is not known until a remote description has been applied. An
/// in-band channel therefore has no stream id between `create_data_channel` and the SCTP
/// connected procedure, which is exactly the window in which an application wants to hold a
/// reference to it. Keying the collection by the handle is what lets it do so.
///
/// The reverse index exists because the two directions arrive differently: the application and
/// every event name a channel by handle, while SCTP hands us a stream id.
#[derive(Default)]
pub(crate) struct DataChannelRegistry {
    channels: HashMap<RTCDataChannelId, RTCDataChannelInternal>,

    /// Wire stream id -> handle, for every channel that has been assigned one. Doubles as the
    /// authoritative "which stream ids are taken" set consulted when assigning new ones: it is
    /// fed by all three channel origins (locally deferred, out-of-band, and accepted from the
    /// peer), so a generated id cannot collide with one the peer opened first.
    by_stream: HashMap<StreamId, RTCDataChannelId>,

    /// Monotonic handle counter. Never decremented, never reused.
    next_handle: usize,
}

impl DataChannelRegistry {
    pub(crate) fn new() -> Self {
        Self {
            channels: HashMap::new(),
            by_stream: HashMap::new(),
            next_handle: 0,
        }
    }

    /// Registers `data_channel`, assigning it a fresh handle and indexing its stream id if it
    /// already has one.
    ///
    /// Handles are issued monotonically and never reused, so a handle an application is still
    /// holding can never come to name a different channel after the original closed. (The
    /// stream id it occupied does become available again, as before.) `usize` is what makes
    /// this affordable: exhausting the handle space is not a practical concern, so unlike
    /// stream-id allocation this cannot fail.
    ///
    /// Issuing handles in increasing order also means ascending handle order *is* creation
    /// order, which [`Self::pending_stream_id_handles`] relies on.
    pub(crate) fn insert(&mut self, mut data_channel: RTCDataChannelInternal) -> RTCDataChannelId {
        let handle = RTCDataChannelId(self.next_handle);
        self.next_handle += 1;

        // The channel carries its own handle: `pending_stream_id_handles` and the close path
        // both read it back off the value rather than the key.
        data_channel.id = handle;
        if let Some(stream_id) = data_channel.stream_id {
            self.by_stream.insert(stream_id, handle);
        }
        self.channels.insert(handle, data_channel);

        handle
    }

    pub(crate) fn get(&self, handle: &RTCDataChannelId) -> Option<&RTCDataChannelInternal> {
        self.channels.get(handle)
    }

    pub(crate) fn get_mut(
        &mut self,
        handle: &RTCDataChannelId,
    ) -> Option<&mut RTCDataChannelInternal> {
        self.channels.get_mut(handle)
    }

    pub(crate) fn contains(&self, handle: &RTCDataChannelId) -> bool {
        self.channels.contains_key(handle)
    }

    /// The handle of the channel occupying `stream_id`, if any.
    pub(crate) fn handle_of_stream(&self, stream_id: &StreamId) -> Option<RTCDataChannelId> {
        self.by_stream.get(stream_id).copied()
    }

    pub(crate) fn get_by_stream(&self, stream_id: &StreamId) -> Option<&RTCDataChannelInternal> {
        self.channels.get(self.by_stream.get(stream_id)?)
    }

    pub(crate) fn get_by_stream_mut(
        &mut self,
        stream_id: &StreamId,
    ) -> Option<&mut RTCDataChannelInternal> {
        let handle = *self.by_stream.get(stream_id)?;
        self.channels.get_mut(&handle)
    }

    /// Removes the channel with `handle`, freeing its stream id if it has one.
    pub(crate) fn remove(&mut self, handle: &RTCDataChannelId) -> Option<RTCDataChannelInternal> {
        let data_channel = self.channels.remove(handle)?;
        if let Some(stream_id) = data_channel.stream_id
            && self.by_stream.get(&stream_id) == Some(handle)
        {
            self.by_stream.remove(&stream_id);
        }
        Some(data_channel)
    }

    /// Removes the channel occupying `stream_id`, freeing that id for reuse.
    pub(crate) fn remove_by_stream(
        &mut self,
        stream_id: &StreamId,
    ) -> Option<RTCDataChannelInternal> {
        let handle = self.by_stream.remove(stream_id)?;
        self.channels.remove(&handle)
    }

    /// Whether `stream_id` is already claimed, by a channel of any origin.
    pub(crate) fn stream_id_in_use(&self, stream_id: &StreamId) -> bool {
        self.by_stream.contains_key(stream_id)
    }

    /// Handles of channels still awaiting a stream id, in creation order.
    ///
    /// Ascending handle order is creation order, because handles are issued monotonically.
    /// Sorting matters: `channels` is a `HashMap`, so without it two runs of the same program
    /// would hand out different stream ids.
    pub(crate) fn pending_stream_id_handles(&self) -> Vec<RTCDataChannelId> {
        let mut handles: Vec<_> = self
            .channels
            .values()
            .filter(|dc| dc.stream_id.is_none())
            .map(|dc| dc.id)
            .collect();
        handles.sort_unstable_by_key(|handle| handle.0);
        handles
    }

    /// Assigns SCTP stream identifiers to every channel still awaiting one.
    ///
    /// This is the W3C "RTCSctpTransport connected procedure" step that RFC 8832 §6 governs:
    ///
    /// > The peer that initiates opening a data channel selects a stream identifier for which
    /// > the corresponding incoming and outgoing streams are unused. If the side is acting as
    /// > the DTLS client, it MUST choose an even stream identifier; if the side is acting as
    /// > the DTLS server, it MUST choose an odd one.
    ///
    /// `role` must already be resolved. An unresolved role is a caller bug, and returning an
    /// error rather than defaulting is the entire point: silently treating
    /// [`RTCDtlsRole::Auto`] as server parity — which is what the previous
    /// `generate_data_channel_id` did, at channel-creation time when the role could not yet be
    /// known — gave every channel an odd id regardless of role. The endpoint that later
    /// resolved to DTLS client was then holding ids it was not allowed to use, and which the
    /// peer acting as server was handing out at the same time
    /// (<https://github.com/webrtc-rs/rtc/issues/199>).
    ///
    /// `max_channels` is the association's negotiated stream limit, bounding the id space;
    /// `None` before the association reports one. Channels are served in creation order, so
    /// the assignment is deterministic across runs.
    ///
    /// An association with `max_channels` streams has the ids `0..max_channels` (RFC 8832 §3;
    /// 65535 is never one, as no association has more than 65535 streams). Returns the channels
    /// left without an id once this side's half of them is used up, in creation order: W3C
    /// §6.1.1.3 closes each of them due to a failure, and `createDataChannel` throws for its
    /// channel, but neither stops the other channels from being given theirs.
    ///
    /// Lives here, on the type that owns the id space, because both callers need it: the SCTP
    /// connected procedure in `DataChannelHandler`, which sees only the registry, and
    /// `RTCPeerConnection::create_data_channel` when an association already exists.
    pub(crate) fn assign_stream_ids(
        &mut self,
        role: RTCDtlsRole,
        max_channels: Option<StreamId>,
    ) -> Result<Vec<RTCDataChannelId>> {
        let mut next: StreamId = match role {
            RTCDtlsRole::Client => 0,
            RTCDtlsRole::Server => 1,
            // Never guess a parity.
            _ => return Err(Error::ErrDataChannelStreamIdNotAssigned),
        };

        // The negotiated stream count bounds stream ids, but only once it is known: a channel
        // may be created before the association exists, and until it connects there is nothing
        // to bound against. This matches W3C §6.1.1.3, which applies the limit at the connected
        // procedure rather than at creation.
        let max = max_channels.unwrap_or(SCTP_MAX_CHANNELS);

        let mut unassigned = Vec::new();
        for handle in self.pending_stream_id_handles() {
            // Skip ids already claimed — by an out-of-band channel the application pinned, or
            // by one the peer opened first. Carrying the cursor across iterations rather than
            // restarting the scan keeps this a single pass. The cursor saturates past the last
            // id rather than wrapping around to the first.
            while next < max && self.stream_id_in_use(&next) {
                next = next.saturating_add(2);
            }
            if next >= max {
                unassigned.push(handle);
                continue;
            }
            self.assign_stream_id(handle, next);
            next = next.saturating_add(2);
        }

        Ok(unassigned)
    }

    /// Binds `handle` to `stream_id`. No-op if the handle is unknown.
    pub(crate) fn assign_stream_id(&mut self, handle: RTCDataChannelId, stream_id: StreamId) {
        if let Some(data_channel) = self.channels.get_mut(&handle) {
            data_channel.stream_id = Some(stream_id);
            self.by_stream.insert(stream_id, handle);
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.channels.is_empty()
    }

    pub(crate) fn len(&self) -> usize {
        self.channels.len()
    }

    pub(crate) fn values(&self) -> impl Iterator<Item = &RTCDataChannelInternal> {
        self.channels.values()
    }

    pub(crate) fn values_mut(&mut self) -> impl Iterator<Item = &mut RTCDataChannelInternal> {
        self.channels.values_mut()
    }

    /// Removes every channel, in handle order, freeing all stream ids.
    pub(crate) fn drain(&mut self) -> Vec<RTCDataChannelInternal> {
        self.by_stream.clear();
        let mut channels: Vec<_> = self.channels.drain().map(|(_, channel)| channel).collect();
        channels.sort_by_key(|channel| channel.id.0);
        channels
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data_channel::parameters::DataChannelParameters;

    fn channel(negotiated: Option<StreamId>) -> RTCDataChannelInternal {
        RTCDataChannelInternal::new(DataChannelParameters {
            label: String::new(),
            protocol: String::new(),
            ordered: true,
            max_packet_life_time: None,
            max_retransmits: None,
            negotiated,
        })
    }

    fn stream_ids(
        registry: &DataChannelRegistry,
        handles: &[RTCDataChannelId],
    ) -> Vec<Option<StreamId>> {
        handles
            .iter()
            .map(|handle| registry.get(handle).and_then(|dc| dc.stream_id))
            .collect()
    }

    /// With four streams the ids are 0 to 3, two for each side; the channel past them is
    /// returned without one, and does not stop the others from getting theirs.
    #[test]
    fn every_id_below_max_channels_is_assigned_and_the_rest_are_returned() {
        for (role, ids) in [
            (RTCDtlsRole::Client, [Some(0), Some(2)]),
            (RTCDtlsRole::Server, [Some(1), Some(3)]),
        ] {
            let mut registry = DataChannelRegistry::new();
            let handles: Vec<_> = (0..3).map(|_| registry.insert(channel(None))).collect();
            let unassigned = registry.assign_stream_ids(role, Some(4)).unwrap();
            assert_eq!(unassigned, vec![handles[2]], "{role}");
            assert_eq!(
                stream_ids(&registry, &handles),
                [ids[0], ids[1], None],
                "{role}"
            );
        }
    }

    /// An id pinned by a negotiated channel is skipped, not counted against the others.
    #[test]
    fn an_id_in_use_is_skipped() {
        let mut registry = DataChannelRegistry::new();
        let pinned = registry.insert(channel(Some(1)));
        let handles: Vec<_> = (0..2).map(|_| registry.insert(channel(None))).collect();
        let unassigned = registry
            .assign_stream_ids(RTCDtlsRole::Server, Some(6))
            .unwrap();
        assert!(unassigned.is_empty());
        assert_eq!(stream_ids(&registry, &[pinned]), [Some(1)]);
        assert_eq!(stream_ids(&registry, &handles), [Some(3), Some(5)]);
    }

    /// The last ids of the full range are usable, and running out there does not wrap around.
    #[test]
    fn the_last_ids_of_the_full_range_are_assigned() {
        for (role, last) in [(RTCDtlsRole::Client, 65534), (RTCDtlsRole::Server, 65533)] {
            let mut registry = DataChannelRegistry::new();
            let first_free = last - 2;
            for stream_id in (role_parity(role)..first_free + 1).step_by(2) {
                registry.insert(channel(Some(stream_id)));
            }
            let handles: Vec<_> = (0..2).map(|_| registry.insert(channel(None))).collect();
            let unassigned = registry
                .assign_stream_ids(role, Some(SCTP_MAX_CHANNELS))
                .unwrap();
            assert_eq!(unassigned, vec![handles[1]], "{role}");
            assert_eq!(
                stream_ids(&registry, &handles),
                [Some(last), None],
                "{role}"
            );
        }
    }

    fn role_parity(role: RTCDtlsRole) -> StreamId {
        match role {
            RTCDtlsRole::Client => 0,
            _ => 1,
        }
    }
}
