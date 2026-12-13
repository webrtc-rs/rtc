use super::{Agent, Event, TaggedEvent};
use crate::candidate::candidate_pair::CandidatePairState;
use crate::sped::{Effect, Input, Received, SpedState, SpedStatus};
use crate::sped::{PendingAtConclusion, SpedAttributes, SpedMode};
use std::time::Instant;
use stun::dtls_in_stun::DtlsPacket;
use stun::message::{CLASS_REQUEST, Message, TransactionId};

/// The agent's SPED state, plus the Binding responses held back so that they can carry the
/// caller's answer to the packet their request delivered, and the packets waiting for a pair.
///
/// `holding` names the request being handled whose packet was delivered; the response to it
/// consumes it.
#[derive(Default)]
pub(crate) struct AgentSped {
    state: SpedState,
    holding: Option<TransactionId>,
    held: Vec<HeldResponse>,
    awaiting_pair: Vec<DtlsPacket>,
}

struct HeldResponse {
    now: Instant,
    request: Message,
    local_index: usize,
    remote_index: usize,
}

/// Whether a Binding success response is built now or held for the caller's reply.
pub(crate) enum ResponseTiming {
    Now,
    Held,
}

impl AgentSped {
    /// Takes the SPED attributes for the next outgoing Binding request or success response.
    pub(crate) fn next_attributes(
        &mut self,
        now: Instant,
        requests: &[super::BindingRequest],
    ) -> SpedAttributes {
        // SPED -01 §§6.2, 9.2: share the outstanding byte budget across
        // pairs. The request being built has not yet pruned expired entries.
        const CHECK_BUDGET: usize = 14_600;
        let mut attributes = self.state.next_attributes();
        if let SpedAttributes::Embed {
            budget, candidates, ..
        } = &mut attributes
            && !candidates.is_empty()
        {
            *budget = requests
                .iter()
                .filter(|r| {
                    now.saturating_duration_since(r.timestamp) < super::MAX_BINDING_REQUEST_TIMEOUT
                })
                .fold(CHECK_BUDGET, |remaining, r| {
                    remaining.saturating_sub(r.wire_len)
                });
        }
        attributes
    }
}

impl Agent {
    /// Starts SPED in `mode`. Only the first start has an effect; call it once both session
    /// descriptions are known, before connectivity checks carry anything.
    ///
    /// Once started, the success response to a request that carried a DTLS packet is
    /// withheld until the caller has taken that packet's
    /// [`Event::EmbeddedDtlsPacket`]. Take events after every `handle_read`, and hand the
    /// reply flight to [`Agent::send_handshake_flight`] before the next `poll_write`, or the
    /// peer's checks go unanswered.
    pub fn start_sped(&mut self, now: Instant, mode: SpedMode) {
        self.apply_sped(now, Input::Start(mode));
    }

    /// Hands the agent a new handshake flight, replacing the packets still pending. While SPED
    /// embeds they ride in Binding messages; otherwise they are sent on the selected pair at
    /// once, or when one is selected.
    ///
    /// A flight handed over in reply to an [`Event::EmbeddedDtlsPacket`], before the next
    /// `poll_write`, rides the withheld response to the request that carried the packet.
    pub fn send_handshake_flight(&mut self, now: Instant, packets: Vec<DtlsPacket>) {
        self.apply_sped(now, Input::Flight(packets));
    }

    /// Tells SPED the caller's handshake has completed; only the first call has an effect.
    /// Once `leftover` packets are acknowledged (or sent direct at selection) no SPED attribute
    /// is sent; embedded packets that still arrive are surfaced.
    pub fn conclude_sped(&mut self, now: Instant, leftover: PendingAtConclusion) {
        self.apply_sped(now, Input::Conclude(leftover));
    }

    /// Tells SPED the peer's handshake has completed too, so the rest of a last flight still
    /// delivered under [`PendingAtConclusion::Deliver`] is dropped. Has no effect otherwise.
    pub fn discard_handshake_flight(&mut self, now: Instant) {
        self.apply_sped(now, Input::DiscardPending);
    }

    /// Records a DTLS packet the caller received outside STUN, so the next Binding
    /// messages acknowledge it.
    pub fn acknowledge_direct_dtls_packet(&mut self, now: Instant, packet: &DtlsPacket) {
        self.apply_sped(now, Input::ReceivedDirect(packet.digest()));
    }

    /// What SPED has done on this agent so far.
    pub fn sped_status(&self) -> SpedStatus {
        self.sped.state.status()
    }

    /// Feeds the SPED attributes of an authenticated Binding message. A request whose packet is
    /// delivered has its response held until the caller has taken the packet.
    pub(crate) fn receive_sped(&mut self, now: Instant, m: &Message) {
        let effects = self.apply_sped(now, Input::Received(Received::read(m)));
        if m.typ.class == CLASS_REQUEST && !self.early_checks.resuming {
            let delivered = effects.iter().any(|e| matches!(e, Effect::Deliver(_)));
            self.sped.holding = delivered.then_some(m.transaction_id);
        }
    }

    /// Holds the success response to `request` if that request delivered a packet.
    pub(crate) fn sped_response_timing(
        &mut self,
        now: Instant,
        request: &Message,
        local_index: usize,
        remote_index: usize,
    ) -> ResponseTiming {
        match self.sped.holding.take() {
            Some(id) if id == request.transaction_id => {}
            Some(_) | None => return ResponseTiming::Now,
        }
        self.sped.held.push(HeldResponse {
            now,
            request: request.clone(),
            local_index,
            remote_index,
        });
        ResponseTiming::Held
    }

    /// Sends the held responses once the caller has taken every embedded packet, so that they
    /// carry whatever flight it has queued in reply.
    pub(crate) fn release_held_sped_responses(&mut self) {
        if self.sped.held.is_empty() || self.embedded_packet_queued() {
            return;
        }
        self.sped.holding = None;
        for held in std::mem::take(&mut self.sped.held) {
            if held.local_index < self.local_candidates.len()
                && held.remote_index < self.remote_candidates.len()
            {
                self.build_binding_success(
                    held.now,
                    &held.request,
                    held.local_index,
                    held.remote_index,
                );
            }
        }
    }

    /// When the agent needs `handle_timeout` or `poll_write` to release held responses.
    pub(crate) fn sped_timeout(&self) -> Option<Instant> {
        if self.embedded_packet_queued() {
            return None;
        }
        self.sped.held.iter().map(|held| held.now).min()
    }

    /// Forgets what belonged to the session before an ICE restart: held responses, the
    /// request being handled, and packets waiting for a pair. The SPED phase is kept.
    pub(crate) fn sped_restart(&mut self) {
        // A triggered check may already contain an ACK for the discarded
        // input. Never transmit it with credentials from the old generation.
        if self.early_checks.pending.is_some() || self.sped_status() != SpedStatus::NotStarted {
            self.write_outs
                .retain(|out| !matches!(out.kind, super::WriteKind::Binding));
        }
        self.early_checks = Default::default();
        self.event_outs
            .retain(|event| !matches!(event.event, Event::EmbeddedDtlsPacket(_)));
        // A packet removed above may not have reached DTLS. Don't advertise
        // its digest on the new checklist. Keep the live DTLS flight and phase.
        self.sped.state.clear_acknowledgements();
        self.sped.holding = None;
        self.sped.held.clear();
        self.sped.awaiting_pair.clear();
    }

    pub(crate) fn sped_pair_selected(&mut self, now: Instant) {
        let waiting = std::mem::take(&mut self.sped.awaiting_pair);
        self.send_direct(now, &waiting);
        self.apply_sped(now, Input::PairSelected);
    }

    pub(super) fn embedded_packet_queued(&self) -> bool {
        self.event_outs
            .iter()
            .any(|e| matches!(e.event, Event::EmbeddedDtlsPacket(_)))
    }

    fn apply_sped(&mut self, now: Instant, input: Input) -> Vec<Effect> {
        let (state, effects) = std::mem::take(&mut self.sped.state).on(input);
        self.sped.state = state;
        for effect in &effects {
            match effect {
                Effect::Deliver(packet) => self.event_outs.push_back(TaggedEvent {
                    now,
                    event: Event::EmbeddedDtlsPacket(packet.clone()),
                }),
                Effect::SendDirect(packets) => self.send_direct(now, packets),
                Effect::CheckSoon => {
                    if self
                        .candidate_pairs
                        .iter()
                        .any(|pair| pair.state == CandidatePairState::Succeeded)
                    {
                        self.request_connectivity_check();
                    }
                }
            }
        }
        effects
    }

    fn send_direct(&mut self, now: Instant, packets: &[DtlsPacket]) {
        let Some(pair_index) = self.selected_pair else {
            // A newer flight replaces the one parked: DTLS sends a flight whole.
            self.sped.awaiting_pair = packets.to_vec();
            return;
        };
        let pair = self.candidate_pairs[pair_index];
        for packet in packets {
            self.send_to_addr(
                now,
                packet.as_bytes(),
                pair.local_index,
                self.remote_candidates[pair.remote_index].addr(),
                super::WriteKind::DirectDtls,
            );
        }
    }
}

#[cfg(test)]
mod agent_sped_test;
