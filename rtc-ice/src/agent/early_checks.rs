//! Binding requests can beat the SDP answer (RFC 8445 §7.3, SPED -01 §3.3.2.2).
use super::*;
use stun::dtls_in_stun::AckList;

/// Bound the memory held during signaling, even if the answer never arrives.
const MAX_EARLY_CHECKS: usize = 64;

pub(super) struct EarlyCheck {
    local_index: usize,
    remote_addr: SocketAddr,
    id: TransactionId,
    raw: Vec<u8>,
}

#[derive(Default)]
pub(super) struct EarlyChecks {
    pub(super) pending: Option<Vec<EarlyCheck>>,
    pub(super) resuming: bool,
    // Number of writes that preceded replay. Those immediate Binding
    // responses can leave even before the caller takes the DTLS events.
    pub(super) before_delivery: Option<usize>,
}

impl Agent {
    /// After setting a local offer advertising SPED, answer checks immediately
    /// while waiting for the remote credentials and DTLS role.
    pub fn begin_sped_offer(&mut self) {
        if self.get_remote_credentials().is_none() {
            self.early_checks.pending.get_or_insert_with(Vec::new);
        }
    }

    pub(super) fn answer_early_check(
        &mut self,
        now: Instant,
        m: &mut Message,
        local_index: usize,
        remote_addr: SocketAddr,
    ) -> Result<()> {
        let local = &self.ufrag_pwd.local_credentials;
        assert_inbound_message_integrity(m, local.pwd.as_bytes(), self.crypto_provider.crypto())?;
        let mut username = Username::new(ATTR_USERNAME, String::new());
        username.get_from(m)?;
        if !matches!(username.text.split_once(':'), Some((ours, theirs))
            if ours == local.ufrag && !theirs.is_empty() && !theirs.contains(':'))
        {
            return Err(Error::ErrMismatchUsername);
        }

        let Some(pending) = &mut self.early_checks.pending else {
            return Ok(());
        };
        let duplicate = pending.iter().any(|check| {
            check.id == m.transaction_id
                && check.local_index == local_index
                && check.remote_addr == remote_addr
                && check.raw == m.raw
        });
        let mut response = Message::new();
        response.build(&[
            Box::new(m.transaction_id),
            Box::new(BINDING_SUCCESS),
            Box::new(
                XorMappedAddress::default()
                    .with_ip(remote_addr.ip())
                    .with_port(remote_addr.port()),
            ),
        ])?;
        if !duplicate && pending.len() < MAX_EARLY_CHECKS {
            pending.push(EarlyCheck {
                local_index,
                remote_addr,
                id: m.transaction_id,
                raw: m.raw.clone(),
            });
        }
        // RFC 8445 §7.3 requires a prompt Binding response. Signal support
        // with an empty list, but don't ACK receipt into a provisional queue.
        // Only successful replay through receive_sped hands the packet to
        // DTLS and earns its digest (SPED -01 §4.3).
        if m.contains(ATTR_DTLS_IN_STUN) || m.contains(ATTR_DTLS_IN_STUN_ACK) {
            AckList::default().add_to(&mut response)?;
        }
        MessageIntegrity::new_short_term_integrity_with_provider(
            local.pwd.clone(),
            self.crypto_provider.crypto(),
        )
        .add_to(&mut response)?;
        FINGERPRINT.add_to(&mut response)?;
        self.send_to_addr(
            now,
            &response.raw,
            local_index,
            remote_addr,
            WriteKind::Binding,
        );
        Ok(())
    }

    /// After installing the answer and starting ICE and SPED, complete the
    /// triggered checks. Drain embedded packet events into DTLS before polling
    /// writes so the triggered checks can acknowledge them.
    /// Returns whether there was work to drain. Calling this
    /// without remote credentials (rollback) discards the provisional checks.
    pub fn finish_sped_offer(&mut self, now: Instant) -> bool {
        let Some(checks) = self.early_checks.pending.take() else {
            return false;
        };
        if self.get_remote_credentials().is_none() || checks.is_empty() {
            return false;
        }
        let ready = self.write_outs.len();
        self.early_checks.resuming = true;
        for check in checks {
            // Decode again so normal validation checks both username fragments
            // against the actual answer and strips unsigned attributes.
            let mut request = Message::new();
            if check.local_index < self.local_candidates.len()
                && request.unmarshal_binary(&check.raw).is_ok()
                && let Err(err) =
                    self.handle_inbound(now, &mut request, check.local_index, check.remote_addr)
            {
                debug!("Ignoring early ICE check after answer: {err}");
            }
        }
        self.early_checks.resuming = false;
        if self.embedded_packet_queued() {
            self.early_checks.before_delivery = Some(ready);
        }
        true
    }
}
