use super::{timed_test_association, transmitted_data};
use crate::association::state::AssociationState;
use crate::association::stream::ReliabilityType;
use crate::association::timer::Timer;
use crate::association::{Association, AssociationError};
use crate::chunk::chunk_forward_tsn::ChunkForwardTsn;
use crate::chunk::chunk_payload_data::PayloadProtocolIdentifier;
use crate::chunk::chunk_selective_ack::{ChunkSelectiveAck, GapAckBlock};
use crate::packet::Packet;
use bytes::Bytes;
use shared::error::Result;
use std::time::{Duration, Instant};

fn sender() -> Result<Association> {
    let mut sender = timed_test_association();
    sender
        .open_stream(1, PayloadProtocolIdentifier::Binary)?
        .set_reliability_params(false, ReliabilityType::Rexmit, 0)?;
    Ok(sender)
}

fn abandon_next(sender: &mut Association, now: Instant) -> Result<u32> {
    let tsn = sender.my_next_tsn;
    sender.stream(1)?.write_sctp(
        now,
        &Bytes::from_static(b"data"),
        PayloadProtocolIdentifier::Binary,
    )?;
    let chunks = transmitted_data(&sender.gather_outbound(now).0);
    assert_eq!(chunks[0].tsn, tsn);
    assert!(sender.abandon_retransmit_candidate(tsn, now)?);
    Ok(tsn)
}

fn sack(cumulative_tsn_ack: u32) -> ChunkSelectiveAck {
    ChunkSelectiveAck {
        cumulative_tsn_ack,
        advertised_receiver_window_credit: 65536,
        ..Default::default()
    }
}

fn expect_forward(sender: &mut Association, now: Instant, point: u32) -> Result<()> {
    let packets = sender.gather_outbound(now).0;
    assert_eq!(packets.len(), 1);
    let packet = Packet::unmarshal(&packets[0])?;
    let forward = packet.chunks[0]
        .as_any()
        .downcast_ref::<ChunkForwardTsn>()
        .expect("expected a FORWARD TSN");
    assert_eq!(forward.new_cumulative_tsn, point);
    assert!(sender.poll_transmit(now).is_none());
    Ok(())
}

#[test]
fn lagging_sacks_request_one_repeat_at_a_fixed_deadline() -> Result<()> {
    let now = Instant::now();
    for (sample, delay) in [(Some(40), 40), (Some(500), 200), (None, 200)] {
        let mut sender = sender()?;
        sender.rto_mgr.set_rto(1000, false);
        if let Some(sample) = sample {
            sender.rto_mgr.set_new_rtt(sample);
        }
        let point = abandon_next(&mut sender, now)?;
        expect_forward(&mut sender, now, point)?;
        let t3 = sender.timers.get(Timer::T3RTX);
        assert_eq!(sender.poll_timeout(), t3);
        let deadline = now + Duration::from_millis(delay);
        for elapsed in [1, 2, delay - 1] {
            let at = now + Duration::from_millis(elapsed);
            sender.handle_sack(&sack(point.wrapping_sub(1)), at)?;
            assert!(
                sender.poll_transmit(at).is_none(),
                "repeated on a lagging SACK"
            );
            assert_eq!(sender.poll_timeout(), Some(deadline));
        }
        sender.handle_timeout(deadline);
        expect_forward(&mut sender, deadline, point)?;
        assert_eq!(sender.poll_timeout(), t3, "no periodic repeat");
    }
    Ok(())
}

#[test]
fn gap_acks_sample_one_rtt_per_flight_for_the_repeat_deadline() -> Result<()> {
    let start = Instant::now();
    let mut sender = sender()?;
    sender.rto_mgr.set_rto(1000, false);
    sender.rto_mgr.set_new_rtt(40);
    let first = sender.my_next_tsn;
    for _ in 0..9 {
        sender.stream(1)?.write_sctp(
            start,
            &Bytes::from_static(b"data"),
            PayloadProtocolIdentifier::Binary,
        )?;
    }
    assert_eq!(transmitted_data(&sender.gather_outbound(start).0).len(), 9);

    // The first chunk was lost. The eight chunks reported together provide
    // one 120 ms sample, moving SRTT from 40 to 50 ms.
    let now = start + Duration::from_millis(120);
    let mut gap = sack(first.wrapping_sub(1));
    gap.gap_ack_blocks.push(GapAckBlock { start: 2, end: 9 });
    sender.handle_sack(&gap, now)?;
    assert_eq!(sender.rtt(), Duration::from_millis(50));

    assert!(sender.abandon_retransmit_candidate(first, now)?);
    expect_forward(&mut sender, now, first)?;
    sender.handle_sack(&gap, now)?;
    assert!(sender.poll_transmit(now).is_none());
    let deadline = now + Duration::from_millis(50);
    assert_eq!(sender.poll_timeout(), Some(deadline));
    sender.handle_timeout(deadline);
    expect_forward(&mut sender, deadline, first)
}

#[test]
fn a_submillisecond_sample_allows_a_repeat_after_one_millisecond() -> Result<()> {
    let start = Instant::now();
    let mut sender = sender()?;
    sender.rto_mgr.set_rto(1000, false);
    let initial = sender.my_next_tsn;
    sender.stream(1)?.write_sctp(
        start,
        &Bytes::from_static(b"sample"),
        PayloadProtocolIdentifier::Binary,
    )?;
    sender.gather_outbound(start);
    let now = start + Duration::from_micros(500);
    sender.handle_sack(&sack(initial), now)?;
    let point = abandon_next(&mut sender, now)?;
    expect_forward(&mut sender, now, point)?;
    sender.handle_sack(&sack(initial), now)?;
    assert!(sender.poll_transmit(now).is_none());
    let deadline = now + Duration::from_millis(1);
    assert_eq!(sender.poll_timeout(), Some(deadline));
    sender.handle_timeout(deadline);
    expect_forward(&mut sender, deadline, point)
}

#[test]
fn a_second_rtt_sample_is_smoothed_after_a_submillisecond_sample() -> Result<()> {
    let mut sender = sender()?;
    sender.rto_mgr.set_rto(1000, false);
    let mut now = Instant::now();
    for elapsed in [Duration::from_micros(500), Duration::from_millis(80)] {
        let tsn = sender.my_next_tsn;
        sender.stream(1)?.write_sctp(
            now,
            &Bytes::from_static(b"sample"),
            PayloadProtocolIdentifier::Binary,
        )?;
        sender.gather_outbound(now);
        now += elapsed;
        sender.handle_sack(&sack(tsn), now)?;
    }
    let point = abandon_next(&mut sender, now)?;
    expect_forward(&mut sender, now, point)?;
    sender.handle_sack(&sack(point.wrapping_sub(1)), now)?;
    assert!(sender.poll_transmit(now).is_none());
    let deadline = now + Duration::from_millis(10);
    assert_eq!(sender.poll_timeout(), Some(deadline));
    sender.handle_timeout(deadline);
    expect_forward(&mut sender, deadline, point)
}

#[test]
fn progress_replaces_a_pending_repeat_and_acknowledgment_cancels_it() -> Result<()> {
    let now = Instant::now();
    let mut sender = sender()?;
    let first = abandon_next(&mut sender, now)?;
    expect_forward(&mut sender, now, first)?;
    sender.handle_sack(&sack(first.wrapping_sub(1)), now)?;
    assert!(sender.poll_transmit(now).is_none());
    let next = abandon_next(&mut sender, now)?;
    expect_forward(&mut sender, now, next)?;
    sender.handle_sack(&sack(first), now)?;
    assert!(sender.poll_transmit(now).is_none());
    sender.handle_sack(&sack(next), now)?;
    assert!(sender.poll_timeout().is_none());
    assert!(
        sender
            .poll_transmit(now + Duration::from_millis(200))
            .is_none()
    );
    Ok(())
}

#[test]
fn t3_bypasses_the_repeat_delay_during_shutdown() -> Result<()> {
    let now = Instant::now();
    let mut sender = sender()?;
    let point = abandon_next(&mut sender, now)?;
    sender.set_state(AssociationState::ShutdownPending);
    let expiry = sender.timers.get(Timer::T3RTX).expect("DATA arms T3");
    expect_forward(&mut sender, expiry - Duration::from_millis(1), point)?;
    sender.handle_timeout(expiry);
    expect_forward(&mut sender, expiry, point)?;
    sender.handle_sack(&sack(point.wrapping_sub(1)), expiry)?;
    assert!(sender.poll_transmit(expiry).is_none());
    sender.close(AssociationError::LocallyClosed)?;
    assert!(sender.poll_timeout().is_none());
    Ok(())
}

#[test]
fn a_series_of_short_samples_moves_the_repeat_deadline_past_one_millisecond() -> Result<()> {
    let now = Instant::now();
    let mut sender = sender()?;
    sender.rto_mgr.set_rto(1000, false);
    sender.rto_mgr.set_new_rtt(0);
    for _ in 0..32 {
        sender.rto_mgr.set_new_rtt(7);
    }
    let point = abandon_next(&mut sender, now)?;
    expect_forward(&mut sender, now, point)?;
    sender.handle_sack(&sack(point.wrapping_sub(1)), now)?;
    assert!(sender.poll_transmit(now).is_none());
    assert_eq!(sender.poll_timeout(), Some(now + Duration::from_millis(7)));
    Ok(())
}
