use super::{data_chunks, timed_test_association, transmitted_data};
use crate::association::Association;
use crate::association::stream::ReliabilityType;
use crate::association::timer::Timer;
use crate::chunk::chunk_payload_data::PayloadProtocolIdentifier;
use crate::chunk::chunk_selective_ack::{ChunkSelectiveAck, GapAckBlock};
use crate::config::DATA_CHUNK_HEADER_SIZE;
use bytes::Bytes;
use shared::error::Result;
use std::time::{Duration, Instant};

fn sender_with_flight(first: u32, count: usize, now: Instant) -> Result<Association> {
    let mut sender = timed_test_association();
    sender.my_next_tsn = first;
    sender.cumulative_tsn_ack_point = first.wrapping_sub(1);
    sender.advanced_peer_tsn_ack_point = first.wrapping_sub(1);
    sender.cwnd = 12 * (1024 + DATA_CHUNK_HEADER_SIZE);
    let protocol = PayloadProtocolIdentifier::Binary;
    let mut stream = sender.open_stream(1, protocol)?;
    for _ in 0..count {
        stream.write_sctp(now, &Bytes::from_static(&[0; 1024]), protocol)?;
    }
    assert_eq!(data_chunks(&sender.gather_outbound(now).0), count);
    Ok(sender)
}

fn sack(cumulative_tsn_ack: u32, gap: Option<(u16, u16)>) -> ChunkSelectiveAck {
    ChunkSelectiveAck {
        cumulative_tsn_ack,
        advertised_receiver_window_credit: 65536,
        gap_ack_blocks: gap
            .into_iter()
            .map(|(start, end)| GapAckBlock { start, end })
            .collect(),
        ..Default::default()
    }
}

#[test]
fn an_advancing_sack_reports_only_holes_below_its_highest_gap_ack() -> Result<()> {
    let now = Instant::now();
    let mut sender = sender_with_flight(u32::MAX - 1, 4, now)?;
    sender.handle_sack(&sack(u32::MAX - 2, Some((3, 3))), now)?;
    sender.enter_fast_recovery(1);

    // Both SACKs acknowledge TSN 0. The second still reports MAX missing,
    // but says nothing about TSN 1.
    sender.handle_sack(&sack(u32::MAX - 1, Some((2, 2))), now)?;
    let misses = |sender: &Association, tsn| {
        sender
            .inflight_queue
            .get(tsn)
            .expect("in flight")
            .miss_indicator
    };
    assert_eq!(misses(&sender, u32::MAX), 2);
    assert_eq!(misses(&sender, 1), 0);
    sender.handle_sack(&sack(0, None), now)?;
    assert_eq!(misses(&sender, 1), 0);
    Ok(())
}

#[test]
fn new_gap_acks_in_recovery_trigger_one_retry_as_the_window_allows() -> Result<()> {
    let now = Instant::now();
    for count in [5, 11] {
        let mut sender = sender_with_flight(100, count, now)?;
        sender.enter_fast_recovery(sender.my_next_tsn - 1);
        let window = sender.cwnd;
        // Repeating a gap block adds no new evidence for TSN 100.
        for end in [2, 2, 3] {
            sender.handle_sack(&sack(99, Some((2, end))), now)?;
            assert_eq!(data_chunks(&sender.gather_outbound(now).0), 0);
        }
        sender.handle_sack(&sack(99, Some((2, 4))), now)?;
        if count == 11 {
            // Eight chunks still occupy a six-chunk window.
            assert_eq!(data_chunks(&sender.gather_outbound(now).0), 0);
            sender.handle_sack(&sack(99, Some((2, 9))), now)?;
        }
        let resent = transmitted_data(&sender.gather_outbound(now).0);
        assert_eq!(resent.len(), 1);
        assert_eq!(resent[0].tsn, 100);
        assert_eq!(data_chunks(&sender.gather_outbound(now).0), 0);
        assert_eq!(sender.cwnd, window);
        assert_eq!(sender.stats.get_num_cwnd_cuts(), 1);
    }
    Ok(())
}

#[test]
fn only_the_first_packet_can_exceed_the_window_and_retries_precede_new_data() -> Result<()> {
    let now = Instant::now();
    let mut sender = sender_with_flight(100, 12, now)?;
    for end in 3..=5 {
        sender.handle_sack(&sack(99, Some((3, end))), now)?;
    }
    // TSNs 100 and 101 are missing. Even without them, the flight exceeds
    // the reduced window. Only one of them fits in the first packet.
    let sent = |sender: &mut Association| {
        transmitted_data(&sender.gather_outbound(now).0)
            .into_iter()
            .map(|chunk| chunk.tsn)
            .collect::<Vec<_>>()
    };
    assert_eq!(sent(&mut sender), [100]);
    assert!(sent(&mut sender).is_empty());
    // A duplicate report cannot free room for TSN 101.
    sender.handle_sack(&sack(99, Some((3, 5))), now)?;
    sender.inflight_queue.track_lookups = true;
    assert!(sent(&mut sender).is_empty());
    assert_eq!(sender.inflight_queue.lookups.get(), 0);
    sender.inflight_queue.track_lookups = false;
    sender.stream(1)?.write_sctp(
        now,
        &Bytes::from_static(b"new"),
        PayloadProtocolIdentifier::Binary,
    )?;
    sender.handle_sack(&sack(99, Some((3, 9))), now)?;
    assert_eq!(sent(&mut sender), [101, 112]);
    Ok(())
}

#[test]
fn a_third_miss_in_the_original_flight_triggers_one_retry() -> Result<()> {
    let now = Instant::now();
    for count in [7, 8] {
        let mut sender = sender_with_flight(100, count, now)?;
        for end in 2..=4 {
            sender.handle_sack(&sack(99, Some((2, end))), now)?;
        }
        let first = transmitted_data(&sender.gather_outbound(now).0);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].tsn, 100);
        for end in 6..=count as u16 {
            let mut report = sack(99, Some((2, 4)));
            report.gap_ack_blocks.push(GapAckBlock { start: 6, end });
            sender.handle_sack(&report, now)?;
        }
        // The first SACK past 103 still reports a hole in the original flight.
        if count == 7 {
            sender.handle_sack(&sack(103, Some((2, 3))), now)?;
        }
        let retries = transmitted_data(&sender.gather_outbound(now).0);
        assert_eq!(retries.len(), 1);
        assert_eq!(retries[0].tsn, 104);
        assert_eq!(sender.stats.get_num_cwnd_cuts(), 1);
        assert!(sender.in_fast_recovery);
        sender.handle_sack(&sack(99 + count as u32, None), now)?;
        assert!(!sender.in_fast_recovery);
    }
    Ok(())
}

#[test]
fn a_filled_hole_cannot_pass_the_first_packet_allowance_to_a_later_loss() -> Result<()> {
    let now = Instant::now();
    let mut sender = sender_with_flight(100, 12, now)?;
    for end in 2..=3 {
        sender.handle_sack(&sack(99, Some((2, end))), now)?;
    }
    let mut report = sack(99, Some((2, 3)));
    report.gap_ack_blocks.push(GapAckBlock { start: 5, end: 5 });
    sender.handle_sack(&report, now)?;
    sender.handle_sack(&sack(102, Some((2, 2))), now)?;
    assert!(sender.gather_outbound(now).0.is_empty());
    sender.handle_sack(&sack(102, Some((2, 3))), now)?;
    assert_eq!(sender.inflight_queue.first_retry(), Some(103));
    assert!(sender.gather_outbound(now).0.is_empty());
    sender.handle_sack(&sack(102, Some((2, 6))), now)?;
    assert_eq!(transmitted_data(&sender.gather_outbound(now).0)[0].tsn, 103);
    Ok(())
}

#[test]
fn a_blocked_retry_releases_new_data_when_its_message_expires() -> Result<()> {
    let now = Instant::now();
    for use_forward_tsn in [false, true] {
        let mut sender = timed_test_association();
        sender.use_forward_tsn = use_forward_tsn;
        sender.cwnd = 12 * (sender.max_payload_size + DATA_CHUNK_HEADER_SIZE);
        let protocol = PayloadProtocolIdentifier::Binary;
        let mut timed = sender.open_stream(1, protocol)?;
        timed.set_reliability_params(false, ReliabilityType::Timed, 100)?;
        timed.write_sctp(now, &Bytes::from(vec![1; 20_000]), protocol)?;
        let sent = transmitted_data(&sender.gather_outbound(now).0);
        assert_eq!(sent.len(), 12);
        for end in 3..=5 {
            sender.handle_sack(&sack(sent[0].tsn.wrapping_sub(1), Some((3, end))), now)?;
        }

        // Only the first retry fits the recovery allowance. The second must
        // stop holding back reliable DATA when the fragmented message expires.
        sender.open_stream(2, protocol)?.write_sctp(
            now,
            &Bytes::from_static(b"fresh"),
            protocol,
        )?;
        let retry = transmitted_data(&sender.gather_outbound(now).0);
        assert_eq!(retry.len(), 1);
        assert_eq!(retry[0].tsn, sent[0].tsn);
        let expiry = now + Duration::from_millis(100);
        assert!(
            sender
                .poll_transmit(expiry - Duration::from_millis(1))
                .is_none()
        );
        if !use_forward_tsn {
            assert_eq!(sender.poll_timeout(), sender.timers.get(Timer::T3RTX));
            assert!(sender.poll_transmit(expiry).is_none());
            continue;
        }
        assert_eq!(sender.poll_timeout(), Some(expiry));
        sender.handle_timeout(expiry);
        let released = transmitted_data(&sender.gather_outbound(expiry).0);
        assert_eq!(released.len(), 1);
        assert_eq!(released[0].stream_identifier, 2);
        assert_eq!(sender.stream(1)?.buffered_amount()?, 0);
        assert_eq!(sender.stats.get_num_t3timeouts(), 0);
    }
    Ok(())
}

#[test]
fn an_expired_fragment_tail_makes_room_for_a_reliable_retry() -> Result<()> {
    let now = Instant::now();
    let mut sender = sender_with_flight(100, 2, now)?;
    let protocol = PayloadProtocolIdentifier::Binary;
    let mut timed = sender.open_stream(2, protocol)?;
    timed.set_reliability_params(false, ReliabilityType::Timed, 100)?;
    timed.write_sctp(now, &Bytes::from(vec![1; 20_000]), protocol)?;
    sender.gather_outbound(now);
    for end in 3..=5 {
        sender.handle_sack(&sack(99, Some((3, end))), now)?;
    }
    let first = transmitted_data(&sender.gather_outbound(now).0);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].tsn, 100);

    // Neither missing chunk expires. The timed message on stream 2
    // holds the window space that the second retry needs.
    sender
        .open_stream(3, protocol)?
        .write_sctp(now, &Bytes::from_static(b"new"), protocol)?;
    let expiry = now + Duration::from_millis(100);
    assert_eq!(sender.poll_timeout(), Some(expiry));
    sender.handle_timeout(expiry);
    let sent = transmitted_data(&sender.gather_outbound(expiry).0);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].tsn, 101);
    assert_eq!(sent[1].stream_identifier, 3);
    assert_eq!(sender.stream(2)?.buffered_amount()?, 0);
    assert_eq!(sender.stats.get_num_t3timeouts(), 0);
    Ok(())
}

#[test]
fn a_timeout_before_the_next_poll_supersedes_fast_retransmission() -> Result<()> {
    let now = Instant::now();
    let mut sender = sender_with_flight(100, 5, now)?;
    for end in 3..=5 {
        sender.handle_sack(&sack(99, Some((3, end))), now)?;
    }
    assert!(sender.in_fast_recovery);
    let deadline = sender.timers.get(Timer::T3RTX).expect("outstanding DATA");
    sender.handle_timeout(deadline);
    let sent = transmitted_data(&sender.gather_outbound(deadline).0);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].tsn, 100);
    assert_eq!(sender.stats.get_num_fast_retrans(), 0);
    Ok(())
}

#[test]
fn expiry_of_fully_sent_data_releases_a_blocked_retry() -> Result<()> {
    let now = Instant::now();
    let mut sender = sender_with_flight(100, 2, now)?;
    let protocol = PayloadProtocolIdentifier::Binary;
    let mut timed = sender.open_stream(2, protocol)?;
    timed.set_reliability_params(false, ReliabilityType::Timed, 100)?;
    timed.write_sctp(now, &Bytes::from(vec![1; 9_800]), protocol)?;
    let flight = transmitted_data(&sender.gather_outbound(now).0);
    assert!(flight.last().expect("timed DATA").ending_fragment);
    for end in 3..=5 {
        sender.handle_sack(&sack(99, Some((3, end))), now)?;
    }
    let first = transmitted_data(&sender.gather_outbound(now).0);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].tsn, 100);
    let deadline = now + Duration::from_millis(100);
    assert_eq!(sender.poll_timeout(), Some(deadline));
    sender.handle_timeout(deadline);
    let retry = transmitted_data(&sender.gather_outbound(deadline).0);
    assert_eq!(retry.len(), 1);
    assert_eq!(retry[0].tsn, 101);
    assert_eq!(sender.stream(2)?.buffered_amount()?, 0);
    assert_eq!(sender.stats.get_num_t3timeouts(), 0);
    Ok(())
}

#[test]
fn draining_retries_one_slot_at_a_time_only_visits_the_head() -> Result<()> {
    let now = Instant::now();
    let count = 128u16;
    let mut sender = timed_test_association();
    sender.my_next_tsn = 100;
    sender.cumulative_tsn_ack_point = 99;
    sender.advanced_peer_tsn_ack_point = 99;
    sender.cwnd = u32::from(count + 3) * (1024 + DATA_CHUNK_HEADER_SIZE);
    sender.rwnd = sender.cwnd;
    let protocol = PayloadProtocolIdentifier::Binary;
    let mut stream = sender.open_stream(1, protocol)?;
    for _ in 0..count + 3 {
        stream.write_sctp(now, &Bytes::from_static(&[0; 1024]), protocol)?;
    }
    assert_eq!(
        data_chunks(&sender.gather_outbound(now).0),
        usize::from(count + 3)
    );
    for offset in 1..=3 {
        sender.handle_sack(&sack(99, Some((count + 1, count + offset))), now)?;
    }
    let first = data_chunks(&sender.gather_outbound(now).0);
    assert_eq!(first, 65);
    for acked in 1..=count - first as u16 {
        let end = count + 3 - acked;
        sender.handle_sack(&sack(99 + u32::from(acked), Some((end - 2, end))), now)?;
        sender.inflight_queue.lookups.set(0);
        sender.inflight_queue.track_lookups = true;
        let batch = transmitted_data(&sender.gather_outbound(now).0);
        sender.inflight_queue.track_lookups = false;
        assert_eq!(batch.len(), 1);
        assert!(
            sender.inflight_queue.lookups.get() <= 16,
            "rescanned blocked retries"
        );
    }
    Ok(())
}

#[test]
fn new_data_lost_during_recovery_can_start_the_next_recovery() -> Result<()> {
    let now = Instant::now();
    let mut sender = sender_with_flight(100, 4, now)?;
    for end in 2..=4 {
        sender.handle_sack(&sack(99, Some((2, end))), now)?;
    }
    assert_eq!(transmitted_data(&sender.gather_outbound(now).0)[0].tsn, 100);
    for _ in 0..4 {
        sender.stream(1)?.write_sctp(
            now,
            &Bytes::from_static(&[0; 1024]),
            PayloadProtocolIdentifier::Binary,
        )?;
    }
    assert_eq!(data_chunks(&sender.gather_outbound(now).0), 4);
    for end in [6, 7] {
        let mut report = sack(99, Some((2, 4)));
        report.gap_ack_blocks.push(GapAckBlock { start: 6, end });
        sender.handle_sack(&report, now)?;
    }
    sender.handle_sack(&sack(103, Some((2, 4))), now)?;
    let retry = transmitted_data(&sender.gather_outbound(now).0);
    assert_eq!(retry[0].tsn, 104);
    assert_eq!(sender.stats.get_num_cwnd_cuts(), 2);
    assert!(sender.in_fast_recovery);
    Ok(())
}

#[test]
fn small_retries_charge_padded_data_chunks_to_cwnd_only() -> Result<()> {
    let now = Instant::now();
    let mut sender = timed_test_association();
    let first = sender.my_next_tsn;
    sender.cwnd = 12 * 1024;
    let ppi = PayloadProtocolIdentifier::Binary;
    let mut stream = sender.open_stream(1, ppi)?;
    // Six packets of 70 one-byte DATA chunks, followed by three packets
    // whose arrival reports every small chunk missing.
    for _ in 0..420 {
        stream.write_sctp(now, &Bytes::from_static(&[1]), ppi)?;
    }
    for _ in 0..3 {
        stream.write_sctp(now, &Bytes::from_static(&[2; 1024]), ppi)?;
    }
    let original = sender.gather_outbound(now).0;
    assert_eq!(original.len(), 9);
    for end in 421..=423 {
        sender.handle_sack(&sack(first.wrapping_sub(1), Some((421, end))), now)?;
    }
    let retries = sender.gather_outbound(now).0;
    // Each DATA occupies 16 header bytes, 1 payload byte and 3 padding bytes.
    let window = sender.cwnd as usize;
    assert_eq!(window, 6144);
    assert_eq!(data_chunks(&retries), window / 20);
    assert_eq!(sender.inflight_queue.flight_size(), (window / 20) * 20);
    assert_eq!(sender.stream(1)?.buffered_amount()?, 420);
    assert_eq!(sender.rwnd, 65536 - 420);
    assert!(sender.poll_transmit(now).is_none());

    // One cumulative ACK frees exactly one slot. A subsequent cumulative
    // ACK covering earlier gap ACKs must not release their charge twice.
    sender.handle_sack(&sack(first, Some((420, 422))), now)?;
    assert_eq!(data_chunks(&sender.gather_outbound(now).0), 1);
    assert_eq!(sender.stream(1)?.buffered_amount()?, 419);
    sender.handle_sack(&sack(first.wrapping_add(422), None), now)?;
    assert_eq!(sender.inflight_queue.flight_size(), 0);
    assert_eq!(sender.stream(1)?.buffered_amount()?, 0);
    Ok(())
}

#[test]
fn new_data_and_t3_use_padded_cwnd_but_payload_rwnd() -> Result<()> {
    let now = Instant::now();
    for (cwnd, rwnd) in [(40, 100), (100, 2)] {
        let mut sender = timed_test_association();
        sender.cwnd = cwnd;
        sender.rwnd = rwnd;
        let ppi = PayloadProtocolIdentifier::Binary;
        let mut stream = sender.open_stream(1, ppi)?;
        for _ in 0..3 {
            stream.write_sctp(now, &Bytes::from_static(&[1]), ppi)?;
        }
        assert_eq!(data_chunks(&sender.gather_outbound(now).0), 2);
        assert_eq!(sender.rwnd, rwnd - 2);
        assert_eq!(sender.inflight_queue.flight_size(), 40);
        assert_eq!(sender.stream(1)?.buffered_amount()?, 3);

        sender.inflight_queue.mark_all_to_retrasmit();
        sender.t3_retransmit_pending = true;
        sender.cwnd = cwnd / 2;
        sender.rwnd = rwnd / 2;
        assert_eq!(data_chunks(&sender.gather_outbound(now).0), 1);
        assert!(sender.t3_retransmit_pending);
        assert_eq!(sender.stream(1)?.buffered_amount()?, 3);
    }
    Ok(())
}

#[test]
fn retransmitting_the_earliest_hole_restarts_t3_at_send_time() -> Result<()> {
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    let mut sender = sender_with_flight(100, 8, start)?;
    for end in 2..=4 {
        sender.handle_sack(&sack(99, Some((2, end))), at(40))?;
    }
    assert_eq!(
        transmitted_data(&sender.gather_outbound(at(40)).0)[0].tsn,
        100
    );

    // Once 100 is acknowledged, 104 is the first outstanding TSN. Its
    // third missing report arrives shortly before the old deadline.
    sender.handle_sack(&sack(103, Some((2, 2))), at(80))?;
    let old = sender.timers.get(Timer::T3RTX).unwrap();
    assert_eq!(old, at(1080));
    sender.handle_sack(&sack(103, Some((2, 3))), at(90))?;
    sender.handle_sack(&sack(103, Some((2, 4))), at(1070))?;
    assert_eq!(sender.timers.get(Timer::T3RTX), Some(old));
    let retry = transmitted_data(&sender.gather_outbound(at(1079)).0);
    assert_eq!(retry.len(), 1);
    assert_eq!(retry[0].tsn, 104);
    let window = sender.cwnd;

    sender.handle_timeout(old);
    assert!(
        sender.poll_transmit(old).is_none(),
        "no duplicate retry after 1 ms"
    );
    assert_eq!(sender.stats.get_num_t3timeouts(), 0);
    assert_eq!(sender.cwnd, window);
    assert_eq!(sender.timers.get(Timer::T3RTX), Some(at(2079)));
    sender.handle_timeout(at(2079));
    assert_eq!(
        transmitted_data(&sender.gather_outbound(at(2079)).0)[0].tsn,
        104
    );
    assert_eq!(sender.stats.get_num_t3timeouts(), 1);
    Ok(())
}

#[test]
fn retrying_a_later_hole_does_not_postpone_t3_for_the_first() -> Result<()> {
    let now = Instant::now();
    let mut sender = sender_with_flight(100, 8, now)?;
    for end in 2..=4 {
        sender.handle_sack(&sack(99, Some((2, end))), now)?;
    }
    assert_eq!(transmitted_data(&sender.gather_outbound(now).0)[0].tsn, 100);
    let original = sender.timers.get(Timer::T3RTX);
    let later = now + Duration::from_millis(150);
    // TSN 100 remains outstanding while the peer reports the second loss.
    for end in 6..=8 {
        let mut report = sack(99, Some((2, 4)));
        report.gap_ack_blocks.push(GapAckBlock { start: 6, end });
        sender.handle_sack(&report, later)?;
    }
    assert_eq!(
        transmitted_data(&sender.gather_outbound(later).0)[0].tsn,
        104
    );
    assert_eq!(sender.timers.get(Timer::T3RTX), original);
    Ok(())
}
