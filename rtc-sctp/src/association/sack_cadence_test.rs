use super::duplicate_report_test::{data, receive, receiver};
use super::*;

fn cumulative_tsns(sacks: &[ChunkSelectiveAck]) -> Vec<u32> {
    sacks.iter().map(|s| s.cumulative_tsn_ack).collect()
}

/// RFC 9260 section 6.2, for a burst a driver hands over before it polls for transmit.
#[test]
fn a_burst_handled_before_a_transmit_poll_is_acknowledged_every_second_packet() -> Result<()> {
    let mut a = receiver();
    for tsn in 100..107 {
        receive(&mut a, &[data(tsn)])?;
    }

    let now = Instant::now();
    assert_eq!(
        vec![101, 103, 105],
        cumulative_tsns(&sent_sacks(&mut a, now))
    );
    assert_eq!(
        AckState::Delay,
        a.ack_state,
        "the odd last packet waits for the ack timer"
    );

    let later = now + Duration::from_millis(ACK_INTERVAL);
    a.handle_timeout(later);

    assert_eq!(vec![106], cumulative_tsns(&sent_sacks(&mut a, later)));
    Ok(())
}

/// Each packet past a hole reports it, so the sender's fast retransmit gets its 3 reports.
#[test]
fn every_packet_past_a_hole_is_acknowledged() -> Result<()> {
    let mut a = receiver();
    for tsn in [100, 102, 103, 104] {
        receive(&mut a, &[data(tsn)])?;
    }

    let sacks = sent_sacks(&mut a, Instant::now());

    assert_eq!(
        vec![100, 100, 100],
        cumulative_tsns(&sacks),
        "100 waits, and the SACK for 102 covers it"
    );
    let gap_ends: Vec<_> = sacks.iter().map(|s| s.gap_ack_blocks[0].end).collect();
    assert_eq!(vec![2, 3, 4], gap_ends);
    Ok(())
}

#[test]
fn packets_with_no_new_data_share_one_sack_per_transmit_poll() -> Result<()> {
    let mut a = receiver();
    receive(&mut a, &[data(100)])?;
    for _ in 0..3 {
        receive(&mut a, &[data(100)])?;
    }

    let sacks = sent_sacks(&mut a, Instant::now());

    assert_eq!(1, sacks.len());
    assert_eq!(vec![100, 100, 100], sacks[0].duplicate_tsn);
    Ok(())
}

#[test]
fn a_closed_association_does_not_acknowledge_data() -> Result<()> {
    let mut a = receiver();
    a.close(AssociationError::TransportError)?;

    receive(&mut a, &[data(100)])?;
    receive(&mut a, &[data(101)])?;

    assert!(sent_sacks(&mut a, Instant::now()).is_empty());
    Ok(())
}
