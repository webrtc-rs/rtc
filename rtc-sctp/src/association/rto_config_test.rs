//! rtc#402: the retransmission timeout bounds come from `TransportConfig::with_rto`.

use super::*;
use crate::RtoConfig;

/// The example from SettingEngineBuilder::with_sctp_rto.
fn example_bounds() -> RtoConfig {
    RtoConfig::new(
        Duration::from_millis(500),
        Duration::from_millis(400),
        Duration::from_secs(3),
    )
}

fn client(now: Instant, rto: RtoConfig) -> Association {
    Association::new(
        None,
        Arc::new(TransportConfig::default().with_rto(rto)),
        1400,
        0,
        SocketAddr::from_str("0.0.0.0:0").unwrap(),
        SocketAddr::from_str("0.0.0.0:0").unwrap(),
        TransportProtocol::UDP,
        now,
    )
}

/// An established association with one message in flight.
fn sent_message(now: Instant, rto: RtoConfig) -> Result<Association> {
    let mut a = client(now, rto);
    send_message(&mut a, now)?;
    Ok(a)
}

fn send_message(a: &mut Association, now: Instant) -> Result<()> {
    a.control_queue.clear();
    a.timers.stop(Timer::T1Init);
    a.set_state(AssociationState::Established);
    a.rwnd = 65536;
    let ppi = PayloadProtocolIdentifier::Binary;
    let mut stream = a.open_stream(1, ppi)?;
    stream.write_sctp(now, &Bytes::from_static(&[7; 8]), ppi)?;
    assert_eq!(transmitted_data(&a.gather_outbound(now).0).len(), 1);
    Ok(())
}

/// Fires `timer` `count` times and returns the interval it was rearmed with each time.
fn backoff(a: &mut Association, timer: Timer, count: usize) -> Vec<u64> {
    let mut intervals = vec![];
    for _ in 0..count {
        let due = a.timers.get(timer).expect("armed");
        a.handle_timeout(due);
        let _ = a.gather_outbound(due);
        let next = a.timers.get(timer).expect("rearmed");
        intervals.push((next - due).as_millis() as u64);
    }
    intervals
}

#[test]
fn defaults_are_rfc_9260_section_16() {
    let rto = TransportConfig::default().rto();
    assert_eq!(rto, RtoConfig::default());
    assert_eq!(
        (rto.initial(), rto.min(), rto.max()),
        (
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(60)
        )
    );
}

#[test]
fn the_first_init_waits_the_configured_initial_rto() {
    let now = Instant::now();
    let a = client(now, example_bounds());
    assert_eq!(
        a.timers.get(Timer::T1Init),
        Some(now + Duration::from_millis(500))
    );
}

#[test]
fn init_backoff_stops_at_the_configured_max() {
    let now = Instant::now();
    let mut a = client(now, example_bounds());
    assert_eq!(
        backoff(&mut a, Timer::T1Init, 5),
        [1000, 2000, 3000, 3000, 3000]
    );

    let mut a = client(now, RtoConfig::default());
    assert_eq!(
        backoff(&mut a, Timer::T1Init, 7),
        [2000, 4000, 8000, 16_000, 32_000, 60_000, 60_000],
        "the default keeps RFC 9260's 60 s"
    );
}

#[test]
fn data_backoff_stops_at_the_configured_max() -> Result<()> {
    let now = Instant::now();
    let mut a = sent_message(now, example_bounds())?;
    assert_eq!(
        a.timers.get(Timer::T3RTX),
        Some(now + Duration::from_millis(500))
    );
    assert_eq!(backoff(&mut a, Timer::T3RTX, 4), [1000, 2000, 3000, 3000]);
    Ok(())
}

#[test]
fn a_measured_rto_stays_within_the_configured_bounds() -> Result<()> {
    let now = Instant::now();
    let mut a = sent_message(now, example_bounds())?;
    // A 10 ms path: SRTT + 4 * RTTVAR = 30 ms, raised to the 400 ms minimum.
    a.rto_mgr.set_new_rtt(10);
    assert_eq!(a.rto_mgr.get_rto(), 400);
    // A 2 s round trip: 2 s + 4 * 1 s, lowered to the 3 s maximum.
    let mut b = sent_message(now, example_bounds())?;
    b.rto_mgr.set_new_rtt(2000);
    assert_eq!(b.rto_mgr.get_rto(), 3000);
    // The default minimum is still 1 s.
    let mut c = sent_message(now, RtoConfig::default())?;
    c.rto_mgr.set_new_rtt(10);
    assert_eq!(c.rto_mgr.get_rto(), 1000);
    // Forgetting the measurements returns to the configured initial value.
    a.rto_mgr.reset();
    assert_eq!(a.rto_mgr.get_rto(), 500);
    Ok(())
}

/// The example's 3 s maximum applies even before any retransmission,
/// and the same maximum constrains the next T3 deadline after a loss.
#[test]
fn example_maximum_caps_both_the_estimate_and_the_retry() -> Result<()> {
    let now = Instant::now();
    let mut a = client(now, example_bounds());
    a.rto_mgr.set_new_rtt(2000);
    send_message(&mut a, now)?;
    assert_eq!(a.poll_timeout(), Some(now + Duration::from_secs(3)));
    assert_eq!(backoff(&mut a, Timer::T3RTX, 1), [3000]);
    Ok(())
}

#[test]
fn the_bounds_are_kept_consistent() {
    let ms = Duration::from_millis;
    let bounds = |rto: RtoConfig| (rto.initial(), rto.min(), rto.max());
    // A zero RTO would retransmit without pause.
    assert_eq!(
        bounds(RtoConfig::new(ms(0), ms(0), ms(0))),
        (ms(1), ms(1), ms(1))
    );
    // The maximum is raised to the minimum, and the initial value moved between them.
    assert_eq!(
        bounds(RtoConfig::new(ms(100), ms(400), ms(200))),
        (ms(400), ms(400), ms(400))
    );
    assert_eq!(
        bounds(RtoConfig::new(ms(9000), ms(400), ms(3000))),
        (ms(3000), ms(400), ms(3000))
    );
    // Sub-millisecond parts are dropped.
    assert_eq!(
        bounds(RtoConfig::new(
            Duration::from_micros(500_900),
            ms(400),
            ms(3000)
        )),
        (ms(500), ms(400), ms(3000))
    );
    // Consistent bounds are kept as given.
    assert_eq!(bounds(example_bounds()), (ms(500), ms(400), ms(3000)));
}
