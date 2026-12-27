//! `restart_ice` updates the negotiation-needed flag, which is set until a negotiation has replaced
//! the ICE credentials (W3C webrtc-pc, `restartIce` and `[[LocalIceCredentialsToReplace]]`).

use anyhow::Result;
use rtc::peer_connection::configuration::RTCOfferOptions;
use rtc::peer_connection::event::RTCPeerConnectionEvent;
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::sansio::Protocol;
use std::time::Instant;

fn peer() -> Result<RTCPeerConnection> {
    let mut pc = RTCPeerConnectionBuilder::new().build(Instant::now())?;
    pc.create_data_channel("data", None)?;
    Ok(pc)
}

/// Two peers after their first negotiation, with no events left.
fn connected() -> Result<(RTCPeerConnection, RTCPeerConnection)> {
    let (mut pc, mut other) = (peer()?, peer()?);
    negotiate(&mut pc, &mut other)?;
    events(&mut pc);
    events(&mut other);
    Ok((pc, other))
}

/// How often a negotiation was asked for since the last call.
fn events(pc: &mut RTCPeerConnection) -> usize {
    std::iter::from_fn(|| pc.poll_event())
        .filter(|event| matches!(event, RTCPeerConnectionEvent::OnNegotiationNeededEvent))
        .count()
}

fn ufrag(desc: &RTCSessionDescription) -> String {
    let mut lines = desc.sdp.lines();
    let ufrag = lines.find_map(|line| line.strip_prefix("a=ice-ufrag:"));
    ufrag.expect("a username fragment").to_owned()
}

fn local_ufrag(pc: &RTCPeerConnection) -> String {
    ufrag(&pc.local_description().expect("a local description"))
}

fn offer(pc: &mut RTCPeerConnection) -> Result<RTCSessionDescription> {
    let offer = pc.create_offer(None)?;
    pc.set_local_description(Instant::now(), offer.clone())?;
    Ok(offer)
}

fn answer(
    offer: RTCSessionDescription,
    answerer: &mut RTCPeerConnection,
    offerer: &mut RTCPeerConnection,
) -> Result<()> {
    let now = Instant::now();
    answerer.set_remote_description(now, offer)?;
    let answer = answerer.create_answer(None)?;
    answerer.set_local_description(now, answer.clone())?;
    offerer.set_remote_description(now, answer)?;
    Ok(())
}

fn negotiate(offerer: &mut RTCPeerConnection, answerer: &mut RTCPeerConnection) -> Result<()> {
    let offer = offer(offerer)?;
    answer(offer, answerer, offerer)
}

#[test]
fn a_restart_asks_for_one_negotiation() -> Result<()> {
    let (mut pc, mut other) = connected()?;
    let old = local_ufrag(&pc);
    pc.restart_ice();
    pc.restart_ice();
    assert_eq!(events(&mut pc), 1);
    negotiate(&mut pc, &mut other)?;
    let new = local_ufrag(&pc);
    assert_ne!(new, old);
    assert_eq!((events(&mut pc), events(&mut other)), (0, 0));

    // It is done, and the next one asks again.
    negotiate(&mut pc, &mut other)?;
    assert_eq!(local_ufrag(&pc), new);
    assert_eq!(events(&mut pc), 0);
    pc.restart_ice();
    assert_eq!(events(&mut pc), 1);
    Ok(())
}

/// Before the first negotiation there are no credentials to replace.
#[test]
fn nothing_restarts_before_the_first_negotiation() -> Result<()> {
    let mut pc = RTCPeerConnectionBuilder::new().build(Instant::now())?;
    let mut other = peer()?;
    pc.create_data_channel("data", None)?;
    assert_eq!(events(&mut pc), 1);
    pc.restart_ice();
    assert_eq!(events(&mut pc), 0, "it is asked for already");
    negotiate(&mut pc, &mut other)?;
    assert_eq!(events(&mut pc), 0);
    Ok(())
}

/// A negotiation under way does not count: it has the credentials that are to be replaced.
#[test]
fn a_restart_during_a_negotiation_waits_for_its_end() -> Result<()> {
    let (mut pc, mut other) = connected()?;
    let pending = offer(&mut pc)?;
    let old = ufrag(&pending);
    pc.restart_ice();
    assert_eq!(events(&mut pc), 0, "not in a stable signaling state");
    answer(pending, &mut other, &mut pc)?;
    assert_eq!(local_ufrag(&pc), old);
    assert_eq!(events(&mut pc), 1);
    negotiate(&mut pc, &mut other)?;
    assert_ne!(local_ufrag(&pc), old);
    assert_eq!(events(&mut pc), 0);
    Ok(())
}

/// Another restart, while the offer of one waits for its answer, replaces the credentials of that
/// offer too.
#[test]
fn a_restart_during_a_restart_is_another_one() -> Result<()> {
    let (mut pc, mut other) = connected()?;
    pc.restart_ice();
    let pending = offer(&mut pc)?;
    let first = ufrag(&pending);
    pc.restart_ice();
    assert_eq!(events(&mut pc), 1);
    answer(pending, &mut other, &mut pc)?;
    assert_eq!(events(&mut pc), 1);
    negotiate(&mut pc, &mut other)?;
    assert_ne!(local_ufrag(&pc), first);
    assert_eq!(events(&mut pc), 0);
    Ok(())
}

/// What the peer negotiates first does not settle it, unless that restarts ICE.
#[test]
fn an_offer_of_the_peer_settles_it_only_with_a_restart() -> Result<()> {
    for ice_restart in [false, true] {
        let (mut pc, mut other) = connected()?;
        let old = local_ufrag(&pc);
        pc.restart_ice();
        assert_eq!(events(&mut pc), 1);
        let options = RTCOfferOptions::default().with_ice_restart(ice_restart);
        let offer = other.create_offer(Some(options))?;
        other.set_local_description(Instant::now(), offer.clone())?;
        answer(offer, &mut pc, &mut other)?;
        assert_eq!(local_ufrag(&pc) != old, ice_restart);
        assert_eq!(events(&mut pc), usize::from(!ice_restart));
        // Nor is a restart made twice.
        let settled = local_ufrag(&pc);
        negotiate(&mut pc, &mut other)?;
        assert_eq!(local_ufrag(&pc) == settled, ice_restart);
        assert_eq!(events(&mut pc), 0);
    }
    Ok(())
}

#[test]
fn a_restart_is_still_due_after_a_rollback() -> Result<()> {
    let (mut pc, mut other) = connected()?;
    let old = local_ufrag(&pc);
    pc.restart_ice();
    let first = offer(&mut pc)?;
    assert_ne!(ufrag(&first), old);
    assert_eq!(events(&mut pc), 1);
    let rollback = RTCSessionDescription::rollback(None)?;
    pc.set_local_description(Instant::now(), rollback)?;
    assert_eq!(events(&mut pc), 1);
    // The credentials have been replaced already, so they are not replaced again.
    let second = offer(&mut pc)?;
    assert_eq!(ufrag(&second), ufrag(&first));
    answer(second, &mut other, &mut pc)?;
    assert_eq!(events(&mut pc), 0);
    Ok(())
}

/// An offer that is made again is for the same restart.
#[test]
fn a_repeated_offer_makes_the_same_restart() -> Result<()> {
    let (mut pc, _) = connected()?;
    let old = local_ufrag(&pc);
    pc.restart_ice();
    let first = pc.create_offer(None)?;
    assert_ne!(ufrag(&first), old);
    assert_eq!(ufrag(&pc.create_offer(None)?), ufrag(&first));
    Ok(())
}

#[test]
fn a_closed_connection_asks_for_nothing() -> Result<()> {
    let (mut pc, _) = connected()?;
    pc.close(Instant::now())?;
    events(&mut pc);
    pc.restart_ice();
    assert_eq!(events(&mut pc), 0);
    Ok(())
}
