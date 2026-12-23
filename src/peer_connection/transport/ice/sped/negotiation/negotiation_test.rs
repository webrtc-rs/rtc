use super::*;
use crate::peer_connection::transport::dtls::role::RTCDtlsRole;

/// The outcome waits for the handshake, then reports what crossed; the decision is taken once.
#[test]
fn an_embedding_outcome_waits_for_the_handshake_then_reports_what_crossed() {
    let decided = IceSped::new(IceSpedMode::InBand)
        .record_peer(&IceOptions::default())
        .decide();
    assert_eq!(decided.decide(), decided, "decided once");
    let concluded = decided.concluded();
    for (sped, agent, outcome) in [
        (decided, SpedStatus::Embedded, RTCIceSpedOutcome::Pending),
        (
            decided,
            SpedStatus::PeerDidNotRespond,
            RTCIceSpedOutcome::NotUsed(RTCIceSpedUnusedReason::PeerDidNotRespond),
        ),
        (concluded, SpedStatus::Embedded, RTCIceSpedOutcome::Embedded),
        (
            concluded,
            SpedStatus::NothingEmbedded,
            RTCIceSpedOutcome::Direct,
        ),
        (
            concluded,
            SpedStatus::PeerDidNotRespond,
            RTCIceSpedOutcome::NotUsed(RTCIceSpedUnusedReason::PeerDidNotRespond),
        ),
    ] {
        assert_eq!(sped.outcome(agent), outcome, "{sped:?} {agent:?}");
    }
    assert_eq!(
        IceSped::new(IceSpedMode::Negotiated).outcome(SpedStatus::Embedded),
        RTCIceSpedOutcome::Pending,
        "nothing is decided before the transports start"
    );
    assert_eq!(
        decided.handshake_path(SpedStatus::PeerDidNotRespond),
        HandshakePath::Direct,
        "an InBand fallback hands the handshake back"
    );
}

#[test]
fn only_the_last_flight_is_delivered_after_completion() {
    use DtlsVersion::{V1_2, V1_3};
    use PendingAtConclusion::{Deliver, Discard};
    for (role, version, expected) in [
        (RTCDtlsRole::Client, V1_2, Discard),
        (RTCDtlsRole::Server, V1_2, Deliver),
        (RTCDtlsRole::Client, V1_3, Deliver),
        (RTCDtlsRole::Server, V1_3, Discard),
    ] {
        assert_eq!(pending_at_conclusion(role, Some(version)), expected);
    }
}
