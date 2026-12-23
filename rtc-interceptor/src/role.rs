//! What interceptors do, and the order that follows from it.

use Role::*;

/// Something an interceptor does that constrains where it can be in a chain.
///
/// An interceptor lists its roles in [`Interceptor::roles`](crate::Interceptor::roles), and
/// [`Registry::build`](crate::Registry::build) refuses a chain in which two of them are the wrong
/// way round.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Role {
    // Outbound.
    /// Records when a packet leaves, for the congestion controller.
    RecordsDepartures,
    /// Gives a packet its transport-wide sequence number.
    NumbersPackets,
    /// Holds packets back to send them at a certain rate.
    PacesPackets,
    /// Sends media again.
    RetransmitsPackets,
    /// Computes repair packets from media.
    ProtectsPackets,
    /// Generates packets of another kind, such as RTCP.
    GeneratesPackets,

    // Inbound.
    /// Records which packets arrive and when, to report it to the remote.
    RecordsArrivals,
    /// Takes repair packets, and rebuilds lost packets from them.
    RebuildsPackets,
    /// Turns retransmissions back into the packets they carry.
    UnwrapsRetransmissions,
    /// Looks for packets that are missing.
    FindsLoss,
    /// Releases packets later than they arrived.
    DelaysPackets,
}

/// The role that has to be closer to the wire, the one that has to be closer to the application, and
/// what goes wrong otherwise.
const RULES: &[(Role, Role, &str)] = &[
    (
        RecordsDepartures,
        NumbersPackets,
        "packets are recorded without the number that feedback refers to",
    ),
    (
        RecordsDepartures,
        PacesPackets,
        "the time a packet waits here counts as delay of the path",
    ),
    (RecordsDepartures, RetransmitsPackets, NOT_RECORDED),
    (RecordsDepartures, ProtectsPackets, NOT_RECORDED),
    (RecordsDepartures, GeneratesPackets, NOT_RECORDED),
    (
        NumbersPackets,
        PacesPackets,
        "the numbers are not in the order in which packets leave",
    ),
    (NumbersPackets, RetransmitsPackets, NOT_NUMBERED),
    (NumbersPackets, ProtectsPackets, NOT_NUMBERED),
    (NumbersPackets, GeneratesPackets, NOT_NUMBERED),
    (PacesPackets, RetransmitsPackets, NOT_PACED),
    (PacesPackets, ProtectsPackets, NOT_PACED),
    (PacesPackets, GeneratesPackets, NOT_PACED),
    (
        RetransmitsPackets,
        ProtectsPackets,
        "retransmissions break up the blocks of packets that are protected together",
    ),
    (
        RecordsArrivals,
        RebuildsPackets,
        "lost packets are reported as received, and repair packets are not reported",
    ),
    (
        RecordsArrivals,
        UnwrapsRetransmissions,
        "lost packets are reported as received, and retransmissions are not reported",
    ),
    (
        RecordsArrivals,
        DelaysPackets,
        "the time a packet waits here is reported as delay of the path",
    ),
    (
        RebuildsPackets,
        UnwrapsRetransmissions,
        "packets are rebuilt from headers that differ from those that were protected",
    ),
    (RebuildsPackets, FindsLoss, REQUESTED_AGAIN),
    (RebuildsPackets, DelaysPackets, TOO_LATE),
    (UnwrapsRetransmissions, FindsLoss, REQUESTED_AGAIN),
    (UnwrapsRetransmissions, DelaysPackets, TOO_LATE),
    (
        FindsLoss,
        DelaysPackets,
        "lost packets are requested too late",
    ),
];

const NOT_RECORDED: &str = "the congestion controller does not know of the packets it adds";
const NOT_NUMBERED: &str = "the packets it adds have no transport-wide sequence number";
const NOT_PACED: &str = "the packets it adds are not paced";
const REQUESTED_AGAIN: &str = "packets are requested that have been recovered";
const TOO_LATE: &str = "recovered packets miss their place in the order";

/// What goes wrong if an interceptor with `wire_side` is closer to the wire than one with
/// `app_side`.
pub(crate) fn conflict(wire_side: &[Role], app_side: &[Role]) -> Option<&'static str> {
    RULES
        .iter()
        .find(|(first, second, _)| app_side.contains(first) && wire_side.contains(second))
        .map(|&(.., problem)| problem)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const OUTBOUND: &[Role] = &[
        RecordsDepartures,
        NumbersPackets,
        PacesPackets,
        RetransmitsPackets,
        ProtectsPackets,
        GeneratesPackets,
    ];
    const INBOUND: &[Role] = &[
        RecordsArrivals,
        RebuildsPackets,
        UnwrapsRetransmissions,
        FindsLoss,
        DelaysPackets,
    ];

    /// Pairs whose order makes no difference, and why.
    const IN_ANY_ORDER: &[(Role, Role)] = &[
        // Neither RTX nor FEC covers RTCP.
        (RetransmitsPackets, GeneratesPackets),
        (ProtectsPackets, GeneratesPackets),
        // Both only look at what passes.
        (RecordsArrivals, FindsLoss),
    ];

    fn has_rule(first: Role, second: Role) -> bool {
        RULES.iter().any(|&(a, b, _)| (a, b) == (first, second))
    }

    /// A new role has to be compared with every other role of its direction. #437 was a pair nobody
    /// had thought of.
    #[test]
    fn every_pair_of_roles_is_decided() {
        for direction in [OUTBOUND, INBOUND] {
            for (i, &a) in direction.iter().enumerate() {
                for &b in &direction[i + 1..] {
                    let decisions = [
                        has_rule(a, b),
                        has_rule(b, a),
                        IN_ANY_ORDER.contains(&(a, b)) || IN_ANY_ORDER.contains(&(b, a)),
                    ];
                    assert_eq!(
                        1,
                        decisions.iter().filter(|decided| **decided).count(),
                        "{a:?} and {b:?} need a rule, or a place in `IN_ANY_ORDER`"
                    );
                }
            }
        }
    }

    /// The roles that `role` is compared with. A new one does not compile until it is added here.
    pub(crate) fn direction(role: Role) -> &'static [Role] {
        match role {
            RecordsDepartures | NumbersPackets | PacesPackets | RetransmitsPackets
            | ProtectsPackets | GeneratesPackets => OUTBOUND,
            RecordsArrivals
            | RebuildsPackets
            | UnwrapsRetransmissions
            | FindsLoss
            | DelaysPackets => INBOUND,
        }
    }

    /// Rules that contradict each other could not be met by any chain.
    #[test]
    fn the_rules_can_all_be_met() {
        for direction in [OUTBOUND, INBOUND] {
            let mut left = direction.to_vec();
            while !left.is_empty() {
                let next = left
                    .iter()
                    .position(|&role| !left.iter().any(|&other| has_rule(other, role)));
                left.remove(next.expect("the rules go round in a circle"));
            }
        }
    }
}
