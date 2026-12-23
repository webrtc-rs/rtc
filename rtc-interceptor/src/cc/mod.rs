//! Congestion control: the estimator seam, and the interceptor that drives it.
//!
//! The algorithm is a plain object behind [`BandwidthEstimator`](estimator::BandwidthEstimator),
//! not an interceptor — see there for why.
//!
//! The interceptor that feeds it belongs at
//! [`Slot::CongestionControl`](crate::Slot::CongestionControl), **closest to the wire**, because
//! that is the only position that sees every byte that leaves: nothing exits except through the
//! interceptors ahead of it in the walk, so a retransmission or a FEC repair packet cannot slip
//! past unrecorded.

pub(crate) mod estimator;
pub(crate) mod interceptor;
