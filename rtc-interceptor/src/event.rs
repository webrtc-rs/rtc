use std::time::Instant;

/// An event that goes into an interceptor with
/// [`handle_event`](sansio::Protocol::handle_event), or comes out of it with
/// [`poll_event`](sansio::Protocol::poll_event).
///
/// There are no events yet, so no value of this type exists. An interceptor names the type, and
/// needs no code for it: both methods have a default. What belongs to a packet travels as an
/// [`Attribute`](crate::Attribute) of it, and so does what the interceptors tell each other.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum InterceptorEvent {}

/// An [`InterceptorEvent`] together with the time when it happened.
///
/// `handle_event` has no argument for the time, and an interceptor does not read the clock.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TaggedInterceptorEvent {
    /// When the condition this event reports was observed.
    pub now: Instant,
    /// The event itself.
    pub event: InterceptorEvent,
}

impl TaggedInterceptorEvent {
    /// Creates one from its parts.
    pub fn new(now: Instant, event: InterceptorEvent) -> Self {
        Self { now, event }
    }
}
