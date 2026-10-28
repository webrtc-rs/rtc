use super::*;
use sansio::Protocol;
use std::collections::HashSet;
use std::net::UdpSocket;

/// Tests may resolve the built-in provider; library code never does.
fn test_crypto_provider() -> std::sync::Arc<dyn crypto::RTCCryptoProvider> {
    crypto::default_provider().expect("a built-in crypto provider must be enabled for tests")
}

fn create_listening_test_client(rto_in_ms: u64) -> Result<(UdpSocket, Client)> {
    let udp_socket = UdpSocket::bind("0.0.0.0:0")?;

    let client = Client::new(
        ClientConfig {
            stun_serv_addr: String::new(),
            turn_serv_addr: String::new(),
            local_addr: udp_socket.local_addr()?,
            transport_protocol: TransportProtocol::UDP,
            username: String::new(),
            password: String::new(),
            realm: String::new(),
            software: "TEST SOFTWARE".to_owned(),
            rto_in_ms,
            allocation_refresh_interval_cap: None,
        },
        test_crypto_provider(),
    )?;

    Ok((udp_socket, client))
}

fn create_listening_test_client_with_stun_serv() -> Result<(UdpSocket, Client)> {
    let udp_socket = UdpSocket::bind("0.0.0.0:0")?;

    let client = Client::new(
        ClientConfig {
            stun_serv_addr: "stun1.l.google.com:19302".to_owned(),
            turn_serv_addr: String::new(),
            local_addr: udp_socket.local_addr()?,
            transport_protocol: TransportProtocol::UDP,
            username: String::new(),
            password: String::new(),
            realm: String::new(),
            software: "TEST SOFTWARE".to_owned(),
            rto_in_ms: 0,
            allocation_refresh_interval_cap: None,
        },
        test_crypto_provider(),
    )?;

    Ok((udp_socket, client))
}

/// A host demultiplexing STUN on a socket it shares — a STUN gatherer and this client pointed at
/// one server address — routes a response by transaction id, because nothing else identifies its
/// owner. See webrtc-rs/webrtc#890.
#[test]
fn test_has_transaction_reports_outstanding_requests() -> Result<()> {
    let (_conn, mut client) = create_listening_test_client(0)?;
    let server = "127.0.0.1:3478".parse::<std::net::SocketAddr>().unwrap();

    let unknown = TransactionId::new();
    assert!(
        !client.has_transaction(&unknown),
        "a fresh client is waiting on nothing"
    );

    let tid = client.send_binding_request_to(Instant::now(), server)?;
    assert!(
        client.has_transaction(&tid),
        "the transaction just started is outstanding"
    );
    assert!(
        !client.has_transaction(&unknown),
        "an id this client never sent is not its own"
    );

    Ok(())
}

#[test]
fn test_client_with_stun_send_binding_request() -> Result<()> {
    //env_logger::init();

    let (conn, mut client) = create_listening_test_client_with_stun_serv()?;
    let local_addr = conn.local_addr()?;

    let tid = client.send_binding_request(Instant::now())?;

    while let Some(transmit) = client.poll_write() {
        conn.send_to(&transmit.message, transmit.transport.peer_addr)?;
    }

    let mut buffer = vec![0u8; 2048];
    let (n, peer_addr) = conn.recv_from(&mut buffer)?;
    client.handle_read(TransportMessage {
        now: Instant::now(),
        transport: TransportContext {
            local_addr,
            peer_addr,
            transport_protocol: TransportProtocol::UDP,
            ecn: None,
        },
        message: BytesMut::from(&buffer[..n]),
    })?;

    if let Some(event) = client.poll_event() {
        match event {
            Event::BindingResponse(id, refl_addr) => {
                assert_eq!(tid, id);
                debug!("mapped-addr: {}", refl_addr);
            }
            _ => assert!(false),
        }
    } else {
        assert!(false);
    }

    assert_eq!(0, client.tr_map.size(), "should be no transaction left");

    client.close()
}

#[test]
fn test_client_with_stun_send_binding_request_to_parallel() -> Result<()> {
    //env_logger::init();

    let (conn, mut client) = create_listening_test_client(0)?;
    let local_addr = conn.local_addr()?;

    let to = lookup_host(true, "stun1.l.google.com:19302")?;

    let tid1 = client.send_binding_request_to(Instant::now(), to)?;
    let tid2 = client.send_binding_request_to(Instant::now(), to)?;
    while let Some(transmit) = client.poll_write() {
        conn.send_to(&transmit.message, transmit.transport.peer_addr)?;
    }

    let mut buffer = vec![0u8; 2048];
    for _ in 0..2 {
        let (n, peer_addr) = conn.recv_from(&mut buffer)?;
        client.handle_read(TransportMessage {
            now: Instant::now(),
            transport: TransportContext {
                local_addr,
                peer_addr,
                transport_protocol: TransportProtocol::UDP,
                ecn: None,
            },
            message: BytesMut::from(&buffer[..n]),
        })?;
    }

    let mut tids = HashSet::new();
    while let Some(event) = client.poll_event() {
        match event {
            Event::BindingResponse(tid, refl_addr) => {
                tids.insert(tid);
                debug!("mapped-addr: {}", refl_addr);
            }
            _ => {}
        }
    }

    assert_eq!(2, tids.len());
    assert!(tids.contains(&tid1));
    assert!(tids.contains(&tid2));

    client.close()
}

#[test]
fn test_client_with_stun_send_binding_request_to_timeout() -> Result<()> {
    //env_logger::init();

    let (conn, mut client) = create_listening_test_client(10)?;

    let to = lookup_host(true, "127.0.0.1:9")?;

    let tid = client.send_binding_request_to(Instant::now(), to)?;
    while let Some(transmit) = client.poll_write() {
        conn.send_to(&transmit.message, transmit.transport.peer_addr)?;
    }

    while let Some(to) = client.poll_timeout() {
        client.handle_timeout(to)?;
    }

    if let Some(event) = client.poll_event() {
        match event {
            Event::TransactionTimeout(id) => {
                assert_eq!(tid, id);
            }
            _ => assert!(false),
        }
    } else {
        assert!(false);
    }

    client.close()
}

/// The allocation-refresh timer is seeded from the instant passed to `RelayState::new` and
/// compared against the instant passed to `handle_timeout`, so a refresh can be observed by
/// arithmetic on a base instant with no wall-clock time passing and no sleeping.
#[test]
fn test_relay_refresh_timers_run_on_injected_time() -> Result<()> {
    let base = Instant::now();
    let t = |secs| base + Duration::from_secs(secs);

    let udp_socket = UdpSocket::bind("0.0.0.0:0")?;
    let mut client = Client::new(
        ClientConfig {
            stun_serv_addr: String::new(),
            turn_serv_addr: "127.0.0.1:3478".to_owned(),
            local_addr: udp_socket.local_addr()?,
            transport_protocol: TransportProtocol::UDP,
            username: "user".to_owned(),
            password: "pass".to_owned(),
            realm: "realm".to_owned(),
            software: "TEST SOFTWARE".to_owned(),
            rto_in_ms: 0,
            allocation_refresh_interval_cap: None,
        },
        test_crypto_provider(),
    )?;

    // Stand in for a granted allocation, seeded at t(0) with a 10-minute lifetime.
    let lifetime = Duration::from_secs(600);
    let relayed_addr: RelayedAddr = "127.0.0.1:50000".parse().unwrap();
    client.relays.insert(
        relayed_addr,
        RelayState::new(
            t(0),
            relayed_addr,
            vec![0u8; 16],
            Nonce::new(ATTR_NONCE, "nonce".to_owned()),
            lifetime,
            None,
        ),
    );

    // The allocation is refreshed at half its lifetime; permissions sooner, at 120s.
    assert_eq!(client.relay(relayed_addr)?.poll_timeout(), Some(t(120)));

    // One second before the allocation deadline nothing is sent for it. (The permission
    // refresh at t(120) has already fired by then, so drain whatever it queued first.)
    client.relay(relayed_addr)?.handle_timeout(t(120));
    while client.poll_write().is_some() {}
    client.relay(relayed_addr)?.handle_timeout(t(299));
    assert!(
        client.poll_write().is_none(),
        "no refresh is due one second before the deadline"
    );

    // At the deadline the Refresh request goes out, stamped with the caller's instant.
    client.relay(relayed_addr)?.handle_timeout(t(300));
    let transmit = client
        .poll_write()
        .expect("the allocation must be refreshed at half its lifetime");
    assert_eq!(
        transmit.now,
        t(300),
        "the request carries the instant the caller supplied, not an ambient reading"
    );

    let mut msg = Message::new();
    msg.raw = transmit.message.to_vec();
    msg.decode()?;
    assert_eq!(msg.typ.method, METHOD_REFRESH);

    // The late permission refresh at t(299) is rescheduled from the time it was handled, so its
    // next deadline is t(419). The allocation remains due at t(600).
    assert_eq!(client.relay(relayed_addr)?.poll_timeout(), Some(t(419)));

    client.relay(relayed_addr)?.handle_timeout(t(600));
    let transmit = client
        .poll_write()
        .expect("the allocation must be refreshed again a half-lifetime later");
    assert_eq!(transmit.now, t(600));

    client.close()
}

/// Applications may refresh an otherwise idle allocation more frequently than half its server
/// lifetime so the client-to-server NAT mapping does not sit idle for several minutes.
#[test]
fn test_allocation_refresh_interval_cap_is_applied() -> Result<()> {
    let base = Instant::now();
    let t = |secs| base + Duration::from_secs(secs);

    let udp_socket = UdpSocket::bind("0.0.0.0:0")?;
    let mut client = Client::new(
        ClientConfig {
            stun_serv_addr: String::new(),
            turn_serv_addr: "127.0.0.1:3478".to_owned(),
            local_addr: udp_socket.local_addr()?,
            transport_protocol: TransportProtocol::UDP,
            username: "user".to_owned(),
            password: "pass".to_owned(),
            realm: "realm".to_owned(),
            software: "TEST SOFTWARE".to_owned(),
            rto_in_ms: 0,
            allocation_refresh_interval_cap: Some(Duration::from_secs(30)),
        },
        test_crypto_provider(),
    )?;

    let relayed_addr: RelayedAddr = "127.0.0.1:50000".parse().unwrap();
    let mut response = Message::new();
    response.build(&[
        Box::new(TransactionId::new()),
        Box::new(MessageType::new(METHOD_ALLOCATE, CLASS_SUCCESS_RESPONSE)),
        Box::new(RelayedAddress {
            ip: relayed_addr.ip(),
            port: relayed_addr.port(),
        }),
        Box::new(crate::proto::lifetime::Lifetime(Duration::from_secs(600))),
    ])?;
    client.handle_allocate_response(
        base,
        response,
        TransactionType::AllocateRequest(Nonce::new(ATTR_NONCE, "nonce".to_owned())),
    )?;

    for expected_secs in [30, 60, 90, 120, 150, 180] {
        assert_eq!(
            client.relay(relayed_addr)?.poll_timeout(),
            Some(t(expected_secs))
        );
        client.relay(relayed_addr)?.handle_timeout(t(expected_secs));

        let transmit = client
            .poll_write()
            .expect("the configured cadence must emit an allocation Refresh");
        let mut message = Message::new();
        message.raw = transmit.message.to_vec();
        message.decode()?;
        assert_eq!(message.typ.method, METHOD_REFRESH);
    }

    assert_eq!(client.relay(relayed_addr)?.poll_timeout(), Some(t(210)));

    client.close()
}

/// Handling an overdue relay timer once must put every refreshed deadline back in the future.
/// A runtime may be suspended for longer than several refresh intervals on a mobile platform;
/// replaying each missed interval makes a Sans-I/O driver spin through historical deadlines.
#[test]
fn test_overdue_relay_refreshes_are_rescheduled_from_now() -> Result<()> {
    let base = Instant::now();
    let t = |secs| base + Duration::from_secs(secs);

    let udp_socket = UdpSocket::bind("0.0.0.0:0")?;
    let mut client = Client::new(
        ClientConfig {
            stun_serv_addr: String::new(),
            turn_serv_addr: "127.0.0.1:3478".to_owned(),
            local_addr: udp_socket.local_addr()?,
            transport_protocol: TransportProtocol::UDP,
            username: "user".to_owned(),
            password: "pass".to_owned(),
            realm: "realm".to_owned(),
            software: "TEST SOFTWARE".to_owned(),
            rto_in_ms: 0,
            allocation_refresh_interval_cap: None,
        },
        test_crypto_provider(),
    )?;

    let relayed_addr: RelayedAddr = "127.0.0.1:50000".parse().unwrap();
    client.relays.insert(
        relayed_addr,
        RelayState::new(
            t(0),
            relayed_addr,
            vec![0u8; 16],
            Nonce::new(ATTR_NONCE, "nonce".to_owned()),
            Duration::from_secs(600),
            None,
        ),
    );

    let resumed_at = t(1000);
    client.relay(relayed_addr)?.handle_timeout(resumed_at);

    assert_eq!(
        client.relay(relayed_addr)?.poll_timeout(),
        Some(t(1120)),
        "one timeout pass must move the permission and allocation deadlines past now"
    );

    client.close()
}

/// A relay whose lifetime has gone to zero must not hand the caller a deadline that never
/// advances.
///
/// This is the root cause behind [webrtc#862](https://github.com/webrtc-rs/webrtc/issues/862).
/// `Relay::handle_timeout` advances the allocation timer by adding to the timer's **own**
/// previous value rather than to `now`:
///
/// ```ignore
/// relay.refresh_alloc_timer = relay.refresh_alloc_timer.add(relay.lifetime / 2);
/// ```
///
/// so the step size is `lifetime / 2`. `lifetime` is assigned straight from the server's
/// LIFETIME attribute on every refresh response, with no floor — and `Relay::close` refreshes
/// with `LIFETIME=0`, which is how RFC 5766 deallocates. Once the server echoes that back the
/// step becomes zero, the timer is frozen, and because nothing ever removes the entry from
/// `client.relays` the relay keeps reporting it forever.
///
/// The peer-connection driver treats an expired deadline as "handle it and loop again", so a
/// frozen expired deadline is an unbounded hot loop — starving the very `Close` that triggered
/// it. That matches the report: cleanup never completes and the process will not exit.
#[test]
fn test_zero_lifetime_relay_does_not_freeze_its_deadline() -> Result<()> {
    let base = Instant::now();
    let t = |secs| base + Duration::from_secs(secs);

    let udp_socket = UdpSocket::bind("0.0.0.0:0")?;
    let mut client = Client::new(
        ClientConfig {
            stun_serv_addr: String::new(),
            turn_serv_addr: "127.0.0.1:3478".to_owned(),
            local_addr: udp_socket.local_addr()?,
            transport_protocol: TransportProtocol::UDP,
            username: "user".to_owned(),
            password: "pass".to_owned(),
            realm: "realm".to_owned(),
            software: "TEST SOFTWARE".to_owned(),
            rto_in_ms: 0,
            allocation_refresh_interval_cap: None,
        },
        test_crypto_provider(),
    )?;

    let relayed_addr: RelayedAddr = "127.0.0.1:50000".parse().unwrap();
    client.relays.insert(
        relayed_addr,
        RelayState::new(
            t(0),
            relayed_addr,
            vec![0u8; 16],
            Nonce::new(ATTR_NONCE, "nonce".to_owned()),
            Duration::from_secs(600),
            None,
        ),
    );

    // What the server's response to `close()`'s LIFETIME=0 refresh does.
    client.relays.get_mut(&relayed_addr).unwrap().lifetime = Duration::from_secs(0);

    // Drive past both timers, exactly as the driver does: read the deadline, handle it,
    // read again. The deadline must move, or the caller is told to act on the same instant
    // forever.
    let mut previous = client.relay(relayed_addr)?.poll_timeout();
    for iteration in 0..10 {
        let now = t(1000 + iteration);
        client.relay(relayed_addr)?.handle_timeout(now);
        let next = client.relay(relayed_addr)?.poll_timeout();

        assert!(
            next != previous || next.is_none(),
            "iteration {iteration}: deadline did not advance ({previous:?} -> {next:?}) while \
             `now` is {:?} past it. The driver reads this as a zero delay, calls handle_timeout \
             and loops — forever.",
            now.saturating_duration_since(previous.unwrap_or(now)),
        );
        previous = next;
    }

    Ok(())
}

#[test]
fn test_refresh_response_reschedules_shorter_lifetime_from_response_time() -> Result<()> {
    let base = Instant::now();
    let t = |secs| base + Duration::from_secs(secs);
    let udp_socket = UdpSocket::bind("0.0.0.0:0")?;
    let mut client = Client::new(
        ClientConfig {
            stun_serv_addr: String::new(),
            turn_serv_addr: "127.0.0.1:3478".to_owned(),
            local_addr: udp_socket.local_addr()?,
            transport_protocol: TransportProtocol::UDP,
            username: "user".to_owned(),
            password: "pass".to_owned(),
            realm: "realm".to_owned(),
            software: "TEST SOFTWARE".to_owned(),
            rto_in_ms: 0,
            allocation_refresh_interval_cap: None,
        },
        test_crypto_provider(),
    )?;
    let relayed_addr: RelayedAddr = "127.0.0.1:50000".parse().unwrap();
    client.relays.insert(
        relayed_addr,
        RelayState::new(
            t(0),
            relayed_addr,
            vec![0u8; 16],
            Nonce::new(ATTR_NONCE, "nonce".to_owned()),
            Duration::from_secs(600),
            None,
        ),
    );
    assert_eq!(client.relay(relayed_addr)?.poll_timeout(), Some(t(120)));

    let mut response = Message::new();
    response.build(&[
        Box::new(TransactionId::new()),
        Box::new(MessageType::new(METHOD_REFRESH, CLASS_SUCCESS_RESPONSE)),
        Box::new(crate::proto::lifetime::Lifetime(Duration::from_secs(60))),
    ])?;
    client
        .relay(relayed_addr)?
        .handle_refresh_allocation_response(t(30), response)?;

    assert_eq!(
        client.relay(relayed_addr)?.poll_timeout(),
        Some(t(60)),
        "a shorter server lifetime must move the allocation refresh deadline earlier"
    );
    Ok(())
}

#[test]
fn test_refresh_response_reschedule_applies_interval_cap() -> Result<()> {
    let base = Instant::now();
    let t = |secs| base + Duration::from_secs(secs);
    let udp_socket = UdpSocket::bind("0.0.0.0:0")?;
    let mut client = Client::new(
        ClientConfig {
            stun_serv_addr: String::new(),
            turn_serv_addr: "127.0.0.1:3478".to_owned(),
            local_addr: udp_socket.local_addr()?,
            transport_protocol: TransportProtocol::UDP,
            username: "user".to_owned(),
            password: "pass".to_owned(),
            realm: "realm".to_owned(),
            software: "TEST SOFTWARE".to_owned(),
            rto_in_ms: 0,
            allocation_refresh_interval_cap: Some(Duration::from_secs(20)),
        },
        test_crypto_provider(),
    )?;
    let relayed_addr: RelayedAddr = "127.0.0.1:50000".parse().unwrap();
    client.relays.insert(
        relayed_addr,
        RelayState::new(
            t(0),
            relayed_addr,
            vec![0u8; 16],
            Nonce::new(ATTR_NONCE, "nonce".to_owned()),
            Duration::from_secs(600),
            Some(Duration::from_secs(20)),
        ),
    );

    let mut response = Message::new();
    response.build(&[
        Box::new(TransactionId::new()),
        Box::new(MessageType::new(METHOD_REFRESH, CLASS_SUCCESS_RESPONSE)),
        Box::new(crate::proto::lifetime::Lifetime(Duration::from_secs(60))),
    ])?;
    client
        .relay(relayed_addr)?
        .handle_refresh_allocation_response(t(30), response)?;

    assert_eq!(client.relay(relayed_addr)?.poll_timeout(), Some(t(50)));
    Ok(())
}

/// A server confirming deallocation must leave no relay behind.
///
/// `close()` refreshes the allocation with `LIFETIME=0`; the server echoes that back to confirm
/// the allocation is gone. Before the fix for
/// [webrtc#862](https://github.com/webrtc-rs/webrtc/issues/862) the response handler stored the
/// zero and nothing else — the entry stayed in `client.relays` forever, still reporting refresh
/// deadlines for an allocation that no longer existed, and still trying to refresh it.
///
/// Flooring the refresh step stops the *hot loop*; only removing the relay stops the dead
/// allocation. Both are needed, and this covers the second.
#[test]
fn test_zero_lifetime_response_drops_the_relay() -> Result<()> {
    let base = Instant::now();
    let t = |secs| base + Duration::from_secs(secs);

    let udp_socket = UdpSocket::bind("0.0.0.0:0")?;
    let mut client = Client::new(
        ClientConfig {
            stun_serv_addr: String::new(),
            turn_serv_addr: "127.0.0.1:3478".to_owned(),
            local_addr: udp_socket.local_addr()?,
            transport_protocol: TransportProtocol::UDP,
            username: "user".to_owned(),
            password: "pass".to_owned(),
            realm: "realm".to_owned(),
            software: "TEST SOFTWARE".to_owned(),
            rto_in_ms: 0,
            allocation_refresh_interval_cap: None,
        },
        test_crypto_provider(),
    )?;

    let relayed_addr: RelayedAddr = "127.0.0.1:50000".parse().unwrap();
    client.relays.insert(
        relayed_addr,
        RelayState::new(
            t(0),
            relayed_addr,
            vec![0u8; 16],
            Nonce::new(ATTR_NONCE, "nonce".to_owned()),
            Duration::from_secs(600),
            None,
        ),
    );
    assert!(client.relay(relayed_addr)?.poll_timeout().is_some());

    // What the TURN server sends back when it honours `close()`'s LIFETIME=0 refresh.
    let mut res = Message::new();
    res.build(&[
        Box::new(TransactionId::new()),
        Box::new(MessageType::new(METHOD_REFRESH, CLASS_SUCCESS_RESPONSE)),
        Box::new(crate::proto::lifetime::Lifetime(Duration::from_secs(0))),
    ])?;

    client
        .relay(relayed_addr)?
        .handle_refresh_allocation_response(t(1), res)?;

    assert!(
        !client.relays.contains_key(&relayed_addr),
        "a deallocated allocation must not stay in the relay map — it would keep reporting \
         refresh deadlines and keep trying to refresh something that no longer exists"
    );

    Ok(())
}

/// An Allocate success response carrying `LIFETIME=0` is rejected, not accepted as a
/// degenerate allocation.
///
/// RFC 5766 §6.2 has the server take `min(client proposed, server maximum)` and fall back to
/// the *default* lifetime (600 s) whenever that does not exceed it, so a successful Allocate
/// never returns a lifetime below the default — zero is a protocol violation. Zero is
/// meaningful only on the Refresh path (§7), where it means the allocation was deleted.
///
/// Accepting it would insert a `RelayState` whose `refresh_alloc_timer` is `now.add(0)` —
/// already expired at construction — for an allocation that does not exist. That relay then
/// reports an expired refresh deadline forever, which is the hot loop in
/// [webrtc#862](https://github.com/webrtc-rs/webrtc/issues/862), reached here without any
/// close being involved.
#[test]
fn test_zero_lifetime_allocate_response_is_an_error() -> Result<()> {
    let base = Instant::now();
    let udp_socket = UdpSocket::bind("0.0.0.0:0")?;
    let mut client = Client::new(
        ClientConfig {
            stun_serv_addr: String::new(),
            turn_serv_addr: "127.0.0.1:3478".to_owned(),
            local_addr: udp_socket.local_addr()?,
            transport_protocol: TransportProtocol::UDP,
            username: "user".to_owned(),
            password: "pass".to_owned(),
            realm: "realm".to_owned(),
            software: "TEST SOFTWARE".to_owned(),
            rto_in_ms: 0,
            allocation_refresh_interval_cap: None,
        },
        test_crypto_provider(),
    )?;

    let mut res = Message::new();
    res.build(&[
        Box::new(TransactionId::new()),
        Box::new(MessageType::new(METHOD_ALLOCATE, CLASS_SUCCESS_RESPONSE)),
        Box::new(RelayedAddress {
            ip: "127.0.0.1".parse().unwrap(),
            port: 50000,
        }),
        Box::new(crate::proto::lifetime::Lifetime(Duration::from_secs(0))),
    ])?;

    client.handle_allocate_response(
        base,
        res,
        TransactionType::AllocateRequest(Nonce::new(ATTR_NONCE, "nonce".to_owned())),
    )?;

    assert!(
        client.relays.is_empty(),
        "a zero-lifetime Allocate response must not create a relay — the allocation does not \
         exist, and the relay would report an already-expired refresh deadline forever"
    );

    match client.poll_event() {
        Some(Event::AllocateError(_, _)) => Ok(()),
        other => {
            panic!("expected AllocateError for a zero-lifetime Allocate response, got {other:?}")
        }
    }
}

/// Over a TCP connection to the server the relay is still UDP: `REQUESTED-TRANSPORT` names what
/// the allocation relays, not how the client reaches the server (RFC 8656 §7.1). Deriving it from
/// the control transport asks a TCP client's server for an RFC 6062 TCP allocation instead.
#[test]
fn test_allocate_over_tcp_requests_a_udp_relay() -> Result<()> {
    let mut client = Client::new(
        ClientConfig {
            turn_serv_addr: "127.0.0.1:3478".to_owned(),
            local_addr: "127.0.0.1:50000".parse().unwrap(),
            transport_protocol: TransportProtocol::TCP,
            ..Default::default()
        },
        test_crypto_provider(),
    )?;
    client.allocate(Instant::now())?;

    let transmit = client.poll_write().expect("an Allocate request");
    assert_eq!(
        transmit.transport.transport_protocol,
        TransportProtocol::TCP,
        "the request itself still travels over TCP"
    );
    let mut msg = Message::new();
    msg.raw = transmit.message.to_vec();
    msg.decode()?;
    let mut requested = RequestedTransport::default();
    requested.get_from(&msg)?;
    assert_eq!(requested.protocol, PROTO_UDP, "the relay is UDP");
    Ok(())
}

/// Over a reliable transport a request is sent once and answered or timed out as a whole: TCP
/// already retransmits, and repeating the request on top of it only sends the server duplicates
/// (RFC 8489 §6.2.2). The wait is Ti, 39.5 seconds, not the UDP schedule's ~8.
#[test]
fn test_a_request_over_tcp_is_sent_once_and_times_out_at_ti() -> Result<()> {
    let start = Instant::now();
    let mut client = Client::new(
        ClientConfig {
            turn_serv_addr: "127.0.0.1:3478".to_owned(),
            local_addr: "127.0.0.1:50000".parse().unwrap(),
            transport_protocol: TransportProtocol::TCP,
            ..Default::default()
        },
        test_crypto_provider(),
    )?;
    let tid = client.allocate(start)?;
    assert!(client.poll_write().is_some(), "the request goes out once");

    // Walk every deadline the client asks for, up to just short of Ti.
    let ti = Duration::from_millis(39_500);
    let mut sends = 0;
    while let Some(deadline) = client.poll_timeout() {
        if deadline >= start + ti {
            break;
        }
        client.handle_timeout(deadline)?;
        while client.poll_write().is_some() {
            sends += 1;
        }
    }
    assert_eq!(sends, 0, "nothing is retransmitted over TCP");
    assert!(
        client.poll_event().is_none(),
        "no timeout before Ti has passed"
    );

    client.handle_timeout(start + ti)?;
    assert!(client.poll_write().is_none(), "not even at the deadline");
    assert!(
        matches!(client.poll_event(), Some(Event::TransactionTimeout(id)) if id == tid),
        "at Ti the request has timed out, under the id allocate() handed out"
    );
    Ok(())
}

/// UDP keeps its schedule: the first retransmission is due one RTO after the request.
#[test]
fn test_a_request_over_udp_is_still_retransmitted() -> Result<()> {
    let start = Instant::now();
    let mut client = Client::new(
        ClientConfig {
            turn_serv_addr: "127.0.0.1:3478".to_owned(),
            local_addr: "127.0.0.1:50000".parse().unwrap(),
            transport_protocol: TransportProtocol::UDP,
            ..Default::default()
        },
        test_crypto_provider(),
    )?;
    client.allocate(start)?;
    assert!(client.poll_write().is_some());
    let first = client.poll_timeout().expect("a retransmit deadline");
    assert!(
        first < start + Duration::from_secs(1),
        "{:?}",
        first - start
    );
    client.handle_timeout(first)?;
    assert!(client.poll_write().is_some(), "UDP retransmits");
    Ok(())
}

/// A timed-out Allocate is reported under the id [`Client::allocate`] returned — the one the
/// caller has to match it with. An anonymous Allocate goes out under the id before it, so a
/// caller that only knows what `allocate()` told it would never recognise the timeout and
/// could wait on that allocation for ever; the responses already follow this convention.
#[test]
fn test_an_allocate_that_is_never_answered_times_out_under_the_id_allocate_returned() -> Result<()>
{
    for transport_protocol in [TransportProtocol::UDP, TransportProtocol::TCP] {
        let start = Instant::now();
        let mut client = Client::new(
            ClientConfig {
                turn_serv_addr: "127.0.0.1:3478".to_owned(),
                local_addr: "127.0.0.1:50000".parse().unwrap(),
                transport_protocol,
                ..Default::default()
            },
            test_crypto_provider(),
        )?;
        let tid = client.allocate(start)?;
        while client.poll_write().is_some() {}

        // Every deadline the client asks for, until it has nothing left to wait on.
        let mut timeout = None;
        while let Some(deadline) = client.poll_timeout() {
            client.handle_timeout(deadline)?;
            while client.poll_write().is_some() {}
            while let Some(event) = client.poll_event() {
                if let Event::TransactionTimeout(id) = event {
                    timeout = Some((id, deadline));
                }
            }
        }
        let (id, at) = timeout.expect("a server that never answers times the request out");
        assert_eq!(
            id, tid,
            "{transport_protocol:?}: the timeout must name the allocation its caller knows"
        );
        assert!(
            at <= start + Duration::from_millis(39_500),
            "{transport_protocol:?}: timed out at {:?}",
            at - start
        );
    }
    Ok(())
}

/// An error reply to the anonymous Allocate that carries no NONCE, or no REALM — a 400, a 403,
/// a 486, or a server that simply left the attribute out — is reported as an
/// [`Event::AllocateError`], and that too has to name the allocation its caller knows: the id
/// [`Client::allocate`] returned, as a response and now a timeout do. It named the anonymous
/// request instead, so a caller matching on what `allocate()` told it never saw the error,
/// and waited on the allocation for ever.
#[test]
fn test_an_error_reply_without_a_nonce_is_reported_under_the_id_allocate_returned() -> Result<()> {
    use stun::error_code::{CODE_BAD_REQUEST, CODE_UNAUTHORIZED, ErrorCode};

    // Neither attribute, and a 401 that remembered the nonce but not the realm.
    let replies: [(ErrorCode, Option<Nonce>); 2] = [
        (CODE_BAD_REQUEST, None),
        (
            CODE_UNAUTHORIZED,
            Some(Nonce::new(ATTR_NONCE, "nonce".to_owned())),
        ),
    ];
    for (code, nonce) in replies {
        let start = Instant::now();
        let local_addr: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let server_addr: SocketAddr = "127.0.0.1:3478".parse().unwrap();
        let mut client = Client::new(
            ClientConfig {
                turn_serv_addr: server_addr.to_string(),
                local_addr,
                transport_protocol: TransportProtocol::UDP,
                ..Default::default()
            },
            test_crypto_provider(),
        )?;
        let tid = client.allocate(start)?;
        let request = client
            .poll_write()
            .expect("the anonymous Allocate goes out");
        let mut sent = Message::new();
        sent.raw = request.message.to_vec();
        sent.decode()?;

        let mut attributes: Vec<Box<dyn Setter>> = vec![
            Box::new(sent.transaction_id),
            Box::new(MessageType::new(METHOD_ALLOCATE, CLASS_ERROR_RESPONSE)),
            Box::new(ErrorCodeAttribute {
                code,
                reason: b"no".to_vec(),
            }),
        ];
        if let Some(nonce) = nonce {
            attributes.push(Box::new(nonce));
        }
        attributes.push(Box::new(FINGERPRINT));
        let mut reply = Message::new();
        reply.build(&attributes)?;

        client.handle_read(TransportMessage {
            now: start,
            transport: TransportContext {
                local_addr,
                peer_addr: server_addr,
                transport_protocol: TransportProtocol::UDP,
                ecn: None,
            },
            message: BytesMut::from(&reply.raw[..]),
        })?;

        let mut error = None;
        while let Some(event) = client.poll_event() {
            if let Event::AllocateError(id, err) = event {
                error = Some((id, err));
            }
        }
        let (id, _) = error.expect("a reply the client cannot authenticate with is an error");
        assert_eq!(
            id, tid,
            "{}: the error must name the allocation its caller knows",
            code.0
        );
    }
    Ok(())
}

fn create_relay_test_client() -> Result<Client> {
    Client::new(
        ClientConfig {
            turn_serv_addr: "127.0.0.1:3478".to_owned(),
            local_addr: "127.0.0.1:50000".parse().unwrap(),
            transport_protocol: TransportProtocol::UDP,
            username: "user".to_owned(),
            password: "pass".to_owned(),
            realm: "realm".to_owned(),
            ..Default::default()
        },
        test_crypto_provider(),
    )
}

/// Drains every queued write and returns the STUN requests among them as `(method, id)`.
/// ChannelData and Send indications are skipped.
fn drain_requests(client: &mut Client) -> Vec<(Method, TransactionId)> {
    let mut requests = vec![];
    while let Some(transmit) = client.poll_write() {
        let mut msg = Message::new();
        msg.raw = transmit.message.to_vec();
        if msg.decode().is_ok() && msg.typ.class == CLASS_REQUEST {
            requests.push((msg.typ.method, msg.transaction_id));
        }
    }
    requests
}

/// A ChannelBind refresh that times out must be tried again before the server expires the
/// channel.
///
/// A channel binding lasts 10 minutes on the server unless refreshed (RFC 8656 §12). `send`
/// refreshes a `Ready` binding older than 300 s by moving it to `Refresh` and sending a
/// ChannelBind. If that transaction times out, nothing reaches `handle_channel_bind_response`:
/// `TransactionMap::handle_timeout` only removes the transaction. The binding stays in `Refresh`,
/// which `send` treats as usable but never refreshes again, so it keeps sending ChannelData on a
/// channel the server drops 10 minutes after the last successful bind. Relayed data then stops
/// with no error.
#[test]
fn test_timed_out_channel_bind_refresh_is_retried_before_the_channel_expires() -> Result<()> {
    let base = Instant::now();
    let t = |secs| base + Duration::from_secs(secs);
    let mut client = create_relay_test_client()?;

    // A granted allocation with a permitted peer and a channel bound at t(0).
    let relayed_addr: RelayedAddr = "127.0.0.1:50001".parse().unwrap();
    let peer: SocketAddr = "192.0.2.10:40000".parse().unwrap();
    client.relays.insert(
        relayed_addr,
        RelayState::new(
            t(0),
            relayed_addr,
            vec![0u8; 16],
            Nonce::new(ATTR_NONCE, "nonce".to_owned()),
            Duration::from_secs(600),
            None,
        ),
    );
    let perm_tid = client
        .relay(relayed_addr)?
        .create_permission(t(0), peer)?
        .expect("a new peer needs a permission");
    let mut granted = Message::new();
    granted.build(&[
        Box::new(perm_tid),
        Box::new(MessageType::new(
            METHOD_CREATE_PERMISSION,
            CLASS_SUCCESS_RESPONSE,
        )),
    ])?;
    client
        .relay(relayed_addr)?
        .handle_create_permission_response(granted, Some(peer))?;
    client.tr_map.delete(&perm_tid);
    while client.poll_event().is_some() {}
    drain_requests(&mut client);
    client.binding_mgr.create(t(0), peer);
    client
        .binding_mgr
        .get_by_addr(&peer)
        .unwrap()
        .set_state(BindingState::Ready);

    // The server expires the channel at t(600) unless a ChannelBind succeeds before then.
    let channel_expires = t(600);

    // Run the client's own timers up to the send, so time never goes backwards.
    let mut now = t(301);
    while let Some(deadline) = client.poll_timeout() {
        if deadline > now {
            break;
        }
        client.handle_timeout(deadline)?;
    }
    drain_requests(&mut client);
    while client.poll_event().is_some() {}

    // A send just past 300 s starts the refresh.
    client.relay(relayed_addr)?.send_to(now, b"frame", peer)?;
    let refresh = drain_requests(&mut client)
        .into_iter()
        .find(|(method, _)| *method == METHOD_CHANNEL_BIND)
        .expect("a binding older than 300 s is refreshed on send")
        .1;

    // The server never answers. Send every 3 s, as ICE consent checks on the pair would, and
    // drive the client's timers in between, until the channel has expired. After the refresh
    // times out, any new ChannelBind counts, whether a send or a timer sent it.
    let mut timed_out = false;
    let mut rebinds = 0;
    let mut count_rebinds = |requests: Vec<(Method, TransactionId)>, timed_out: bool| {
        if timed_out {
            rebinds += requests
                .iter()
                .filter(|(method, id)| *method == METHOD_CHANNEL_BIND && *id != refresh)
                .count();
        }
    };
    while now < channel_expires {
        let next_send = now + Duration::from_secs(3);
        while let Some(deadline) = client.poll_timeout() {
            if deadline > next_send {
                break;
            }
            client.handle_timeout(deadline)?;
            while let Some(event) = client.poll_event() {
                if matches!(event, Event::TransactionTimeout(id) if id == refresh) {
                    timed_out = true;
                }
            }
            count_rebinds(drain_requests(&mut client), timed_out);
        }
        now = next_send;
        client.relay(relayed_addr)?.send_to(now, b"frame", peer)?;
        count_rebinds(drain_requests(&mut client), timed_out);
    }

    assert!(timed_out, "the unanswered ChannelBind refresh times out");
    assert!(
        rebinds > 0,
        "after the refresh timed out, no ChannelBind was sent before the channel expired at \
         600 s; the binding is stuck in {:?} and ChannelData now goes to a dead channel",
        client.binding_mgr.find_by_addr(&peer).unwrap().state(),
    );

    client.close()
}

/// An allocation Refresh that times out must be tried again before the allocation expires.
///
/// The refresh timer moves forward when the request is sent (`Relay::handle_timeout`), not when
/// it is answered. At the default spacing of half the lifetime, the next attempt after a timeout
/// is due at the moment the server expires the allocation, so one lost refresh loses the relay.
/// The request's transaction id is also dropped (`refresh_allocation` discards
/// `perform_transaction`'s return value), so the only signal is a `TransactionTimeout` carrying
/// an id the caller was never given. That is an API gap rather than a protocol one, which
/// `test_timed_out_allocation_refresh_is_reported_with_its_transaction_id` covers.
#[test]
fn test_timed_out_allocation_refresh_is_retried_before_the_allocation_expires() -> Result<()> {
    let base = Instant::now();
    let t = |secs| base + Duration::from_secs(secs);
    let mut client = create_relay_test_client()?;

    // Granted at t(0) with the default 600 s lifetime, so the server expires it at t(600) unless
    // a Refresh succeeds before then.
    let relayed_addr: RelayedAddr = "127.0.0.1:50001".parse().unwrap();
    client.relays.insert(
        relayed_addr,
        RelayState::new(
            t(0),
            relayed_addr,
            vec![0u8; 16],
            Nonce::new(ATTR_NONCE, "nonce".to_owned()),
            Duration::from_secs(600),
            None,
        ),
    );
    let allocation_expires = t(600);

    // Drive every deadline the client reports, answering nothing, until the allocation expires.
    let mut refreshes = vec![];
    let mut timeouts = vec![];
    while let Some(deadline) = client.poll_timeout() {
        if deadline >= allocation_expires {
            break;
        }
        client.handle_timeout(deadline)?;
        for (method, id) in drain_requests(&mut client) {
            // Retransmissions repeat the same id; only a new id is a new attempt.
            if method == METHOD_REFRESH && !refreshes.iter().any(|(_, seen)| *seen == id) {
                refreshes.push((deadline, id));
            }
        }
        while let Some(event) = client.poll_event() {
            if let Event::TransactionTimeout(id) = event {
                timeouts.push(id);
            }
        }
    }

    let (first_at, first) = *refreshes
        .first()
        .expect("the allocation is refreshed at half its lifetime");
    assert_eq!(first_at, t(300));
    assert!(
        timeouts.contains(&first),
        "the unanswered Refresh times out, reported only as a bare TransactionTimeout"
    );
    assert!(
        refreshes.len() > 1,
        "after the Refresh at 300 s timed out, no new Refresh was sent before the allocation expired \
         at 600 s"
    );

    client.close()
}

/// A client holding an allocation granted at `at` with a 600 s lifetime, a permitted peer, and
/// a channel to that peer bound at `at`. Nothing is left queued.
fn relay_with_bound_channel(at: Instant) -> Result<(Client, RelayedAddr, SocketAddr)> {
    let mut client = create_relay_test_client()?;
    let relayed_addr: RelayedAddr = "127.0.0.1:50001".parse().unwrap();
    let peer: SocketAddr = "192.0.2.10:40000".parse().unwrap();
    client.relays.insert(
        relayed_addr,
        RelayState::new(
            at,
            relayed_addr,
            vec![0u8; 16],
            Nonce::new(ATTR_NONCE, "nonce".to_owned()),
            Duration::from_secs(600),
            None,
        ),
    );
    let perm_tid = client
        .relay(relayed_addr)?
        .create_permission(at, peer)?
        .expect("a new peer needs a permission");
    let mut granted = Message::new();
    granted.build(&[
        Box::new(perm_tid),
        Box::new(MessageType::new(
            METHOD_CREATE_PERMISSION,
            CLASS_SUCCESS_RESPONSE,
        )),
    ])?;
    client.handle_read(from_server(at, &granted))?;
    while client.poll_event().is_some() {}
    drain_requests(&mut client);
    client.binding_mgr.create(at, peer);
    client
        .binding_mgr
        .get_by_addr(&peer)
        .unwrap()
        .set_state(BindingState::Ready);
    Ok((client, relayed_addr, peer))
}

/// `msg` as a datagram from the TURN server `create_relay_test_client` points at.
fn from_server(now: Instant, msg: &Message) -> TransportMessage<BytesMut> {
    TransportMessage {
        now,
        transport: TransportContext {
            local_addr: "127.0.0.1:50000".parse().unwrap(),
            peer_addr: "127.0.0.1:3478".parse().unwrap(),
            transport_protocol: TransportProtocol::UDP,
            ecn: None,
        },
        message: BytesMut::from(&msg.raw[..]),
    }
}

/// Drains every queued write and returns the decoded STUN requests among them.
fn drain_request_messages(client: &mut Client) -> Vec<Message> {
    let mut requests = vec![];
    while let Some(transmit) = client.poll_write() {
        let mut msg = Message::new();
        msg.raw = transmit.message.to_vec();
        if msg.decode().is_ok() && msg.typ.class == CLASS_REQUEST {
            requests.push(msg);
        }
    }
    requests
}

/// A ChannelBind refresh answered `438 Stale Nonce` keeps the binding and its channel number,
/// and the next send binds again with the server's new nonce (webrtc-rs/rtc#267).
///
/// The server still holds the channel until it expires. Deleting the binding made the next
/// send pick a new number for the same peer, which the server must refuse while the old one is
/// bound (RFC 8656 §12), so the peer could never be rebound.
#[test]
fn test_stale_nonce_on_channel_bind_refresh_keeps_the_binding_and_its_number() -> Result<()> {
    let base = Instant::now();
    let t = |secs| base + Duration::from_secs(secs);
    let (mut client, relayed_addr, peer) = relay_with_bound_channel(t(0))?;
    let number = client.binding_mgr.find_by_addr(&peer).unwrap().number;

    // A send just past 300 s starts the refresh, and the server answers 438 with a new nonce.
    client
        .relay(relayed_addr)?
        .send_to(t(301), b"frame", peer)?;
    let refresh = drain_request_messages(&mut client)
        .into_iter()
        .find(|msg| msg.typ.method == METHOD_CHANNEL_BIND)
        .expect("a binding older than 300 s is refreshed on send");
    let mut stale = Message::new();
    stale.build(&[
        Box::new(refresh.transaction_id),
        Box::new(MessageType::new(METHOD_CHANNEL_BIND, CLASS_ERROR_RESPONSE)),
        Box::new(ErrorCodeAttribute {
            code: stun::error_code::CODE_STALE_NONCE,
            reason: b"Stale Nonce".to_vec(),
        }),
        Box::new(Nonce::new(ATTR_NONCE, "fresh".to_owned())),
    ])?;
    client.handle_read(from_server(t(301), &stale))?;

    let kept = client.binding_mgr.find_by_addr(&peer).map(|b| b.number);
    assert_eq!(
        kept,
        Some(number),
        "the binding and its number survive the 438"
    );

    // The next send binds the same channel again, with the new nonce.
    client
        .relay(relayed_addr)?
        .send_to(t(304), b"frame", peer)?;
    let rebind = drain_request_messages(&mut client)
        .into_iter()
        .find(|msg| msg.typ.method == METHOD_CHANNEL_BIND)
        .expect("the next send binds again");
    assert_ne!(rebind.transaction_id, refresh.transaction_id);
    let mut rebound = ChannelNumber::default();
    rebound.get_from(&rebind)?;
    assert_eq!(rebound.0, number, "the rebind keeps the channel number");
    let nonce = Nonce::get_from_as(&rebind, ATTR_NONCE)?;
    assert_eq!(
        nonce.text, "fresh",
        "the rebind carries the server's new nonce"
    );

    client.close()
}

/// A timer-driven allocation Refresh that times out is reported as an event carrying its own
/// transaction id and the allocation it was refreshing, so a caller can tell which relay is at
/// risk.
#[test]
fn test_timed_out_allocation_refresh_is_reported_with_its_transaction_id() -> Result<()> {
    let base = Instant::now();
    let t = |secs| base + Duration::from_secs(secs);
    let (mut client, relayed_addr, _peer) = relay_with_bound_channel(t(0))?;

    // Drive the timers through the first Refresh at 300 s and its timeout, answering nothing.
    let mut first_refresh = None;
    let mut failures = vec![];
    while let Some(deadline) = client.poll_timeout() {
        if deadline >= t(320) {
            break;
        }
        client.handle_timeout(deadline)?;
        for msg in drain_request_messages(&mut client) {
            if msg.typ.method == METHOD_REFRESH && first_refresh.is_none() {
                first_refresh = Some(msg.transaction_id);
            }
        }
        while let Some(event) = client.poll_event() {
            if let Event::RefreshAllocationError(id, relayed, err) = event {
                failures.push((id, relayed, err));
            }
        }
    }

    let first_refresh = first_refresh.expect("the allocation is refreshed at half its lifetime");
    let (id, relayed, err) = failures
        .first()
        .expect("the timed-out Refresh is reported as RefreshAllocationError");
    assert_eq!(*id, first_refresh);
    assert_eq!(*relayed, relayed_addr);
    assert_eq!(*err, Error::ErrTimeout);

    client.close()
}

/// A timer-driven permission refresh that times out is tried again before the next scheduled
/// refresh, and is reported as an event.
///
/// Permissions last 300 s and are refreshed every 120 s. Waiting the full interval after a lost
/// refresh leaves one more chance before the permission expires and the server drops the peer's
/// traffic.
#[test]
fn test_timed_out_permission_refresh_is_retried_and_reported() -> Result<()> {
    let base = Instant::now();
    let t = |secs| base + Duration::from_secs(secs);
    let (mut client, relayed_addr, _peer) = relay_with_bound_channel(t(0))?;

    let mut refreshes = vec![];
    let mut failures = vec![];
    while let Some(deadline) = client.poll_timeout() {
        if deadline >= t(240) {
            break;
        }
        client.handle_timeout(deadline)?;
        for msg in drain_request_messages(&mut client) {
            if msg.typ.method == METHOD_CREATE_PERMISSION
                && !refreshes.iter().any(|(_, id)| *id == msg.transaction_id)
            {
                refreshes.push((deadline, msg.transaction_id));
            }
        }
        while let Some(event) = client.poll_event() {
            if let Event::RefreshPermissionsError(id, relayed, err) = event {
                failures.push((id, relayed, err));
            }
        }
    }

    let (first_at, first) = *refreshes
        .first()
        .expect("permissions are refreshed every 120 s");
    assert_eq!(first_at, t(120));
    assert!(
        refreshes.len() > 1,
        "after the permission refresh at 120 s timed out, it wasn't tried again before 240 s"
    );
    let (id, relayed, err) = failures
        .first()
        .expect("the timed-out refresh is reported as RefreshPermissionsError");
    assert_eq!(*id, first);
    assert_eq!(*relayed, relayed_addr);
    assert_eq!(*err, Error::ErrTimeout);

    client.close()
}
