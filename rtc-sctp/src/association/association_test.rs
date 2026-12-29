use super::stream::ReliabilityType;
use super::*;

use crate::param::param_forward_tsn_supported::ParamForwardTsnSupported;
use crate::queue::reassembly_queue::MIN_CHUNK_CHARGE;

const ACCEPT_CH_SIZE: usize = 16;

fn create_association(config: TransportConfig) -> Association {
    Association::new(
        None,
        Arc::new(config),
        1400,
        0,
        SocketAddr::from_str("0.0.0.0:0").unwrap(),
        SocketAddr::from_str("0.0.0.0:0").unwrap(),
        TransportProtocol::UDP,
        Instant::now(),
    )
}

// `create_forward_tsn` no longer rescans the in-flight window; it emits the
// `fwd_tsn_stream_map` that the RFC 3758 C2 loops fill via
// `note_abandoned_for_forward_tsn` as each chunk is abandoned. These unit tests
// drive that same entry point directly (ascending TSN, as C2 would); the full
// window/SACK-driven path is exercised end-to-end by the `endpoint_test`
// `test_assoc_unreliable_rexmit_*` suite.
#[test]
fn test_create_forward_tsn_forward_one_abandoned() -> Result<()> {
    let mut a = Association::default();

    a.cumulative_tsn_ack_point = 9;
    a.advanced_peer_tsn_ack_point = 10;
    // tsn=10, ordered, si=1, ssn=2
    a.note_abandoned_for_forward_tsn(false, 1, 2);

    let fwdtsn = a.create_forward_tsn();

    assert_eq!(10, fwdtsn.new_cumulative_tsn, "should be able to serialize");
    assert_eq!(1, fwdtsn.streams.len(), "there should be one stream");
    assert_eq!(1, fwdtsn.streams[0].identifier, "si should be 1");
    assert_eq!(2, fwdtsn.streams[0].sequence, "ssn should be 2");

    Ok(())
}

#[test]
fn test_create_forward_tsn_forward_two_abandoned_with_the_same_si() -> Result<()> {
    let mut a = Association::default();

    a.cumulative_tsn_ack_point = 9;
    a.advanced_peer_tsn_ack_point = 12;
    a.note_abandoned_for_forward_tsn(false, 1, 2); // tsn=10
    a.note_abandoned_for_forward_tsn(false, 1, 3); // tsn=11 -> greatest SSN for si=1
    a.note_abandoned_for_forward_tsn(false, 2, 1); // tsn=12

    let fwdtsn = a.create_forward_tsn();

    assert_eq!(12, fwdtsn.new_cumulative_tsn, "should be able to serialize");
    assert_eq!(2, fwdtsn.streams.len(), "there should be two stream");

    let mut si1ok = false;
    let mut si2ok = false;
    for s in &fwdtsn.streams {
        match s.identifier {
            1 => {
                assert_eq!(3, s.sequence, "ssn should be 3");
                si1ok = true;
            }
            2 => {
                assert_eq!(1, s.sequence, "ssn should be 1");
                si2ok = true;
            }
            _ => assert!(false, "unexpected stream indentifier"),
        }
    }
    assert!(si1ok, "si=1 should be present");
    assert!(si2ok, "si=2 should be present");

    Ok(())
}

#[test]
fn test_create_forward_tsn_omits_unordered_streams() -> Result<()> {
    // Unordered chunks carry no meaningful stream-sequence-number: the receiver
    // advances unordered streams purely by `new_cumulative_tsn` and ignores the
    // per-stream list (see handle_forward_tsn), so create_forward_tsn must not
    // report them — only ordered streams contribute.
    let mut a = Association::default();

    a.cumulative_tsn_ack_point = 9;
    a.advanced_peer_tsn_ack_point = 11;
    a.note_abandoned_for_forward_tsn(true, 1, 5); // unordered -> omitted
    a.note_abandoned_for_forward_tsn(false, 2, 7); // ordered   -> reported

    let fwdtsn = a.create_forward_tsn();

    assert_eq!(11, fwdtsn.new_cumulative_tsn);
    assert_eq!(
        1,
        fwdtsn.streams.len(),
        "only the ordered stream is reported"
    );
    assert_eq!(2, fwdtsn.streams[0].identifier, "si should be 2");
    assert_eq!(7, fwdtsn.streams[0].sequence, "ssn should be 7");

    Ok(())
}

// The allocation-avoiding marshal_control_chunk() must produce byte-identical wire
// output to create_packet(vec![Box::new(chunk)]).marshal(). A 2-stream FORWARD-TSN
// also exercises ChunkForwardTsn::marshal_to's per-stream marshal_to loop, and a
// SACK covers the other call site.
#[test]
fn test_marshal_control_chunk_byte_identical_to_create_packet() -> Result<()> {
    let mut a = Association::default();
    a.peer_verification_tag = 0x1234_5678;
    a.source_port = 5000;
    a.destination_port = 5001;

    let fwd_tsn = ChunkForwardTsn {
        new_cumulative_tsn: 42,
        streams: vec![
            ChunkForwardTsnStream {
                identifier: 1,
                sequence: 7,
            },
            ChunkForwardTsnStream {
                identifier: 3,
                sequence: 9,
            },
        ],
    };
    // Borrow for the helper, then move into create_packet (chunks are not Clone).
    let via_helper = a.marshal_control_chunk(&fwd_tsn)?;
    let via_packet = a.create_packet(vec![Box::new(fwd_tsn)]).marshal()?;
    assert_eq!(
        via_helper, via_packet,
        "FORWARD-TSN: marshal_control_chunk must match create_packet(..).marshal()"
    );

    let sack = a.create_selective_ack_chunk();
    let sack_via_helper = a.marshal_control_chunk(&sack)?;
    let sack_via_packet = a.create_packet(vec![Box::new(sack)]).marshal()?;
    assert_eq!(
        sack_via_helper, sack_via_packet,
        "SACK: marshal_control_chunk must match create_packet(..).marshal()"
    );

    Ok(())
}

#[test]
fn test_handle_forward_tsn_forward_3unreceived_chunks() -> Result<()> {
    let mut a = Association::default();

    a.use_forward_tsn = true;
    let prev_tsn = a.peer_last_tsn;

    let fwdtsn = ChunkForwardTsn {
        new_cumulative_tsn: a.peer_last_tsn + 3,
        streams: vec![ChunkForwardTsnStream {
            identifier: 0,
            sequence: 0,
        }],
    };

    let p = a.handle_forward_tsn(&fwdtsn)?;

    let delayed_ack_triggered = a.delayed_ack_triggered;
    let immediate_ack_triggered = a.immediate_ack_triggered;
    assert_eq!(
        a.peer_last_tsn,
        prev_tsn + 3,
        "peerLastTSN should advance by 3 "
    );
    assert!(delayed_ack_triggered, "delayed sack should be triggered");
    assert!(
        !immediate_ack_triggered,
        "immediate sack should NOT be triggered"
    );
    assert!(p.is_empty(), "should return empty");

    Ok(())
}

#[test]
fn test_handle_forward_tsn_forward_1for1_missing() -> Result<()> {
    let mut a = Association::default();

    a.use_forward_tsn = true;
    let prev_tsn = a.peer_last_tsn;

    // this chunk is blocked by the missing chunk at tsn=1
    a.payload_queue.push(
        ChunkPayloadData {
            beginning_fragment: true,
            ending_fragment: true,
            tsn: a.peer_last_tsn + 2,
            stream_identifier: 0,
            stream_sequence_number: 1,
            user_data: Bytes::from_static(b"ABC"),
            ..Default::default()
        },
        a.peer_last_tsn,
    );

    let fwdtsn = ChunkForwardTsn {
        new_cumulative_tsn: a.peer_last_tsn + 1,
        streams: vec![ChunkForwardTsnStream {
            identifier: 0,
            sequence: 1,
        }],
    };

    let p = a.handle_forward_tsn(&fwdtsn)?;

    let delayed_ack_triggered = a.delayed_ack_triggered;
    let immediate_ack_triggered = a.immediate_ack_triggered;
    assert_eq!(
        a.peer_last_tsn,
        prev_tsn + 2,
        "peerLastTSN should advance by 2"
    );
    assert!(delayed_ack_triggered, "delayed sack should be triggered");
    assert!(
        !immediate_ack_triggered,
        "immediate sack should NOT be triggered"
    );
    assert!(p.is_empty(), "should return empty");

    Ok(())
}

#[test]
fn test_handle_forward_tsn_forward_1for2_missing() -> Result<()> {
    let mut a = Association::default();

    a.use_forward_tsn = true;
    let prev_tsn = a.peer_last_tsn;

    // this chunk is blocked by the missing chunk at tsn=1
    a.payload_queue.push(
        ChunkPayloadData {
            beginning_fragment: true,
            ending_fragment: true,
            tsn: a.peer_last_tsn + 3,
            stream_identifier: 0,
            stream_sequence_number: 1,
            user_data: Bytes::from_static(b"ABC"),
            ..Default::default()
        },
        a.peer_last_tsn,
    );

    let fwdtsn = ChunkForwardTsn {
        new_cumulative_tsn: a.peer_last_tsn + 1,
        streams: vec![ChunkForwardTsnStream {
            identifier: 0,
            sequence: 1,
        }],
    };

    let p = a.handle_forward_tsn(&fwdtsn)?;

    let immediate_ack_triggered = a.immediate_ack_triggered;
    assert_eq!(
        a.peer_last_tsn,
        prev_tsn + 1,
        "peerLastTSN should advance by 1"
    );
    assert!(
        immediate_ack_triggered,
        "immediate sack should be triggered"
    );
    assert!(p.is_empty(), "should return empty");

    Ok(())
}

#[test]
fn test_handle_forward_tsn_dup_forward_tsn_chunk_should_generate_sack() -> Result<()> {
    let mut a = Association::default();

    a.use_forward_tsn = true;
    let prev_tsn = a.peer_last_tsn;

    let fwdtsn = ChunkForwardTsn {
        new_cumulative_tsn: a.peer_last_tsn,
        streams: vec![ChunkForwardTsnStream {
            identifier: 0,
            sequence: 1,
        }],
    };

    let p = a.handle_forward_tsn(&fwdtsn)?;

    let ack_state = a.ack_state;
    assert_eq!(a.peer_last_tsn, prev_tsn, "peerLastTSN should not advance");
    assert_eq!(AckState::Immediate, ack_state, "sack should be requested");
    assert!(p.is_empty(), "should return empty");

    Ok(())
}

#[test]
fn test_assoc_create_new_stream() -> Result<()> {
    let mut a = Association::default();

    for i in 0..ACCEPT_CH_SIZE {
        let stream_identifier =
            if let Some(s) = a.create_stream(i as u16, true, PayloadProtocolIdentifier::Unknown) {
                s.stream_identifier
            } else {
                assert!(false, "{} should success", i);
                0
            };
        let result = a.streams.get(&stream_identifier);
        assert!(result.is_some(), "should be in a.streams map");
    }

    let new_si = ACCEPT_CH_SIZE as u16;
    let result = a.streams.get(&new_si);
    assert!(result.is_none(), "should NOT be in a.streams map");

    let to_be_ignored = ChunkPayloadData {
        beginning_fragment: true,
        ending_fragment: true,
        tsn: a.peer_last_tsn + 1,
        stream_identifier: new_si,
        user_data: Bytes::from_static(b"ABC"),
        ..Default::default()
    };

    let p = a.handle_data(&to_be_ignored)?;
    assert!(p.is_empty(), "should return empty");

    Ok(())
}

fn handle_init_test(name: &str, initial_state: AssociationState, expect_discarded: bool) {
    let mut a = create_association(TransportConfig::default());
    a.set_state(initial_state);
    let pkt = Packet {
        common_header: CommonHeader {
            source_port: 5001,
            destination_port: 5002,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut init = ChunkInit {
        initial_tsn: 1234,
        num_outbound_streams: 1001,
        num_inbound_streams: 1002,
        initiate_tag: 5678,
        advertised_receiver_window_credit: 512 * 1024,
        ..Default::default()
    };
    init.set_supported_extensions();

    let result = a.handle_init(&pkt, &init);
    assert!(result.is_ok(), "{} should be ok", name);
    if expect_discarded {
        assert!(
            result.unwrap().is_empty(),
            "{} should not be answered",
            name
        );
        assert_ne!(
            5678, a.peer_verification_tag,
            "{} should change nothing",
            name
        );
        assert_eq!(initial_state, a.state(), "{} should change nothing", name);
        return;
    }
    assert_eq!(
        if init.initial_tsn == 0 {
            u32::MAX
        } else {
            init.initial_tsn - 1
        },
        a.peer_last_tsn,
        "{} should match",
        name
    );
    // What the peer receives limits what is sent to it, and the other way round.
    assert_eq!(1002, a.my_max_num_outbound_streams, "{} should match", name);
    assert_eq!(1001, a.my_max_num_inbound_streams, "{} should match", name);
    assert_eq!(5678, a.peer_verification_tag, "{} should match", name);
    assert_eq!(
        pkt.common_header.source_port, a.destination_port,
        "{} should match",
        name
    );
    assert_eq!(
        pkt.common_header.destination_port, a.source_port,
        "{} should match",
        name
    );
    assert!(a.use_forward_tsn, "{} should be set to true", name);
}

// RFC 3758 Sec 3.1/3.3: an endpoint MAY advertise Forward-TSN support with
// the Forward-TSN-Supported parameter (type 49152) in its INIT ACK instead
// of (or besides) the Supported Extensions list. Both spellings must switch
// the association into forward-TSN mode; ignoring the parameter leaves
// use_forward_tsn false and the association silently falls back to the
// pre-RFC 3758 path.
#[test]
fn test_assoc_handle_init_ack_forward_tsn_supported_param() -> Result<()> {
    let mut a = create_association(TransportConfig::default());

    let pkt = Packet {
        common_header: CommonHeader {
            source_port: a.destination_port,
            destination_port: a.source_port,
            ..Default::default()
        },
        ..Default::default()
    };

    let mut init_ack = ChunkInit {
        is_ack: true,
        initiate_tag: 123,
        advertised_receiver_window_credit: 1024,
        num_outbound_streams: 1,
        num_inbound_streams: 1,
        initial_tsn: 123,
        params: vec![],
    };
    // State cookie (mandatory in INIT ACK) plus the ForwardTsnSupported
    // parameter, with no Supported Extensions list.
    init_ack.params.push(Box::new(ParamStateCookie::new()));
    init_ack.params.push(Box::new(ParamForwardTsnSupported));

    a.handle_init_ack(&pkt, &init_ack, Instant::now())?;

    assert!(
        a.use_forward_tsn,
        "use_forward_tsn should be set from the ForwardTsnSupported parameter"
    );

    Ok(())
}

// The same parameter in an INIT must have the same effect: an association that accepts one is
// otherwise left without partial reliability towards a peer that announced it this way only.
#[test]
fn test_assoc_handle_init_forward_tsn_supported_param() -> Result<()> {
    let mut a = create_association(TransportConfig::default());
    a.set_state(AssociationState::Closed);

    let pkt = Packet {
        common_header: CommonHeader {
            source_port: 5001,
            destination_port: 5002,
            ..Default::default()
        },
        ..Default::default()
    };
    let init = ChunkInit {
        initiate_tag: 123,
        advertised_receiver_window_credit: 1500,
        num_outbound_streams: 1,
        num_inbound_streams: 1,
        initial_tsn: 123,
        params: vec![Box::new(ParamForwardTsnSupported)],
        ..Default::default()
    };

    a.handle_init(&pkt, &init)?;

    assert!(
        a.use_forward_tsn,
        "use_forward_tsn should be set from the ForwardTsnSupported parameter"
    );

    Ok(())
}

// An INIT ACK for other ports is ignored, so it must not leave its tag, TSN or window behind
// for the INIT ACK that does arrive on this association's ports to be measured against.
#[test]
fn test_assoc_handle_init_ack_port_mismatch_changes_nothing() -> Result<()> {
    let mut a = create_association(TransportConfig::default());
    let (peer_tag, peer_last_tsn, rwnd) = (a.peer_verification_tag, a.peer_last_tsn, a.rwnd);

    let pkt = Packet {
        common_header: CommonHeader {
            source_port: a.destination_port + 1,
            destination_port: a.source_port,
            ..Default::default()
        },
        ..Default::default()
    };
    let init_ack = ChunkInit {
        is_ack: true,
        initiate_tag: 123,
        advertised_receiver_window_credit: 1500,
        num_outbound_streams: 1,
        num_inbound_streams: 1,
        initial_tsn: 456,
        params: vec![Box::new(ParamStateCookie::new())],
    };

    let reply = a.handle_init_ack(&pkt, &init_ack, Instant::now())?;

    assert!(reply.is_empty(), "no COOKIE ECHO for an ignored INIT ACK");
    assert_eq!(a.state(), AssociationState::CookieWait);
    assert_eq!(
        (a.peer_verification_tag, a.peer_last_tsn, a.rwnd),
        (peer_tag, peer_last_tsn, rwnd)
    );

    Ok(())
}

// W3C `RTCSctpTransport.maxChannels` is the minimum of the negotiated inbound and outbound
// stream counts, and is null until the association is established. `handle_init` is where the
// negotiation happens: the peer's advertised counts narrow this endpoint's configured ones.
#[test]
fn test_assoc_negotiated_max_streams() -> Result<()> {
    let mut a = create_association(TransportConfig::default());

    // Before the handshake completes the two counts still hold the *configured* limits, which
    // were never agreed with anyone. Reporting them would overstate the association.
    assert!(a.is_handshaking());
    assert_eq!(
        None,
        a.negotiated_max_streams(),
        "a handshaking association has negotiated nothing yet"
    );

    a.set_state(AssociationState::Closed);
    let pkt = Packet {
        common_header: CommonHeader {
            source_port: 5001,
            destination_port: 5002,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut init = ChunkInit {
        initial_tsn: 1234,
        num_outbound_streams: 1001,
        num_inbound_streams: 1002,
        initiate_tag: 5678,
        advertised_receiver_window_credit: 512 * 1024,
        ..Default::default()
    };
    init.set_supported_extensions();
    a.handle_init(&pkt, &init)?;

    // `handle_init` narrowed the counts to 1002 outbound / 1001 inbound (see
    // `handle_init_test`), but the handshake is still in flight.
    assert_eq!(
        None,
        a.negotiated_max_streams(),
        "still handshaking after INIT, so still nothing to report"
    );

    a.handshake_completed = true;
    assert_eq!(
        Some(1001),
        a.negotiated_max_streams(),
        "the smaller of 1002 outbound and 1001 inbound"
    );

    Ok(())
}

#[test]
fn test_assoc_handle_init() -> Result<()> {
    handle_init_test("normal", AssociationState::Closed, false);

    handle_init_test(
        "unexpected state established",
        AssociationState::Established,
        true,
    );

    handle_init_test(
        "unexpected state shutdownAckSent",
        AssociationState::ShutdownAckSent,
        true,
    );

    handle_init_test(
        "unexpected state shutdownPending",
        AssociationState::ShutdownPending,
        true,
    );

    handle_init_test(
        "unexpected state shutdownReceived",
        AssociationState::ShutdownReceived,
        true,
    );

    handle_init_test(
        "unexpected state shutdownSent",
        AssociationState::ShutdownSent,
        true,
    );

    Ok(())
}

#[test]
fn test_assoc_max_message_size_default() -> Result<()> {
    let mut a = create_association(TransportConfig::default().with_max_message_size(65536));
    assert_eq!(65536, a.max_message_size, "should match");

    let ppi = PayloadProtocolIdentifier::Unknown;
    let stream = a.create_stream(1, false, ppi);
    assert!(stream.is_some(), "should succeed");

    if let Some(mut s) = stream {
        let p = Bytes::from(vec![0u8; 65537]);

        if let Err(err) = s.write_sctp(Instant::now(), &p.slice(..65536), ppi) {
            assert_ne!(
                Error::ErrOutboundPacketTooLarge,
                err,
                "should be not Error::ErrOutboundPacketTooLarge"
            );
        } else {
            assert!(false, "should be error");
        }

        if let Err(err) = s.write_sctp(Instant::now(), &p.slice(..65537), ppi) {
            assert_eq!(
                Error::ErrOutboundPacketTooLarge,
                err,
                "should be Error::ErrOutboundPacketTooLarge"
            );
        } else {
            assert!(false, "should be error");
        }
    }

    Ok(())
}

#[test]
fn test_assoc_max_message_size_explicit() -> Result<()> {
    let mut a = create_association(TransportConfig::default().with_max_message_size(30000));

    assert_eq!(30000, a.max_message_size, "should match");

    let ppi = PayloadProtocolIdentifier::Unknown;
    let stream = a.create_stream(1, false, ppi);
    assert!(stream.is_some(), "should succeed");

    if let Some(mut s) = stream {
        let p = Bytes::from(vec![0u8; 30001]);

        if let Err(err) = s.write_sctp(Instant::now(), &p.slice(..30000), ppi) {
            assert_ne!(
                Error::ErrOutboundPacketTooLarge,
                err,
                "should be not Error::ErrOutboundPacketTooLarge"
            );
        } else {
            assert!(false, "should be error");
        }

        if let Err(err) = s.write_sctp(Instant::now(), &p.slice(..30001), ppi) {
            assert_eq!(
                Error::ErrOutboundPacketTooLarge,
                err,
                "should be Error::ErrOutboundPacketTooLarge"
            );
        } else {
            assert!(false, "should be error");
        }
    }

    Ok(())
}

// The MTU-split rule in `bundle_data_chunks_into_packets` must bound every
// marshalled datagram: bundle decisions are made on padded wire sizes (the
// chunk header + payload, rounded up to the SCTP 4-byte boundary), never on
// raw payload sizes. These tests marshal real packets and measure the emitted
// bytes, so any accounting drift fails here rather than as silent on-path
// datagram loss.

use crate::EndpointConfig;
use crate::config::{INITIAL_MTU, max_payload_size_for_mtu};

fn create_association_with_mtu(mtu: u32) -> Association {
    Association::new(
        None,
        Arc::new(TransportConfig::default()),
        mtu - (COMMON_HEADER_SIZE + DATA_CHUNK_HEADER_SIZE),
        0,
        SocketAddr::from_str("0.0.0.0:0").unwrap(),
        SocketAddr::from_str("0.0.0.0:0").unwrap(),
        TransportProtocol::UDP,
        Instant::now(),
    )
}

fn payload_chunk(tsn: u32, len: usize) -> ChunkPayloadData {
    ChunkPayloadData {
        beginning_fragment: true,
        ending_fragment: true,
        tsn,
        stream_identifier: 0,
        stream_sequence_number: 0,
        user_data: Bytes::from(vec![0u8; len]),
        ..Default::default()
    }
}

#[test]
fn bundle_split_decides_on_padded_wire_sizes() {
    // Payloads of 1147 + 16 bytes pass a payload-only boundary check at
    // exactly an MTU of 1191, but the two chunks marshal to
    // 12 + 1164 + 32 = 1208 bytes — past the MTU the association promised.
    let a = create_association_with_mtu(1191);
    let chunks = vec![payload_chunk(1, 1147), payload_chunk(2, 16)];
    let mut raw_packets = vec![];
    a.bundle_data_chunks_into_packets(chunks, &mut raw_packets);
    assert_eq!(
        raw_packets.len(),
        2,
        "a bundle that only fits unpadded must split"
    );
    for p in &raw_packets {
        assert!(
            p.len() as u32 <= a.mtu,
            "emitted packet is {} bytes, mtu is {}",
            p.len(),
            a.mtu
        );
    }
}

#[test]
fn single_maximum_size_chunk_marshals_within_initial_mtu() {
    let max_payload = EndpointConfig::default().get_max_payload_size();
    let a = create_association_with_mtu(max_payload + COMMON_HEADER_SIZE + DATA_CHUNK_HEADER_SIZE);
    let chunks = vec![payload_chunk(1, max_payload as usize)];
    let mut raw_packets = vec![];
    a.bundle_data_chunks_into_packets(chunks, &mut raw_packets);
    assert_eq!(raw_packets.len(), 1);
    assert!(
        raw_packets[0].len() as u32 <= INITIAL_MTU,
        "a single maximum-size chunk is {} bytes, INITIAL_MTU is {}",
        raw_packets[0].len(),
        INITIAL_MTU
    );
}

#[test]
fn single_maximum_size_chunk_marshals_within_a_custom_mtu() {
    // `max_payload_size_for_mtu(N)` derives a payload budget for which a
    // single maximum-size DATA chunk marshals to at most N bytes, mirroring
    // the default derivation's guarantee for INITIAL_MTU. Prove it on
    // emitted bytes at the 32-byte floor (exactly the smallest
    // representable padded DATA packet), across
    // a 4-byte padding boundary (1201 emits 1200), and at a typical larger
    // path MTU (1500, fully used).
    for (mtu, expected) in [(32u32, 32usize), (1201, 1200), (1500, 1500)] {
        let max_payload = max_payload_size_for_mtu(mtu);
        let a =
            create_association_with_mtu(max_payload + COMMON_HEADER_SIZE + DATA_CHUNK_HEADER_SIZE);
        let chunks = vec![payload_chunk(1, max_payload as usize)];
        let mut raw_packets = vec![];
        a.bundle_data_chunks_into_packets(chunks, &mut raw_packets);
        assert_eq!(raw_packets.len(), 1);
        assert_eq!(
            raw_packets[0].len(),
            expected,
            "a single maximum-size chunk under mtu({mtu})"
        );
    }
}

#[test]
fn initial_cwnd_is_computed_safely_for_non_default_mtus() {
    // Regression: the initial congestion window was computed as
    // `(2 * mtu).clamp(4380, 4 * mtu)`, which panicked for effective MTUs
    // below ~1095 (`Ord::clamp` with min > max) and overflowed near
    // `u32::MAX` — reachable through `EndpointConfig::max_payload_size`
    // and MTU-derived payload budgets. RFC 4960 §7.2.1:
    // cwnd = min(4*MTU, max(2*MTU, 4380)); for a small MTU that is 4*MTU.
    let a = create_association_with_mtu(100);
    assert_eq!(a.cwnd, 4 * a.mtu);

    // Directly via the low-level `max_payload_size` setter path: the
    // effective-MTU reconstruction (`max_payload_size + 28`) must saturate
    // rather than overflow when the payload budget itself is near
    // `u32::MAX` (the helper above subtracts the headers first, so it
    // never exercises this addition's edge).
    let a = Association::new(
        None,
        Arc::new(TransportConfig::default()),
        u32::MAX,
        0,
        SocketAddr::from_str("0.0.0.0:0").unwrap(),
        SocketAddr::from_str("0.0.0.0:0").unwrap(),
        TransportProtocol::UDP,
        Instant::now(),
    );
    assert_eq!(a.mtu, u32::MAX);
    assert_eq!(a.cwnd, u32::MAX);
}

#[test]
fn many_small_chunks_bundle_within_mtu() {
    // Per-chunk padding (17-byte payloads: 33 raw, 36 padded) compounds; a
    // payload-only accounting packed bundles that marshalled well past the
    // MTU once dozens of small chunks rode one flight.
    let a = create_association_with_mtu(1191);
    let chunks: Vec<ChunkPayloadData> = (0..60).map(|i| payload_chunk(i, 17)).collect();
    let mut raw_packets = vec![];
    a.bundle_data_chunks_into_packets(chunks, &mut raw_packets);
    assert!(raw_packets.len() >= 2);
    let total: usize = raw_packets.iter().map(|p| p.len()).sum();
    for p in &raw_packets {
        assert!(
            p.len() as u32 <= a.mtu,
            "emitted packet is {} bytes, mtu is {}",
            p.len(),
            a.mtu
        );
    }
    // Nothing was dropped: at least every chunk's unpadded wire size plus one
    // common header per emitted packet.
    let min_expected = 60 * (DATA_CHUNK_HEADER_SIZE as usize + 17)
        + raw_packets.len() * COMMON_HEADER_SIZE as usize;
    assert!(total >= min_expected);
}

fn timed_test_association() -> Association {
    let mut a = create_association(TransportConfig::default());
    a.control_queue.clear();
    a.timers.stop(Timer::T1Init);
    a.set_state(AssociationState::Established);
    a.peer_supports_reconfig = true;
    a.use_forward_tsn = true;
    a.rwnd = 65536;
    a.rto_mgr.set_rto(1000, true);
    a
}

#[test]
fn the_next_chunk_uses_payload_for_rwnd_and_padded_size_for_cwnd() -> Result<()> {
    let now = Instant::now();
    for (remaining_rwnd, expected) in [(1038, 4096), (1039, 4096 + 1016)] {
        let mut sender = timed_test_association();
        sender.cwnd = 4096;
        sender.ssthresh = 8192;
        sender.rwnd = 3000 + remaining_rwnd;
        let protocol = PayloadProtocolIdentifier::Binary;
        let mut stream = sender.open_stream(1, protocol)?;
        for size in [1000, 1000, 1000, 1039] {
            stream.write_sctp(now, &Bytes::from(vec![1; size]), protocol)?;
        }
        // The next chunk needs 1056 bytes in cwnd, which has 1048 left.
        let sent = transmitted_data(&sender.gather_outbound(now).0);
        assert_eq!(sent.len(), 3);
        assert_eq!(sender.inflight_queue.flight_size(), 3048);
        sender.handle_sack(
            &ChunkSelectiveAck {
                cumulative_tsn_ack: sent[0].tsn,
                advertised_receiver_window_credit: 65536,
                ..Default::default()
            },
            now,
        )?;
        assert_eq!(sender.cwnd, expected);
    }
    Ok(())
}

#[test]
fn batched_sacks_stop_growing_a_receive_or_application_limited_window() -> Result<()> {
    let now = Instant::now();
    for (threshold, expected) in [(8192, 5120), (1024, 4096)] {
        // With no pending DATA the application is limiting the sender.
        // With a backlog the peer either closes its window or allows
        // only 500 more payload bytes beyond the three in-flight chunks.
        for (chunks, advertised) in [(4, 65536), (8, 0), (8, 3 * 1008 + 500)] {
            for poll_between in [false, true] {
                let mut sender = timed_test_association();
                sender.cwnd = 4096;
                sender.ssthresh = threshold;
                sender.partial_bytes_acked = 2048;
                let protocol = PayloadProtocolIdentifier::Binary;
                let mut stream = sender.open_stream(1, protocol)?;
                for _ in 0..chunks {
                    stream.write_sctp(now, &Bytes::from_static(&[1; 1008]), protocol)?;
                }
                let sent = transmitted_data(&sender.gather_outbound(now).0);
                assert_eq!(sent.len(), 4);
                for (i, chunk) in sent[..2].iter().enumerate() {
                    let at = now + Duration::from_millis(10 + i as u64);
                    sender.handle_sack(
                        &ChunkSelectiveAck {
                            cumulative_tsn_ack: chunk.tsn,
                            advertised_receiver_window_credit: advertised,
                            ..Default::default()
                        },
                        at,
                    )?;
                    if poll_between && i == 0 {
                        assert!(sender.poll_transmit(at).is_none());
                    }
                }
                assert_eq!(
                    sender.cwnd, expected,
                    "threshold={threshold}, poll={poll_between}, advertised={advertised}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn the_receive_window_can_hold_back_an_otherwise_backlogged_sender() -> Result<()> {
    let now = Instant::now();
    for threshold in [1024, 8192] {
        let mut sender = timed_test_association();
        sender.cwnd = 4096;
        sender.ssthresh = threshold;
        sender.rwnd = 2048;
        sender.partial_bytes_acked = sender.cwnd - 1;
        let protocol = PayloadProtocolIdentifier::Binary;
        let mut stream = sender.open_stream(1, protocol)?;
        for _ in 0..3 {
            stream.write_sctp(now, &Bytes::from_static(&[0; 1024]), protocol)?;
        }
        let sent = transmitted_data(&sender.gather_outbound(now).0);
        assert_eq!(sent.len(), 2);
        sender.handle_sack(
            &ChunkSelectiveAck {
                cumulative_tsn_ack: sent[0].tsn,
                advertised_receiver_window_credit: 2048,
                ..Default::default()
            },
            now,
        )?;
        assert_eq!(sender.cwnd, 4096);
    }
    Ok(())
}

#[test]
fn a_zero_window_probe_does_not_count_unsent_retries_as_flight() -> Result<()> {
    let now = Instant::now();
    let mut sender = timed_test_association();
    sender.cwnd = 4096;
    sender.rwnd = 2048;
    let first = sender.my_next_tsn;
    let protocol = PayloadProtocolIdentifier::Binary;
    let mut stream = sender.open_stream(1, protocol)?;
    for _ in 0..2 {
        stream.write_sctp(now, &Bytes::from_static(&[0; 1024]), protocol)?;
    }
    assert_eq!(data_chunks(&sender.gather_outbound(now).0), 2);
    assert_eq!(sender.rwnd, 0);
    let deadline = sender.timers.get(Timer::T3RTX).expect("outstanding DATA");
    sender.handle_timeout(deadline);
    assert_eq!(data_chunks(&sender.gather_outbound(deadline).0), 1);
    sender.handle_sack(
        &ChunkSelectiveAck {
            cumulative_tsn_ack: first,
            advertised_receiver_window_credit: 0,
            ..Default::default()
        },
        deadline,
    )?;
    assert_eq!(sender.cwnd, sender.mtu);
    Ok(())
}

/// A small window still permits ordinary DATA. A window update can cross those
/// packets in flight, before the receiver has had a chance to acknowledge them.
#[test]
fn window_update_leaves_fresh_data_in_flight() -> Result<()> {
    for reliable in [true, false] {
        let now = Instant::now();
        let mut sender = timed_test_association();
        let mut sack = ChunkSelectiveAck {
            cumulative_tsn_ack: sender.cumulative_tsn_ack_point,
            advertised_receiver_window_credit: 1800,
            ..Default::default()
        };
        sender.handle_sack(&sack, now)?;
        let protocol = PayloadProtocolIdentifier::Binary;
        let mut stream = sender.open_stream(1, protocol)?;
        if !reliable {
            stream.set_reliability_params(false, ReliabilityType::Rexmit, 0)?;
        }
        for _ in 0..2 {
            stream.write_sctp(now, &Bytes::from_static(&[1; 800]), protocol)?;
        }
        let sent = transmitted_data(&sender.gather_outbound(now).0);
        assert_eq!(sent.len(), 2);
        let deadline = sender.timers.get(Timer::T3RTX);

        let later = now + Duration::from_millis(1);
        sack.advertised_receiver_window_credit = 65536;
        sender.handle_sack(&sack, later)?;
        assert_eq!(data_chunks(&sender.gather_outbound(later).0), 0);
        for chunk in sent {
            let pending = sender.inflight_queue.get(chunk.tsn).unwrap();
            assert!(pending.is_outstanding());
            assert_eq!(pending.nsent, 1);
        }
        assert_eq!(sender.timers.get(Timer::T3RTX), deadline);
    }
    Ok(())
}

#[test]
fn a_window_update_retries_the_probe_once_when_it_fits() -> Result<()> {
    let now = Instant::now();
    let mut sender = timed_test_association();
    let mut sack = ChunkSelectiveAck {
        cumulative_tsn_ack: sender.cumulative_tsn_ack_point,
        advertised_receiver_window_credit: 0,
        ..Default::default()
    };
    sender.handle_sack(&sack, now)?;
    let protocol = PayloadProtocolIdentifier::Binary;
    sender
        .open_stream(1, protocol)?
        .write_sctp(now, &Bytes::from_static(&[1; 1100]), protocol)?;
    let original = transmitted_data(&sender.gather_outbound(now).0);
    assert_eq!(original.len(), 1);
    for (credit, expected) in [(1099, 0), (1100, 1), (1100, 0), (1500, 0)] {
        sack.advertised_receiver_window_credit = credit;
        sender.handle_sack(&sack, now)?;
        let sent = transmitted_data(&sender.gather_outbound(now).0);
        assert_eq!(sent.len(), expected, "credit {credit}");
        if let Some(retry) = sent.first() {
            assert_eq!(retry.tsn, original[0].tsn);
        }
    }
    Ok(())
}

#[test]
fn a_sack_does_not_rescan_the_window_after_a_zero_window_probe() -> Result<()> {
    let now = Instant::now();
    let mut sender = timed_test_association();
    sender.cwnd = 128 * 1024;
    sender.rwnd = 128 * 1008;
    let protocol = PayloadProtocolIdentifier::Binary;
    let mut stream = sender.open_stream(1, protocol)?;
    for _ in 0..128 {
        stream.write_sctp(now, &Bytes::from_static(&[1; 1008]), protocol)?;
    }
    assert_eq!(data_chunks(&sender.gather_outbound(now).0), 128);
    let expiry = sender.timers.get(Timer::T3RTX).expect("outstanding DATA");
    sender.handle_timeout(expiry);
    let probes = transmitted_data(&sender.gather_outbound(expiry).0);
    assert_eq!(probes.len(), 1);
    sender.inflight_queue.track_lookups = true;
    sender.handle_sack(
        &ChunkSelectiveAck {
            cumulative_tsn_ack: probes[0].tsn,
            advertised_receiver_window_credit: 0,
            ..Default::default()
        },
        expiry,
    )?;
    assert!(sender.inflight_queue.lookups.get() < 16);
    assert_eq!(sender.cwnd, sender.mtu);
    Ok(())
}

#[test]
fn a_repeated_gap_block_does_not_need_a_second_scan_for_growth() -> Result<()> {
    use crate::chunk::chunk_selective_ack::GapAckBlock;
    let now = Instant::now();
    let mut sender = timed_test_association();
    sender.cwnd = 128 * 1024;
    sender.rwnd = sender.cwnd;
    let protocol = PayloadProtocolIdentifier::Binary;
    let mut stream = sender.open_stream(1, protocol)?;
    for _ in 0..128 {
        stream.write_sctp(now, &Bytes::from_static(&[1; 1008]), protocol)?;
    }
    assert_eq!(data_chunks(&sender.gather_outbound(now).0), 128);
    let report = ChunkSelectiveAck {
        cumulative_tsn_ack: sender.cumulative_tsn_ack_point,
        advertised_receiver_window_credit: 65536,
        gap_ack_blocks: vec![GapAckBlock { start: 2, end: 128 }],
        ..Default::default()
    };
    sender.handle_sack(&report, now)?;
    sender.gather_outbound(now);
    sender.cwnd = sender.mtu;
    sender.inflight_queue.track_lookups = true;
    sender.handle_sack(&report, now)?;
    assert!(
        sender.inflight_queue.lookups.get() < 140,
        "walked the gap block twice"
    );
    assert_eq!(sender.cwnd, sender.mtu);
    Ok(())
}

#[test]
fn duplicate_sacks_do_not_walk_expired_retries() -> Result<()> {
    let now = Instant::now();
    let mut sender = timed_test_association();
    sender.cwnd = 32 * 1024;
    let protocol = PayloadProtocolIdentifier::Binary;
    let payload = Bytes::from_static(&[1; 1008]);
    let mut stream = sender.open_stream(1, protocol)?;
    stream.write_sctp(now, &payload, protocol)?;
    stream.set_reliability_params(false, ReliabilityType::Timed, 1050)?;
    for _ in 1..32 {
        stream.write_sctp(now, &payload, protocol)?;
    }
    assert_eq!(data_chunks(&sender.gather_outbound(now).0), 32);
    let timeout = sender.timers.get(Timer::T3RTX).expect("DATA arms T3");
    sender.handle_timeout(timeout);
    assert_eq!(data_chunks(&sender.gather_outbound(timeout).0), 1);
    sender.inflight_queue.track_lookups = true;
    let duplicate = ChunkSelectiveAck {
        cumulative_tsn_ack: sender.cumulative_tsn_ack_point,
        advertised_receiver_window_credit: 65536,
        ..Default::default()
    };
    sender.handle_sack(&duplicate, now + Duration::from_millis(1060))?;
    assert!(
        sender.inflight_queue.lookups.get() < 16,
        "a duplicate SACK must not scan the retry queue"
    );
    Ok(())
}

#[test]
fn a_late_ack_does_not_replace_a_receive_limited_retry_with_a_smaller_one() -> Result<()> {
    use crate::chunk::chunk_selective_ack::GapAckBlock;

    let now = Instant::now();
    let mut sender = timed_test_association();
    sender.cwnd = 4096;
    sender.rwnd = 4224;
    let protocol = PayloadProtocolIdentifier::Binary;
    let mut stream = sender.open_stream(1, protocol)?;
    for size in [1024, 1200, 900] {
        stream.write_sctp(now, &Bytes::from(vec![1; size]), protocol)?;
    }
    let sent = transmitted_data(&sender.gather_outbound(now).0);
    assert_eq!(sent.len(), 3);
    assert_eq!(sender.rwnd, 1100);
    let deadline = sender.timers.get(Timer::T3RTX).expect("DATA arms T3");
    sender.handle_timeout(deadline);
    assert_eq!(data_chunks(&sender.gather_outbound(deadline).0), 1);
    let window = sender.cwnd;
    // The 1,200-byte retry did not fit the receive window. A late ACK for
    // its original transmission leaves a 900-byte retry that would fit.
    sender.handle_sack(
        &ChunkSelectiveAck {
            cumulative_tsn_ack: sent[0].tsn.wrapping_sub(1),
            advertised_receiver_window_credit: 4224,
            gap_ack_blocks: vec![GapAckBlock { start: 2, end: 2 }],
            ..Default::default()
        },
        deadline,
    )?;
    assert_eq!(sender.cwnd, window);
    assert_eq!(sender.inflight_queue.flight_size(), 1040);
    Ok(())
}

#[test]
fn a_late_cumulative_ack_preserves_the_full_flight_before_the_ack() -> Result<()> {
    let now = Instant::now();
    let mut sender = timed_test_association();
    sender.cwnd = 4096;
    let protocol = PayloadProtocolIdentifier::Binary;
    let mut stream = sender.open_stream(1, protocol)?;
    for _ in 0..2 {
        stream.write_sctp(now, &Bytes::from_static(&[1; 1024]), protocol)?;
    }
    let sent = transmitted_data(&sender.gather_outbound(now).0);
    let deadline = sender.timers.get(Timer::T3RTX).expect("DATA arms T3");
    sender.handle_timeout(deadline);
    assert_eq!(data_chunks(&sender.gather_outbound(deadline).0), 1);
    let window = sender.cwnd;
    // Only cwnd kept the second retry back. Its original transmission
    // was acknowledged before the sender could transmit it again.
    sender.handle_sack(
        &ChunkSelectiveAck {
            cumulative_tsn_ack: sent[1].tsn,
            advertised_receiver_window_credit: 65536,
            ..Default::default()
        },
        deadline,
    )?;
    assert!(sender.cwnd > window);
    assert_eq!(sender.inflight_queue.flight_size(), 0);
    Ok(())
}

#[test]
fn delayed_acks_for_unsent_retries_cannot_reuse_an_empty_flight() -> Result<()> {
    let now = Instant::now();
    let mut sender = timed_test_association();
    sender.cwnd = 4096;
    sender.ssthresh = 8192;
    let protocol = PayloadProtocolIdentifier::Binary;
    let mut stream = sender.open_stream(1, protocol)?;
    for _ in 0..3 {
        stream.write_sctp(now, &Bytes::from_static(&[1; 1024]), protocol)?;
    }
    let sent = transmitted_data(&sender.gather_outbound(now).0);
    let timeout = sender.timers.get(Timer::T3RTX).expect("DATA arms T3");
    sender.handle_timeout(timeout);
    assert_eq!(data_chunks(&sender.gather_outbound(timeout).0), 1);
    let mut ack = ChunkSelectiveAck {
        cumulative_tsn_ack: sent[0].tsn,
        advertised_receiver_window_credit: 0,
        ..Default::default()
    };
    sender.handle_sack(&ack, timeout)?;
    let window = sender.cwnd;
    assert_eq!(sender.inflight_queue.flight_size(), 0);
    assert_eq!(sender.inflight_queue.get_num_bytes(), 2048);
    // These SACKs acknowledge the original sends before another write.
    for chunk in &sent[1..] {
        ack.cumulative_tsn_ack = chunk.tsn;
        sender.handle_sack(&ack, timeout)?;
        assert_eq!(sender.cwnd, window);
    }
    Ok(())
}

#[test]
fn expired_pending_data_does_not_hide_a_window_limited_sender() -> Result<()> {
    use crate::StreamScheduler;
    let now = Instant::now();
    for scheduler in [
        StreamScheduler::FirstComeFirstServed,
        StreamScheduler::WeightedFairQueueing,
    ] {
        let mut sender = timed_test_association();
        sender.pending_queue = PendingQueue::with_scheduler(scheduler);
        sender.cwnd = 2500;
        sender.ssthresh = 8192;
        let protocol = PayloadProtocolIdentifier::Binary;
        let payload = Bytes::from_static(&[1; 1024]);
        let mut stream = sender.open_stream(1, protocol)?;
        for _ in 0..2 {
            stream.write_sctp(now, &payload, protocol)?;
        }
        let sent = transmitted_data(&sender.gather_outbound(now).0);
        assert_eq!(sent.len(), 2);
        let mut timed = sender.open_stream(2, protocol)?;
        timed.set_reliability_params(false, ReliabilityType::Timed, 10)?;
        timed.write_sctp(now, &payload, protocol)?;
        sender
            .open_stream(3, protocol)?
            .write_sctp(now, &payload, protocol)?;
        assert!(sender.gather_outbound(now).0.is_empty());
        let at = now + Duration::from_millis(11);
        sender.handle_sack(
            &ChunkSelectiveAck {
                cumulative_tsn_ack: sent[0].tsn,
                advertised_receiver_window_credit: 65536,
                ..Default::default()
            },
            at,
        )?;
        assert_eq!(sender.cwnd, 2500 + 1040);
        assert_eq!(sender.stream(2)?.buffered_amount()?, payload.len());
        let remaining = transmitted_data(&sender.gather_outbound(at).0);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].stream_identifier, 3);
        assert_eq!(sender.stream(2)?.buffered_amount()?, 0);
    }
    Ok(())
}

#[test]
fn marked_retries_stay_out_of_the_flight_after_recovery() -> Result<()> {
    use crate::chunk::chunk_selective_ack::GapAckBlock;
    let now = Instant::now();
    let mut sender = timed_test_association();
    sender.cwnd = 14 * 1024;
    sender.ssthresh = 32768;
    let protocol = PayloadProtocolIdentifier::Binary;
    let mut stream = sender.open_stream(1, protocol)?;
    for _ in 0..14 {
        stream.write_sctp(now, &Bytes::from_static(&[1; 1008]), protocol)?;
    }
    let sent = transmitted_data(&sender.gather_outbound(now).0);
    let mut report = ChunkSelectiveAck {
        cumulative_tsn_ack: sent[0].tsn.wrapping_sub(1),
        advertised_receiver_window_credit: 65536,
        ..Default::default()
    };
    sender.enter_fast_recovery(sent[3].tsn);
    let window = sender.cwnd;
    // Repeated reports of the last chunk mark the intervening holes.
    for offset in (10..=13).rev() {
        report.cumulative_tsn_ack = report.cumulative_tsn_ack.wrapping_add(1);
        report.gap_ack_blocks = vec![GapAckBlock {
            start: offset,
            end: offset,
        }];
        sender.handle_sack(&report, now)?;
    }
    assert!(!sender.in_fast_recovery);
    assert!(
        sender
            .inflight_queue
            .get(sent[4].tsn)
            .expect("hole")
            .is_fast_retransmit_candidate()
    );
    report.gap_ack_blocks[0].start = 9;
    sender.handle_sack(&report, now)?;
    assert_eq!(sender.cwnd, window);
    Ok(())
}

#[test]
fn a_gap_ack_counts_new_data_once_even_when_the_cumulative_ack_stalls() -> Result<()> {
    use crate::chunk::chunk_selective_ack::GapAckBlock;

    let now = Instant::now();
    let mut sender = timed_test_association();
    sender.cwnd = 4096;
    sender.ssthresh = 8192;
    let protocol = PayloadProtocolIdentifier::Binary;
    let mut stream = sender.open_stream(1, protocol)?;
    // Each 1008-byte payload occupies 1024 bytes of the congestion window.
    for _ in 0..4 {
        stream.write_sctp(now, &Bytes::from_static(&[0; 1008]), protocol)?;
    }
    let sent = transmitted_data(&sender.gather_outbound(now).0);
    assert_eq!(sent.len(), 4);
    let sack = ChunkSelectiveAck {
        cumulative_tsn_ack: sent[0].tsn.wrapping_sub(1),
        advertised_receiver_window_credit: 65536,
        gap_ack_blocks: vec![GapAckBlock { start: 2, end: 2 }],
        ..Default::default()
    };
    let expiry = sender.timers.get(Timer::T3RTX).expect("DATA arms T3");
    sender.handle_sack(&sack, now + Duration::from_millis(10))?;
    assert_eq!(sender.cwnd, 5120);
    sender.handle_sack(&sack, now + Duration::from_millis(20))?;
    assert_eq!(sender.cwnd, 5120);
    assert_eq!(sender.timers.get(Timer::T3RTX), Some(expiry));
    Ok(())
}

#[test]
fn congestion_avoidance_gap_ack_adds_one_pmdcs() -> Result<()> {
    use crate::chunk::chunk_selective_ack::GapAckBlock;

    let now = Instant::now();
    let mut sender = timed_test_association();
    sender.cwnd = 4096;
    sender.ssthresh = 1024;
    sender.partial_bytes_acked = 3072;
    let protocol = PayloadProtocolIdentifier::Binary;
    let mut stream = sender.open_stream(1, protocol)?;
    for _ in 0..4 {
        stream.write_sctp(now, &Bytes::from_static(&[0; 1008]), protocol)?;
    }
    assert_eq!(data_chunks(&sender.gather_outbound(now).0), 4);
    let sack = ChunkSelectiveAck {
        cumulative_tsn_ack: sender.cumulative_tsn_ack_point,
        advertised_receiver_window_credit: 65536,
        gap_ack_blocks: vec![GapAckBlock { start: 2, end: 2 }],
        ..Default::default()
    };
    let pmdcs = sender.max_payload_size + DATA_CHUNK_HEADER_SIZE;
    for _ in 0..2 {
        sender.handle_sack(&sack, now)?;
        assert_eq!(sender.cwnd, 4096 + pmdcs);
        assert_eq!(sender.partial_bytes_acked, 0);
    }
    Ok(())
}

#[test]
fn congestion_avoidance_bounds_credit_by_the_window() -> Result<()> {
    let now = Instant::now();
    let payload = Bytes::from(vec![0; 1008]);
    let protocol = PayloadProtocolIdentifier::Binary;
    for (window, messages, grows) in [(u32::MAX, 2, false), (8192, 2, false), (2048, 3, true)] {
        let mut sender = timed_test_association();
        sender.cwnd = window;
        sender.ssthresh = 1024;
        sender.partial_bytes_acked = window - 1;
        let mut stream = sender.open_stream(1, protocol)?;
        for _ in 0..messages {
            stream.write_sctp(now, &payload, protocol)?;
        }
        let sent = transmitted_data(&sender.gather_outbound(now).0);
        assert_eq!(sent.len(), 2);
        let mut sack = ChunkSelectiveAck {
            cumulative_tsn_ack: sent[0].tsn,
            advertised_receiver_window_credit: 2048,
            ..Default::default()
        };
        sender.handle_sack(&sack, now)?;
        if grows {
            assert_eq!(sender.cwnd, window + sender.mtu - COMMON_HEADER_SIZE);
            assert_eq!(sender.partial_bytes_acked, 1023);
        } else {
            assert_eq!(sender.cwnd, window);
            assert_eq!(sender.partial_bytes_acked, window);
        }
        sack.cumulative_tsn_ack = sent[1].tsn;
        sender.handle_sack(&sack, now)?;
        if grows {
            let remaining = transmitted_data(&sender.gather_outbound(now).0);
            assert_eq!(remaining.len(), 1);
            sack.cumulative_tsn_ack = remaining[0].tsn;
            sender.handle_sack(&sack, now)?;
        }
        assert_eq!(sender.partial_bytes_acked, 0);
    }
    Ok(())
}

#[test]
fn congestion_avoidance_resets_credit_when_only_unsent_data_remains() -> Result<()> {
    let now = Instant::now();
    let mut sender = timed_test_association();
    sender.cwnd = 2500;
    sender.ssthresh = 1024;
    let protocol = PayloadProtocolIdentifier::Binary;
    let mut stream = sender.open_stream(1, protocol)?;
    stream.set_reliability_params(false, ReliabilityType::Timed, 100)?;
    for _ in 0..5 {
        stream.write_sctp(now, &Bytes::from_static(&[0; 1008]), protocol)?;
    }

    // Each flight fills the window to within one chunk. One SACK clears
    // the whole flight before the sender can poll for its next write.
    for advertised in [65536, 0] {
        let sent = transmitted_data(&sender.gather_outbound(now).0);
        assert_eq!(sent.len(), 2);
        sender.handle_sack(
            &ChunkSelectiveAck {
                cumulative_tsn_ack: sent[1].tsn,
                advertised_receiver_window_credit: advertised,
                ..Default::default()
            },
            now,
        )?;
        assert_eq!(sender.inflight_queue.get_num_bytes(), 0);
        assert!(sender.pending_queue.get_num_bytes() > 0);
        assert_eq!(sender.partial_bytes_acked, 0);
        assert_eq!(sender.cwnd, 2500, "no credit from the previous flight");
    }
    // The fifth chunk expires before the next write. No credit should
    // survive until a new message arrives.
    sender.gather_outbound(now + Duration::from_millis(100));
    assert_eq!(sender.buffered_amount(), 0);
    assert_eq!(sender.partial_bytes_acked, 0);
    Ok(())
}

#[test]
fn congestion_avoidance_clears_credit_while_forward_tsn_is_pending() -> Result<()> {
    let now = Instant::now();
    let mut sender = timed_test_association();
    sender.cwnd = 2800;
    sender.ssthresh = 1024;
    let protocol = PayloadProtocolIdentifier::Binary;
    let mut stream = sender.open_stream(1, protocol)?;
    stream.write_sctp(now, &Bytes::from_static(&[1; 1024]), protocol)?;
    stream.set_reliability_params(false, ReliabilityType::Timed, 10)?;
    stream.write_sctp(now, &Bytes::from_static(&[2; 2500]), protocol)?;
    let sent = transmitted_data(&sender.gather_outbound(now).0);
    assert_eq!(sent.len(), 2);

    // The unsent tail needs a TSN for abandonment, but holds no payload.
    let expiry = now + Duration::from_millis(10);
    sender.gather_outbound(expiry);
    sender.handle_sack(
        &ChunkSelectiveAck {
            cumulative_tsn_ack: sent[1].tsn,
            advertised_receiver_window_credit: 65536,
            ..Default::default()
        },
        expiry,
    )?;
    assert_eq!(sender.inflight_queue.len(), 1);
    assert_eq!(sender.inflight_queue.get_num_bytes(), 0);
    assert_eq!(sender.partial_bytes_acked, 0);
    assert!(sender.timers.get(Timer::T3RTX).is_some());
    Ok(())
}

#[test]
fn t3_expiry_clears_congestion_avoidance_credit() -> Result<()> {
    let mut sender = timed_test_association();
    let now = Instant::now();
    let protocol = PayloadProtocolIdentifier::Binary;
    sender
        .open_stream(1, protocol)?
        .write_sctp(now, &Bytes::from_static(b"data"), protocol)?;
    assert_eq!(data_chunks(&sender.gather_outbound(now).0), 1);
    sender.partial_bytes_acked = 100;
    let deadline = sender.timers.get(Timer::T3RTX).expect("DATA starts T3");
    sender.handle_timeout(deadline);
    assert_eq!(sender.partial_bytes_acked, 0);
    Ok(())
}

fn data_chunks(packets: &[Bytes]) -> usize {
    packets
        .iter()
        .map(|raw| {
            Packet::unmarshal(raw)
                .unwrap()
                .chunks
                .iter()
                .filter(|c| c.as_any().is::<ChunkPayloadData>())
                .count()
        })
        .sum()
}

fn transmitted_data(packets: &[Bytes]) -> Vec<ChunkPayloadData> {
    packets
        .iter()
        .flat_map(|raw| Packet::unmarshal(raw).unwrap().chunks)
        .filter_map(|c| c.as_any().downcast_ref::<ChunkPayloadData>().cloned())
        .collect()
}

/// Polls `a` for transmit at `now` until it has nothing left to send, and returns the SACKs sent.
fn sent_sacks(a: &mut Association, now: Instant) -> Vec<ChunkSelectiveAck> {
    let mut sacks = vec![];
    while let Some(outbound) = a.poll_transmit(now) {
        let raw = outbound.message;
        sacks.extend(
            raw.iter()
                .flat_map(|raw| Packet::unmarshal(raw).unwrap().chunks)
                .filter_map(|c| c.as_any().downcast_ref::<ChunkSelectiveAck>().cloned()),
        );
    }
    sacks
}

#[test]
fn buffer_accounting_tracks_gap_acks_and_abandonment() -> Result<()> {
    use crate::chunk::chunk_selective_ack::GapAckBlock;
    use PayloadProtocolIdentifier::{Binary, BinaryEmpty, Dcep, StringEmpty};

    for (data_channel, queued, remaining) in [(false, 9, 5), (true, 6, 4)] {
        let mut sender = timed_test_association();
        if data_channel {
            sender.data_channel_buffer_accounting = true;
        }
        let now = Instant::now();
        let first = sender.my_next_tsn;
        let mut stream = sender.open_stream(1, Dcep)?;
        stream.set_reliability_params(false, ReliabilityType::Rexmit, 0)?;
        stream.write_sctp(now, &Bytes::from_static(&[2]), Dcep)?;
        stream.write_sctp(now, &Bytes::from_static(&[0]), BinaryEmpty)?;
        stream.write_sctp(now, &Bytes::from_static(&[0]), StringEmpty)?;
        stream.write_sctp(now, &Bytes::from_static(b"ok"), Binary)?;
        stream.write_sctp(now, &Bytes::from_static(b"lost"), Binary)?;
        assert_eq!(stream.buffered_amount()?, queued);
        sender.gather_outbound(now);

        // Acknowledge DCEP, the empty string and "ok". The next timeout
        // abandons the empty binary message and "lost".
        sender.handle_sack(
            &ChunkSelectiveAck {
                cumulative_tsn_ack: first,
                advertised_receiver_window_credit: 65536,
                gap_ack_blocks: vec![GapAckBlock { start: 2, end: 3 }],
                ..Default::default()
            },
            now,
        )?;
        assert_eq!(sender.stream(1)?.buffered_amount()?, remaining);
        let timeout = sender.poll_timeout().expect("outstanding data arms T3");
        sender.handle_timeout(timeout);
        sender.gather_outbound(timeout);
        assert_eq!(sender.stream(1)?.buffered_amount()?, 0);
        let released: usize = std::iter::from_fn(|| sender.poll())
            .filter_map(|event| match event {
                Event::Stream(StreamEvent::BufferedAmountReleased { n_bytes, .. }) => Some(n_bytes),
                _ => None,
            })
            .sum();
        assert_eq!(released, queued);
    }
    Ok(())
}

#[test]
fn test_queued_message_keeps_its_original_reliability_policy() -> Result<()> {
    use ReliabilityType::{Reliable, Rexmit, Timed};
    for (original, value, replacement, ppi, forward_tsn, retransmit) in [
        (
            Reliable,
            0,
            Rexmit,
            PayloadProtocolIdentifier::Binary,
            true,
            true,
        ),
        (
            Rexmit,
            0,
            Reliable,
            PayloadProtocolIdentifier::Binary,
            true,
            false,
        ),
        (
            Rexmit,
            2,
            Rexmit,
            PayloadProtocolIdentifier::Binary,
            true,
            true,
        ),
        (
            Timed,
            100,
            Reliable,
            PayloadProtocolIdentifier::Binary,
            true,
            false,
        ),
        (
            Rexmit,
            0,
            Reliable,
            PayloadProtocolIdentifier::Dcep,
            true,
            true,
        ),
        (
            Rexmit,
            0,
            Reliable,
            PayloadProtocolIdentifier::Binary,
            false,
            true,
        ),
    ] {
        let mut a = timed_test_association();
        a.use_forward_tsn = forward_tsn;
        let now = Instant::now();
        let mut stream = a.open_stream(1, ppi)?;
        stream.set_reliability_params(false, original, value)?;
        stream.write_sctp(now, &Bytes::from_static(b"queued"), ppi)?;
        // Policy is captured at enqueue, before even the first transmission.
        stream.set_reliability_params(false, replacement, 0)?;
        assert_eq!(1, data_chunks(&a.gather_outbound(now).0));
        let at = a.timers.get(Timer::T3RTX).unwrap();
        a.handle_timeout(at);
        assert_eq!(
            usize::from(retransmit),
            data_chunks(&a.gather_outbound(at).0),
            "original={original:?} value={value} replacement={replacement:?} ppi={ppi:?} forward_tsn={forward_tsn}"
        );
        assert_eq!(
            if retransmit { 6 } else { 0 },
            a.stream(1)?.buffered_amount()?
        );
    }
    Ok(())
}

#[test]
fn test_rexmit_one_waits_for_ack_of_first_retry() -> Result<()> {
    let mut a = timed_test_association();
    let now = Instant::now();
    let ppi = PayloadProtocolIdentifier::Binary;
    let mut s = a.open_stream(1, ppi)?;
    s.set_reliability_params(false, ReliabilityType::Rexmit, 1)?;
    s.write_sctp(now, &Bytes::from(vec![0x55; 2000]), ppi)?;
    let initial = transmitted_data(&a.gather_outbound(now).0);
    assert_eq!(2, initial.len());
    let at = a.poll_timeout().unwrap();
    a.handle_timeout(at);
    let first_retry = transmitted_data(&a.gather_outbound(at).0);
    assert_eq!(1, first_retry.len());
    assert_eq!(initial[0].tsn, first_retry[0].tsn);
    // The normal driver drains poll_transmit until None at the same instant.
    let more = a.gather_outbound(at).0;
    assert!(
        a.inflight_queue
            .get(initial[0].tsn)
            .unwrap()
            .is_outstanding(),
        "a just-retried fragment must wait for ACK or a new loss indication; second drain emitted {more:?}"
    );
    a.handle_sack(
        &ChunkSelectiveAck {
            cumulative_tsn_ack: initial[0].tsn,
            advertised_receiver_window_credit: 65536,
            ..Default::default()
        },
        at + Duration::from_millis(10),
    )?;
    // The tail may be emitted by either drain. In both cases each fragment
    // gets its permitted retry and remains outstanding until the peer ACKs it.
    let mut tail_retry = transmitted_data(&more);
    tail_retry.extend(transmitted_data(
        &a.gather_outbound(at + Duration::from_millis(10)).0,
    ));
    assert_eq!(1, tail_retry.len());
    assert_eq!(initial[1].tsn, tail_retry[0].tsn);
    assert!(
        a.inflight_queue
            .get(initial[1].tsn)
            .unwrap()
            .is_outstanding()
    );
    let mut receiver = timed_test_association();
    receiver.peer_last_tsn = initial[0].tsn - 1;
    for chunk in first_retry.iter().chain(tail_retry.iter()) {
        receiver.handle_data(chunk)?;
    }
    assert_eq!(2000, receiver.stream(1)?.read_sctp()?.unwrap().len());
    a.handle_sack(
        &receiver.create_selective_ack_chunk(),
        at + Duration::from_millis(20),
    )?;
    assert!(a.inflight_queue.is_empty());
    Ok(())
}

#[test]
fn test_fast_retry_does_not_abandon_unsent_fragment_tail_of_new_rexmit_zero() -> Result<()> {
    for policy in [ReliabilityType::Rexmit, ReliabilityType::Timed] {
        let mut a = timed_test_association();
        let now = Instant::now();
        let ppi = PayloadProtocolIdentifier::Binary;
        a.open_stream(1, ppi)?
            .write_sctp(now, &Bytes::from_static(b"lost reliable"), ppi)?;
        let old = transmitted_data(&a.gather_outbound(now).0).remove(0);
        // Three real gap ACK reports request a fast retransmission for stream 1.
        for _ in 0..3 {
            a.stream(1)?
                .write_sctp(now, &Bytes::from_static(b"received"), ppi)?;
        }
        a.gather_outbound(now);
        for end in 2..=4 {
            a.handle_sack(
                &ChunkSelectiveAck {
                    cumulative_tsn_ack: old.tsn - 1,
                    advertised_receiver_window_credit: 65536,
                    gap_ack_blocks: vec![crate::chunk::chunk_selective_ack::GapAckBlock {
                        start: 2,
                        end,
                    }],
                    ..Default::default()
                },
                now,
            )?;
        }
        assert_eq!(a.inflight_queue.first_retry(), Some(old.tsn));
        let mut fresh = a.open_stream(2, ppi)?;
        fresh.set_reliability_params(false, policy, 0)?;
        fresh.write_sctp(now, &Bytes::from(vec![0x33; 16000]), ppi)?;
        let sent = a.gather_outbound(now).0;
        assert!(
            transmitted_data(&sent)
                .iter()
                .any(|c| c.stream_identifier == 1)
        );
        assert!(
            transmitted_data(&sent)
                .iter()
                .any(|c| c.stream_identifier == 2)
        );
        assert!(
            !a.pending_queue.is_empty(),
            "an unrelated fast retry discarded never-sent fragments of fresh DATA"
        );
        assert_eq!(16000, a.stream(2)?.buffered_amount()?);
    }
    Ok(())
}

#[test]
fn test_timed_abandonment_preserves_t3_restart_for_outstanding_data() -> Result<()> {
    for gap_ack in [false, true] {
        let mut a = timed_test_association();
        a.rto_mgr.set_rto(1000, false);
        let now = Instant::now();
        let first_tsn = a.my_next_tsn;
        let ppi = PayloadProtocolIdentifier::Binary;
        let mut stream = a.open_stream(1, ppi)?;
        stream.set_reliability_params(false, ReliabilityType::Timed, 100)?;
        stream.write_sctp(now, &Bytes::from_static(b"lost"), ppi)?;
        let mut stream = a.open_stream(2, ppi)?;
        for _ in 0..2 {
            stream.write_sctp(now, &Bytes::from(vec![0; 1000]), ppi)?;
        }
        a.gather_outbound(now);
        let timeout = a.poll_timeout().unwrap();
        a.handle_timeout(timeout);
        assert_eq!(1, data_chunks(&a.gather_outbound(timeout).0));
        let at = timeout + Duration::from_millis(100);
        let sack = ChunkSelectiveAck {
            cumulative_tsn_ack: if gap_ack {
                first_tsn - 1
            } else {
                first_tsn + 1
            },
            advertised_receiver_window_credit: 65536,
            gap_ack_blocks: if gap_ack {
                vec![crate::chunk::chunk_selective_ack::GapAckBlock { start: 2, end: 2 }]
            } else {
                vec![]
            },
            ..Default::default()
        };
        a.handle_sack(&sack, at)?;
        // A gap SACK can schedule a FORWARD TSN repeat before T3.
        let next = if gap_ack {
            timeout + Duration::from_millis(200)
        } else {
            at + Duration::from_secs(2)
        };
        assert_eq!(a.poll_timeout(), Some(next));
        assert_eq!(
            Some(at + Duration::from_secs(2)),
            a.timers.get(Timer::T3RTX)
        );
        a.handle_sack(&sack, at + Duration::from_millis(100))?;
        assert_eq!(a.poll_timeout(), Some(next));
        assert_eq!(
            Some(at + Duration::from_secs(2)),
            a.timers.get(Timer::T3RTX),
            "duplicate SACK must not restart T3"
        );
    }
    Ok(())
}

#[test]
fn test_timed_retransmit_deadline_and_reliable_exemptions() -> Result<()> {
    let lifetime = Duration::from_millis(100);
    for (policy, ppi, forward_tsn, elapsed, retransmit) in [
        (
            ReliabilityType::Timed,
            PayloadProtocolIdentifier::Binary,
            true,
            lifetime - Duration::from_nanos(1),
            true,
        ),
        (
            ReliabilityType::Timed,
            PayloadProtocolIdentifier::Binary,
            true,
            lifetime,
            false,
        ),
        (
            ReliabilityType::Timed,
            PayloadProtocolIdentifier::Binary,
            true,
            Duration::from_millis(u32::MAX as u64 + 1),
            false,
        ),
        (
            ReliabilityType::Timed,
            PayloadProtocolIdentifier::Dcep,
            true,
            lifetime,
            true,
        ),
        (
            ReliabilityType::Timed,
            PayloadProtocolIdentifier::Binary,
            false,
            lifetime,
            true,
        ),
        (
            ReliabilityType::Reliable,
            PayloadProtocolIdentifier::Binary,
            true,
            lifetime,
            true,
        ),
    ] {
        let mut a = timed_test_association();
        a.use_forward_tsn = forward_tsn;
        let now = Instant::now();
        let mut stream = a.open_stream(1, ppi)?;
        stream.set_reliability_params(true, policy, 100)?;
        stream.write_sctp(now, &Bytes::from_static(b"test"), ppi)?;
        assert_eq!(1, data_chunks(&a.gather_outbound(now).0));
        a.inflight_queue.mark_all_to_retrasmit();
        a.t3_retransmit_pending = true;
        assert_eq!(
            usize::from(retransmit),
            data_chunks(&a.gather_outbound(now + elapsed).0)
        );
        assert_eq!(if retransmit { 4 } else { 0 }, a.buffered_amount());
    }
    Ok(())
}

#[test]
fn test_timed_abandonment_covers_pending_tail_and_retries_forward_tsn() -> Result<()> {
    for unordered in [false, true] {
        for ack_prefix in [false, true] {
            let mut a = timed_test_association();
            a.cwnd = a.max_payload_size + DATA_CHUNK_HEADER_SIZE;
            let now = Instant::now();
            let first_tsn = a.my_next_tsn;
            let ppi = PayloadProtocolIdentifier::Binary;
            let mut stream = a.open_stream(1, ppi)?;
            stream.set_reliability_params(unordered, ReliabilityType::Timed, 100)?;
            stream.write_sctp(now, &Bytes::from(vec![0; 4000]), ppi)?;
            assert_eq!(1, data_chunks(&a.gather_outbound(now).0));
            assert!(!a.pending_queue.is_empty());
            if ack_prefix {
                a.handle_sack(
                    &ChunkSelectiveAck {
                        cumulative_tsn_ack: first_tsn,
                        advertised_receiver_window_credit: 65536,
                        ..Default::default()
                    },
                    now + Duration::from_millis(50),
                )?;
            }
            let packets = a.gather_outbound(now + Duration::from_millis(100)).0;
            assert_eq!(0, data_chunks(&packets));
            assert!(!packets.is_empty());
            assert!(a.pending_queue.is_empty());
            assert_eq!(0, a.stream(1)?.buffered_amount()?);
            assert_eq!(a.my_next_tsn - 1, a.advanced_peer_tsn_ack_point);
            let fwd = a.create_forward_tsn();
            assert_eq!(usize::from(!unordered), fwd.streams.len());
            let released: usize = std::iter::from_fn(|| a.poll())
                .filter_map(|event| {
                    if let Event::Stream(StreamEvent::BufferedAmountReleased { n_bytes, .. }) =
                        event
                    {
                        Some(n_bytes)
                    } else {
                        None
                    }
                })
                .sum();
            assert_eq!(4000, released);

            // Lose FORWARD TSN, including while waiting to shut down.
            a.set_state(AssociationState::ShutdownPending);
            let retry = a.poll_timeout().unwrap();
            a.handle_timeout(retry);
            assert_eq!(packets, a.gather_outbound(retry).0);
            assert!(
                a.poll().is_none(),
                "abandoned bytes must not be released twice"
            );
            let cwnd = a.cwnd;
            a.handle_sack(
                &ChunkSelectiveAck {
                    cumulative_tsn_ack: a.advanced_peer_tsn_ack_point,
                    advertised_receiver_window_credit: 65536,
                    ..Default::default()
                },
                retry,
            )?;
            assert!(a.inflight_queue.is_empty());
            assert_eq!(cwnd, a.cwnd, "abandoned bytes must not grow cwnd");
            assert!(a.poll().is_none());
        }
    }
    Ok(())
}

#[test]
fn test_timed_expiry_does_not_abandon_gap_acked_messages() -> Result<()> {
    let mut a = timed_test_association();
    let now = Instant::now();
    let first_tsn = a.my_next_tsn;
    let ppi = PayloadProtocolIdentifier::Binary;
    let mut stream = a.open_stream(1, ppi)?;
    stream.set_reliability_params(false, ReliabilityType::Timed, 100)?;
    for _ in 0..2 {
        stream.write_sctp(now, &Bytes::from_static(b"test"), ppi)?;
    }
    a.gather_outbound(now);
    a.handle_sack(
        &ChunkSelectiveAck {
            cumulative_tsn_ack: first_tsn - 1,
            advertised_receiver_window_credit: 65536,
            gap_ack_blocks: vec![crate::chunk::chunk_selective_ack::GapAckBlock {
                start: 2,
                end: 2,
            }],
            ..Default::default()
        },
        now + Duration::from_millis(50),
    )?;
    let timeout = a.poll_timeout().unwrap();
    a.handle_timeout(timeout);
    a.gather_outbound(timeout);
    assert!(!a.inflight_queue.get(first_tsn + 1).unwrap().abandoned());
    assert!(sna32lt(a.advanced_peer_tsn_ack_point, first_tsn + 1));
    let streams = a.create_forward_tsn().streams;
    assert!(streams.iter().all(|s| s.sequence != 1));
    Ok(())
}

#[test]
fn test_timed_abandonment_discards_gap_acked_fragments() -> Result<()> {
    for unordered in [false, true] {
        for (size, lost_fragment) in [(2000, 0), (2000, 1), (4000, 0), (4000, 1), (4000, 2)] {
            let mut sender = timed_test_association();
            let mut receiver = timed_test_association();
            sender.cwnd = 65536;
            receiver.ack_mode = AckMode::NoDelay;
            receiver.peer_last_tsn = sender.my_next_tsn.wrapping_sub(1);
            let receive_window = receiver.get_my_receiver_window_credit();
            let now = Instant::now();
            let ppi = PayloadProtocolIdentifier::Binary;
            let mut stream = sender.open_stream(1, ppi)?;
            stream.set_reliability_params(unordered, ReliabilityType::Timed, 100)?;
            stream.write_sctp(now, &Bytes::from(vec![0x55; size]), ppi)?;
            // A fully received message must survive even with the same SID,
            // deadline and (for unordered DATA) SSN as the abandoned message.
            let delivered = Bytes::from(vec![0x66; size]);
            stream.write_sctp(now, &delivered, ppi)?;
            receiver.open_stream(1, ppi)?.set_reliability_params(
                unordered,
                ReliabilityType::Timed,
                100,
            )?;
            let data: Vec<ChunkPayloadData> = sender
                .gather_outbound(now)
                .0
                .iter()
                .flat_map(|raw| Packet::unmarshal(raw).unwrap().chunks)
                .filter_map(|c| c.as_any().downcast_ref::<ChunkPayloadData>().cloned())
                .collect();
            let fragments = size.div_ceil(sender.max_payload_size as usize);
            assert_eq!(2 * fragments, data.len());
            for (index, chunk) in data.iter().enumerate() {
                if index != lost_fragment {
                    receiver.handle_data(chunk)?;
                }
            }
            sender.handle_sack(
                &receiver.create_selective_ack_chunk(),
                now + Duration::from_millis(10),
            )?;
            let at = sender.poll_timeout().unwrap();
            sender.handle_timeout(at);
            let packets = sender.gather_outbound(at).0;
            assert_eq!(
                0,
                data_chunks(&packets),
                "expired DATA must not be retransmitted"
            );
            for chunk in &data[fragments..] {
                assert!(
                    !sender.inflight_queue.get(chunk.tsn).unwrap().abandoned(),
                    "a fully Gap-ACKed message must not be abandoned"
                );
            }
            let forwards: Vec<ChunkForwardTsn> = packets
                .iter()
                .flat_map(|raw| Packet::unmarshal(raw).unwrap().chunks)
                .filter_map(|c| c.as_any().downcast_ref::<ChunkForwardTsn>().cloned())
                .collect();
            assert_eq!(1, forwards.len());
            assert_eq!(data[fragments - 1].tsn, forwards[0].new_cumulative_tsn);
            receiver.handle_forward_tsn(&forwards[0])?;
            sender.handle_sack(&receiver.create_selective_ack_chunk(), at)?;
            assert!(sender.inflight_queue.is_empty());
            assert_eq!(0, sender.stream(1)?.buffered_amount()?);
            let released: usize = std::iter::from_fn(|| sender.poll())
                .filter_map(|event| {
                    if let Event::Stream(StreamEvent::BufferedAmountReleased { n_bytes, .. }) =
                        event
                    {
                        Some(n_bytes)
                    } else {
                        None
                    }
                })
                .sum();
            assert_eq!(
                2 * size,
                released,
                "Gap-ACKed bytes must not be released twice"
            );
            let queue = &receiver.streams.get(&1).unwrap().reassembly_queue;
            assert_eq!(
                size,
                queue.get_charge(),
                "abandoned fragments still occupy rwnd: unordered={unordered}, size={size}, lost_fragment={lost_fragment}"
            );
            let chunks = receiver
                .stream(1)?
                .read_sctp()?
                .expect("the complete message must remain readable");
            let mut received = vec![0; size];
            assert_eq!(size, chunks.read(&mut received)?);
            assert_eq!(delivered.as_ref(), received.as_slice());
            assert!(receiver.stream(1)?.read_sctp()?.is_none());
            assert_eq!(receive_window, receiver.get_my_receiver_window_credit());
        }
    }
    Ok(())
}

#[test]
fn test_late_real_data_acks_keep_t3_alive() -> Result<()> {
    let mut sender = timed_test_association();
    let mut receiver = timed_test_association();
    sender.rto_mgr.set_rto(1000, false);
    receiver.peer_last_tsn = sender.my_next_tsn - 1;
    let ppi = PayloadProtocolIdentifier::Binary;
    sender
        .open_stream(1, ppi)?
        .set_reliability_params(true, ReliabilityType::Timed, 100)?;
    receiver.open_stream(1, ppi)?;
    let deliver_new_data =
        |sender: &mut Association, receiver: &mut Association, at: Instant| -> Result<()> {
            sender
                .stream(1)?
                .write_sctp(at, &Bytes::from_static(b"actually received"), ppi)?;
            let mut delivered = 0;
            for raw in sender.gather_outbound(at).0 {
                for c in Packet::unmarshal(&raw)?.chunks {
                    if let Some(c) = c.as_any().downcast_ref::<ChunkPayloadData>() {
                        receiver.handle_data(c)?;
                        delivered += 1;
                    }
                }
            }
            assert_eq!(1, delivered);
            assert!(receiver.stream(1)?.read_sctp()?.is_some());
            Ok(())
        };
    deliver_new_data(&mut sender, &mut receiver, Instant::now())?;
    for round in 1..=5 {
        let at = sender.poll_timeout().unwrap();
        let previous_ack = receiver.create_selective_ack_chunk();
        sender.handle_timeout(at);
        // Ignore the retransmission/FORWARD TSN: the peer already received this DATA.
        sender.gather_outbound(at);
        // A busy sender has the next message in flight when the old SACK arrives.
        if round < 5 {
            deliver_new_data(&mut sender, &mut receiver, at)?;
        } else {
            sender.open_stream(2, ppi)?.write_sctp(
                at,
                &Bytes::from_static(b"reliable, first send lost"),
                ppi,
            )?;
            assert!(!sender.gather_outbound(at).0.is_empty());
        }
        sender.handle_sack(&previous_ack, at + Duration::from_millis(10))?;
    }
    let at = sender.poll_timeout().unwrap();
    sender.handle_timeout(at);
    let retried_reliable = sender
        .gather_outbound(at)
        .0
        .iter()
        .flat_map(|raw| Packet::unmarshal(raw).unwrap().chunks)
        .filter(|c| {
            c.as_any()
                .downcast_ref::<ChunkPayloadData>()
                .is_some_and(|c| c.stream_identifier == 2)
        })
        .count();
    assert_eq!(
        1,
        retried_reliable,
        "T3 must retry the lost reliable DATA after five successful but late timed DATA ACKs; timer={:?}",
        sender.poll_timeout()
    );
    Ok(())
}

#[test]
fn test_message_abandonment_is_idempotent_after_partial_and_late_acks() -> Result<()> {
    for unordered in [false, true] {
        let mut a = timed_test_association();
        let now = Instant::now();
        let ppi = PayloadProtocolIdentifier::Binary;
        a.cwnd = 2 * (a.max_payload_size + DATA_CHUNK_HEADER_SIZE) + padded_data_size(1) as u32;
        let cumulative_ack = a.my_next_tsn.wrapping_sub(1);
        a.open_stream(2, ppi)?
            .write_sctp(now, &Bytes::from_static(b"x"), ppi)?;
        a.gather_outbound(now); // Leave a gap before the fragmented message.
        let first = a.my_next_tsn;
        let mut stream = a.open_stream(1, ppi)?;
        stream.set_reliability_params(unordered, ReliabilityType::Timed, 100)?;
        stream.write_sctp(now, &Bytes::from(vec![0; 4000]), ppi)?;
        stream.write_sctp(now, &Bytes::from_static(b"next"), ppi)?;
        assert_eq!(2, data_chunks(&a.gather_outbound(now).0));
        let mut sack = ChunkSelectiveAck {
            cumulative_tsn_ack: cumulative_ack,
            advertised_receiver_window_credit: 65536,
            gap_ack_blocks: vec![crate::chunk::chunk_selective_ack::GapAckBlock {
                start: 2,
                end: 2,
            }],
            ..Default::default()
        };
        a.handle_sack(&sack, now + Duration::from_millis(50))?;
        while a.poll().is_some() {}
        let at = now + Duration::from_millis(100);
        let messages = a.unretransmittable_messages(at, ChunkPayloadData::is_outstanding)?;
        assert_eq!(1, messages.len());
        let message = messages[0];
        assert!(a.abandon_message(message)?);
        let released: usize = std::iter::from_fn(|| a.poll())
            .filter_map(|event| {
                if let Event::Stream(StreamEvent::BufferedAmountReleased { n_bytes, .. }) = event {
                    Some(n_bytes)
                } else {
                    None
                }
            })
            .sum();
        assert_eq!(4000 - a.max_payload_size as usize, released);
        assert!(!a.abandon_message(message)?);
        assert!(
            a.poll().is_none(),
            "repeated abandonment must not release bytes twice"
        );
        assert_eq!(4, a.pending_queue.get_num_bytes());
        assert_eq!(4, a.stream(1)?.buffered_amount()?);
        assert_eq!(
            Bytes::from_static(b"next"),
            a.pending_queue.peek().unwrap().user_data
        );
        for offset in 0..3 {
            let c = a.inflight_queue.get(first.wrapping_add(offset)).unwrap();
            assert!(c.abandoned());
            assert!(!c.is_outstanding());
            assert!(c.user_data.is_empty());
        }
        assert!(!a.inflight_queue.get(first + 1).unwrap().acknowledged);
        // A late real ACK changes receipt state, without reclaiming payload again.
        sack.gap_ack_blocks[0].end = 3;
        a.handle_sack(&sack, at)?;
        a.handle_sack(&sack, at + Duration::from_millis(1))?;
        assert!(a.inflight_queue.get(first + 1).unwrap().acknowledged);
        assert!(!a.inflight_queue.get(first + 2).unwrap().acknowledged);
        assert!(a.poll().is_none());
        assert!(!a.abandon_message(message)?);
        assert_eq!(4, a.stream(1)?.buffered_amount()?);
    }
    Ok(())
}

#[test]
fn test_repeated_pending_abandonment_preserves_the_next_message() -> Result<()> {
    let mut a = timed_test_association();
    let now = Instant::now();
    let first_tsn = a.my_next_tsn;
    let ppi = PayloadProtocolIdentifier::Binary;
    let mut stream = a.open_stream(1, ppi)?;
    stream.set_reliability_params(true, ReliabilityType::Timed, 100)?;
    stream.write_sctp(now, &Bytes::from(vec![0; 4000]), ppi)?;
    stream.write_sctp(now, &Bytes::from_static(b"next"), ppi)?;
    let message = a.pending_message_to_abandon()?;
    assert!(a.abandon_message(message)?);
    assert!(!a.abandon_message(message)?);
    a.on_messages_abandoned(now + Duration::from_millis(100));
    assert_eq!(first_tsn, a.my_next_tsn);
    assert!(a.inflight_queue.is_empty());
    assert!(a.poll_timeout().is_none());
    assert_eq!(4, a.stream(1)?.buffered_amount()?);
    assert_eq!(
        Bytes::from_static(b"next"),
        a.pending_queue.peek().unwrap().user_data
    );
    Ok(())
}

#[test]
fn test_rexmit_budget_counts_fast_and_timer_retransmissions() -> Result<()> {
    for max_retransmits in [0, 1, 2] {
        for fast_first in [false, true] {
            let mut a = timed_test_association();
            let now = Instant::now();
            let ppi = PayloadProtocolIdentifier::Binary;
            let first_tsn = a.my_next_tsn;
            let mut stream = a.open_stream(1, ppi)?;
            stream.set_reliability_params(true, ReliabilityType::Rexmit, max_retransmits)?;
            stream.write_sctp(now, &Bytes::from_static(b"lost"), ppi)?;
            assert_eq!(1, data_chunks(&a.gather_outbound(now).0));
            for attempt in 0..=max_retransmits {
                let at = if fast_first && attempt == 0 {
                    a.inflight_queue.get_mut(first_tsn).unwrap().miss_indicator = 3;
                    a.queue_retry(first_tsn);
                    a.fast_retransmit = FastRetransmit::FirstPacket;
                    now + Duration::from_millis(1)
                } else {
                    let at = a.timers.get(Timer::T3RTX).unwrap();
                    a.handle_timeout(at);
                    at
                };
                let packets = a.gather_outbound(at).0;
                let retransmit = attempt < max_retransmits;
                assert_eq!(
                    usize::from(retransmit),
                    data_chunks(&packets),
                    "max_retransmits={max_retransmits} attempt={attempt} fast_first={fast_first}"
                );
                let chunk = a.inflight_queue.get(first_tsn).unwrap();
                assert_eq!(!retransmit, chunk.abandoned());
                assert_eq!(
                    if retransmit { 4 } else { 0 },
                    a.inflight_queue.get_num_bytes()
                );
                if !retransmit {
                    assert!(packets.iter().any(|raw| {
                        Packet::unmarshal(raw)
                            .unwrap()
                            .chunks
                            .iter()
                            .any(|c| c.as_any().is::<ChunkForwardTsn>())
                    }));
                }
            }
        }
    }
    Ok(())
}

#[test]
fn test_t3_recovers_with_acked_timed_zero_data() -> Result<()> {
    for gap_ack in [false, true] {
        let mut a = timed_test_association();
        let mut receiver = timed_test_association();
        receiver.peer_last_tsn = a.my_next_tsn.wrapping_sub(1);
        receiver.ack_mode = AckMode::NoDelay;
        a.rto_mgr.set_rto(1000, false);
        let ppi = PayloadProtocolIdentifier::Binary;
        a.open_stream(1, ppi)?
            .set_reliability_params(true, ReliabilityType::Timed, 100)?;
        a.open_stream(2, ppi)?
            .set_reliability_params(true, ReliabilityType::Timed, 0)?;
        receiver
            .open_stream(2, ppi)?
            .set_reliability_params(true, ReliabilityType::Timed, 0)?;
        let mut now = Instant::now();
        a.stream(1)?
            .write_sctp(now, &Bytes::from_static(b"lost timed message"), ppi)?;
        a.gather_outbound(now);
        for round in 1..=8 {
            let expiry = a
                .timers
                .get(Timer::T3RTX)
                .expect("unacknowledged DATA needs a T3 timer");
            now = a
                .poll_timeout()
                .expect("a pending transmission needs a wakeup");
            if now < expiry {
                assert!(gap_ack);
                a.handle_timeout(now);
                let repeat = a.gather_outbound(now).0;
                assert_eq!(repeat.len(), 1);
                assert!(
                    Packet::unmarshal(&repeat[0])?.chunks[0]
                        .as_any()
                        .is::<ChunkForwardTsn>()
                );
                now = a
                    .poll_timeout()
                    .expect("T3 must remain armed after a repeat");
            }
            assert_eq!(now, expiry);
            a.handle_timeout(now);
            let packets = a.gather_outbound(now).0;
            assert_eq!(
                0,
                data_chunks(&packets),
                "expired DATA must not be retransmitted"
            );
            let forwards: Vec<ChunkForwardTsn> = packets
                .iter()
                .flat_map(|raw| Packet::unmarshal(raw).unwrap().chunks)
                .filter_map(|c| c.as_any().downcast_ref::<ChunkForwardTsn>().cloned())
                .collect();
            assert!(
                !forwards.is_empty(),
                "round {round}, gap_ack={gap_ack}: T3 stopped producing FORWARD TSN despite peer progress"
            );
            if !gap_ack {
                for forward in &forwards {
                    receiver.handle_forward_tsn(forward)?;
                }
            }
            // Deliver fresh Timed(0) DATA. Drop FORWARD TSN in the gap-ACK case
            // so the actual DATA receipt must clear T3's error counter there too.
            a.stream(2)?.write_sctp(
                now,
                &Bytes::from_static(b"delivered timed zero message"),
                ppi,
            )?;
            for raw in a.gather_outbound(now).0 {
                for c in Packet::unmarshal(&raw)?.chunks {
                    if let Some(data) = c.as_any().downcast_ref::<ChunkPayloadData>() {
                        receiver.handle_data(data)?;
                    }
                }
            }
            assert!(
                receiver.stream(2)?.read_sctp()?.is_some(),
                "fresh Timed(0) DATA reached the peer"
            );
            let sack = receiver.create_selective_ack_chunk();
            if gap_ack {
                assert!(!sack.gap_ack_blocks.is_empty());
            } else {
                assert_eq!(a.my_next_tsn.wrapping_sub(1), sack.cumulative_tsn_ack);
            }
            // Keep new traffic in flight when the preceding DATA is ACKed.
            a.stream(1)?
                .write_sctp(now, &Bytes::from_static(b"lost timed message"), ppi)?;
            a.gather_outbound(now);
            a.handle_sack(&sack, now + Duration::from_millis(10))?;
        }
    }
    Ok(())
}

#[test]
fn test_timed_zero_fragment_loss_restores_receive_window() -> Result<()> {
    let mut sender = timed_test_association();
    let mut receiver = timed_test_association();
    sender.cwnd = 1400;
    receiver.peer_last_tsn = sender.my_next_tsn - 1;
    let now = Instant::now();
    let ppi = PayloadProtocolIdentifier::Binary;
    sender
        .open_stream(1, ppi)?
        .set_reliability_params(true, ReliabilityType::Timed, 0)?;
    receiver.open_stream(1, ppi)?;
    sender
        .stream(1)?
        .write_sctp(now, &Bytes::from(vec![0x55; 4000]), ppi)?;
    let lost = sender.gather_outbound(now).0;
    assert_eq!(1, lost.len());
    assert!(!sender.pending_queue.is_empty());
    let at = sender.poll_timeout().unwrap();
    sender.handle_timeout(at);
    for _ in 0..10 {
        let packets = sender.gather_outbound(at).0;
        for raw in packets {
            for c in Packet::unmarshal(&raw)?.chunks {
                if let Some(c) = c.as_any().downcast_ref::<ChunkPayloadData>() {
                    receiver.handle_data(c)?;
                } else if let Some(c) = c.as_any().downcast_ref::<ChunkForwardTsn>() {
                    receiver.handle_forward_tsn(c)?;
                }
            }
        }
        sender.handle_sack(&receiver.create_selective_ack_chunk(), at)?;
        while receiver.stream(1)?.read_sctp()?.is_some() {}
        if sender.pending_queue.is_empty() && sender.inflight_queue.is_empty() {
            break;
        }
    }
    assert!(sender.pending_queue.is_empty());
    assert!(sender.inflight_queue.is_empty());
    assert!(sender.poll_timeout().is_none());
    assert_eq!(
        0,
        receiver
            .streams
            .get(&1)
            .unwrap()
            .reassembly_queue
            .get_charge(),
        "abandoned Timed(0) message must not strand ACKed tail fragments in rwnd"
    );
    Ok(())
}

#[path = "timer_deadline_test.rs"]
mod timer_deadline_test;

#[path = "rto_config_test.rs"]
mod rto_config_test;

#[path = "retransmission_review_test.rs"]
mod retransmission_review_test;

#[path = "fast_recovery_test.rs"]
mod fast_recovery_test;

#[path = "forward_tsn_receive_test.rs"]
mod forward_tsn_receive_test;

#[path = "forward_tsn_send_test.rs"]
mod forward_tsn_send_test;

#[test]
fn test_reconfig_backoff_must_double_once() -> Result<()> {
    let mut a = timed_test_association();
    a.rto_mgr.set_rto(1000, false);
    let now = Instant::now();
    let ppi = PayloadProtocolIdentifier::Binary;
    let mut stream = a.open_stream(1, ppi)?;
    stream.write_sctp(now, &Bytes::from_static(b"reliable data"), ppi)?;
    stream.close(now)?;
    a.gather_outbound(now);
    let timeout = a.timers.get(Timer::Reconfig).unwrap();
    assert_eq!(Some(timeout), a.timers.get(Timer::T3RTX));
    a.handle_timeout(timeout);
    a.gather_outbound(timeout);
    assert_eq!(
        Some(timeout + Duration::from_secs(2)),
        a.timers.get(Timer::Reconfig),
        "Reconfiguration timer must double its previous 1s interval, not back off twice"
    );
    Ok(())
}

const FULL_BUFFER_RECV_BUFFER: u32 = 4096;
const FULL_BUFFER_MAX_MESSAGE: u32 = 16384;
const FULL_BUFFER_CHUNK: usize = 1024;

fn full_buffer_association() -> Association {
    let mut a = create_association(
        TransportConfig::default()
            .with_max_receive_buffer_size(FULL_BUFFER_RECV_BUFFER)
            .with_max_message_size(FULL_BUFFER_MAX_MESSAGE),
    );
    assert!(
        a.create_stream(0, true, PayloadProtocolIdentifier::Binary)
            .is_some()
    );
    a
}

fn ordered_fragment(tsn: u32, beginning: bool, ending: bool) -> ChunkPayloadData {
    ChunkPayloadData {
        beginning_fragment: beginning,
        ending_fragment: ending,
        tsn,
        stream_identifier: 0,
        stream_sequence_number: 0,
        payload_type: PayloadProtocolIdentifier::Binary,
        user_data: Bytes::from(vec![0u8; FULL_BUFFER_CHUNK]),
        ..Default::default()
    }
}

/// A message larger than the receive buffer, but within `max_message_size`, is still
/// reassembled: the in-sequence chunks that continue it are taken past the buffer.
#[test]
fn test_full_buffer_reassembles_message_larger_than_buffer() -> Result<()> {
    let mut a = full_buffer_association();
    let first = a.peer_last_tsn.wrapping_add(1);
    let n = FULL_BUFFER_MAX_MESSAGE as usize / FULL_BUFFER_CHUNK;

    for i in 0..n {
        let tsn = first.wrapping_add(i as u32);
        a.handle_data(&ordered_fragment(tsn, i == 0, i == n - 1))?;
    }

    assert_eq!(
        first.wrapping_add(n as u32 - 1),
        a.peer_last_tsn,
        "every fragment should be accepted"
    );
    assert!(a.has_readable_data(), "the message should be readable");
    Ok(())
}

/// A message that grows past `max_message_size` without ending can never be read, so the next
/// chunk of it ends the association rather than leaving it to hold the message for good. The
/// association is drained once, even after a shutdown: the endpoint removes it on each `Drained`.
#[test]
fn test_full_buffer_in_sequence_headroom_is_one_message() -> Result<()> {
    let mut a = full_buffer_association();
    a.set_state(AssociationState::Established);
    a.shutdown()?;
    let first = a.peer_last_tsn.wrapping_add(1);
    let limit = (FULL_BUFFER_RECV_BUFFER + FULL_BUFFER_MAX_MESSAGE) as usize;

    for i in 0..limit / FULL_BUFFER_CHUNK {
        let tsn = first.wrapping_add(i as u32);
        a.handle_data(&ordered_fragment(tsn, i == 0, false))?;
    }
    assert_eq!(limit, a.bytes_in_reassembly_queues());
    assert_eq!(0, a.get_my_receiver_window_credit());

    let next = ordered_fragment(a.peer_last_tsn.wrapping_add(1), false, false);
    assert!(matches!(a.handle_data(&next), Err(Error::ErrOutOfResource)));
    assert_aborted_out_of_resource(&a);
    Ok(())
}

/// A message that never ends is bounded by the receive buffer in chunks as well as in bytes, and
/// ends the association. A peer that starts a new SSN with every fragment, so that no one message
/// grows, is held to one more message past the headroom.
#[test]
fn test_endless_message_of_one_byte_chunks_is_bounded() -> Result<()> {
    let limit = (FULL_BUFFER_RECV_BUFFER + FULL_BUFFER_MAX_MESSAGE) as usize;
    let ceiling = FULL_BUFFER_RECV_BUFFER as usize
        + 2 * (FULL_BUFFER_MAX_MESSAGE as usize + MIN_CHUNK_CHARGE);
    for (unordered, ssn_per_chunk) in [(false, false), (true, false), (false, true)] {
        let case = format!("unordered={unordered} ssn_per_chunk={ssn_per_chunk}");
        let mut a = full_buffer_association();
        let first = a.peer_last_tsn.wrapping_add(1);

        let mut aborted = false;
        for i in 0..4 * limit {
            let tsn = first.wrapping_add(i as u32);
            let chunk = ChunkPayloadData {
                user_data: Bytes::from_static(b"x"),
                unordered,
                stream_sequence_number: if ssn_per_chunk { i as u16 } else { 0 },
                ..ordered_fragment(tsn, i == 0, false)
            };
            if a.handle_data(&chunk).is_err() {
                aborted = true;
                break;
            }
            assert!(
                a.bytes_in_reassembly_queues() <= ceiling,
                "{case}: chunk {i}: {} held, ceiling {ceiling}",
                a.bytes_in_reassembly_queues()
            );
        }

        assert!(
            aborted,
            "{case}: the endless message should end the association"
        );
        assert_aborted_out_of_resource(&a);
    }
    Ok(())
}

/// Gap fills may spend the headroom on small messages that wait behind a lost fragment. The lost
/// fragment, once it arrives, continues a message within `max_message_size`: it is taken, and
/// the association goes on.
#[test]
fn test_full_buffer_takes_the_fragment_that_continues_a_message_past_the_headroom() -> Result<()> {
    let mut a = full_buffer_association();
    let first = a.peer_last_tsn.wrapping_add(1);
    let limit = (FULL_BUFFER_RECV_BUFFER + FULL_BUFFER_MAX_MESSAGE) as usize;
    let tiny = |tsn: u32, ssn: u16| ChunkPayloadData {
        stream_sequence_number: ssn,
        user_data: Bytes::from_static(b"x"),
        ..ordered_fragment(tsn, true, true)
    };

    // SSN 0 spans `first` to `first + 3`, and `first + 1` is lost.
    a.handle_data(&ordered_fragment(first, true, false))?;
    a.handle_data(&ordered_fragment(first.wrapping_add(2), false, false))?;
    a.handle_data(&ordered_fragment(first.wrapping_add(3), false, true))?;
    // Small messages behind it, arriving out of order so that all but the last fill a gap.
    let n = 2 * limit / MIN_CHUNK_CHARGE;
    a.handle_data(&tiny(first.wrapping_add(4 + n as u32), 1 + n as u16))?;
    for i in 0..n {
        a.handle_data(&tiny(first.wrapping_add(4 + i as u32), 1 + i as u16))?;
    }
    assert!(
        a.bytes_in_reassembly_queues() + MIN_CHUNK_CHARGE > limit,
        "the gap fills should spend the headroom"
    );
    assert!(!a.has_readable_data());

    let mut lost = ordered_fragment(first.wrapping_add(1), false, false);
    lost.user_data = Bytes::from(vec![0u8; FULL_BUFFER_CHUNK]);
    a.handle_data(&lost)?;

    assert_ne!(AssociationState::Closed, a.state());
    assert!(
        a.has_readable_data(),
        "SSN 0 should be complete and readable"
    );
    Ok(())
}

/// What a FORWARD TSN skips is no longer charged, ordered or unordered.
#[test]
fn test_forward_tsn_releases_the_charge() -> Result<()> {
    for unordered in [false, true] {
        let mut a = full_buffer_association();
        a.use_forward_tsn = true;
        let first = a.peer_last_tsn.wrapping_add(1);
        for i in 0..3u32 {
            a.handle_data(&ChunkPayloadData {
                unordered,
                user_data: Bytes::from_static(b"x"),
                ..ordered_fragment(first.wrapping_add(i), i == 0, false)
            })?;
        }
        assert_eq!(3 * MIN_CHUNK_CHARGE, a.bytes_in_reassembly_queues());

        // The message's last fragment, at `first + 3`, was abandoned.
        a.handle_forward_tsn(&ChunkForwardTsn {
            new_cumulative_tsn: first.wrapping_add(3),
            streams: vec![ChunkForwardTsnStream {
                identifier: 0,
                sequence: 0,
            }],
        })?;
        assert_eq!(0, a.bytes_in_reassembly_queues(), "unordered={unordered}");
    }
    Ok(())
}

/// A message read beyond a gap releases its charge, and its bytes with it: the payload queue,
/// which keeps the TSN until the gap fills, does not keep the bytes.
#[test]
fn test_message_read_beyond_a_gap_is_not_held() -> Result<()> {
    let mut a = full_buffer_association();
    let first = a.peer_last_tsn.wrapping_add(1);
    let payload = Bytes::from(vec![0u8; 16384]);
    // `first` never arrives; unordered messages behind it are readable all the same.
    for i in 1..=4u32 {
        let tsn = first.wrapping_add(i);
        a.handle_data(&ChunkPayloadData {
            unordered: true,
            user_data: payload.clone(),
            ..ordered_fragment(tsn, true, true)
        })?;
        assert!(a.stream(0)?.read_sctp()?.is_some());
        assert!(
            !a.payload_queue
                .can_push(&ordered_fragment(tsn, true, true), a.peer_last_tsn)
        );
    }
    assert_eq!(0, a.bytes_in_reassembly_queues());
    assert!(payload.is_unique(), "a read message's bytes are released");
    Ok(())
}

fn assert_aborted_out_of_resource(a: &Association) {
    assert_eq!(AssociationState::Closed, a.state());
    let abort = a
        .control_queue
        .back()
        .and_then(|p| p.chunks.first())
        .and_then(|c| c.as_any().downcast_ref::<ChunkAbort>())
        .expect("an ABORT should be queued");
    assert_eq!(OUT_OF_RESOURCE, abort.error_causes[0].code);
    assert_eq!(
        1,
        a.endpoint_events
            .iter()
            .filter(|e| **e == EndpointEventInner::Drained)
            .count(),
        "the association should be drained once, so that what it held is dropped"
    );
}

/// Chunks filling a gap below the highest TSN received are subject to the same headroom.
#[test]
fn test_full_buffer_gap_fill_headroom_is_one_message() -> Result<()> {
    let mut a = full_buffer_association();
    let first = a.peer_last_tsn.wrapping_add(1);
    let limit = (FULL_BUFFER_RECV_BUFFER + FULL_BUFFER_MAX_MESSAGE) as usize;
    let span = 4 * limit / FULL_BUFFER_CHUNK;

    // `first` never arrives, so everything after it sits behind a gap.
    a.handle_data(&ordered_fragment(
        first.wrapping_add(span as u32 + 1),
        false,
        false,
    ))?;
    for i in 1..=span {
        a.handle_data(&ordered_fragment(
            first.wrapping_add(i as u32),
            false,
            false,
        ))?;
        assert!(
            a.bytes_in_reassembly_queues() <= limit,
            "after chunk {i}: {} bytes queued, limit {limit}",
            a.bytes_in_reassembly_queues()
        );
    }

    assert_eq!(limit, a.bytes_in_reassembly_queues());
    Ok(())
}

#[test]
fn shutdown_acks_received_cumulative_tsn_from_peer() -> Result<()> {
    let mut a = timed_test_association();
    a.peer_last_tsn = 99;
    a.cumulative_tsn_ack_point = 5000;
    a.will_send_shutdown = true;

    let (raw, ok) = a.gather_outbound_shutdown_packets(vec![], Instant::now());
    assert!(ok);
    assert_eq!(1, raw.len());

    let pkt = Packet::unmarshal(&raw[0])?;
    let shutdown = pkt.chunks[0]
        .as_any()
        .downcast_ref::<ChunkShutdown>()
        .expect("a SHUTDOWN chunk");

    assert_eq!(99, shutdown.cumulative_tsn_ack);
    Ok(())
}

#[path = "message_selection_test.rs"]
mod message_selection_test;

#[path = "duplicate_report_test.rs"]
mod duplicate_report_test;

#[path = "sack_cadence_test.rs"]
mod sack_cadence_test;

#[path = "stream_scheduler_test.rs"]
mod stream_scheduler_test;

#[path = "transmit_reset_test.rs"]
mod transmit_reset_test;

#[path = "handshake_collision_test.rs"]
mod handshake_collision_test;

#[path = "reset_bounds_test.rs"]
mod reset_bounds_test;

#[path = "many_streams_test.rs"]
mod many_streams_test;

#[path = "stopped_receive_test.rs"]
mod stopped_receive_test;

/// DATA that is `ahead` of what was received in sequence.
fn data_ahead(a: &Association, ahead: u32, stream_identifier: StreamId) -> ChunkPayloadData {
    ChunkPayloadData {
        tsn: a.peer_last_tsn.wrapping_add(ahead),
        stream_identifier,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"data"),
        ..Default::default()
    }
}

/// How long a FORWARD-TSN takes must not depend on how far it goes.
#[test]
fn test_forward_tsn_far_ahead_takes_no_time() -> Result<()> {
    for initial in [0, 1, u32::MAX - 1, u32::MAX] {
        for ahead in [1, MAX_TSN_AHEAD, MAX_TSN_AHEAD + 1, (1 << 31) - 1] {
            let mut a = create_association(TransportConfig::default());
            a.use_forward_tsn = true;
            a.peer_last_tsn = initial;

            // Some of it has been received, both before and after.
            for received in [2, 5, 100] {
                a.handle_data(&data_ahead(&a, received, 1))?;
            }
            let target = initial.wrapping_add(ahead);
            let start = Instant::now();
            for _ in 0..3 {
                a.handle_forward_tsn(&ChunkForwardTsn {
                    new_cumulative_tsn: target,
                    streams: vec![],
                })?;
            }
            assert!(start.elapsed() < Duration::from_secs(1));
            let (expected, left) = if ahead == 1 {
                (initial.wrapping_add(2), 2)
            } else {
                (target, 0)
            };
            assert_eq!(a.peer_last_tsn, expected, "{initial} + {ahead}");
            assert_eq!(a.payload_queue.len(), left, "{initial} + {ahead}");

            // It goes on from there.
            let next = data_ahead(&a, 1, 1);
            a.handle_data(&next)?;
            assert_eq!(a.peer_last_tsn, expected.wrapping_add(1));
        }
    }
    Ok(())
}

/// One that isn't ahead doesn't change anything.
#[test]
fn test_forward_tsn_that_is_not_ahead_is_ignored() -> Result<()> {
    for behind in [0, 1, 1000, (1 << 31) - 1, 1 << 31] {
        let mut a = create_association(TransportConfig::default());
        a.use_forward_tsn = true;
        a.handle_data(&data_ahead(&a, 2, 1))?;
        let before = a.peer_last_tsn;
        a.handle_forward_tsn(&ChunkForwardTsn {
            new_cumulative_tsn: before.wrapping_sub(behind),
            streams: vec![],
        })?;
        assert_eq!(a.peer_last_tsn, before, "{behind}");
        assert_eq!(a.payload_queue.len(), 1, "{behind}");
    }
    Ok(())
}

/// A stream is only forwarded once, to the largest of its sequence numbers.
#[test]
fn test_forward_tsn_repeating_a_stream() -> Result<()> {
    let mut a = create_association(TransportConfig::default());
    a.use_forward_tsn = true;
    for i in 0..20_000 {
        let mut d = data_ahead(&a, 1, 1);
        d.stream_sequence_number = i;
        a.handle_data(&d)?;
    }
    let start = Instant::now();
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: a.peer_last_tsn.wrapping_add(1),
        streams: (0..20_000)
            .map(|i| ChunkForwardTsnStream {
                identifier: 1 + i % 2,
                sequence: if i == 777 - 1 {
                    20_005
                } else {
                    19_000 + i / 2 % 500
                },
            })
            .collect(),
    })?;
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(a.streams[&1].reassembly_queue.next_ssn, 20_006);
    Ok(())
}

/// DATA is only kept as far ahead as a SACK can acknowledge it.
#[test]
fn test_data_too_far_ahead_is_discarded() -> Result<()> {
    for initial in [0, 1000, u32::MAX - 10, u32::MAX] {
        let mut a = create_association(TransportConfig::default());
        a.peer_last_tsn = initial;
        for ahead in [MAX_TSN_AHEAD + 1, 100_000, (1 << 31) - 1, 1 << 31] {
            let d = data_ahead(&a, ahead, 1);
            a.handle_data(&d)?;
            assert!(a.payload_queue.is_empty(), "{initial} + {ahead}");
            assert!(a.streams.is_empty(), "{initial} + {ahead}");
        }
        // It isn't a duplicate, and the sender learns what is missing.
        assert!(a.payload_queue.pop_duplicates().is_empty());
        assert!(a.immediate_ack_triggered);

        for ahead in [MAX_TSN_AHEAD, MAX_TSN_AHEAD - 1, 2] {
            let d = data_ahead(&a, ahead, 1);
            a.handle_data(&d)?;
        }
        let blocks: Vec<_> = a
            .create_selective_ack_chunk()
            .gap_ack_blocks
            .iter()
            .map(|block| (block.start, block.end))
            .collect();
        assert_eq!(blocks, [(2, 2), (u16::MAX - 1, u16::MAX)], "{initial}");

        // What is behind is a duplicate, as ever.
        for behind in [0, 1, 100_000] {
            let tsn = initial.wrapping_sub(behind);
            let d = data_ahead(&a, 0u32.wrapping_sub(behind), 1);
            a.handle_data(&d)?;
            assert_eq!(a.payload_queue.pop_duplicates(), [tsn]);
        }
    }
    Ok(())
}

/// Only the streams that were agreed on can be used. What is sent on others is acknowledged, as
/// repeating it would not help, but neither delivered nor kept.
#[test]
fn test_data_of_other_streams_is_discarded() -> Result<()> {
    let mut a = create_association(TransportConfig::default());
    a.my_max_num_inbound_streams = 16;
    for stream in [16, 17, 1000, u16::MAX] {
        let d = data_ahead(&a, 1, stream);
        a.handle_data(&d)?;
        assert_eq!(a.peer_last_tsn, d.tsn, "stream {stream}");
    }
    // out of sequence
    let d = data_ahead(&a, 2, 16);
    a.handle_data(&d)?;
    assert_eq!(a.payload_queue.get_num_bytes(), 0);
    assert_eq!(a.payload_queue.len(), 1);

    assert!(a.streams.is_empty());
    assert!(a.poll().is_none());

    for stream in [0, 15] {
        let d = data_ahead(&a, 1, stream);
        a.handle_data(&d)?;
        assert!(a.streams.contains_key(&stream));
    }
    Ok(())
}

/// The peer may use as many streams as it was told, however few it takes itself.
#[test]
fn test_streams_are_limited_by_direction() -> Result<()> {
    let init = ChunkInit {
        initial_tsn: 1000,
        num_outbound_streams: 300,
        num_inbound_streams: 2,
        initiate_tag: 5678,
        advertised_receiver_window_credit: 512 * 1024,
        ..Default::default()
    };
    let mut a = create_association(TransportConfig::default().with_max_num_inbound_streams(200));
    a.set_state(AssociationState::Closed);
    let replies = a.handle_init(&Packet::default(), &init)?;
    let init_ack = replies[0].chunks[0]
        .as_any()
        .downcast_ref::<ChunkInit>()
        .expect("an INIT ACK");
    assert_eq!(
        (200, 2),
        (init_ack.num_inbound_streams, init_ack.num_outbound_streams)
    );

    a.set_state(AssociationState::Established);
    for (stream, accepted) in [(2, true), (199, true), (200, false), (299, false)] {
        let d = data_ahead(&a, 1, stream);
        a.handle_data(&d)?;
        assert_eq!(a.streams.contains_key(&stream), accepted, "stream {stream}");
    }
    Ok(())
}

/// DATA without any user data doesn't take up the receiver window, so any amount of it was kept.
#[test]
fn test_data_without_user_data_is_discarded() -> Result<()> {
    for unordered in [false, true] {
        for ending_fragment in [false, true] {
            let mut a = create_association(TransportConfig::default());
            for _ in 0..1000 {
                let mut d = data_ahead(&a, 1, 1);
                d.user_data = Bytes::new();
                d.unordered = unordered;
                d.ending_fragment = ending_fragment;
                a.handle_data(&d)?;
                assert_eq!(a.peer_last_tsn, d.tsn);
            }
            assert!(a.streams.is_empty());
            assert!(a.poll().is_none());
        }
    }
    Ok(())
}

/// Messages are reassembled across the end of the TSN space.
#[test]
fn test_reassembly_across_tsn_wraparound() -> Result<()> {
    for unordered in [false, true] {
        let mut a = create_association(TransportConfig::default());
        a.peer_last_tsn = u32::MAX - 2;
        let fragment = |a: &Association, ahead| {
            let mut d = data_ahead(a, ahead, 1);
            d.unordered = unordered;
            d.beginning_fragment = ahead == 1;
            d.ending_fragment = ahead == 4;
            d
        };
        let fragments: Vec<_> = (1..=4).map(|ahead| fragment(&a, ahead)).collect();
        for i in [3, 0, 2, 1] {
            a.handle_data(&fragments[i])?;
        }
        assert_eq!(a.peer_last_tsn, 1);
        let message = a.stream(1)?.read()?.expect("a message");
        assert_eq!(message.len(), 4 * b"data".len());
    }
    Ok(())
}

/// TSNs wrap (RFC 4960 §1.6). A peer whose initial TSN is 0 leaves `peer_last_tsn` at u32::MAX,
/// and advancing the cumulative TSN past it used to overflow and panic on the first DATA.
#[test]
fn test_handle_data_across_the_tsn_wrap() -> Result<()> {
    let mut a = create_association(TransportConfig::default());
    a.peer_last_tsn = u32::MAX - 1;
    for tsn in [u32::MAX, 0, 1] {
        let d = ChunkPayloadData {
            tsn,
            stream_identifier: 0,
            stream_sequence_number: tsn.wrapping_add(1) as u16,
            beginning_fragment: true,
            ending_fragment: true,
            user_data: Bytes::from_static(b"x"),
            ..Default::default()
        };
        a.handle_data(&d)?;
    }
    assert_eq!(a.peer_last_tsn, 1);
    Ok(())
}

#[path = "rack_tlp_test.rs"]
mod rack_tlp_test;

fn drained_count(a: &Association) -> usize {
    a.endpoint_events
        .iter()
        .filter(|e| **e == EndpointEventInner::Drained)
        .count()
}

/// Runs `a`'s timers until it closes, with no peer answering.
fn run_timers_until_closed(a: &mut Association) {
    for _ in 0..64 {
        if a.is_closed() {
            return;
        }
        let Some(next) = a.poll_timeout() else {
            break;
        };
        a.handle_timeout(next);
        while a.poll_transmit(next).is_some() {}
    }
    panic!("the association never closed, in state {}", a.state());
}

/// RFC 9260 §5.1 steps 2 and 3: once INIT (or COOKIE ECHO) has been retransmitted
/// 'Max.Init.Retransmits' times, the endpoint MUST abort the initialization and report it. The
/// association closes, reports `HandshakeFailed`, and is drained so that its owner removes it.
#[test]
fn test_handshake_retransmission_failure_closes_and_drains() {
    for cookie_echoed in [false, true] {
        let mut a = create_association(TransportConfig::default());
        assert_eq!(AssociationState::CookieWait, a.state());
        if cookie_echoed {
            a.timers.stop(Timer::T1Init);
            a.set_state(AssociationState::CookieEchoed);
            a.timers
                .start(Timer::T1Cookie, Instant::now(), a.rto_mgr.get_rto());
        }

        run_timers_until_closed(&mut a);

        assert_eq!(1, drained_count(&a), "cookie_echoed={cookie_echoed}");
        let mut failed = false;
        while let Some(event) = a.poll() {
            failed |= matches!(event, Event::HandshakeFailed { .. });
        }
        assert!(
            failed,
            "cookie_echoed={cookie_echoed}: the failure is reported"
        );
    }
}

#[test]
fn t3_retry_limit_reports_timeout_and_drains() -> Result<()> {
    let mut a = create_association(TransportConfig::default().with_timer_config(
        crate::TimerConfig {
            max_t3_rtx_retrans: 1,
            ..Default::default()
        },
    ));
    a.control_queue.clear();
    a.timers.stop(Timer::T1Init);
    a.set_state(AssociationState::Established);
    a.rwnd = 65536;
    let now = Instant::now();
    let ppi = PayloadProtocolIdentifier::Binary;
    a.open_stream(1, ppi)?
        .write_sctp(now, &Bytes::from_static(b"data"), ppi)?;
    assert_eq!(transmitted_data(&a.gather_outbound(now).0).len(), 1);

    let first = a.poll_timeout().unwrap();
    a.handle_timeout(first);
    assert_eq!(transmitted_data(&a.gather_outbound(first).0).len(), 1);
    a.handle_timeout(a.poll_timeout().unwrap());
    assert!(a.is_closed());
    assert_eq!(drained_count(&a), 1);
    assert!(a.poll_timeout().is_none());
    assert!(std::iter::from_fn(|| a.poll()).any(|event| matches!(
        event,
        Event::AssociationLost {
            id: 1,
            reason: AssociationError::TimedOut
        }
    )));
    Ok(())
}

/// RFC 9260 §9.2: once SHUTDOWN or SHUTDOWN ACK has been retransmitted
/// 'Association.Max.Retrans' times, the endpoint SHOULD destroy the TCB. T2-shutdown has no
/// limit by default, so this sets one.
#[test]
fn test_shutdown_retransmission_failure_closes_and_drains() {
    for state in [
        AssociationState::ShutdownSent,
        AssociationState::ShutdownAckSent,
    ] {
        let mut a = create_association(TransportConfig::default().with_timer_config(
            crate::TimerConfig {
                max_t2_shutdown_retrans: 2,
                ..crate::TimerConfig::default()
            },
        ));
        a.timers.stop(Timer::T1Init);
        a.set_state(state);
        a.timers
            .start(Timer::T2Shutdown, Instant::now(), a.rto_mgr.get_rto());

        run_timers_until_closed(&mut a);

        assert_eq!(1, drained_count(&a), "{state}");
    }
}

/// Every close drains the association once (RFC 9260 §9.1: the receiver of an ABORT "MUST
/// remove the association from its record"), and closing again drains nothing more.
#[test]
fn test_close_drains_once() -> Result<()> {
    let mut a = create_association(TransportConfig::default());
    a.set_state(AssociationState::Established);
    assert_eq!(0, drained_count(&a));
    a.close(AssociationError::Reset)?;
    assert_eq!(1, drained_count(&a));
    a.close(AssociationError::Reset)?;
    a.abort()?;
    assert_eq!(1, drained_count(&a));
    Ok(())
}
