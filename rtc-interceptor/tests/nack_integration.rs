//! Integration tests for NACK (Negative Acknowledgement) interceptors.
//!
//! These tests verify that the interceptor chain correctly:
//! - Generates NACK requests for missing packets
//! - Retransmits packets when NACK requests are received
//! - Supports RFC4588 RTX retransmission
//! - Properly tracks stream binding/unbinding

use rtc_interceptor::{
    Attribute, AttributedPacket, Interceptor, NackGeneratorBuilder, NackResponderBuilder, Packet,
    RTCPFeedback, Registry, RtxReceiverInterceptor, Slot, StreamInfo, TaggedPacket,
};
use sansio::Protocol;
use shared::TransportContext;
use shared::marshal::MarshalSize;
use std::time::{Duration, Instant};

// =============================================================================
// Helper Functions
// =============================================================================

/// Helper to create a tagged RTP packet with specific parameters.
fn create_rtp_packet(ssrc: u32, seq: u16, timestamp: u32, payload_len: usize) -> TaggedPacket {
    let mut payload = vec![0u8; payload_len];
    for (i, byte) in payload.iter_mut().enumerate() {
        *byte = (i % 256) as u8;
    }

    TaggedPacket::new(
        Instant::now(),
        TransportContext::default(),
        AttributedPacket::new(Packet::Rtp(rtp::Packet::new(
            rtp::header::Header::default()
                .with_ssrc(ssrc)
                .with_sequence_number(seq)
                .with_timestamp(timestamp)
                .with_payload_type(96),
            payload.into(),
        ))),
    )
}

/// Helper to create a tagged RTP packet with custom timestamp.
fn create_rtp_packet_with_time(
    now: Instant,
    ssrc: u32,
    seq: u16,
    timestamp: u32,
    payload_len: usize,
) -> TaggedPacket {
    let mut pkt = create_rtp_packet(ssrc, seq, timestamp, payload_len);
    pkt.now = now;
    pkt
}

/// Stream info with NACK support.
fn nack_stream_info(ssrc: u32) -> StreamInfo {
    StreamInfo::default()
        .with_ssrc(ssrc)
        .with_clock_rate(90000)
        .with_mime_type("video/VP8".to_string())
        .with_payload_type(96)
        .with_rtcp_feedback(vec![RTCPFeedback::default().with_typ("nack".to_string())])
}

/// Stream info with NACK and RTX support.
fn nack_rtx_stream_info(ssrc: u32, rtx_ssrc: u32, rtx_pt: u8) -> StreamInfo {
    StreamInfo::default()
        .with_ssrc(ssrc)
        .with_ssrc_rtx(rtx_ssrc)
        .with_clock_rate(90000)
        .with_mime_type("video/VP8".to_string())
        .with_payload_type(96)
        .with_payload_type_rtx(rtx_pt)
        .with_rtcp_feedback(vec![RTCPFeedback::default().with_typ("nack".to_string())])
}

/// Stream info without NACK support.
fn no_nack_stream_info(ssrc: u32) -> StreamInfo {
    StreamInfo::default()
        .with_ssrc(ssrc)
        .with_clock_rate(90000)
        .with_mime_type("video/VP8".to_string())
        .with_payload_type(96)
}

/// Create a NACK RTCP packet.
fn create_nack_packet(
    now: Instant,
    sender_ssrc: u32,
    media_ssrc: u32,
    nacks: Vec<rtcp::transport_feedbacks::transport_layer_nack::NackPair>,
) -> TaggedPacket {
    let nack = rtcp::transport_feedbacks::transport_layer_nack::TransportLayerNack::default()
        .with_sender_ssrc(sender_ssrc)
        .with_media_ssrc(media_ssrc)
        .with_nacks(nacks);

    TaggedPacket::new(
        now,
        TransportContext::default(),
        AttributedPacket::new(Packet::Rtcp(vec![Box::new(nack)])),
    )
}

// =============================================================================
// NACK Generator Tests
// =============================================================================

#[test]
fn test_nack_generator_detects_packet_loss() {
    let mut chain = Registry::new()
        .with(
            Slot::NackGenerator,
            NackGeneratorBuilder::new()
                .with_size(512)
                .with_interval(Duration::from_millis(50))
                .build(),
        )
        .build()
        .unwrap();

    let ssrc = 0x12345678;
    chain.bind_remote_stream(&nack_stream_info(ssrc));

    let base_time = Instant::now();

    // Receive packets with a gap: 0, 1, 2, skip 3-5, 6, 7
    for seq in [0u16, 1, 2, 6, 7] {
        let pkt = create_rtp_packet_with_time(base_time, ssrc, seq, seq as u32 * 3000, 500);
        chain.handle_read(pkt).unwrap();
    }

    // Drain RTP packets
    while chain.poll_read().is_some() {}

    // Trigger timeout to generate NACK
    chain
        .handle_timeout(base_time + Duration::from_millis(100))
        .unwrap();

    // Check for NACK in output
    let mut nack_found = false;
    while let Some(pkt) = chain.poll_write() {
        if let Packet::Rtcp(rtcp_packets) = &pkt.message.packet {
            for rtcp_pkt in rtcp_packets {
                if let Some(nack) = rtcp_pkt
                    .as_any()
                    .downcast_ref::<rtcp::transport_feedbacks::transport_layer_nack::TransportLayerNack>(
                    )
                {
                    assert_eq!(nack.media_ssrc, ssrc);
                    nack_found = true;
                }
            }
        }
    }

    assert!(nack_found, "NACK should be generated for missing packets");
}

#[test]
fn test_nack_generator_no_nack_for_sequential_packets() {
    let mut chain = Registry::new()
        .with(
            Slot::NackGenerator,
            NackGeneratorBuilder::new()
                .with_size(512)
                .with_interval(Duration::from_millis(50))
                .build(),
        )
        .build()
        .unwrap();

    let ssrc = 0x12345678;
    chain.bind_remote_stream(&nack_stream_info(ssrc));

    let base_time = Instant::now();

    // Receive sequential packets without gaps
    for seq in 0..10u16 {
        let pkt = create_rtp_packet_with_time(base_time, ssrc, seq, seq as u32 * 3000, 500);
        chain.handle_read(pkt).unwrap();
    }

    // Drain RTP packets
    while chain.poll_read().is_some() {}

    // Trigger timeout
    chain
        .handle_timeout(base_time + Duration::from_millis(100))
        .unwrap();

    // Should not have any NACK
    let mut nack_found = false;
    while let Some(pkt) = chain.poll_write() {
        if let Packet::Rtcp(rtcp_packets) = &pkt.message.packet {
            for rtcp_pkt in rtcp_packets {
                if rtcp_pkt
                    .as_any()
                    .downcast_ref::<rtcp::transport_feedbacks::transport_layer_nack::TransportLayerNack>(
                    )
                    .is_some()
                {
                    nack_found = true;
                }
            }
        }
    }

    assert!(
        !nack_found,
        "No NACK should be generated for sequential packets"
    );
}

#[test]
fn test_nack_generator_ignores_streams_without_nack_support() {
    let mut chain = Registry::new()
        .with(
            Slot::NackGenerator,
            NackGeneratorBuilder::new()
                .with_size(512)
                .with_interval(Duration::from_millis(50))
                .build(),
        )
        .build()
        .unwrap();

    let ssrc = 0x12345678;
    // Bind stream WITHOUT NACK support
    chain.bind_remote_stream(&no_nack_stream_info(ssrc));

    let base_time = Instant::now();

    // Receive packets with a gap
    for seq in [0u16, 1, 2, 10, 11] {
        let pkt = create_rtp_packet_with_time(base_time, ssrc, seq, seq as u32 * 3000, 500);
        chain.handle_read(pkt).unwrap();
    }

    // Drain and trigger timeout
    while chain.poll_read().is_some() {}
    chain
        .handle_timeout(base_time + Duration::from_millis(100))
        .unwrap();

    // Should not generate NACK for unsupported stream
    let mut nack_found = false;
    while let Some(pkt) = chain.poll_write() {
        if let Packet::Rtcp(rtcp_packets) = &pkt.message.packet {
            for rtcp_pkt in rtcp_packets {
                if rtcp_pkt
                    .as_any()
                    .downcast_ref::<rtcp::transport_feedbacks::transport_layer_nack::TransportLayerNack>(
                    )
                    .is_some()
                {
                    nack_found = true;
                }
            }
        }
    }

    assert!(
        !nack_found,
        "No NACK should be generated for streams without NACK support"
    );
}

// =============================================================================
// NACK Responder Tests
// =============================================================================

#[test]
fn test_nack_responder_retransmits_packet() {
    let mut chain = Registry::new()
        .with(
            Slot::NackResponder,
            NackResponderBuilder::new().with_size(512).build(),
        )
        .build()
        .unwrap();

    let ssrc = 0xABCDEF00;
    chain.bind_local_stream(&nack_stream_info(ssrc));

    let base_time = Instant::now();

    // Send some RTP packets
    for seq in 0..10u16 {
        let pkt = create_rtp_packet_with_time(base_time, ssrc, seq, seq as u32 * 3000, 500);
        chain.handle_write(pkt).unwrap();
    }

    // Drain written RTP packets
    let mut sent_packets = Vec::new();
    while let Some(pkt) = chain.poll_write() {
        if let Packet::Rtp(rtp) = &pkt.message.packet {
            sent_packets.push(rtp.header.sequence_number);
        }
    }
    assert_eq!(sent_packets.len(), 10);

    // Receive a NACK requesting retransmission of packets 3 and 5
    // RFC 4585: lost_packets bit i means packet_id + i + 1 is also lost
    // So for packet 5: bit 1 (5 = 3 + 1 + 1)
    let nack = create_nack_packet(
        base_time,
        0x11111111,
        ssrc,
        vec![
            rtcp::transport_feedbacks::transport_layer_nack::NackPair::default()
                .with_packet_id(3)
                .with_lost_packets(0b0000_0000_0000_0010), // bit 1 = packet 5 (3 + 1 + 1)
        ],
    );
    chain.handle_read(nack).unwrap();

    // Drain read output
    while chain.poll_read().is_some() {}

    // Check for retransmitted packets
    let mut retransmitted = Vec::new();
    while let Some(pkt) = chain.poll_write() {
        if let Packet::Rtp(rtp) = &pkt.message.packet {
            retransmitted.push(rtp.header.sequence_number);
        }
    }

    assert!(
        retransmitted.contains(&3),
        "Packet 3 should be retransmitted, got {:?}",
        retransmitted
    );
    assert!(
        retransmitted.contains(&5),
        "Packet 5 should be retransmitted, got {:?}",
        retransmitted
    );
}

#[test]
fn test_nack_responder_rtx_retransmission() {
    let mut chain = Registry::new()
        .with(
            Slot::NackResponder,
            NackResponderBuilder::new().with_size(512).build(),
        )
        .build()
        .unwrap();

    let ssrc = 0xABCDEF00;
    let rtx_ssrc = 0xABCDEF01;
    let rtx_pt = 97;
    chain.bind_local_stream(&nack_rtx_stream_info(ssrc, rtx_ssrc, rtx_pt));

    let base_time = Instant::now();

    // Send some RTP packets
    for seq in 0..5u16 {
        let pkt = create_rtp_packet_with_time(base_time, ssrc, seq, seq as u32 * 3000, 500);
        chain.handle_write(pkt).unwrap();
    }

    // Drain written RTP packets
    while chain.poll_write().is_some() {}

    // Receive a NACK requesting retransmission of packet 2
    let nack = create_nack_packet(
        base_time,
        0x11111111,
        ssrc,
        vec![
            rtcp::transport_feedbacks::transport_layer_nack::NackPair::default()
                .with_packet_id(2)
                .with_lost_packets(0),
        ],
    );
    chain.handle_read(nack).unwrap();

    // Drain read output
    while chain.poll_read().is_some() {}

    // Check for RTX retransmission
    let mut rtx_found = false;
    while let Some(pkt) = chain.poll_write() {
        if let Packet::Rtp(rtp) = &pkt.message.packet
            && rtp.header.ssrc == rtx_ssrc
            && rtp.header.payload_type == rtx_pt
        {
            rtx_found = true;
            // The first thing any receiver checks: a version != 2 packet is
            // discarded before ssrc, payload type or payload are ever looked
            // at, so an RTX packet built from a defaulted header (version 0)
            // passes every assertion below while being useless on the wire.
            assert_eq!(rtp.header.version, 2, "RTX packet must be RTP version 2");
            // RTX payload should contain original sequence number
            assert!(rtp.payload.len() >= 2);
            let original_seq = u16::from_be_bytes([rtp.payload[0], rtp.payload[1]]);
            assert_eq!(original_seq, 2, "RTX payload should contain original seq");
        }
    }

    assert!(rtx_found, "RTX retransmission should be sent");
}

#[test]
fn test_nack_responder_ignores_expired_packets() {
    let mut chain = Registry::new()
        .with(
            Slot::NackResponder,
            NackResponderBuilder::new().with_size(4).build(),
        ) // Small buffer
        .build()
        .unwrap();

    let ssrc = 0xABCDEF00;
    chain.bind_local_stream(&nack_stream_info(ssrc));

    let base_time = Instant::now();

    // Send packets 0-9 (only 4 will be buffered)
    for seq in 0..10u16 {
        let pkt = create_rtp_packet_with_time(base_time, ssrc, seq, seq as u32 * 3000, 500);
        chain.handle_write(pkt).unwrap();
    }

    // Drain written packets
    while chain.poll_write().is_some() {}

    // Request retransmission of packet 0 (should be expired)
    let nack = create_nack_packet(
        base_time,
        0x11111111,
        ssrc,
        vec![
            rtcp::transport_feedbacks::transport_layer_nack::NackPair::default()
                .with_packet_id(0)
                .with_lost_packets(0),
        ],
    );
    chain.handle_read(nack).unwrap();
    while chain.poll_read().is_some() {}

    // Should not retransmit expired packet
    let mut retransmit_count = 0;
    while let Some(pkt) = chain.poll_write() {
        if let Packet::Rtp(rtp) = &pkt.message.packet
            && rtp.header.sequence_number == 0
        {
            retransmit_count += 1;
        }
    }

    assert_eq!(
        retransmit_count, 0,
        "Expired packets should not be retransmitted"
    );
}

// =============================================================================
// Combined Generator + Responder Tests
// =============================================================================

#[test]
fn test_combined_nack_generator_and_responder() {
    // Build chain with both generator (for receiving) and responder (for sending)
    let mut chain = Registry::new()
        .with(
            Slot::NackGenerator,
            NackGeneratorBuilder::new()
                .with_size(512)
                .with_interval(Duration::from_millis(50))
                .build(),
        )
        .with(
            Slot::NackResponder,
            NackResponderBuilder::new().with_size(512).build(),
        )
        .build()
        .unwrap();

    let local_ssrc = 0x11111111;
    let remote_ssrc = 0x22222222;

    // Bind local stream (for responder)
    chain.bind_local_stream(&nack_stream_info(local_ssrc));
    // Bind remote stream (for generator)
    chain.bind_remote_stream(&nack_stream_info(remote_ssrc));

    let base_time = Instant::now();

    // Send local RTP packets
    for seq in 0..5u16 {
        let pkt = create_rtp_packet_with_time(base_time, local_ssrc, seq, seq as u32 * 3000, 500);
        chain.handle_write(pkt).unwrap();
    }

    // Receive remote RTP packets with gap
    for seq in [0u16, 1, 2, 5, 6] {
        let pkt = create_rtp_packet_with_time(base_time, remote_ssrc, seq, seq as u32 * 3000, 500);
        chain.handle_read(pkt).unwrap();
    }

    // Drain packets
    while chain.poll_write().is_some() {}
    while chain.poll_read().is_some() {}

    // Trigger timeout to generate NACK for remote stream
    chain
        .handle_timeout(base_time + Duration::from_millis(100))
        .unwrap();

    // Should generate NACK for missing packets 3, 4 from remote
    let mut nack_generated = false;
    while let Some(pkt) = chain.poll_write() {
        if let Packet::Rtcp(rtcp_packets) = &pkt.message.packet {
            for rtcp_pkt in rtcp_packets {
                if let Some(nack) = rtcp_pkt
                    .as_any()
                    .downcast_ref::<rtcp::transport_feedbacks::transport_layer_nack::TransportLayerNack>(
                    )
                    && nack.media_ssrc == remote_ssrc
                {
                    nack_generated = true;
                }
            }
        }
    }

    assert!(
        nack_generated,
        "NACK should be generated for remote stream packet loss"
    );

    // Now simulate receiving a NACK for local stream
    let nack = create_nack_packet(
        base_time,
        remote_ssrc,
        local_ssrc,
        vec![
            rtcp::transport_feedbacks::transport_layer_nack::NackPair::default()
                .with_packet_id(2)
                .with_lost_packets(0),
        ],
    );
    chain.handle_read(nack).unwrap();
    while chain.poll_read().is_some() {}

    // Should retransmit local packet 2
    let mut retransmitted = false;
    while let Some(pkt) = chain.poll_write() {
        if let Packet::Rtp(rtp) = &pkt.message.packet
            && rtp.header.ssrc == local_ssrc
            && rtp.header.sequence_number == 2
        {
            retransmitted = true;
        }
    }

    assert!(
        retransmitted,
        "Local packet should be retransmitted on NACK"
    );
}

#[test]
fn test_nack_unbind_stops_processing() {
    let mut chain = Registry::new()
        .with(
            Slot::NackGenerator,
            NackGeneratorBuilder::new()
                .with_size(512)
                .with_interval(Duration::from_millis(50))
                .build(),
        )
        .with(
            Slot::NackResponder,
            NackResponderBuilder::new().with_size(512).build(),
        )
        .build()
        .unwrap();

    let local_ssrc = 0x11111111;
    let remote_ssrc = 0x22222222;

    let local_info = nack_stream_info(local_ssrc);
    let remote_info = nack_stream_info(remote_ssrc);

    chain.bind_local_stream(&local_info);
    chain.bind_remote_stream(&remote_info);

    let base_time = Instant::now();

    // Send and receive some packets
    let pkt = create_rtp_packet_with_time(base_time, local_ssrc, 0, 0, 500);
    chain.handle_write(pkt).unwrap();

    let pkt = create_rtp_packet_with_time(base_time, remote_ssrc, 0, 0, 500);
    chain.handle_read(pkt).unwrap();

    // Unbind streams
    chain.unbind_local_stream(&local_info);
    chain.unbind_remote_stream(&remote_info);

    // Drain packets
    while chain.poll_write().is_some() {}
    while chain.poll_read().is_some() {}

    // Packets should no longer be processed for NACK
    // Send packet with gap after unbind
    let pkt = create_rtp_packet_with_time(base_time, remote_ssrc, 10, 30000, 500);
    chain.handle_read(pkt).unwrap();
    while chain.poll_read().is_some() {}

    // Trigger timeout
    chain
        .handle_timeout(base_time + Duration::from_millis(100))
        .unwrap();

    // No NACK should be generated for unbound stream
    let mut nack_found = false;
    while let Some(pkt) = chain.poll_write() {
        if let Packet::Rtcp(rtcp_packets) = &pkt.message.packet {
            for rtcp_pkt in rtcp_packets {
                if rtcp_pkt
                    .as_any()
                    .downcast_ref::<rtcp::transport_feedbacks::transport_layer_nack::TransportLayerNack>(
                    )
                    .is_some()
                {
                    nack_found = true;
                }
            }
        }
    }

    assert!(
        !nack_found,
        "No NACK should be generated for unbound streams"
    );
}

#[test]
fn test_nack_multiple_streams() {
    let mut chain = Registry::new()
        .with(
            Slot::NackGenerator,
            NackGeneratorBuilder::new()
                .with_size(512)
                .with_interval(Duration::from_millis(50))
                .build(),
        )
        .build()
        .unwrap();

    let video_ssrc = 0x11111111;
    let audio_ssrc = 0x22222222;

    chain.bind_remote_stream(&nack_stream_info(video_ssrc));
    chain.bind_remote_stream(&nack_stream_info(audio_ssrc));

    let base_time = Instant::now();

    // Receive video packets with gap
    for seq in [0u16, 1, 5, 6] {
        let pkt = create_rtp_packet_with_time(base_time, video_ssrc, seq, seq as u32 * 3000, 500);
        chain.handle_read(pkt).unwrap();
    }

    // Receive audio packets with gap
    for seq in [0u16, 1, 10, 11] {
        let pkt = create_rtp_packet_with_time(base_time, audio_ssrc, seq, seq as u32 * 960, 160);
        chain.handle_read(pkt).unwrap();
    }

    // Drain
    while chain.poll_read().is_some() {}

    // Trigger timeout
    chain
        .handle_timeout(base_time + Duration::from_millis(100))
        .unwrap();

    // Check for NACKs for both streams
    let mut video_nack = false;
    let mut audio_nack = false;

    while let Some(pkt) = chain.poll_write() {
        if let Packet::Rtcp(rtcp_packets) = &pkt.message.packet {
            for rtcp_pkt in rtcp_packets {
                if let Some(nack) = rtcp_pkt
                    .as_any()
                    .downcast_ref::<rtcp::transport_feedbacks::transport_layer_nack::TransportLayerNack>(
                    )
                {
                    if nack.media_ssrc == video_ssrc {
                        video_nack = true;
                    }
                    if nack.media_ssrc == audio_ssrc {
                        audio_nack = true;
                    }
                }
            }
        }
    }

    assert!(video_nack, "NACK should be generated for video stream");
    assert!(audio_nack, "NACK should be generated for audio stream");
}

// =============================================================================
// End-to-End NACK Simulation Tests (ported from pion/interceptor/examples/nack)
// =============================================================================
//
// These tests simulate the complete NACK workflow as demonstrated in the pion
// NACK example, but using the sans-I/O pattern instead of actual UDP sockets.
//
// The pion example has:
// - Sender: NACK Responder that buffers packets and retransmits on NACK
// - Receiver: NACK Generator that detects missing packets and sends NACKs
//
// We simulate this by:
// 1. Creating separate sender and receiver interceptor chains
// 2. Simulating packet flow between them (with packet loss)
// 3. Verifying the complete NACK/retransmit cycle

/// Simulates the end-to-end NACK workflow from pion's example.
/// This test creates two separate interceptor chains (sender and receiver)
/// and simulates packet loss, NACK generation, and retransmission.
#[test]
fn test_nack_example_simulation() {
    const SSRC: u32 = 5000;

    // === SENDER SETUP ===
    // Sender uses NACK Responder to buffer packets and respond to NACKs
    let mut sender = Registry::new()
        .with(
            Slot::NackResponder,
            NackResponderBuilder::new().with_size(512).build(),
        )
        .build()
        .unwrap();

    sender.bind_local_stream(&nack_stream_info(SSRC));

    // === RECEIVER SETUP ===
    // Receiver uses NACK Generator to detect packet loss and generate NACKs
    let mut receiver = Registry::new()
        .with(
            Slot::NackGenerator,
            NackGeneratorBuilder::new()
                .with_size(512)
                .with_interval(Duration::from_millis(50))
                .build(),
        )
        .build()
        .unwrap();

    receiver.bind_remote_stream(&nack_stream_info(SSRC));

    let base_time = Instant::now();

    // === SENDER SENDS RTP PACKETS ===
    // Send packets 0-9, simulating the sendRoutine() in pion example
    let mut sent_seqs = Vec::new();
    for seq in 0..10u16 {
        let pkt = create_rtp_packet_with_time(base_time, SSRC, seq, seq as u32 * 3000, 3);
        sender.handle_write(pkt).unwrap();

        // Collect sent packet sequence numbers
        while let Some(out_pkt) = sender.poll_write() {
            if let Packet::Rtp(rtp) = &out_pkt.message.packet {
                sent_seqs.push(rtp.header.sequence_number);
            }
        }
    }

    assert_eq!(sent_seqs.len(), 10, "Sender should have sent 10 packets");

    // === SIMULATE NETWORK: SOME PACKETS ARE LOST ===
    // Packets 3, 5, 7 are "lost" (not delivered to receiver)
    let lost_packets: Vec<u16> = vec![3, 5, 7];

    for seq in 0..10u16 {
        if !lost_packets.contains(&seq) {
            // Deliver to receiver (recreate the packet)
            let recv_pkt = create_rtp_packet_with_time(base_time, SSRC, seq, seq as u32 * 3000, 3);
            receiver.handle_read(recv_pkt).unwrap();
        }
    }

    // Drain received packets
    while receiver.poll_read().is_some() {}

    // === RECEIVER DETECTS LOSS AND GENERATES NACK ===
    // Trigger timeout to generate NACK (simulating the NACK interval)
    receiver
        .handle_timeout(base_time + Duration::from_millis(100))
        .unwrap();

    // Collect NACK packets from receiver
    let mut nack_packets = Vec::new();
    while let Some(pkt) = receiver.poll_write() {
        if let Packet::Rtcp(rtcp_packets) = &pkt.message.packet {
            for rtcp_pkt in rtcp_packets {
                if let Some(nack) = rtcp_pkt
                    .as_any()
                    .downcast_ref::<rtcp::transport_feedbacks::transport_layer_nack::TransportLayerNack>(
                    )
                {
                    nack_packets.push(nack.clone());
                }
            }
        }
    }

    assert!(
        !nack_packets.is_empty(),
        "Receiver should generate NACK for lost packets"
    );

    // Verify NACK contains lost sequence numbers
    let mut nacked_seqs = Vec::new();
    for nack in &nack_packets {
        assert_eq!(nack.media_ssrc, SSRC);
        for nack_pair in &nack.nacks {
            nacked_seqs.push(nack_pair.packet_id);
            for i in 0..16 {
                if nack_pair.lost_packets & (1 << i) != 0 {
                    nacked_seqs.push(nack_pair.packet_id.wrapping_add(i + 1));
                }
            }
        }
    }

    for lost_seq in &lost_packets {
        assert!(
            nacked_seqs.contains(lost_seq),
            "NACK should request retransmission of seq {}",
            lost_seq
        );
    }

    // === SENDER RECEIVES NACK AND RETRANSMITS ===
    // Pass NACK to sender (simulating RTCP being sent back)
    for nack in &nack_packets {
        let nack_pkt = TaggedPacket::new(
            base_time,
            TransportContext::default(),
            AttributedPacket::new(Packet::Rtcp(vec![Box::new(nack.clone())])),
        );
        sender.handle_read(nack_pkt).unwrap();
    }

    // Drain sender's read output
    while sender.poll_read().is_some() {}

    // Collect retransmitted packets from sender
    let mut retransmitted_seqs = Vec::new();
    while let Some(pkt) = sender.poll_write() {
        if let Packet::Rtp(rtp) = &pkt.message.packet {
            retransmitted_seqs.push(rtp.header.sequence_number);
        }
    }

    // Verify all lost packets were retransmitted
    for lost_seq in &lost_packets {
        assert!(
            retransmitted_seqs.contains(lost_seq),
            "Sender should retransmit seq {}",
            lost_seq
        );
    }

    println!(
        "NACK simulation successful: lost {:?}, retransmitted {:?}",
        lost_packets, retransmitted_seqs
    );
}

/// Tests the complete NACK cycle with RTX (RFC 4588) retransmission.
/// This extends the basic simulation to use RTX format for retransmissions.
#[test]
fn test_nack_example_with_rtx() {
    const SSRC: u32 = 5000;
    const RTX_SSRC: u32 = 5001;
    const RTX_PT: u8 = 97;

    // === SENDER SETUP WITH RTX ===
    let mut sender = Registry::new()
        .with(
            Slot::NackResponder,
            NackResponderBuilder::new().with_size(512).build(),
        )
        .build()
        .unwrap();

    sender.bind_local_stream(&nack_rtx_stream_info(SSRC, RTX_SSRC, RTX_PT));

    // === RECEIVER SETUP ===
    let mut receiver = Registry::new()
        .with(
            Slot::NackGenerator,
            NackGeneratorBuilder::new()
                .with_size(512)
                .with_interval(Duration::from_millis(50))
                .build(),
        )
        .build()
        .unwrap();

    receiver.bind_remote_stream(&nack_stream_info(SSRC));

    let base_time = Instant::now();

    // === SENDER SENDS RTP PACKETS ===
    for seq in 0..10u16 {
        let pkt = create_rtp_packet_with_time(base_time, SSRC, seq, seq as u32 * 3000, 100);
        sender.handle_write(pkt).unwrap();
        while sender.poll_write().is_some() {}
    }

    // === SIMULATE PACKET LOSS ===
    let lost_packets: Vec<u16> = vec![2, 6];

    for seq in 0..10u16 {
        if !lost_packets.contains(&seq) {
            let recv_pkt =
                create_rtp_packet_with_time(base_time, SSRC, seq, seq as u32 * 3000, 100);
            receiver.handle_read(recv_pkt).unwrap();
        }
    }

    while receiver.poll_read().is_some() {}

    // === RECEIVER GENERATES NACK ===
    receiver
        .handle_timeout(base_time + Duration::from_millis(100))
        .unwrap();

    let mut nack_packets = Vec::new();
    while let Some(pkt) = receiver.poll_write() {
        if let Packet::Rtcp(rtcp_packets) = &pkt.message.packet {
            for rtcp_pkt in rtcp_packets {
                if let Some(nack) = rtcp_pkt
                    .as_any()
                    .downcast_ref::<rtcp::transport_feedbacks::transport_layer_nack::TransportLayerNack>(
                    )
                {
                    nack_packets.push(nack.clone());
                }
            }
        }
    }

    // === SENDER RECEIVES NACK AND RETRANSMITS VIA RTX ===
    for nack in &nack_packets {
        let nack_pkt = TaggedPacket::new(
            base_time,
            TransportContext::default(),
            AttributedPacket::new(Packet::Rtcp(vec![Box::new(nack.clone())])),
        );
        sender.handle_read(nack_pkt).unwrap();
    }

    while sender.poll_read().is_some() {}

    // Collect RTX retransmissions
    let mut rtx_packets = Vec::new();
    while let Some(pkt) = sender.poll_write() {
        if let Packet::Rtp(rtp) = pkt.message.packet {
            rtx_packets.push(rtp);
        }
    }

    // Verify RTX format
    assert_eq!(
        rtx_packets.len(),
        lost_packets.len(),
        "Should retransmit all lost packets"
    );

    for rtx in &rtx_packets {
        // RTX packets should use RTX SSRC and payload type
        assert_eq!(rtx.header.ssrc, RTX_SSRC, "RTX should use RTX SSRC");
        assert_eq!(
            rtx.header.payload_type, RTX_PT,
            "RTX should use RTX payload type"
        );

        // RTX payload format: first 2 bytes are original sequence number (big-endian)
        assert!(rtx.payload.len() >= 2, "RTX payload should have seq header");
        let original_seq = u16::from_be_bytes([rtx.payload[0], rtx.payload[1]]);
        assert!(
            lost_packets.contains(&original_seq),
            "RTX should contain original seq {} in payload",
            original_seq
        );
    }

    println!(
        "RTX NACK simulation successful: lost {:?}, retransmitted {} RTX packets",
        lost_packets,
        rtx_packets.len()
    );
}

/// Tests continuous packet flow with periodic NACK generation,
/// simulating a realistic streaming scenario.
#[test]
fn test_continuous_stream_with_nack_recovery() {
    const SSRC: u32 = 5000;
    const TOTAL_PACKETS: u16 = 100;

    let mut sender = Registry::new()
        .with(
            Slot::NackResponder,
            NackResponderBuilder::new().with_size(512).build(),
        )
        .build()
        .unwrap();
    sender.bind_local_stream(&nack_stream_info(SSRC));

    let mut receiver = Registry::new()
        .with(
            Slot::NackGenerator,
            NackGeneratorBuilder::new()
                .with_size(512)
                .with_interval(Duration::from_millis(20))
                .build(),
        )
        .build()
        .unwrap();
    receiver.bind_remote_stream(&nack_stream_info(SSRC));

    let base_time = Instant::now();
    let packet_interval = Duration::from_millis(20); // 50 packets/second

    let mut received_seqs: std::collections::HashSet<u16> = std::collections::HashSet::new();
    let mut lost_seqs: Vec<u16> = Vec::new();

    // Determine which packets will be "lost" (deterministic for reproducibility)
    for seq in 0..TOTAL_PACKETS {
        // Simple deterministic "loss" pattern: every 10th packet starting from 5
        if seq % 10 == 5 {
            lost_seqs.push(seq);
        }
    }

    // === SIMULATE STREAMING WITH PACKET LOSS ===
    for seq in 0..TOTAL_PACKETS {
        let pkt_time = base_time + packet_interval * seq as u32;

        // Sender sends packet
        let pkt = create_rtp_packet_with_time(pkt_time, SSRC, seq, seq as u32 * 3000, 100);
        sender.handle_write(pkt).unwrap();

        // Drain sent packet
        while sender.poll_write().is_some() {}

        // Deliver to receiver (unless "lost")
        if !lost_seqs.contains(&seq) {
            let recv_pkt = create_rtp_packet_with_time(pkt_time, SSRC, seq, seq as u32 * 3000, 100);
            receiver.handle_read(recv_pkt).unwrap();
            while receiver.poll_read().is_some() {}
            received_seqs.insert(seq);
        }

        // Periodically trigger NACK generation and handle retransmissions
        if seq % 10 == 9 {
            // Trigger receiver timeout to generate NACKs
            receiver.handle_timeout(pkt_time).unwrap();

            // Collect NACKs from receiver and forward to sender
            while let Some(nack_pkt) = receiver.poll_write() {
                if let Packet::Rtcp(rtcp_packets) = nack_pkt.message.packet {
                    // Forward NACK to sender
                    let sender_nack = TaggedPacket::new(
                        pkt_time,
                        TransportContext::default(),
                        AttributedPacket::new(Packet::Rtcp(rtcp_packets)),
                    );
                    sender.handle_read(sender_nack).unwrap();
                    while sender.poll_read().is_some() {}

                    // Collect retransmissions from sender
                    while let Some(retrans_pkt) = sender.poll_write() {
                        if let Packet::Rtp(rtp) = &retrans_pkt.message.packet {
                            // Mark as received via retransmission
                            received_seqs.insert(rtp.header.sequence_number);
                        }
                    }
                }
            }
        }
    }

    // Final NACK cycle
    let final_time = base_time + packet_interval * TOTAL_PACKETS as u32;
    receiver.handle_timeout(final_time).unwrap();

    while let Some(nack_pkt) = receiver.poll_write() {
        if let Packet::Rtcp(rtcp_packets) = nack_pkt.message.packet {
            let sender_nack = TaggedPacket::new(
                final_time,
                TransportContext::default(),
                AttributedPacket::new(Packet::Rtcp(rtcp_packets)),
            );
            sender.handle_read(sender_nack).unwrap();
            while sender.poll_read().is_some() {}

            while let Some(retrans_pkt) = sender.poll_write() {
                if let Packet::Rtp(rtp) = &retrans_pkt.message.packet {
                    received_seqs.insert(rtp.header.sequence_number);
                }
            }
        }
    }

    // === VERIFY RECOVERY ===
    let recovery_count = lost_seqs
        .iter()
        .filter(|seq| received_seqs.contains(seq))
        .count();

    println!(
        "Continuous stream test: {} packets sent, {} initially lost, {} recovered via NACK",
        TOTAL_PACKETS,
        lost_seqs.len(),
        recovery_count
    );

    // All lost packets should have been recovered
    assert_eq!(
        recovery_count,
        lost_seqs.len(),
        "All lost packets should be recovered via NACK"
    );

    // All packets should have been received
    assert_eq!(
        received_seqs.len(),
        TOTAL_PACKETS as usize,
        "All packets should be received (original + retransmitted)"
    );
}

/// Tests NACK behavior with sequence number wraparound.
#[test]
fn test_nack_sequence_wraparound() {
    const SSRC: u32 = 5000;

    let mut sender = Registry::new()
        .with(
            Slot::NackResponder,
            NackResponderBuilder::new().with_size(512).build(),
        )
        .build()
        .unwrap();
    sender.bind_local_stream(&nack_stream_info(SSRC));

    let mut receiver = Registry::new()
        .with(
            Slot::NackGenerator,
            NackGeneratorBuilder::new()
                .with_size(512)
                .with_interval(Duration::from_millis(50))
                .build(),
        )
        .build()
        .unwrap();
    receiver.bind_remote_stream(&nack_stream_info(SSRC));

    let base_time = Instant::now();

    // Send packets around the u16 wraparound point
    // Sequence: 65530, 65531, 65532, 65533, 65534, 65535, 0, 1, 2, 3
    let sequences: Vec<u16> = (65530..=65535).chain(0..=3).map(|s| s as u16).collect();
    let lost_seqs: Vec<u16> = vec![65533, 0, 2]; // Lost around wraparound

    // Send all packets through sender
    for &seq in &sequences {
        let pkt = create_rtp_packet_with_time(base_time, SSRC, seq, seq as u32 * 3000, 100);
        sender.handle_write(pkt).unwrap();
        while sender.poll_write().is_some() {}
    }

    // Deliver non-lost packets to receiver
    for &seq in &sequences {
        if !lost_seqs.contains(&seq) {
            let recv_pkt =
                create_rtp_packet_with_time(base_time, SSRC, seq, seq as u32 * 3000, 100);
            receiver.handle_read(recv_pkt).unwrap();
        }
    }

    while receiver.poll_read().is_some() {}

    // Generate NACKs
    receiver
        .handle_timeout(base_time + Duration::from_millis(100))
        .unwrap();

    let mut nacked_seqs = Vec::new();
    while let Some(pkt) = receiver.poll_write() {
        if let Packet::Rtcp(rtcp_packets) = pkt.message.packet {
            for rtcp_pkt in &rtcp_packets {
                if let Some(nack) = rtcp_pkt
                    .as_any()
                    .downcast_ref::<rtcp::transport_feedbacks::transport_layer_nack::TransportLayerNack>(
                    )
                {
                    // Extract nacked sequences
                    for nack_pair in &nack.nacks {
                        nacked_seqs.push(nack_pair.packet_id);
                        for i in 0..16 {
                            if nack_pair.lost_packets & (1 << i) != 0 {
                                nacked_seqs.push(nack_pair.packet_id.wrapping_add(i + 1));
                            }
                        }
                    }
                }
            }

            // Forward to sender
            let nack_pkt = TaggedPacket::new(
                base_time,
                TransportContext::default(),
                AttributedPacket::new(Packet::Rtcp(rtcp_packets)),
            );
            sender.handle_read(nack_pkt).unwrap();
        }
    }

    while sender.poll_read().is_some() {}

    // Collect retransmissions
    let mut retransmitted = Vec::new();
    while let Some(pkt) = sender.poll_write() {
        if let Packet::Rtp(rtp) = &pkt.message.packet {
            retransmitted.push(rtp.header.sequence_number);
        }
    }

    // Verify all lost packets (including wraparound) were handled
    for &lost_seq in &lost_seqs {
        assert!(
            nacked_seqs.contains(&lost_seq),
            "NACK should request seq {} (wraparound)",
            lost_seq
        );
        assert!(
            retransmitted.contains(&lost_seq),
            "Should retransmit seq {} (wraparound)",
            lost_seq
        );
    }

    println!(
        "Wraparound test successful: lost {:?}, nacked {:?}, retransmitted {:?}",
        lost_seqs, nacked_seqs, retransmitted
    );
}

// ---------------------------------------------------------------------------------------
// CC-PRE-02 — retransmissions are tagged
// ---------------------------------------------------------------------------------------

/// A retransmission is a *separate transmission* consuming separate bandwidth, and a send history
/// has to count it as such. Without the tag the history cannot tell one from an original, and an
/// estimator that under-counts bytes during loss infers headroom and raises the target — a positive
/// feedback loop that is hard to diagnose, because the estimator's own accounting stays internally
/// consistent the whole way down.
///
/// This asserts the retransmission carries [`Attribute::Retransmission`] and the original does not.
#[test]
fn a_retransmission_is_tagged_and_an_original_is_not() {
    use rtc_interceptor::Attribute;

    const SSRC: u32 = 0x8899_AABB;
    let epoch = Instant::now();

    let mut chain = Registry::new()
        .with(Slot::NackResponder, NackResponderBuilder::new().build())
        .build()
        .unwrap();
    chain.bind_local_stream(&nack_stream_info(SSRC));

    // Send one packet, so the responder has something buffered to retransmit.
    chain
        .handle_write(create_rtp_packet_with_time(epoch, SSRC, 1, 1000, 100))
        .expect("write");
    let original = chain.poll_write().expect("the original goes out");
    assert!(
        !original.message.has(&Attribute::Retransmission),
        "a first transmission must not be tagged as a retransmission"
    );
    while chain.poll_write().is_some() {}

    // Ask for it back.
    chain
        .handle_read(create_nack_packet(
            epoch,
            0,
            SSRC,
            vec![
                rtcp::transport_feedbacks::transport_layer_nack::NackPair::default()
                    .with_packet_id(1)
                    .with_lost_packets(0),
            ],
        ))
        .expect("read");
    while chain.poll_read().is_some() {}

    let mut retransmissions = 0;
    while let Some(packet) = chain.poll_write() {
        if let Packet::Rtp(ref rtp) = packet.message.packet {
            assert_eq!(1, rtp.header.sequence_number);
            assert!(
                packet.message.has(&Attribute::Retransmission),
                "a packet sent in answer to a NACK must carry Attribute::Retransmission, or a \
                 send history counts it as an original and under-reports the bytes on the wire"
            );
            retransmissions += 1;
        }
    }
    assert_eq!(
        1, retransmissions,
        "the responder should have retransmitted exactly the packet that was asked for"
    );
}

// =============================================================================
// Limits on retransmissions
// =============================================================================

type NackPair = rtcp::transport_feedbacks::transport_layer_nack::NackPair;

/// NACK pairs for `count` packets from `first` on.
fn nack_pairs(first: u16, count: u16) -> Vec<NackPair> {
    (0..count)
        .step_by(17)
        .map(|offset| {
            NackPair::default()
                .with_packet_id(first.wrapping_add(offset))
                .with_lost_packets(u16::MAX)
        })
        .collect()
}

/// A sender whose packets have 1000 bytes of payload, and what it has sent.
struct NackSender<C> {
    chain: C,
    start: Instant,
    ssrc: u32,
    next: u16,
    media_bytes: usize,
    retransmitted_bytes: usize,
    rtx_sequence_numbers: Vec<u16>,
}

impl<C: Interceptor> NackSender<C> {
    fn new(chain: C, rtx: bool) -> Self {
        let ssrc = 0x1000;
        let mut sender = Self {
            chain,
            start: Instant::now(),
            ssrc,
            next: 0xff00,
            media_bytes: 0,
            retransmitted_bytes: 0,
            rtx_sequence_numbers: vec![],
        };
        sender.chain.bind_local_stream(&if rtx {
            nack_rtx_stream_info(ssrc, ssrc + 1, 97)
        } else {
            nack_stream_info(ssrc)
        });
        sender
    }

    fn at(&self, millis: u64) -> Instant {
        self.start + Duration::from_millis(millis)
    }

    /// Sends a media packet, and returns its sequence number.
    fn send(&mut self, millis: u64, payload_len: usize) -> u16 {
        let sequence_number = self.next;
        self.next = self.next.wrapping_add(1);
        let packet = create_rtp_packet_with_time(
            self.at(millis),
            self.ssrc,
            sequence_number,
            0,
            payload_len,
        );
        self.chain.handle_write(packet).unwrap();
        assert!(self.poll().is_empty(), "media caused retransmissions");
        sequence_number
    }

    /// Receives a NACK, and returns the sequence numbers that are sent again because of it.
    fn nack(&mut self, millis: u64, pairs: Vec<NackPair>) -> Vec<u16> {
        let nack = create_nack_packet(self.at(millis), 1, self.ssrc, pairs);
        self.chain.handle_read(nack).unwrap();
        while self.chain.poll_read().is_some() {}
        self.poll()
    }

    fn nack_one(&mut self, millis: u64, packet_id: u16) -> Vec<u16> {
        self.nack(
            millis,
            vec![
                NackPair::default()
                    .with_packet_id(packet_id)
                    .with_lost_packets(0),
            ],
        )
    }

    fn poll(&mut self) -> Vec<u16> {
        let mut retransmitted = vec![];
        while let Some(packet) = self.chain.poll_write() {
            let is_retransmission = packet.message.has(&Attribute::Retransmission);
            let Packet::Rtp(rtp) = packet.message.packet else {
                continue;
            };
            let size = rtp.marshal_size();
            if !is_retransmission {
                self.media_bytes += size;
            } else {
                self.retransmitted_bytes += size;
                retransmitted.push(if rtp.header.ssrc == self.ssrc {
                    rtp.header.sequence_number
                } else {
                    self.rtx_sequence_numbers.push(rtp.header.sequence_number);
                    u16::from_be_bytes([rtp.payload[0], rtp.payload[1]])
                });
            }
        }
        retransmitted
    }
}

fn nack_sender(size: u16, rtx: bool) -> NackSender<impl Interceptor> {
    let responder = NackResponderBuilder::new().with_size(size).build();
    let chain = Registry::new()
        .with(Slot::NackResponder, responder)
        .build()
        .unwrap();
    NackSender::new(chain, rtx)
}

/// Bound again with other payload types, a stream goes on with its RTX sequence numbers, but does
/// not send packets of the payload type before again.
#[test]
fn test_nack_responder_goes_on_with_other_payload_types() {
    let mut sender = nack_sender(16, true);
    let before = sender.send(0, 100);
    assert_eq!(sender.nack_one(100, before), [before]);

    let ssrc = sender.ssrc;
    let mut info = nack_rtx_stream_info(ssrc, ssrc + 1, 99);
    info.payload_type = 98;
    sender.chain.bind_local_stream(&info);
    assert!(sender.nack_one(300, before).is_empty());

    let after = sender.send(400, 100);
    let nack = create_nack_packet(
        sender.at(500),
        1,
        ssrc,
        vec![
            NackPair::default()
                .with_packet_id(after)
                .with_lost_packets(0),
        ],
    );
    sender.chain.handle_read(nack).unwrap();
    let packet = sender.chain.poll_write().unwrap().message.packet;
    let Packet::Rtp(rtp) = packet else {
        panic!("{packet:?}");
    };
    assert_eq!((rtp.header.ssrc, rtp.header.payload_type), (ssrc + 1, 99));
    assert_eq!(rtp.header.sequence_number, 1);

    // Without NACK, nothing is sent again.
    sender.chain.bind_local_stream(&no_nack_stream_info(ssrc));
    assert!(sender.nack_one(700, after).is_empty());
    let without = sender.send(800, 100);

    // With NACK again, only what was sent since is, and the RTX sequence numbers go on.
    sender
        .chain
        .bind_local_stream(&nack_rtx_stream_info(ssrc, ssrc + 1, 97));
    assert!(sender.nack_one(900, after).is_empty());
    assert!(sender.nack_one(900, without).is_empty());
    let last = sender.send(1000, 100);
    sender.rtx_sequence_numbers.clear();
    assert_eq!(sender.nack_one(1100, last), [last]);
    assert_eq!(sender.rtx_sequence_numbers, [2]);
}

/// Bound again, a stream goes on with what it misses, or gets no more NACKs if they are no longer
/// negotiated.
#[test]
fn test_nack_generator_follows_a_renegotiation() {
    let interval = Duration::from_millis(100);
    let generator = NackGeneratorBuilder::new()
        .with_size(64)
        .with_interval(interval)
        .build();
    let mut chain = Registry::new()
        .with(Slot::NackGenerator, generator)
        .build()
        .unwrap();
    let base = Instant::now();
    let mut now = base;
    let mut nacked = |chain: &mut dyn Interceptor, sequence_numbers: &[u16]| {
        for &seq in sequence_numbers {
            let packet = create_rtp_packet_with_time(now, 1, seq, 0, 10);
            chain.handle_read(packet).unwrap();
        }
        now += interval * 2;
        chain.handle_timeout(now).unwrap();
        let mut count = 0;
        while chain.poll_write().is_some() {
            count += 1;
        }
        count
    };

    chain.bind_remote_stream(&nack_stream_info(1));
    assert_eq!(nacked(&mut chain, &[1, 3]), 1);

    let mut info = nack_stream_info(1);
    info.payload_type = 98;
    chain.bind_remote_stream(&info);
    assert_eq!(nacked(&mut chain, &[]), 1);

    chain.bind_remote_stream(&no_nack_stream_info(1));
    assert_eq!(nacked(&mut chain, &[5]), 0);

    // What was lost until now is not asked for.
    chain.bind_remote_stream(&nack_stream_info(1));
    assert_eq!(nacked(&mut chain, &[7, 8]), 0);
    assert_eq!(nacked(&mut chain, &[10]), 1);
}

/// A packet is sent again once, however often it is NACKed at a time.
#[test]
fn test_nack_responder_does_not_repeat_retransmissions() {
    for rtx in [false, true] {
        let mut sender = nack_sender(512, rtx);
        let packets: Vec<u16> = (0..10).map(|i| sender.send(i, 500)).collect();
        let pair = NackPair::default()
            .with_packet_id(packets[3])
            .with_lost_packets(0b101);
        // within a NACK, and in further ones
        let mut first = sender.nack(100, vec![pair; 50]);
        first.sort_unstable();
        assert_eq!(first, [packets[3], packets[4], packets[6]]);
        for millis in [100, 101, 110, 119] {
            assert!(sender.nack(millis, vec![pair; 50]).is_empty());
        }
        // Others aren't affected.
        assert_eq!(sender.nack_one(110, packets[5]), [packets[5]]);

        // The retransmission may have been lost too.
        assert_eq!(sender.nack(120, vec![pair; 50]).len(), 3);
        assert!(sender.nack(139, vec![pair; 50]).is_empty());
        assert_eq!(sender.nack_one(140, packets[3]), [packets[3]]);

        // Time that goes back doesn't change that.
        assert!(sender.nack_one(50, packets[3]).is_empty());
    }
}

/// The slot of a packet is reused for a later one, which was never sent again.
#[test]
fn test_nack_responder_reused_slot_starts_over() {
    let mut sender = nack_sender(8, false);
    let first = sender.send(0, 100);
    assert_eq!(sender.nack_one(1, first), [first]);
    for _ in 0..7 {
        sender.send(2, 100);
    }
    let reusing = sender.send(2, 100);
    assert_eq!(reusing, first.wrapping_add(8));
    assert!(sender.nack_one(3, first).is_empty());
    assert_eq!(sender.nack_one(3, reusing), [reusing]);
}

/// However much is NACKed, not much more is sent again than was sent. Limiting how often each of
/// the packets is sent again isn't enough, as there are many.
#[test]
fn test_nack_responder_does_not_amplify() {
    for rtx in [false, true] {
        let mut sender = nack_sender(1024, rtx);
        for _ in 0..1024 {
            sender.send(0, 1000);
        }
        // Everything is NACKed, all the time, while nothing new is sent.
        let mut nacked_bytes = 0;
        for millis in (1000..11_000).step_by(20) {
            let pairs = nack_pairs(sender.next.wrapping_sub(1024), 1024);
            nacked_bytes += 12 + 4 * pairs.len();
            sender.nack(millis, pairs);
        }
        println!(
            "rtx {rtx}: {} bytes of media, {nacked_bytes} bytes of NACKs, {} bytes sent again",
            sender.media_bytes, sender.retransmitted_bytes
        );
        assert!(sender.retransmitted_bytes <= 2 * sender.media_bytes);

        // At 1 Mbit/s of media, which includes packets of any size, of which the large ones are
        // NACKed.
        let (media_before, retransmitted_before) = (sender.media_bytes, sender.retransmitted_bytes);
        let mut large = vec![];
        for millis in (20_000u64..30_000).step_by(8) {
            let is_large = millis % 80 == 0;
            let packet = sender.send(millis, if is_large { 1200 } else { 900 });
            if is_large {
                large.push(packet);
            }
            for packet in large.iter().rev().take(50).copied().collect::<Vec<_>>() {
                sender.nack_one(millis, packet);
            }
        }
        let media = sender.media_bytes - media_before;
        let retransmitted = sender.retransmitted_bytes - retransmitted_before;
        assert!(
            retransmitted <= media + 2000,
            "{retransmitted} of {media} bytes"
        );
        assert!(
            retransmitted >= media / 2,
            "{retransmitted} of {media} bytes"
        );

        // What isn't sent again doesn't leave a gap.
        let expected = 0..sender.rtx_sequence_numbers.len() as u16;
        assert!(sender.rtx_sequence_numbers.iter().copied().eq(expected));
    }
}

/// Streams don't use up the retransmissions of each other.
#[test]
fn test_nack_responder_limits_each_stream() {
    let mut sender = nack_sender(64, false);
    let other = 0x2000;
    sender.chain.bind_local_stream(&nack_stream_info(other));
    let first = sender.next;
    for _ in 0..64 {
        sender.send(0, 1000);
    }
    for millis in (0..100_000).step_by(20) {
        sender.nack(millis, nack_pairs(first, 64));
    }
    assert!(sender.nack_one(200_000, first).is_empty());

    sender.ssrc = other;
    let packet = sender.send(200_000, 1000);
    assert_eq!(sender.nack_one(200_001, packet), [packet]);
}

/// Every packet is repaired even if many are lost, retransmissions as well.
#[test]
fn test_nack_responder_repairs_heavy_loss() {
    let mut seed = 1u32;
    let mut is_lost = |percent: u32| {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (seed >> 16) % 100 < percent
    };
    for percent in [5, 20, 40] {
        let mut sender = nack_sender(1024, true);
        let mut missing = vec![];
        let mut unrepaired = 0;
        for round in 0..1000u64 {
            let millis = round * 25;
            // Nothing arrives for half a second.
            let is_outage = (400..420).contains(&round);
            for _ in 0..5 {
                let packet = sender.send(millis, 1000);
                if is_outage || is_lost(percent) {
                    missing.push((packet, round));
                }
            }
            if is_outage {
                continue;
            }
            let pairs = missing
                .iter()
                .map(|(packet_id, _)| {
                    NackPair::default()
                        .with_packet_id(*packet_id)
                        .with_lost_packets(0)
                })
                .collect();
            for packet in sender.nack(millis + 10, pairs) {
                if !is_lost(percent) {
                    missing.retain(|(missing, _)| *missing != packet);
                }
            }
            // As long as there is any use in it.
            unrepaired += missing.iter().filter(|(_, sent)| sent + 40 < round).count();
            missing.retain(|(_, sent)| sent + 40 >= round);
        }
        assert_eq!(unrepaired, 0, "{percent}%");
    }
}

/// A packet that is lost again and again is repaired even if it was the last one.
#[test]
fn test_nack_responder_repairs_the_last_packet() {
    for size in [1, 16, 1024] {
        let mut sender = nack_sender(size, true);
        let packet = sender.send(0, 1200);
        for retry in 1..=20 {
            assert_eq!(sender.nack_one(retry * 100, packet), [packet]);
        }
    }
}

// =============================================================================
// What RTX repairs, and how requests are timed
// =============================================================================

/// Receives media on SSRC 1 and RTX on SSRC 2, and notes the NACKs sent.
struct NackReceiver {
    chain: Box<dyn Interceptor>,
    base: Instant,
    /// When a NACK was sent, in ms, for which stream and which packets.
    nacks: Vec<(u64, u32, Vec<u16>)>,
}

impl NackReceiver {
    fn new(builder: NackGeneratorBuilder) -> Self {
        let mut chain = Registry::new()
            .with(Slot::RtxReceiver, RtxReceiverInterceptor::new())
            .with(Slot::NackGenerator, builder.build())
            .build()
            .unwrap();
        // As `rtc` binds them: the RTX stream too, with the feedback of its media.
        chain.bind_remote_stream(&nack_rtx_stream_info(1, 2, 97));
        chain.bind_remote_stream(&nack_stream_info(2));
        Self {
            chain: Box::new(chain),
            base: Instant::now(),
            nacks: vec![],
        }
    }

    fn collect(&mut self, millis: u64) {
        while let Some(packet) = self.chain.poll_write() {
            let Packet::Rtcp(rtcp_packets) = &packet.message.packet else {
                panic!("not RTCP");
            };
            let nack = rtcp_packets[0]
                .as_any()
                .downcast_ref::<rtcp::transport_feedbacks::transport_layer_nack::TransportLayerNack>()
                .unwrap();
            let sequence_numbers = nack.nacks.iter().flat_map(|pair| *pair).collect();
            self.nacks.push((millis, nack.media_ssrc, sequence_numbers));
        }
    }

    fn media(&mut self, millis: u64, sequence_number: u16) {
        let now = self.base + Duration::from_millis(millis);
        let packet = create_rtp_packet_with_time(now, 1, sequence_number, 0, 10);
        self.chain.handle_read(packet).unwrap();
        self.collect(millis);
    }

    /// RTX, which has the original sequence number in front.
    fn rtx(&mut self, millis: u64, rtx_sequence_number: u16, payload: &[u8]) {
        let now = self.base + Duration::from_millis(millis);
        let mut packet = create_rtp_packet_with_time(now, 2, rtx_sequence_number, 0, 0);
        if let Packet::Rtp(rtp_packet) = &mut packet.message.packet {
            rtp_packet.header.payload_type = 97;
            rtp_packet.payload = payload.to_vec().into();
        }
        self.chain.handle_read(packet).unwrap();
        self.collect(millis);
    }

    /// Lets the timers run from `from` to `to`, in ms.
    fn run(&mut self, from: u64, to: u64) {
        for millis in from..=to {
            let now = self.base + Duration::from_millis(millis);
            while self.chain.poll_timeout().is_some_and(|at| at <= now) {
                self.chain.handle_timeout(now).unwrap();
            }
            self.collect(millis);
        }
    }
}

/// webrtc-rs/rtc#436
#[test]
fn test_rtx_stops_the_nacks_for_the_packet_it_carries() {
    let fixed = NackGeneratorBuilder::new().with_interval(Duration::from_millis(100));
    for builder in [NackGeneratorBuilder::new(), fixed] {
        let mut receiver = NackReceiver::new(builder);
        for sequence_number in [1, 3, 5] {
            receiver.media(0, sequence_number);
        }
        receiver.rtx(1, 1, &[0, 2, 0xAA]);
        receiver.nacks.clear();

        receiver.run(2, 1000);
        assert!(!receiver.nacks.is_empty(), "4 is still missing");
        for (_, ssrc, sequence_numbers) in &receiver.nacks {
            assert_eq!((1, &[4][..]), (*ssrc, &sequence_numbers[..]));
        }
    }
}

/// RFC 4588 section 6.3: "NACKs MUST be sent only for the original RTP stream."
#[test]
fn test_lost_rtx_packets_are_not_requested() {
    let mut receiver = NackReceiver::new(NackGeneratorBuilder::new());
    for sequence_number in 1..=3 {
        receiver.media(0, sequence_number);
    }
    receiver.rtx(0, 1, &[0, 1, 0]);
    receiver.rtx(0, 5, &[0, 2, 0]);
    receiver.run(0, 1000);
    assert!(receiver.nacks.is_empty(), "{:?}", receiver.nacks);
}

/// Nor are lost FEC packets, if there is no decoder that takes them.
#[test]
fn test_lost_fec_packets_are_not_requested() {
    let mut receiver = NackReceiver::new(NackGeneratorBuilder::new());
    receiver.chain.bind_remote_stream(
        &nack_rtx_stream_info(1, 2, 97)
            .with_ssrc_fec(3)
            .with_payload_type_fec(49),
    );
    receiver.chain.bind_remote_stream(&nack_stream_info(3));
    for sequence_number in [1, 5] {
        let packet = create_rtp_packet_with_time(receiver.base, 3, sequence_number, 0, 10);
        receiver.chain.handle_read(packet).unwrap();
    }
    receiver.run(0, 1000);
    assert!(receiver.nacks.is_empty(), "{:?}", receiver.nacks);
}

/// A sender probes with RTX: of earlier packets before the stream starts, and with only padding.
#[test]
fn test_rtx_padding_does_not_make_gaps() {
    let mut receiver = NackReceiver::new(NackGeneratorBuilder::new());
    receiver.rtx(0, 1, &[0, 10, 0]);
    receiver.rtx(0, 2, &[]);
    receiver.rtx(0, 3, &[7]);
    for sequence_number in 100..105 {
        receiver.media(1, sequence_number);
    }
    receiver.run(1, 1000);
    assert!(receiver.nacks.is_empty(), "{:?}", receiver.nacks);
}

/// A packet is requested when a later one shows that it is missing (webrtc-rs/rtc#444).
#[test]
fn test_first_nack_follows_the_gap() {
    for (skip_last_n, requested_at) in [(0, 40), (2, 50)] {
        let mut receiver =
            NackReceiver::new(NackGeneratorBuilder::new().with_skip_last_n(skip_last_n));
        for (millis, sequence_number) in
            [(0, 65534), (10, 65535), (20, 0), (40, 2), (50, 3), (60, 4)]
        {
            receiver.media(millis, sequence_number);
        }
        assert_eq!(vec![(requested_at, 1, vec![1])], receiver.nacks);
    }
}

/// Without a request to repeat, there is no wake-up.
#[test]
fn test_no_nack_timer_while_nothing_is_missing() {
    let mut receiver = NackReceiver::new(NackGeneratorBuilder::new());
    receiver.media(0, 1);
    receiver.media(1, 2);
    assert_eq!(None, receiver.chain.poll_timeout());

    receiver.media(2, 4);
    assert!(receiver.chain.poll_timeout().is_some());
    receiver.media(3, 3);
    assert_eq!(None, receiver.chain.poll_timeout());

    receiver.media(4, 6);
    receiver
        .chain
        .unbind_remote_stream(&nack_rtx_stream_info(1, 2, 97));
    assert_eq!(None, receiver.chain.poll_timeout());
}

/// Once the round-trip time is known, a request is repeated only if its answer is overdue
/// (RFC 4588 section 6.3).
#[test]
fn test_nack_retries_follow_the_round_trip_time() {
    for rtt in [30, 300] {
        let mut receiver = NackReceiver::new(NackGeneratorBuilder::new());
        receiver.media(0, 0);
        // Every second packet is lost, and arrives as RTX one round trip after its request.
        let mut now = 0;
        for i in 0..30u16 {
            let lost = 2 * i + 1;
            receiver.nacks.clear();
            receiver.media(now, lost + 1);
            receiver.run(now, now + rtt - 1);
            now += rtt;
            receiver.rtx(now, i, &[(lost >> 8) as u8, lost as u8, 0]);
        }
        assert_eq!(1, receiver.nacks.len(), "{rtt}: {:?}", receiver.nacks);

        // The answer does not come.
        receiver.nacks.clear();
        receiver.media(now, 100);
        receiver.run(now, now + 2 * rtt + 80);
        let times: Vec<_> = receiver.nacks.iter().map(|nack| nack.0 - now).collect();
        assert_eq!(0, times[0]);
        assert!((rtt + 5..rtt + 40).contains(&times[1]), "{rtt}: {times:?}");
    }
}

/// A packet that never comes is given up after 100 requests, or as many as are configured.
#[test]
fn test_nack_limit() {
    let fixed = Duration::from_millis(100);
    for (builder, expected) in [
        (NackGeneratorBuilder::new(), 100),
        (NackGeneratorBuilder::new().with_interval(fixed), 100),
        (NackGeneratorBuilder::new().with_max_nacks_per_packet(1), 1),
        (NackGeneratorBuilder::new().with_max_nacks_per_packet(3), 3),
        (
            NackGeneratorBuilder::new().with_max_nacks_per_packet(0),
            151,
        ),
    ] {
        let mut receiver = NackReceiver::new(builder);
        receiver.media(0, 1);
        receiver.media(0, 3);
        receiver.run(0, 15_000);
        assert_eq!(expected, receiver.nacks.len());
    }
}

/// A packet that is too old for the receive log is given up.
#[test]
fn test_nack_ends_with_the_window() {
    let mut receiver = NackReceiver::new(NackGeneratorBuilder::new().with_size(64));
    receiver.media(0, 1);
    receiver.media(0, 3);
    for sequence_number in 4..=66 {
        receiver.media(1, sequence_number);
    }
    receiver.nacks.clear();
    receiver.run(1, 1000);
    assert!(receiver.nacks.is_empty(), "{:?}", receiver.nacks);
    assert_eq!(None, receiver.chain.poll_timeout());

    // Nor is more requested than the log covers after a jump.
    receiver.media(1001, 1000);
    let requested: usize = receiver.nacks.iter().map(|nack| nack.2.len()).sum();
    assert_eq!(63, requested);
}
