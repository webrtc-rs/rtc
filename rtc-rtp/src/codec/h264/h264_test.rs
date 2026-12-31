// Silence warning on `for i in 0..vec.len() { … }`:
#![allow(clippy::needless_range_loop)]

use super::*;

#[test]
fn fua_start_after_loss_boundary_discards_the_unfinished_nal() -> Result<()> {
    let old = Bytes::from([vec![0x65], vec![0x11; 400]].concat());
    let next = Bytes::from([vec![0x65], vec![0x22; 400]].concat());
    let mut payloader = H264Payloader::default();
    let fragments = payloader.payload(100, &old)?;
    assert!(fragments.len() > 2);
    let mut packet = H264Packet::default();
    for fragment in &fragments[..fragments.len() - 1] {
        assert!(packet.depacketize(fragment)?.is_empty());
    }
    let mut actual = Bytes::new();
    for fragment in payloader.payload(100, &next)? {
        actual = packet.depacketize(&fragment)?;
    }
    let expected = Bytes::from([ANNEXB_NALUSTART_CODE.as_ref(), next.as_ref()].concat());
    assert_eq!(
        actual.len(),
        expected.len(),
        "old fragments must not prefix the next IDR"
    );
    assert_eq!(actual, expected);
    Ok(())
}

#[test]
fn stapa_truncated_length_boundary_returns_an_error() {
    // A complete two-byte AUD NAL followed by only one byte of the next length.
    let payload = Bytes::from_static(&[0x78, 0, 2, 0x09, 0xf0, 0xff]);
    assert!(H264Packet::default().depacketize(&payload).is_err());
}

#[test]
fn test_h264_payload() -> Result<()> {
    let empty = Bytes::from_static(&[]);
    let small_payload = Bytes::from_static(&[0x90, 0x90, 0x90]);
    let multiple_payload = Bytes::from_static(&[0x00, 0x00, 0x01, 0x90, 0x00, 0x00, 0x01, 0x90]);
    let large_payload = Bytes::from_static(&[
        0x00, 0x00, 0x01, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10, 0x11,
        0x12, 0x13, 0x14, 0x15,
    ]);
    let large_payload_packetized = vec![
        Bytes::from_static(&[0x1c, 0x80, 0x01, 0x02, 0x03]),
        Bytes::from_static(&[0x1c, 0x00, 0x04, 0x05, 0x06]),
        Bytes::from_static(&[0x1c, 0x00, 0x07, 0x08, 0x09]),
        Bytes::from_static(&[0x1c, 0x00, 0x10, 0x11, 0x12]),
        Bytes::from_static(&[0x1c, 0x40, 0x13, 0x14, 0x15]),
    ];

    let mut pck = H264Payloader::default();

    // Positive MTU, empty payload
    let result = pck.payload(1, &empty)?;
    assert!(result.is_empty(), "Generated payload should be empty");

    // 0 MTU, small payload
    let result = pck.payload(0, &small_payload)?;
    assert_eq!(result.len(), 0, "Generated payload should be empty");

    // Positive MTU, small payload
    let result = pck.payload(1, &small_payload)?;
    assert_eq!(result.len(), 0, "Generated payload should be empty");

    // Positive MTU, small payload
    let result = pck.payload(5, &small_payload)?;
    assert_eq!(result.len(), 1, "Generated payload should be the 1");
    assert_eq!(
        result[0].len(),
        small_payload.len(),
        "Generated payload should be the same size as original payload size"
    );

    // Multiple NALU in a single payload
    let result = pck.payload(5, &multiple_payload)?;
    assert_eq!(result.len(), 2, "2 nal units should be broken out");
    for i in 0..2 {
        assert_eq!(
            result[i].len(),
            1,
            "Payload {} of 2 is packed incorrectly",
            i + 1,
        );
    }

    // Large Payload split across multiple RTP Packets
    let result = pck.payload(5, &large_payload)?;
    assert_eq!(
        result, large_payload_packetized,
        "FU-A packetization failed"
    );

    // Nalu type 9 or 12
    let small_payload2 = Bytes::from_static(&[0x09, 0x00, 0x00]);
    let result = pck.payload(5, &small_payload2)?;
    assert_eq!(result.len(), 0, "Generated payload should be empty");

    Ok(())
}

#[test]
fn test_h264_packet_unmarshal() -> Result<()> {
    let single_payload = Bytes::from_static(&[0x90, 0x90, 0x90]);
    let single_payload_unmarshaled =
        Bytes::from_static(&[0x00, 0x00, 0x00, 0x01, 0x90, 0x90, 0x90]);
    let single_payload_unmarshaled_avc =
        Bytes::from_static(&[0x00, 0x00, 0x00, 0x03, 0x90, 0x90, 0x90]);

    let large_payload = Bytes::from_static(&[
        0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15,
    ]);
    let large_payload_avc = Bytes::from_static(&[
        0x00, 0x00, 0x00, 0x10, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15,
    ]);
    let large_payload_packetized = vec![
        Bytes::from_static(&[0x1c, 0x80, 0x01, 0x02, 0x03]),
        Bytes::from_static(&[0x1c, 0x00, 0x04, 0x05, 0x06]),
        Bytes::from_static(&[0x1c, 0x00, 0x07, 0x08, 0x09]),
        Bytes::from_static(&[0x1c, 0x00, 0x10, 0x11, 0x12]),
        Bytes::from_static(&[0x1c, 0x40, 0x13, 0x14, 0x15]),
    ];

    let single_payload_multi_nalu = Bytes::from_static(&[
        0x78, 0x00, 0x0f, 0x67, 0x42, 0xc0, 0x1f, 0x1a, 0x32, 0x35, 0x01, 0x40, 0x7a, 0x40, 0x3c,
        0x22, 0x11, 0xa8, 0x00, 0x05, 0x68, 0x1a, 0x34, 0xe3, 0xc8,
    ]);
    let single_payload_multi_nalu_unmarshaled = Bytes::from_static(&[
        0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xc0, 0x1f, 0x1a, 0x32, 0x35, 0x01, 0x40, 0x7a, 0x40,
        0x3c, 0x22, 0x11, 0xa8, 0x00, 0x00, 0x00, 0x01, 0x68, 0x1a, 0x34, 0xe3, 0xc8,
    ]);
    let single_payload_multi_nalu_unmarshaled_avc = Bytes::from_static(&[
        0x00, 0x00, 0x00, 0x0f, 0x67, 0x42, 0xc0, 0x1f, 0x1a, 0x32, 0x35, 0x01, 0x40, 0x7a, 0x40,
        0x3c, 0x22, 0x11, 0xa8, 0x00, 0x00, 0x00, 0x05, 0x68, 0x1a, 0x34, 0xe3, 0xc8,
    ]);

    let incomplete_single_payload_multi_nalu = Bytes::from_static(&[
        0x78, 0x00, 0x0f, 0x67, 0x42, 0xc0, 0x1f, 0x1a, 0x32, 0x35, 0x01, 0x40, 0x7a, 0x40, 0x3c,
        0x22, 0x11,
    ]);

    let mut pkt = H264Packet::default();
    let mut avc_pkt = H264Packet {
        is_avc: true,
        ..Default::default()
    };

    let data = Bytes::from_static(&[]);
    let result = pkt.depacketize(&data);
    assert!(result.is_err(), "Unmarshal did not fail on nil payload");

    let data = Bytes::from_static(&[0x00, 0x00]);
    let result = pkt.depacketize(&data);
    assert!(
        result.is_err(),
        "Unmarshal accepted a packet that is too small for a payload and header"
    );

    let data = Bytes::from_static(&[0xFF, 0x00, 0x00]);
    let result = pkt.depacketize(&data);
    assert!(
        result.is_err(),
        "Unmarshal accepted a packet with a NALU Type we don't handle"
    );

    let result = pkt.depacketize(&incomplete_single_payload_multi_nalu);
    assert!(
        result.is_err(),
        "Unmarshal accepted a STAP-A packet with insufficient data"
    );

    let payload = pkt.depacketize(&single_payload)?;
    assert_eq!(
        payload, single_payload_unmarshaled,
        "Unmarshalling a single payload shouldn't modify the payload"
    );

    let payload = avc_pkt.depacketize(&single_payload)?;
    assert_eq!(
        payload, single_payload_unmarshaled_avc,
        "Unmarshalling a single payload into avc stream shouldn't modify the payload"
    );

    let mut large_payload_result = BytesMut::new();
    for p in &large_payload_packetized {
        let payload = pkt.depacketize(p)?;
        large_payload_result.put(&*payload.clone());
    }
    assert_eq!(
        large_payload_result.freeze(),
        large_payload,
        "Failed to unmarshal a large payload"
    );

    let mut large_payload_result_avc = BytesMut::new();
    for p in &large_payload_packetized {
        let payload = avc_pkt.depacketize(p)?;
        large_payload_result_avc.put(&*payload.clone());
    }
    assert_eq!(
        large_payload_result_avc.freeze(),
        large_payload_avc,
        "Failed to unmarshal a large payload into avc stream"
    );

    let payload = pkt.depacketize(&single_payload_multi_nalu)?;
    assert_eq!(
        payload, single_payload_multi_nalu_unmarshaled,
        "Failed to unmarshal a single packet with multiple NALUs"
    );

    let payload = avc_pkt.depacketize(&single_payload_multi_nalu)?;
    assert_eq!(
        payload, single_payload_multi_nalu_unmarshaled_avc,
        "Failed to unmarshal a single packet with multiple NALUs into avc stream"
    );

    Ok(())
}

#[test]
fn test_h264_partition_head_checker_is_partition_head() -> Result<()> {
    let h264 = H264Packet::default();
    let empty_nalu = Bytes::from_static(&[]);
    assert!(
        !h264.is_partition_head(&empty_nalu),
        "empty nalu must not be a partition head"
    );

    let single_nalu = Bytes::from_static(&[1, 0]);
    assert!(
        h264.is_partition_head(&single_nalu),
        "single nalu must be a partition head"
    );

    let stapa_nalu = Bytes::from_static(&[STAPA_NALU_TYPE, 0]);
    assert!(
        h264.is_partition_head(&stapa_nalu),
        "stapa nalu must be a partition head"
    );

    let fua_start_nalu = Bytes::from_static(&[FUA_NALU_TYPE, FU_START_BITMASK]);
    assert!(
        h264.is_partition_head(&fua_start_nalu),
        "fua start nalu must be a partition head"
    );

    let fua_end_nalu = Bytes::from_static(&[FUA_NALU_TYPE, FU_END_BITMASK]);
    assert!(
        !h264.is_partition_head(&fua_end_nalu),
        "fua end nalu must not be a partition head"
    );

    let fub_start_nalu = Bytes::from_static(&[FUB_NALU_TYPE, FU_START_BITMASK]);
    assert!(
        h264.is_partition_head(&fub_start_nalu),
        "fub start nalu must be a partition head"
    );

    let fub_end_nalu = Bytes::from_static(&[FUB_NALU_TYPE, FU_END_BITMASK]);
    assert!(
        !h264.is_partition_head(&fub_end_nalu),
        "fub end nalu must not be a partition head"
    );

    Ok(())
}

#[test]
fn test_h264_payloader_payload_sps_and_pps_handling() -> Result<()> {
    let mut pck = H264Payloader::default();
    let expected = vec![
        Bytes::from_static(&[
            0x78, 0x00, 0x03, 0x07, 0x00, 0x01, 0x00, 0x03, 0x08, 0x02, 0x03,
        ]),
        Bytes::from_static(&[0x05, 0x04, 0x05]),
    ];

    // When packetizing SPS and PPS are emitted with following NALU
    let res = pck.payload(1500, &Bytes::from_static(&[0x07, 0x00, 0x01]))?;
    assert!(res.is_empty(), "Generated payload should be empty");

    let res = pck.payload(1500, &Bytes::from_static(&[0x08, 0x02, 0x03]))?;
    assert!(res.is_empty(), "Generated payload should be empty");

    let actual = pck.payload(1500, &Bytes::from_static(&[0x05, 0x04, 0x05]))?;
    assert_eq!(actual, expected, "SPS and PPS aren't packed together");

    Ok(())
}

#[test]
fn test_h264_payloader_preserve_nalus_sends_every_nalu_in_order() -> Result<()> {
    // AUD, SPS, PPS, filler data and an IDR slice in one access unit.
    let access_unit = Bytes::from_static(&[
        0x00, 0x00, 0x00, 0x01, 0x09, 0xf0, // AUD
        0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1f, // SPS
        0x00, 0x00, 0x00, 0x01, 0x68, 0xce, 0x3c, 0x80, // PPS
        0x00, 0x00, 0x00, 0x01, 0x0c, 0xff, 0xff, // filler data
        0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21, // IDR slice
    ]);

    // By default AUD and filler data are dropped, and SPS and PPS go out as one STAP-A.
    let actual = H264Payloader::default().payload(1500, &access_unit)?;
    let expected = vec![
        Bytes::from_static(&[
            0x78, 0x00, 0x04, 0x67, 0x42, 0x00, 0x1f, 0x00, 0x04, 0x68, 0xce, 0x3c, 0x80,
        ]),
        Bytes::from_static(&[0x65, 0x88, 0x84, 0x21]),
    ];
    assert_eq!(actual, expected);

    let mut pck = H264Payloader::default().with_preserve_nalus(true);
    let actual = pck.payload(1500, &access_unit)?;
    let expected = vec![
        Bytes::from_static(&[0x09, 0xf0]),
        Bytes::from_static(&[0x67, 0x42, 0x00, 0x1f]),
        Bytes::from_static(&[0x68, 0xce, 0x3c, 0x80]),
        Bytes::from_static(&[0x0c, 0xff, 0xff]),
        Bytes::from_static(&[0x65, 0x88, 0x84, 0x21]),
    ];
    assert_eq!(actual, expected);

    // Nothing is held back for the next call.
    let actual = pck.payload(1500, &Bytes::from_static(&[0x41, 0x9a, 0x02]))?;
    assert_eq!(actual, vec![Bytes::from_static(&[0x41, 0x9a, 0x02])]);

    Ok(())
}

#[test]
fn test_h264_payloader_preserve_nalus_round_trip_is_exact() -> Result<()> {
    let nalus: [&[u8]; 4] = [
        &[0x09, 0xf0],
        &[
            0x67, 0x42, 0xc0, 0x1f, 0xda, 0x01, 0x40, 0x16, 0xec, 0x04, 0x40, 0x11, 0x22,
        ],
        &[0x68, 0xce, 0x3c, 0x80],
        &[
            0x65, 0x88, 0x84, 0x21, 0x43, 0x10, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
            0xdd, 0xee, 0x12, 0x34, 0x56, 0x78,
        ],
    ];
    let mut access_unit = Vec::new();
    for nalu in nalus {
        access_unit.extend_from_slice(&ANNEXB_NALUSTART_CODE);
        access_unit.extend_from_slice(nalu);
    }
    let access_unit = Bytes::from(access_unit);

    let mut pck = H264Payloader::default().with_preserve_nalus(true);
    // A small MTU so that the SPS and the slice are sent as FU-A fragments.
    let payloads = pck.payload(8, &access_unit)?;
    assert!(payloads.len() > nalus.len());
    assert!(payloads.iter().all(|payload| payload.len() <= 8));

    let mut depacketizer = H264Packet::default();
    let mut rebuilt = Vec::new();
    for payload in &payloads {
        rebuilt.extend_from_slice(&depacketizer.depacketize(payload)?);
    }
    assert_eq!(Bytes::from(rebuilt), access_unit);

    Ok(())
}

fn fua(header: u8, data: &[u8]) -> Bytes {
    Bytes::from([&[FUA_NALU_TYPE | 0x60, header | 0x05], data].concat())
}

#[test]
fn test_h264_fua_reassembly_is_bounded() -> Result<()> {
    let mut pkt = H264Packet::default();
    let chunk = vec![0xaa; 60_000];
    pkt.depacketize(&fua(FU_START_BITMASK, &chunk))?;
    let mut buffered = chunk.len();
    while buffered + chunk.len() <= MAX_REASSEMBLED_UNIT_SIZE {
        assert!(pkt.depacketize(&fua(0, &chunk))?.is_empty());
        buffered += chunk.len();
        assert_eq!(pkt.fua_buffer.as_ref().map(BytesMut::len), Some(buffered));
    }
    // Too much is an error once; after that fragments are skipped until the next NAL unit.
    assert_eq!(
        pkt.depacketize(&fua(0, &chunk)),
        Err(Error::ErrReassembledUnitTooLarge)
    );
    for _ in 0..100 {
        assert!(pkt.depacketize(&fua(0, &chunk))?.is_empty());
        assert!(pkt.fua_buffer.is_none());
    }
    assert!(pkt.depacketize(&fua(FU_END_BITMASK, &chunk))?.is_empty());

    pkt.depacketize(&fua(FU_START_BITMASK, &[1]))?;
    let nalu = pkt.depacketize(&fua(FU_END_BITMASK, &[2]))?;
    assert_eq!(nalu, Bytes::from_static(&[0, 0, 0, 1, 0x65, 1, 2]));
    Ok(())
}

/// The largest NAL unit that is accepted comes out whole.
#[test]
fn test_h264_fua_reassembles_up_to_the_limit() -> Result<()> {
    let mut pkt = H264Packet::default();
    let half = vec![0xaa; MAX_REASSEMBLED_UNIT_SIZE / 2];
    pkt.depacketize(&fua(FU_START_BITMASK, &half))?;
    let nalu = pkt.depacketize(&fua(FU_END_BITMASK, &half))?;
    assert_eq!(nalu.len(), 4 + 1 + MAX_REASSEMBLED_UNIT_SIZE);
    Ok(())
}

/// A NAL unit whose first fragment was lost can't be reassembled (RFC 6184 section 5.8).
#[test]
fn test_h264_fua_needs_a_start_fragment() -> Result<()> {
    let mut pkt = H264Packet::default();
    assert!(pkt.depacketize(&fua(0, &[1, 2, 3]))?.is_empty());
    assert!(pkt.fua_buffer.is_none());
    assert!(
        pkt.depacketize(&fua(FU_END_BITMASK, &[1, 2, 3]))?
            .is_empty()
    );
    assert!(pkt.fua_buffer.is_none());
    Ok(())
}

#[test]
fn test_h264_finish_sample() -> Result<()> {
    let mut pkt = H264Packet::default();
    assert_eq!(pkt.finish_sample(), Ok(()));

    pkt.depacketize(&fua(FU_START_BITMASK, &[1]))?;
    pkt.depacketize(&fua(FU_END_BITMASK, &[2]))?;
    assert_eq!(pkt.finish_sample(), Ok(()));

    // A whole NAL unit after it doesn't end the fragmented one.
    pkt.depacketize(&fua(FU_START_BITMASK, &[1]))?;
    pkt.depacketize(&Bytes::from_static(&[0x41, 1, 2]))?;
    assert_eq!(pkt.finish_sample(), Err(Error::ErrUnfinishedFragment));

    assert!(pkt.depacketize(&fua(FU_END_BITMASK, &[2]))?.is_empty());
    assert_eq!(pkt.finish_sample(), Ok(()));

    // Nor does the end of another one.
    pkt.depacketize(&fua(FU_START_BITMASK, &[1]))?;
    pkt.depacketize(&fua(FU_START_BITMASK, &[1]))?;
    assert!(!pkt.depacketize(&fua(FU_END_BITMASK, &[2]))?.is_empty());
    assert_eq!(pkt.finish_sample(), Err(Error::ErrUnfinishedFragment));
    assert_eq!(pkt.finish_sample(), Ok(()));
    Ok(())
}

#[test]
fn test_h264_access_unit_budget_charges_single_stapa_and_fua_in_annexb_and_avc() -> Result<()> {
    for is_avc in [false, true] {
        // AUD (4 + 2 = 6) + STAP-A of SPS(4) & PPS(3) ((4+4) + (4+3) = 15) + FU-A IDR(5 + 3 + 2 = 10)
        // Total reconstructed access unit size = 6 + 15 + 10 = 31 bytes.
        let aud = Bytes::from_static(&[0x09, 0xf0]);
        let stapa = Bytes::from_static(&[
            0x78, 0x00, 0x04, 0x67, 0x42, 0x00, 0x1f, 0x00, 0x03, 0x68, 0xce, 0x3c,
        ]);
        let fua_start = Bytes::from_static(&[0x7c, 0x85, 0x11, 0x22, 0x33]);
        let fua_mid = Bytes::from_static(&[0x7c, 0x05, 0x44]);
        let fua_end = Bytes::from_static(&[0x7c, 0x45, 0x55]);

        let mut pkt = H264Packet {
            is_avc,
            ..H264Packet::default()
        }
        .with_max_access_unit_size(31);

        let mut au = Vec::new();
        for p in [&aud, &stapa, &fua_start, &fua_mid, &fua_end] {
            au.extend_from_slice(&pkt.depacketize(p)?);
        }
        assert_eq!(au.len(), 31);
        assert_eq!(pkt.access_unit_bytes, 31);
        assert!(pkt.fua_buffer.is_none());

        // One more byte in the same access unit exceeds the 31-byte budget.
        assert_eq!(
            pkt.depacketize(&aud),
            Err(Error::ErrAccessUnitTooLarge),
            "exceeding access unit budget must fail"
        );
        // Error resets the per-access-unit counter and releases fragment state.
        assert_eq!(pkt.access_unit_bytes, 0);
        assert!(pkt.fua_buffer.is_none());

        // Exact 31-byte budget succeeds again, and `finish_sample` resets the counter for the next AU.
        for p in [&aud, &stapa, &fua_start, &fua_mid, &fua_end] {
            pkt.depacketize(p)?;
        }
        assert_eq!(pkt.access_unit_bytes, 31);
        assert_eq!(pkt.finish_sample(), Ok(()));
        assert_eq!(pkt.access_unit_bytes, 0);
        for p in [&aud, &stapa, &fua_start, &fua_mid, &fua_end] {
            pkt.depacketize(p)?;
        }
        assert_eq!(pkt.finish_sample(), Ok(()));
    }
    Ok(())
}

#[test]
fn test_h264_access_unit_budget_rejects_oversized_single_stapa_and_fua_before_extending() {
    let aud = Bytes::from_static(&[0x09, 0xf0]); // 4 + 2 = 6 bytes
    let single = Bytes::from_static(&[0x41, 1, 2, 3]); // 4 + 4 = 8 bytes
    let stapa = Bytes::from_static(&[0x78, 0x00, 0x03, 0x67, 1, 2, 0x00, 0x03, 0x68, 3, 4]); // 7 + 7 = 14 bytes

    // Single NAL 1 byte over budget (8 > 7).
    let mut pkt = H264Packet::default().with_max_access_unit_size(7);
    assert_eq!(pkt.depacketize(&single), Err(Error::ErrAccessUnitTooLarge));
    assert_eq!(pkt.access_unit_bytes, 0);

    // STAP-A 1 byte over budget (14 > 13), even though its first NAL (7 <= 13) would fit alone.
    let mut pkt = H264Packet::default().with_max_access_unit_size(13);
    assert_eq!(pkt.depacketize(&stapa), Err(Error::ErrAccessUnitTooLarge));
    assert_eq!(pkt.access_unit_bytes, 0);

    // FU-A rejected on the start fragment when 5 + frag_len exceeds remaining budget (6 + 8 = 14 > 13).
    let mut pkt = H264Packet::default().with_max_access_unit_size(13);
    assert_eq!(pkt.depacketize(&aud).unwrap().len(), 6);
    assert_eq!(
        pkt.depacketize(&fua(FU_START_BITMASK, &[1, 2, 3])),
        Err(Error::ErrAccessUnitTooLarge)
    );
    assert!(pkt.fua_buffer.is_none());
    assert_eq!(pkt.access_unit_bytes, 0);

    // FU-A rejected on a middle fragment before extending `fua_buffer` (8 + 6 = 14 > 13).
    let mut pkt = H264Packet::default().with_max_access_unit_size(13);
    assert!(
        pkt.depacketize(&fua(FU_START_BITMASK, &[1, 2, 3]))
            .unwrap()
            .is_empty()
    );
    assert_eq!(pkt.access_unit_bytes, 8);
    assert_eq!(
        pkt.depacketize(&fua(0, &[4, 5, 6, 7, 8, 9])),
        Err(Error::ErrAccessUnitTooLarge)
    );
    assert!(pkt.fua_buffer.is_none());
    assert_eq!(pkt.access_unit_bytes, 0);

    // In non-strict mode, discarding an unfinished FU-A on a new FU-A start refunds the discarded bytes.
    let mut pkt = H264Packet::default().with_max_access_unit_size(10);
    assert!(
        pkt.depacketize(&fua(FU_START_BITMASK, &[1, 2, 3]))
            .unwrap()
            .is_empty()
    );
    assert_eq!(pkt.access_unit_bytes, 8);
    assert!(
        pkt.depacketize(&fua(FU_START_BITMASK, &[4, 5, 6]))
            .unwrap()
            .is_empty()
    );
    assert_eq!(pkt.access_unit_bytes, 8);
    let out = pkt.depacketize(&fua(FU_END_BITMASK, &[7, 8])).unwrap();
    assert_eq!(out.len(), 10);
    assert_eq!(pkt.finish_sample(), Err(Error::ErrUnfinishedFragment));
    assert_eq!(pkt.access_unit_bytes, 0);
}

#[test]
fn test_h264_strict_fua_rejects_every_rfc6184_violation_and_clears_state() -> Result<()> {
    let mut pkt = H264Packet::default()
        .with_strict_fua(true)
        .with_max_access_unit_size(64);

    // Valid round-trip in strict mode.
    assert!(
        pkt.depacketize(&Bytes::from_static(&[0x7c, 0x85, 0xaa]))?
            .is_empty()
    );
    assert!(
        pkt.depacketize(&Bytes::from_static(&[0x7c, 0x05, 0xbb]))?
            .is_empty()
    );
    let out = pkt.depacketize(&Bytes::from_static(&[0x7c, 0x45, 0xcc]))?;
    assert_eq!(
        out,
        Bytes::from_static(&[0, 0, 0, 1, 0x65, 0xaa, 0xbb, 0xcc])
    );
    assert_eq!(pkt.finish_sample(), Ok(()));

    // 1. Both S and E set in the same FU header.
    assert_eq!(
        pkt.depacketize(&Bytes::from_static(&[
            0x7c,
            FU_START_BITMASK | FU_END_BITMASK | 5,
            1
        ])),
        Err(Error::ErrH264CorruptedPacket)
    );
    assert!(pkt.fua_buffer.is_none());

    // 2. Reserved bit (0x20) set on start, middle or end fragment.
    assert_eq!(
        pkt.depacketize(&Bytes::from_static(&[
            0x7c,
            FU_START_BITMASK | FU_RESERVED_BITMASK | 5,
            1
        ])),
        Err(Error::ErrH264CorruptedPacket)
    );
    pkt.depacketize(&Bytes::from_static(&[0x7c, 0x85, 1]))?;
    assert_eq!(
        pkt.depacketize(&Bytes::from_static(&[0x7c, FU_RESERVED_BITMASK | 5, 2])),
        Err(Error::ErrH264CorruptedPacket)
    );
    assert!(pkt.fua_buffer.is_none());
    assert_eq!(pkt.access_unit_bytes, 0);

    // 3. Fragmented NAL type outside 1..=23 (type 0 and type 24 / 28).
    for bad_type in [0u8, 24, 28, 31] {
        assert_eq!(
            pkt.depacketize(&Bytes::copy_from_slice(&[
                0x7c,
                FU_START_BITMASK | bad_type,
                1,
            ])),
            Err(Error::ErrH264CorruptedPacket)
        );
    }

    // 4. FU-A payload length <= 2 (no fragment payload bytes after the 2-byte FU-A header).
    pkt.depacketize(&Bytes::from_static(&[0x7c, 0x85, 1]))?;
    assert_eq!(
        pkt.depacketize(&Bytes::from_static(&[0x7c, 0x45])),
        Err(Error::ErrShortPacket)
    );
    assert!(pkt.fua_buffer.is_none());
    assert_eq!(pkt.access_unit_bytes, 0);

    // 5. Second S=1 while an FU-A fragment is already open.
    pkt.depacketize(&Bytes::from_static(&[0x7c, 0x85, 1]))?;
    assert_eq!(
        pkt.depacketize(&Bytes::from_static(&[0x7c, 0x85, 2])),
        Err(Error::ErrUnfinishedFragment)
    );
    assert!(pkt.fua_buffer.is_none());
    assert_eq!(pkt.access_unit_bytes, 0);

    // 6. Continuation or end fragment without an open start fragment.
    assert_eq!(
        pkt.depacketize(&Bytes::from_static(&[0x7c, 0x05, 1])),
        Err(Error::ErrH264CorruptedPacket)
    );
    assert_eq!(
        pkt.depacketize(&Bytes::from_static(&[0x7c, 0x45, 1])),
        Err(Error::ErrH264CorruptedPacket)
    );

    // 7. Continuation or end fragment with mismatched NRI or mismatched NAL type.
    pkt.depacketize(&Bytes::from_static(&[0x7c, 0x85, 1]))?; // NRI=0x60, type=5
    assert_eq!(
        pkt.depacketize(&Bytes::from_static(&[0x5c, 0x45, 2])), // NRI=0x40 != 0x60
        Err(Error::ErrH264CorruptedPacket)
    );
    assert!(pkt.fua_buffer.is_none());

    pkt.depacketize(&Bytes::from_static(&[0x7c, 0x85, 1]))?; // NRI=0x60, type=5
    assert_eq!(
        pkt.depacketize(&Bytes::from_static(&[0x7c, 0x41, 2])), // type=1 != 5
        Err(Error::ErrH264CorruptedPacket)
    );
    assert!(pkt.fua_buffer.is_none());

    // 8. Single-NAL (1..=23) or STAP-A (24) arriving while an FU-A fragment is still open.
    pkt.depacketize(&Bytes::from_static(&[0x7c, 0x85, 1]))?;
    assert_eq!(
        pkt.depacketize(&Bytes::from_static(&[0x41, 1, 2])),
        Err(Error::ErrUnfinishedFragment)
    );
    assert!(pkt.fua_buffer.is_none());

    pkt.depacketize(&Bytes::from_static(&[0x7c, 0x85, 1]))?;
    assert_eq!(
        pkt.depacketize(&Bytes::from_static(&[0x78, 0x00, 0x02, 0x09, 0xf0])),
        Err(Error::ErrUnfinishedFragment)
    );
    assert!(pkt.fua_buffer.is_none());
    assert_eq!(pkt.access_unit_bytes, 0);

    // After every cleared error, a valid FU-A sequence still depacketizes cleanly.
    pkt.depacketize(&Bytes::from_static(&[0x7c, 0x85, 0x10]))?;
    let valid = pkt.depacketize(&Bytes::from_static(&[0x7c, 0x45, 0x20]))?;
    assert_eq!(valid, Bytes::from_static(&[0, 0, 0, 1, 0x65, 0x10, 0x20]));
    assert_eq!(pkt.finish_sample(), Ok(()));

    // Negative control: default `H264Packet` keeps lenient RFC 6184 behavior unchanged.
    let mut default_pkt = H264Packet::default();
    assert_eq!(
        default_pkt.depacketize(&Bytes::from_static(&[
            0x7c,
            FU_START_BITMASK | FU_END_BITMASK | 5,
            0x99
        ]))?,
        Bytes::from_static(&[0, 0, 0, 1, 0x65, 0x99])
    );
    assert!(
        default_pkt
            .depacketize(&Bytes::from_static(&[0x7c, 0x05, 0x99]))?
            .is_empty()
    );
    assert_eq!(
        default_pkt.depacketize(&fua(
            FU_START_BITMASK,
            &vec![0u8; MAX_REASSEMBLED_UNIT_SIZE + 1]
        )),
        Err(Error::ErrReassembledUnitTooLarge)
    );
    assert_eq!(default_pkt.finish_sample(), Ok(()));

    Ok(())
}
