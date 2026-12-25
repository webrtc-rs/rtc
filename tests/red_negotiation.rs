use interceptor::{Interceptor, Registry, Slot, StreamInfo, TaggedInterceptorEvent, TaggedPacket};
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::interceptor_registry::register_default_interceptors;
use rtc::peer_connection::configuration::media_engine::{
    MIME_TYPE_OPUS, MIME_TYPE_PCMU, MIME_TYPE_RED, MIME_TYPE_VP8, MediaEngine,
};
use rtc::peer_connection::configuration::setting_engine::SettingEngine;
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::rtp_transceiver::rtp_sender::{
    RTCPFeedback, RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters,
    RTCRtpEncodingParameters, RtpCodecKind,
};
use rtc::rtp_transceiver::{RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use rtc::sansio::Protocol;
use rtc::shared::error::{Error, Result};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Instant;

fn transport_cc() -> Vec<RTCPFeedback> {
    vec![
        RTCPFeedback::default()
            .with_typ("transport-cc".to_owned())
            .with_parameter(String::new()),
    ]
}

fn codec(mime: &str, clock_rate: u32, channels: u16, fmtp: &str, pt: u8) -> RTCRtpCodecParameters {
    RTCRtpCodecParameters::default()
        .with_rtp_codec(
            RTCRtpCodec::default()
                .with_mime_type(mime.to_owned())
                .with_clock_rate(clock_rate)
                .with_channels(channels)
                .with_sdp_fmtp_line(fmtp.to_owned()),
        )
        .with_payload_type(pt)
}

fn opus(pt: u8) -> RTCRtpCodecParameters {
    let mut c = codec(MIME_TYPE_OPUS, 48000, 2, "minptime=10;useinbandfec=1", pt);
    c.rtp_codec.rtcp_feedback = transport_cc();
    c
}

fn pcmu(pt: u8) -> RTCRtpCodecParameters {
    codec(MIME_TYPE_PCMU, 8000, 0, "", pt)
}

fn audio_red(pt: u8, fmtp: &str) -> RTCRtpCodecParameters {
    let mut c = codec(MIME_TYPE_RED, 48000, 2, fmtp, pt);
    c.rtp_codec.rtcp_feedback = transport_cc();
    c
}

fn audio_me(codecs: &[RTCRtpCodecParameters]) -> Result<MediaEngine> {
    let mut me = MediaEngine::default();
    for c in codecs {
        me.register_codec(c.clone(), RtpCodecKind::Audio)?;
    }
    Ok(me)
}

fn build_pc(mut me: MediaEngine) -> Result<RTCPeerConnection> {
    let registry = register_default_interceptors(Registry::new(), &mut me)?;
    RTCPeerConnectionBuilder::new()
        .with_configuration(RTCConfigurationBuilder::new().build())
        .with_media_engine(me)
        .with_setting_engine(SettingEngine::default())
        .with_interceptor_registry(registry)
        .build(Instant::now())
}

#[derive(Default)]
struct BindRecorder {
    bound: Arc<Mutex<Vec<StreamInfo>>>,
    read_queue: VecDeque<TaggedPacket>,
    write_queue: VecDeque<TaggedPacket>,
}
impl Protocol<TaggedPacket, TaggedPacket, TaggedInterceptorEvent> for BindRecorder {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = TaggedInterceptorEvent;
    type Error = Error;
    type Time = Instant;
    fn handle_read(&mut self, msg: TaggedPacket) -> Result<()> {
        self.read_queue.push_back(msg);
        Ok(())
    }
    fn poll_read(&mut self) -> Option<TaggedPacket> {
        self.read_queue.pop_front()
    }
    fn handle_write(&mut self, msg: TaggedPacket) -> Result<()> {
        self.write_queue.push_back(msg);
        Ok(())
    }
    fn poll_write(&mut self) -> Option<TaggedPacket> {
        self.write_queue.pop_front()
    }
}
impl Interceptor for BindRecorder {
    fn bind_local_stream(&mut self, info: &StreamInfo) {
        self.bound.lock().unwrap().push(info.clone());
    }
    fn unbind_local_stream(&mut self, _info: &StreamInfo) {}
    fn bind_remote_stream(&mut self, _info: &StreamInfo) {}
    fn unbind_remote_stream(&mut self, _info: &StreamInfo) {}
}

fn build_pc_recording_binds(
    mut me: MediaEngine,
) -> Result<(RTCPeerConnection, Arc<Mutex<Vec<StreamInfo>>>)> {
    let bound = Arc::new(Mutex::new(Vec::new()));
    let registry = register_default_interceptors(Registry::new(), &mut me)?.with(
        Slot::App.wire_side(1),
        BindRecorder {
            bound: bound.clone(),
            ..Default::default()
        },
    );
    let pc = RTCPeerConnectionBuilder::new()
        .with_configuration(RTCConfigurationBuilder::new().build())
        .with_media_engine(me)
        .with_setting_engine(SettingEngine::default())
        .with_interceptor_registry(registry)
        .build(Instant::now())?;
    Ok((pc, bound))
}

fn audio_track(id: &str, ssrc: u32, codec: RTCRtpCodec) -> MediaStreamTrack {
    MediaStreamTrack::new(
        "stream".to_owned(),
        id.to_owned(),
        id.to_owned(),
        RtpCodecKind::Audio,
        vec![
            RTCRtpEncodingParameters::default()
                .with_rtp_coding_parameters(RTCRtpCodingParameters::default().with_ssrc(ssrc))
                .with_codec(codec),
        ],
    )
}

fn recvonly_init() -> Option<RTCRtpTransceiverInit> {
    Some(RTCRtpTransceiverInit::default().with_direction(RTCRtpTransceiverDirection::Recvonly))
}

fn sendrecv_init() -> Option<RTCRtpTransceiverInit> {
    Some(
        RTCRtpTransceiverInit::default()
            .with_direction(RTCRtpTransceiverDirection::Sendrecv)
            .with_send_encodings(vec![RTCRtpEncodingParameters::default()]),
    )
}

fn all_audio_m_lines(sdp: &str) -> Vec<Vec<String>> {
    sdp.lines()
        .filter(|line| line.starts_with("m=audio "))
        .map(|line| {
            line.split_whitespace()
                .skip(3)
                .map(ToOwned::to_owned)
                .collect()
        })
        .collect()
}

fn audio_m_line_formats(sdp: &str) -> Vec<String> {
    all_audio_m_lines(sdp)
        .into_iter()
        .next()
        .unwrap_or_default()
}

fn exchange_offer_answer(
    now: Instant,
    offerer: &mut RTCPeerConnection,
    answerer: &mut RTCPeerConnection,
) -> Result<(RTCSessionDescription, RTCSessionDescription)> {
    let offer = offerer.create_offer(None)?;
    offerer.set_local_description(now, offer.clone())?;
    answerer.set_remote_description(now, offer.clone())?;
    let answer = answerer.create_answer(None)?;
    answerer.set_local_description(now, answer.clone())?;
    offerer.set_remote_description(now, answer.clone())?;
    Ok((offer, answer))
}

#[test]
fn default_codecs_do_not_offer_audio_red() -> Result<()> {
    let mut me = MediaEngine::default();
    me.register_default_codecs()?;
    let mut pc = build_pc(me)?;
    pc.add_transceiver_from_kind(RtpCodecKind::Audio, recvonly_init())?;
    let offer = pc.create_offer(None)?;
    assert!(
        !offer.sdp.to_lowercase().contains("red/48000"),
        "audio/red should be opt-in and absent from default offers:\n{}",
        offer.sdp
    );
    Ok(())
}

#[test]
fn add_track_audio_red_offers_primary_codec_and_negotiates() -> Result<()> {
    let now = Instant::now();
    let codecs = [opus(111), audio_red(63, "111/111")];
    let mut offerer = build_pc(audio_me(&codecs)?)?;
    let mut answerer = build_pc(audio_me(&codecs)?)?;

    offerer.add_track(audio_track("red-audio", 1001, codecs[1].rtp_codec.clone()))?;
    let (offer, answer) = exchange_offer_answer(now, &mut offerer, &mut answerer)?;

    assert_eq!(audio_m_line_formats(&offer.sdp), vec!["63", "111"]);
    assert!(offer.sdp.contains("a=rtpmap:63 red/48000/2"));
    assert!(offer.sdp.contains("a=fmtp:63 111/111"));
    assert!(offer.sdp.contains("a=rtpmap:111 opus/48000/2"));
    assert_eq!(audio_m_line_formats(&answer.sdp), vec!["63", "111"]);
    Ok(())
}

#[test]
fn add_track_pcmu_omits_opus_red_and_dangling_red_never_leaks() -> Result<()> {
    let mut pc = build_pc(audio_me(&[opus(111), pcmu(0), audio_red(63, "111/111")])?)?;
    pc.add_track(audio_track("pcmu", 1002, pcmu(0).rtp_codec))?;
    let offer = pc.create_offer(None)?;
    assert_eq!(audio_m_line_formats(&offer.sdp), vec!["0"]);
    assert!(!offer.sdp.contains("a=rtpmap:63"));

    // Even when a transceiver has no explicit codec list, malformed or dangling audio/red
    // registrations must not leak into offers.
    let mut pc_bad = build_pc(audio_me(&[
        opus(111),
        audio_red(63, "99/99"),
        audio_red(62, ""),
    ])?)?;
    pc_bad.add_transceiver_from_kind(RtpCodecKind::Audio, recvonly_init())?;
    let offer_bad = pc_bad.create_offer(None)?;
    assert_eq!(audio_m_line_formats(&offer_bad.sdp), vec!["111"]);
    Ok(())
}

#[test]
fn add_track_audio_red_with_unregistered_primary_is_rejected() -> Result<()> {
    let mut pc = build_pc(audio_me(&[opus(111), pcmu(0), audio_red(63, "111/111")])?)?;
    let err = pc
        .add_track(audio_track(
            "pcmu-red",
            1003,
            audio_red(63, "0/0").rtp_codec,
        ))
        .unwrap_err();
    assert!(matches!(err, Error::ErrRTPTransceiverCodecUnsupported));
    Ok(())
}

#[test]
fn remote_remapped_audio_red_preserves_order_and_rtcp_feedback() -> Result<()> {
    let now = Instant::now();
    let mut offerer = build_pc(audio_me(&[audio_red(62, "109/109"), opus(109)])?)?;
    offerer.add_transceiver_from_kind(RtpCodecKind::Audio, sendrecv_init())?;
    let offer = offerer.create_offer(None)?;
    assert_eq!(audio_m_line_formats(&offer.sdp), vec!["62", "109"]);

    let mut answerer = build_pc(audio_me(&[opus(111), audio_red(63, "111/111")])?)?;
    // Adding a local RED track referencing local PT 111 before SRD must still match remote 62/109.
    answerer.add_track(audio_track(
        "ans-red",
        1004,
        audio_red(63, "111/111").rtp_codec,
    ))?;

    answerer.set_remote_description(now, offer)?;
    let answer = answerer.create_answer(None)?;
    assert_eq!(audio_m_line_formats(&answer.sdp), vec!["62", "109"]);
    assert!(answer.sdp.contains("a=fmtp:62 109/109"));
    assert!(answer.sdp.contains("a=rtcp-fb:62 transport-cc"));
    Ok(())
}

#[test]
fn remote_invalid_or_mismatched_audio_red_is_declined() -> Result<()> {
    let now = Instant::now();
    let mut offerer = build_pc(audio_me(&[opus(109), pcmu(0)])?)?;
    offerer.add_transceiver_from_kind(RtpCodecKind::Audio, recvonly_init())?;
    let base_offer = offerer.create_offer(None)?;

    // Inject four invalid RED entries: RTX-style apt=109, dangling (99/99), mixed unsupported
    // (109/13), and wrong primary (0/0 when answerer only registered Opus RED 111/111).
    let mutated_sdp = base_offer
        .sdp
        .replace(
            "m=audio 9 UDP/TLS/RTP/SAVPF 109 0",
            "m=audio 9 UDP/TLS/RTP/SAVPF 59 60 61 62 109 0",
        )
        .replace(
            "a=rtpmap:109 opus/48000/2",
            "a=rtpmap:59 red/48000/2\r\na=fmtp:59 apt=109\r\n\
             a=rtpmap:60 red/48000/2\r\na=fmtp:60 99/99\r\n\
             a=rtpmap:61 red/48000/2\r\na=fmtp:61 109/13\r\n\
             a=rtpmap:62 red/48000/2\r\na=fmtp:62 0/0\r\n\
             a=rtpmap:109 opus/48000/2",
        );

    let mut answerer = build_pc(audio_me(&[opus(111), pcmu(0), audio_red(63, "111/111")])?)?;
    answerer.set_remote_description(now, RTCSessionDescription::offer(mutated_sdp)?)?;
    let answer = answerer.create_answer(None)?;
    assert_eq!(audio_m_line_formats(&answer.sdp), vec!["109", "0"]);
    Ok(())
}

#[test]
fn red_track_falls_back_to_opus_when_peer_declines_red() -> Result<()> {
    let now = Instant::now();
    let mut offerer = build_pc(audio_me(&[opus(111), audio_red(63, "111/111")])?)?;
    let sender_id = offerer.add_track(audio_track(
        "red-fallback",
        1005,
        audio_red(63, "111/111").rtp_codec,
    ))?;
    let mut answerer = build_pc(audio_me(&[opus(111)])?)?;

    let (_, answer) = exchange_offer_answer(now, &mut offerer, &mut answerer)?;
    assert_eq!(audio_m_line_formats(&answer.sdp), vec!["111"]);

    let sender_codecs = offerer
        .rtp_sender(sender_id)
        .expect("sender")
        .get_parameters()
        .rtp_parameters
        .codecs
        .clone();
    assert_eq!(sender_codecs.len(), 1);
    assert_eq!(sender_codecs[0].rtp_codec.mime_type, MIME_TYPE_OPUS);
    assert_eq!(sender_codecs[0].payload_type, 111);

    // Reverse direction: answerer added a RED track before receiving an Opus-only offer.
    let mut opus_offerer = build_pc(audio_me(&[opus(109)])?)?;
    opus_offerer.add_transceiver_from_kind(RtpCodecKind::Audio, recvonly_init())?;
    let opus_offer = opus_offerer.create_offer(None)?;

    let mut red_answerer = build_pc(audio_me(&[opus(111), audio_red(63, "111/111")])?)?;
    red_answerer.add_track(audio_track(
        "ans-fallback",
        1006,
        audio_red(63, "111/111").rtp_codec,
    ))?;
    red_answerer.set_remote_description(now, opus_offer)?;
    let fallback_answer = red_answerer.create_answer(None)?;
    assert_eq!(audio_m_line_formats(&fallback_answer.sdp), vec!["109"]);
    Ok(())
}

#[test]
fn codec_preferences_handle_audio_red_renumbering_and_rejection() -> Result<()> {
    let now = Instant::now();
    let mut pc = build_pc(audio_me(&[opus(111), pcmu(0), audio_red(63, "111/111")])?)?;
    let tr = pc.add_transceiver_from_kind(RtpCodecKind::Audio, sendrecv_init())?;

    // Renumber Opus -> 105 and RED -> 62 (105/105); unregistered PCMU RED (0/0) must be dropped.
    pc.rtp_transceiver(tr)
        .expect("transceiver")
        .set_codec_preferences(vec![
            audio_red(62, "105/105"),
            opus(105),
            audio_red(61, "0/0"),
            pcmu(0),
        ])?;
    let offer = pc.create_offer(None)?;
    assert_eq!(audio_m_line_formats(&offer.sdp), vec!["62", "105", "0"]);
    assert!(offer.sdp.contains("a=fmtp:62 105/105"));
    assert!(!offer.sdp.contains("a=rtpmap:61"));

    // Preference listing only PCMU RED + PCMU (when only Opus RED is registered) must omit RED.
    pc.rtp_transceiver(tr)
        .expect("transceiver")
        .set_codec_preferences(vec![audio_red(63, "0/0"), pcmu(0)])?;
    assert_eq!(audio_m_line_formats(&pc.create_offer(None)?.sdp), vec!["0"]);

    // Dangling RED without its primary codec is rejected.
    let err = pc
        .rtp_transceiver(tr)
        .expect("transceiver")
        .set_codec_preferences(vec![audio_red(63, "111/111")])
        .unwrap_err();
    assert!(matches!(err, Error::InvalidModificationError));

    // Answer side: preferring Opus RED must decline an offered PCMU RED while keeping Opus/PCMU.
    let mut offerer = build_pc(audio_me(&[opus(109), pcmu(0), audio_red(62, "0/0")])?)?;
    offerer.add_transceiver_from_kind(RtpCodecKind::Audio, sendrecv_init())?;
    let pcmu_red_offer = offerer.create_offer(None)?;

    let mut ans_pc = build_pc(audio_me(&[opus(111), pcmu(0), audio_red(63, "111/111")])?)?;
    let ans_tr = ans_pc.add_transceiver_from_kind(RtpCodecKind::Audio, sendrecv_init())?;
    ans_pc
        .rtp_transceiver(ans_tr)
        .expect("transceiver")
        .set_codec_preferences(vec![audio_red(63, "111/111"), opus(111), pcmu(0)])?;
    ans_pc.set_remote_description(now, pcmu_red_offer)?;
    let answer = ans_pc.create_answer(None)?;
    assert_eq!(audio_m_line_formats(&answer.sdp), vec!["109", "0"]);
    assert!(!answer.sdp.contains("a=rtpmap:62"));
    Ok(())
}

#[test]
fn bundle_sections_do_not_share_payload_type_for_different_audio_red_fmtp() -> Result<()> {
    let mut pc = build_pc(audio_me(&[
        pcmu(0),
        pcma(8),
        g711_red(63, "0/0"),
        g711_red(62, "8/8"),
    ])?)?;
    let t1 = pc.add_transceiver_from_kind(RtpCodecKind::Audio, recvonly_init())?;
    pc.rtp_transceiver(t1)
        .expect("t1")
        .set_codec_preferences(vec![g711_red(63, "0/0"), pcmu(0)])?;
    let t2 = pc.add_transceiver_from_kind(RtpCodecKind::Audio, recvonly_init())?;
    pc.rtp_transceiver(t2)
        .expect("t2")
        .set_codec_preferences(vec![g711_red(63, "8/8"), pcma(8)])?;

    let offer = pc.create_offer(None)?;
    let m_lines = all_audio_m_lines(&offer.sdp);
    assert_eq!(m_lines.len(), 2);
    assert_eq!(m_lines[0], vec!["63", "0"]);
    assert_ne!(m_lines[1][0], "63");
    assert!(offer.sdp.contains("a=fmtp:63 0/0"));
    assert!(offer.sdp.contains(&format!("a=fmtp:{} 8/8", m_lines[1][0])));
    Ok(())
}

#[test]
fn video_red_and_rtx_remain_negotiable() -> Result<()> {
    let now = Instant::now();
    let make_pc = || -> Result<_> {
        let mut me = MediaEngine::default();
        for c in [
            codec(MIME_TYPE_VP8, 90000, 0, "", 96),
            codec("video/red", 90000, 0, "", 116),
            codec("video/rtx", 90000, 0, "apt=116", 117),
        ] {
            me.register_codec(c, RtpCodecKind::Video)?;
        }
        build_pc(me)
    };

    let mut offerer = make_pc()?;
    let mut answerer = make_pc()?;
    offerer.add_transceiver_from_kind(RtpCodecKind::Video, sendrecv_init())?;
    let (_, answer) = exchange_offer_answer(now, &mut offerer, &mut answerer)?;
    assert!(answer.sdp.contains("a=rtpmap:96 VP8/90000"));
    assert!(answer.sdp.contains("a=rtpmap:116 red/90000"));
    assert!(answer.sdp.contains("a=rtpmap:117 rtx/90000"));
    assert!(answer.sdp.contains("a=fmtp:117 apt=116"));
    Ok(())
}

#[test]
fn sender_interceptor_binds_matching_audio_red_clock_rate() -> Result<()> {
    let now = Instant::now();
    let pcmu_red = codec(MIME_TYPE_RED, 8000, 1, "0/0", 61);
    let opus_red = audio_red(63, "111/111");
    // Register PCMU RED (8 kHz) BEFORE Opus RED (48 kHz) so MIME-only fuzzy matching would err.
    let codecs = [pcmu_red, pcmu(0), opus_red.clone(), opus(111)];
    let (mut offerer, bound) = build_pc_recording_binds(audio_me(&codecs)?)?;
    let mut answerer = build_pc(audio_me(&codecs)?)?;

    offerer.add_track(audio_track("opus-red", 0xCAFE_BABE, opus_red.rtp_codec))?;
    exchange_offer_answer(now, &mut offerer, &mut answerer)?;

    let streams = bound.lock().unwrap();
    let opus_stream = streams
        .iter()
        .find(|s| s.ssrc == 0xCAFE_BABE)
        .expect("sender stream bound");
    assert_eq!(
        (opus_stream.payload_type, opus_stream.clock_rate),
        (63, 48000)
    );
    Ok(())
}

#[test]
fn remote_audio_red_without_fmtp_is_accepted() -> Result<()> {
    // RFC 2198 section 5: only sending RED needs the fmtp line, receiving it does not.
    let now = Instant::now();
    let me = || audio_me(&[opus(111), pcmu(0), audio_red(63, "111/111")]);
    let answer_formats = |offer: &str, with_preferences: bool| -> Result<(Vec<String>, String)> {
        let mut answerer = build_pc(me()?)?;
        let id = answerer.add_transceiver_from_kind(RtpCodecKind::Audio, sendrecv_init())?;
        if with_preferences {
            answerer
                .rtp_transceiver(id)
                .expect("transceiver")
                .set_codec_preferences(vec![audio_red(63, "111/111"), opus(111)])?;
        }
        answerer.set_remote_description(now, RTCSessionDescription::offer(offer.to_owned())?)?;
        let sdp = answerer.create_answer(None)?.sdp;
        Ok((audio_m_line_formats(&sdp), sdp))
    };

    let mut offerer = build_pc(audio_me(&[audio_red(62, "109/109"), opus(109), pcmu(0)])?)?;
    offerer.add_transceiver_from_kind(RtpCodecKind::Audio, sendrecv_init())?;
    let offer = offerer.create_offer(None)?.sdp;
    let without_fmtp = offer.replace("a=fmtp:62 109/109\r\n", "");
    assert_ne!(offer, without_fmtp);

    let (formats, answer) = answer_formats(&without_fmtp, false)?;
    assert_eq!(formats, vec!["62", "109", "0"]);
    assert!(answer.contains("a=fmtp:62 109/109\r\n"), "{answer}");
    let (formats, answer) = answer_formats(&without_fmtp, true)?;
    assert_eq!(formats, vec!["62", "109"]);
    assert!(answer.contains("a=fmtp:62 109/109\r\n"), "{answer}");

    // A section added later can use it, also if this one doesn't.
    let mut answerer = build_pc(me()?)?;
    let id = answerer.add_transceiver_from_kind(RtpCodecKind::Audio, sendrecv_init())?;
    answerer
        .rtp_transceiver(id)
        .expect("transceiver")
        .set_codec_preferences(vec![opus(111)])?;
    answerer.set_remote_description(now, RTCSessionDescription::offer(without_fmtp.clone())?)?;
    let answer = answerer.create_answer(None)?;
    assert_eq!(audio_m_line_formats(&answer.sdp), vec!["109"]);
    answerer.set_local_description(now, answer)?;
    answerer.add_transceiver_from_kind(RtpCodecKind::Audio, sendrecv_init())?;
    let offer = answerer.create_offer(None)?;
    assert_eq!(all_audio_m_lines(&offer.sdp)[1], vec!["62", "109", "0"]);

    // Nothing to wrap: the section has no Opus.
    let without_opus: String = without_fmtp
        .replace(" 62 109 0", " 62 0")
        .lines()
        .filter(|line| !line.contains(":109 "))
        .map(|line| format!("{line}\r\n"))
        .collect();
    assert_eq!(answer_formats(&without_opus, false)?.0, vec!["0"]);
    Ok(())
}

#[test]
fn answer_only_takes_audio_red_of_accepted_codecs() -> Result<()> {
    let now = Instant::now();
    let red = |pt, fmtp| codec(MIME_TYPE_RED, 8000, 1, fmtp, pt);
    let pcma = codec("audio/PCMA", 8000, 1, "", 8);
    let codecs = [red(61, "0/8"), red(62, "0/0"), pcmu(0), pcma];
    let mut offerer = build_pc(audio_me(&codecs)?)?;
    offerer.add_transceiver_from_kind(RtpCodecKind::Audio, sendrecv_init())?;
    let offer = offerer.create_offer(None)?;
    assert_eq!(audio_m_line_formats(&offer.sdp), vec!["61", "62", "0", "8"]);

    // Without PCMA, the RED that wraps it can't be in the answer (RFC 2198 section 5).
    let mut answerer = build_pc(audio_me(&codecs)?)?;
    let id = answerer.add_transceiver_from_kind(RtpCodecKind::Audio, sendrecv_init())?;
    answerer
        .rtp_transceiver(id)
        .expect("transceiver")
        .set_codec_preferences(vec![red(62, "0/0"), pcmu(0)])?;
    answerer.set_remote_description(now, offer)?;
    let answer = answerer.create_answer(None)?;
    assert_eq!(audio_m_line_formats(&answer.sdp), vec!["62", "0"]);
    Ok(())
}

#[test]
fn sender_interceptor_binds_primary_codec_when_red_is_declined() -> Result<()> {
    let now = Instant::now();
    let red = audio_red(63, "111/111");
    let (mut offerer, bound) =
        build_pc_recording_binds(audio_me(&[pcmu(0), opus(111), red.clone()])?)?;
    offerer.add_track(audio_track("red", 0xCAFE_BABE, red.rtp_codec))?;
    let mut answerer = build_pc(audio_me(&[pcmu(0), opus(111)])?)?;
    exchange_offer_answer(now, &mut offerer, &mut answerer)?;

    let streams = bound.lock().unwrap();
    let stream = streams
        .iter()
        .find(|stream| stream.ssrc == 0xCAFE_BABE)
        .expect("sender stream bound");
    assert_eq!((stream.payload_type, stream.clock_rate), (111, 48000));
    Ok(())
}

fn g711_red(pt: u8, fmtp: &str) -> RTCRtpCodecParameters {
    codec(MIME_TYPE_RED, 8000, 1, fmtp, pt)
}

fn pcma(pt: u8) -> RTCRtpCodecParameters {
    codec("audio/PCMA", 8000, 1, "", pt)
}

/// The payload type and fmtp line of each `audio/red` in `sdp`.
fn red_formats(sdp: &str) -> Vec<(u8, String)> {
    let pts = sdp
        .lines()
        .filter_map(|line| line.strip_prefix("a=rtpmap:")?.split_once(" red/"));
    pts.map(|(pt, _)| {
        let prefix = format!("a=fmtp:{pt} ");
        let fmtp = sdp.lines().find_map(|line| line.strip_prefix(&prefix));
        (pt.parse().unwrap(), fmtp.unwrap_or_default().to_owned())
    })
    .collect()
}

#[test]
fn payload_type_is_not_reused_for_audio_red_of_other_encodings() -> Result<()> {
    // RFC 3264 section 8.3.2: what a payload type stands for doesn't change within a session.
    let red_payload_types = |first: &str, second: &str| -> Result<(u8, u8)> {
        let registered = [
            g711_red(61, "0/8"),
            g711_red(62, "8/0"),
            g711_red(63, "0/0"),
            pcmu(0),
            pcma(8),
        ];
        let mut pc = build_pc(audio_me(&registered)?)?;
        let id = pc.add_transceiver_from_kind(RtpCodecKind::Audio, sendrecv_init())?;
        let mut offered = vec![];
        for fmtp in [first, second] {
            pc.rtp_transceiver(id)
                .expect("transceiver")
                .set_codec_preferences(vec![g711_red(63, fmtp), pcmu(0), pcma(8)])?;
            let offer = pc.create_offer(None)?;
            let red = red_formats(&offer.sdp);
            assert_eq!(red.len(), 1);
            assert_eq!(red[0].1, fmtp);
            offered.push(red[0].0);
            pc.set_local_description(Instant::now(), offer)?;
        }
        Ok((offered[0], offered[1]))
    };
    for (first, second) in [("0/0", "0/8"), ("0/8", "8/0"), ("0/8", "0/0")] {
        let (before, after) = red_payload_types(first, second)?;
        assert_ne!(before, after, "{first} and {second}");
    }
    let (before, after) = red_payload_types("0/0", "0/0")?;
    assert_eq!(before, after);
    Ok(())
}

#[test]
fn audio_red_keeps_its_payload_type_if_the_peer_recommends_another_depth() -> Result<()> {
    let now = Instant::now();
    let codecs = [audio_red(63, "111/111"), opus(111)];
    let mut offerer = build_pc(audio_me(&codecs)?)?;
    let id = offerer.add_transceiver_from_kind(RtpCodecKind::Audio, sendrecv_init())?;
    offerer
        .rtp_transceiver(id)
        .expect("transceiver")
        .set_codec_preferences(codecs.to_vec())?;
    let mut answerer = build_pc(audio_me(&codecs)?)?;
    for _ in 0..3 {
        let offer = offerer.create_offer(None)?;
        assert_eq!(audio_m_line_formats(&offer.sdp), vec!["63", "111"]);
        offerer.set_local_description(now, offer.clone())?;
        answerer.set_remote_description(now, offer)?;
        let answer = answerer.create_answer(None)?;
        answerer.set_local_description(now, answer.clone())?;
        let sdp = answer
            .sdp
            .replace("a=fmtp:63 111/111", "a=fmtp:63 111/111/111");
        assert_ne!(sdp, answer.sdp);
        offerer.set_remote_description(now, RTCSessionDescription::answer(sdp)?)?;
    }
    Ok(())
}

#[test]
fn track_with_audio_red_without_fmtp_falls_back_to_its_primary() -> Result<()> {
    let now = Instant::now();
    let registered = [pcmu(0), opus(111), audio_red(63, "111/111")];
    let (mut offerer, bound) = build_pc_recording_binds(audio_me(&registered)?)?;
    offerer.add_track(audio_track("red", 7, audio_red(63, "").rtp_codec))?;
    let mut answerer = build_pc(audio_me(&[pcmu(0), opus(111)])?)?;
    let (offer, answer) = exchange_offer_answer(now, &mut offerer, &mut answerer)?;
    assert_eq!(audio_m_line_formats(&offer.sdp), vec!["63", "111"]);
    assert_eq!(audio_m_line_formats(&answer.sdp), vec!["111"]);
    let offer = offerer.create_offer(None)?;
    assert_eq!(audio_m_line_formats(&offer.sdp), vec!["111"]);
    let bound = bound.lock().unwrap();
    assert_eq!(
        bound.iter().find(|s| s.ssrc == 7).map(|s| s.payload_type),
        Some(111)
    );
    Ok(())
}

#[test]
fn track_with_audio_red_falls_back_to_the_encodings_that_are_accepted() -> Result<()> {
    let now = Instant::now();
    for (accepted, pt) in [(pcmu(0), 0), (pcma(8), 8)] {
        let registered = [pcmu(0), pcma(8), g711_red(63, "0/8")];
        let (mut offerer, bound) = build_pc_recording_binds(audio_me(&registered)?)?;
        let red = g711_red(63, "0/8").rtp_codec;
        let id = offerer.add_track(audio_track("red", 7, red))?;
        let mut answerer = build_pc(audio_me(&[accepted])?)?;
        exchange_offer_answer(now, &mut offerer, &mut answerer)?;
        let sender = offerer
            .rtp_sender(id)
            .expect("sender")
            .get_parameters()
            .clone();
        let codecs = sender.rtp_parameters.codecs;
        assert_eq!(
            codecs.iter().map(|c| c.payload_type).collect::<Vec<_>>(),
            vec![pt]
        );
        let bound = bound.lock().unwrap();
        assert_eq!(
            bound.iter().find(|s| s.ssrc == 7).map(|s| s.payload_type),
            Some(pt)
        );
    }
    Ok(())
}

#[test]
fn preferred_audio_red_accepts_an_offer_of_some_of_its_encodings() -> Result<()> {
    let mut offerer = build_pc(audio_me(&[g711_red(62, "0/0"), pcmu(0)])?)?;
    offerer.add_transceiver_from_kind(RtpCodecKind::Audio, sendrecv_init())?;
    let offer = offerer.create_offer(None)?;
    let codecs = [g711_red(63, "0/8"), pcmu(0), pcma(8)];
    let mut answerer = build_pc(audio_me(&codecs)?)?;
    let id = answerer.add_transceiver_from_kind(RtpCodecKind::Audio, sendrecv_init())?;
    answerer
        .rtp_transceiver(id)
        .expect("transceiver")
        .set_codec_preferences(codecs.to_vec())?;
    answerer.set_remote_description(Instant::now(), offer)?;
    let answer = answerer.create_answer(None)?;
    assert_eq!(audio_m_line_formats(&answer.sdp), vec!["62", "0"]);
    assert_eq!(red_formats(&answer.sdp), vec![(62, "0/0".to_owned())]);
    Ok(())
}

#[test]
fn audio_red_without_fmtp_is_read_as_the_preferred_one() -> Result<()> {
    let codecs = [g711_red(61, "0/0"), g711_red(62, "8/8"), pcmu(0), pcma(8)];
    let mut offerer = build_pc(audio_me(&[g711_red(63, "8/8"), pcmu(0), pcma(8)])?)?;
    offerer.add_transceiver_from_kind(RtpCodecKind::Audio, sendrecv_init())?;
    let sdp = offerer
        .create_offer(None)?
        .sdp
        .replace("a=fmtp:63 8/8\r\n", "");
    // The preferences can be set before or after the offer.
    for before in [true, false] {
        let mut answerer = build_pc(audio_me(&codecs)?)?;
        let id = answerer.add_transceiver_from_kind(RtpCodecKind::Audio, sendrecv_init())?;
        let preferences = vec![g711_red(62, "8/8"), pcma(8)];
        let offer = RTCSessionDescription::offer(sdp.clone())?;
        if before {
            answerer
                .rtp_transceiver(id)
                .expect("transceiver")
                .set_codec_preferences(preferences)?;
            answerer.set_remote_description(Instant::now(), offer)?;
        } else {
            answerer.set_remote_description(Instant::now(), offer)?;
            answerer
                .rtp_transceiver(id)
                .expect("transceiver")
                .set_codec_preferences(preferences)?;
        }
        let answer = answerer.create_answer(None)?;
        assert_eq!(
            audio_m_line_formats(&answer.sdp),
            vec!["63", "8"],
            "{before}"
        );
        assert_eq!(red_formats(&answer.sdp), vec![(63, "8/8".to_owned())]);
    }
    Ok(())
}

#[test]
fn audio_red_of_another_clock_rate_is_not_negotiated() -> Result<()> {
    // RFC 2198 section 3: the offsets of the blocks count in the clock of the packet's timestamp.
    let codecs = [audio_red(63, "0/0"), pcmu(0)];
    for preferences in [false, true] {
        let mut pc = build_pc(audio_me(&codecs)?)?;
        let id = pc.add_transceiver_from_kind(RtpCodecKind::Audio, sendrecv_init())?;
        if preferences {
            pc.rtp_transceiver(id)
                .expect("transceiver")
                .set_codec_preferences(codecs.to_vec())?;
        }
        assert_eq!(audio_m_line_formats(&pc.create_offer(None)?.sdp), vec!["0"]);

        let mut offerer = build_pc(audio_me(&[pcmu(0)])?)?;
        offerer.add_transceiver_from_kind(RtpCodecKind::Audio, sendrecv_init())?;
        let sdp = offerer
            .create_offer(None)?
            .sdp
            .replace("SAVPF 0", "SAVPF 63 0")
            .replace(
                "a=rtpmap:0 ",
                "a=rtpmap:63 red/48000/2\r\na=fmtp:63 0/0\r\na=rtpmap:0 ",
            );
        pc.set_remote_description(Instant::now(), RTCSessionDescription::offer(sdp)?)?;
        assert_eq!(
            audio_m_line_formats(&pc.create_answer(None)?.sdp),
            vec!["0"]
        );
    }
    Ok(())
}

#[test]
fn second_audio_red_track_is_offered_with_its_primary_after_red_was_declined() -> Result<()> {
    let now = Instant::now();
    for (fmtp, accepted) in [("0/8", pcma(8)), ("", pcma(8)), ("0/8", pcmu(0))] {
        // This offer has one section, so the second track has to wait for the next.
        let mut peer = build_pc(audio_me(std::slice::from_ref(&accepted))?)?;
        peer.add_transceiver_from_kind(RtpCodecKind::Audio, sendrecv_init())?;
        let mut pc = build_pc(audio_me(&[pcmu(0), pcma(8), g711_red(63, "0/8")])?)?;
        for (id, ssrc) in [("first", 1), ("second", 2)] {
            pc.add_track(audio_track(id, ssrc, g711_red(63, fmtp).rtp_codec))?;
        }
        exchange_offer_answer(now, &mut peer, &mut pc)?;
        let offer = pc.create_offer(None)?;
        let expected = vec![accepted.payload_type.to_string()];
        assert_eq!(all_audio_m_lines(&offer.sdp), vec![expected; 2], "{fmtp}");
    }
    Ok(())
}
