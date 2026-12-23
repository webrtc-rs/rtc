use super::{
    Command,
    files::{Playback, Recording},
    reports::{Observer, Reports, keyframe},
};
use anyhow::{Context, Result, ensure};
use rtc::{
    data_channel::RTCDataChannelId,
    dtls::curve::named_curve::NamedCurve,
    ice::mdns::MulticastDnsMode,
    interceptor::{ReceiverReportBuilder, Registry, SenderReportBuilder, Slot},
    mdns::{MDNS_DEST_ADDR, Mdns, MdnsConfig},
    media_stream::MediaStreamTrack,
    peer_connection::{
        RTCPeerConnection, RTCPeerConnectionBuilder,
        configuration::{
            interceptor_registry::register_default_interceptors,
            media_engine::{MIME_TYPE_RED, MediaEngine},
            setting_engine::{IceSpedMode, SettingEngineBuilder},
        },
        event::{RTCDataChannelEvent, RTCErrorDetailType, RTCPeerConnectionEvent, RTCTrackEvent},
        message::RTCMessage,
        sdp::RTCSessionDescription,
        state::RTCPeerConnectionState,
        transport::{
            CandidateConfig, CandidateHostConfig, RTCIceCandidate, RTCIceCandidateInit,
            RTCIceCandidateType, RTCIceSpedOutcome,
        },
    },
    rtp::{
        codec::red::{RedPayloader, depacketize_packet},
        packetizer::{Packetizer, new_packetizer},
        sequence::new_fixed_sequencer,
    },
    rtp_transceiver::{
        RTCRtpReceiverId, RTCRtpTransceiverDirection as Dir, RTCRtpTransceiverId,
        RTCRtpTransceiverInit,
        rtp_sender::{
            RTCPFeedback, RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters,
            RTCRtpEncodingParameters, RTCRtpHeaderExtensionCapability, RtpCodecKind,
        },
    },
    sansio::Protocol,
    statistics::{StatsSelector, report::RTCStatsReportEntry},
};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::net::UdpSocket;

fn red_and_opus_pts(codecs: &[RTCRtpCodecParameters]) -> Option<(u8, u8)> {
    let find = |mime: &str| {
        codecs
            .iter()
            .find(|c| c.rtp_codec.mime_type.eq_ignore_ascii_case(mime))
            .map(|c| c.payload_type)
    };
    Some((find(MIME_TYPE_RED)?, find("audio/opus")?))
}

fn add_track(pc: &mut RTCPeerConnection, video: bool, ssrc: u32) -> Result<()> {
    pc.add_track(track("stream", &format!("track{ssrc}"), video, ssrc))?;
    Ok(())
}

fn track(stream: &str, id: &str, video: bool, ssrc: u32) -> MediaStreamTrack {
    let (kind, mime, clock_rate, channels) = if video {
        (RtpCodecKind::Video, "video/VP8", 90000, 0)
    } else {
        (RtpCodecKind::Audio, "audio/opus", 48000, 2)
    };
    MediaStreamTrack::new(
        stream.into(),
        id.into(),
        id.into(),
        kind,
        vec![
            RTCRtpEncodingParameters::default()
                .with_rtp_coding_parameters(RTCRtpCodingParameters::default().with_ssrc(ssrc))
                .with_codec(
                    RTCRtpCodec::default()
                        .with_mime_type(mime.into())
                        .with_clock_rate(clock_rate)
                        .with_channels(channels),
                ),
        ],
    )
}

/// Opus with sprop-stereo=1 and without NACK, and VP8 without RTX, each on its transceiver. In
/// `prefs_browser` under payload types that Chrome's offer does not give them, in `prefs_bundle`
/// under the same one.
fn set_preferences(pc: &mut RTCPeerConnection, case: &str) -> Result<()> {
    let (opus, vp8) = match case {
        "prefs_browser" => (100, 101),
        "prefs_bundle" => (120, 120),
        _ => (111, 96),
    };
    let feedback = RTCPFeedback::default().with_typ("transport-cc".into());
    let codecs = [
        (
            "audio/opus",
            48000,
            2,
            "minptime=10;useinbandfec=1;sprop-stereo=1",
            opus,
        ),
        ("video/VP8", 90000, 0, "", vp8),
    ];
    let ids = pc.get_transceivers().collect::<Vec<_>>();
    for (id, (mime_type, clock_rate, channels, fmtp, payload_type)) in ids.into_iter().zip(codecs) {
        pc.rtp_transceiver(id)
            .context("no transceiver")?
            .set_codec_preferences(vec![
                RTCRtpCodecParameters::default()
                    .with_rtp_codec(
                        RTCRtpCodec::default()
                            .with_mime_type(mime_type.into())
                            .with_clock_rate(clock_rate)
                            .with_channels(channels)
                            .with_sdp_fmtp_line(fmtp.into())
                            .with_rtcp_feedback(vec![feedback.clone()]),
                    )
                    .with_payload_type(payload_type),
            ])?;
    }
    Ok(())
}

/// VP8 as payload type 96 with only some RTCP feedback, on one of the transceivers.
fn set_feedback_preferences(
    pc: &mut RTCPeerConnection,
    transceiver: usize,
    feedback: &[&str],
) -> Result<()> {
    let id = pc
        .get_transceivers()
        .nth(transceiver)
        .context("no transceiver")?;
    pc.rtp_transceiver(id)
        .context("no transceiver")?
        .set_codec_preferences(vec![
            RTCRtpCodecParameters::default()
                .with_rtp_codec(
                    RTCRtpCodec::default()
                        .with_mime_type("video/VP8".into())
                        .with_clock_rate(90000)
                        .with_channels(0)
                        .with_rtcp_feedback(
                            feedback
                                .iter()
                                .map(|typ| RTCPFeedback::default().with_typ((*typ).into()))
                                .collect(),
                        ),
                )
                .with_payload_type(96),
        ])?;
    Ok(())
}

/// VP8 with the payload type H.264 is registered with, and H.264 in packetization mode 1 only,
/// each with RTX.
fn set_format_preferences(pc: &mut RTCPeerConnection) -> Result<()> {
    let h264 = "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42001f";
    let codecs = [
        ("video/VP8", "", 102),
        ("video/rtx", "apt=102", 103),
        ("video/H264", h264, 0),
        ("video/rtx", "apt=102", 0),
    ];
    let codecs = codecs.map(|(mime_type, fmtp, payload_type)| {
        RTCRtpCodecParameters::default()
            .with_rtp_codec(
                RTCRtpCodec::default()
                    .with_mime_type(mime_type.into())
                    .with_clock_rate(90000)
                    .with_channels(0)
                    .with_sdp_fmtp_line(fmtp.into()),
            )
            .with_payload_type(payload_type)
    });
    let id = pc.get_transceivers().next().context("no transceiver")?;
    pc.rtp_transceiver(id)
        .context("no transceiver")?
        .set_codec_preferences(codecs.to_vec())?;
    Ok(())
}

// A single red 64x48 VP8 keyframe with the RTP payload descriptor.
// ffmpeg -f lavfi -i color=red:size=64x48 -frames:v 1 -c:v libvpx -f ivf sample.ivf
// Skip the 32-byte file and 12-byte frame headers.
const VP8: &[u8] = &[
    0x10, 0x90, 0x3, 0x0, 0x9d, 0x1, 0x2a, 0x40, 0x0, 0x30, 0x0, 0x0, 0x47, 0x8, 0x85, 0x85, 0x88,
    0x85, 0x84, 0x88, 0x2, 0x2, 0x2, 0x75, 0xaa, 0x3, 0xf8, 0x3, 0xfa, 0x2, 0x7, 0x3b, 0x79, 0xe2,
    0xcf, 0x33, 0x1e, 0x5e, 0x0, 0xfe, 0xfd, 0x6e, 0xf3, 0xff, 0xe3, 0x99, 0x37, 0x30, 0xc4, 0xff,
    0x8e, 0x6d, 0xff, 0xf1, 0x61, 0x3c, 0xe, 0x28, 0xc8, 0xff, 0xf1, 0x51, 0x0,
];

pub(super) struct Peer {
    pub pc: RTCPeerConnection,
    pub socket: UdpSocket,
    case: String,
    video: Option<RTCRtpTransceiverId>,
    seq: u32,
    connected: bool,
    channel: Option<RTCDataChannelId>,
    state: RTCPeerConnectionState,
    opened: usize,
    /// The errors of the channels.
    errors: usize,
    closed: usize,
    messages: Vec<String>,
    responder: Option<Mdns>,
    resolved: bool,
    reports: Arc<Mutex<Reports>>,
    playback: Option<Playback>,
    recording: Option<Recording>,
    receivers: HashMap<String, RTCRtpReceiverId>,
    sources: HashMap<u32, usize>,
    rids: HashMap<String, u32>,
    /// Each track the application was told opened: [track id, stream ids].
    opens: Vec<Value>,
    video_packets: usize,
    audio_packets: usize,
    rtcp: usize,
    sent: usize,
    /// RTP datagrams that went out.
    rtp: usize,
    simulcast: bool,
    /// For `loss_browser`: media and RTX packets that arrived, and the media packets among them
    /// that were dropped before rtc saw them. For `loss_rtc` and `nack_rtc`: the media packets that did not
    /// go out, or not at first.
    arrived: [usize; 2],
    dropped: HashSet<u16>,
    /// For `red_browser` / `red_rtc`: RFC 2198 packetizer, seen `(pt, ts)` set, and counters.
    red_packetizer: Option<Box<dyn Packetizer>>,
    red_seen: HashSet<(u8, u32)>,
    red_primary: usize,
    red_recovered: usize,
    dtls: super::Dtls,
    handshake_datagrams: usize,
}

/// The JSON of what the `statistics` case compares with Chrome.
fn stats_json(entry: &RTCStatsReportEntry) -> Option<Value> {
    match entry {
        RTCStatsReportEntry::InboundRtp(stats) => serde_json::to_value(stats),
        RTCStatsReportEntry::OutboundRtp(stats) => serde_json::to_value(stats),
        RTCStatsReportEntry::RemoteInboundRtp(stats) => serde_json::to_value(stats),
        RTCStatsReportEntry::RemoteOutboundRtp(stats) => serde_json::to_value(stats),
        RTCStatsReportEntry::Codec(stats) => serde_json::to_value(stats),
        RTCStatsReportEntry::Transport(stats) => serde_json::to_value(stats),
        RTCStatsReportEntry::IceCandidatePair(stats) => serde_json::to_value(stats),
        RTCStatsReportEntry::LocalCandidate(stats) => serde_json::to_value(stats),
        _ => return None,
    }
    .ok()
}

impl Peer {
    pub async fn new(case: &str, dtls: super::Dtls, dir: &Path) -> Result<Self> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = socket.local_addr()?;
        let mut me = MediaEngine::default();
        if matches!(case, "video_only" | "reject_audio") {
            me.register_codec(
                RTCRtpCodecParameters::default()
                    .with_rtp_codec(
                        RTCRtpCodec::default()
                            .with_mime_type("video/VP8".into())
                            .with_clock_rate(90000),
                    )
                    .with_payload_type(96),
                RtpCodecKind::Video,
            )?;
        } else {
            me.register_default_codecs()?;
            if matches!(case, "red_browser" | "red_rtc") {
                me.register_codec(
                    RTCRtpCodecParameters::default()
                        .with_rtp_codec(
                            RTCRtpCodec::default()
                                .with_mime_type(MIME_TYPE_RED.into())
                                .with_clock_rate(48000)
                                .with_channels(2)
                                .with_sdp_fmtp_line("111/111".into()),
                        )
                        .with_payload_type(63),
                    RtpCodecKind::Audio,
                )?;
            }
        }
        if case.ends_with("layers") || case == "three_tracks" || case.starts_with("msid_") {
            for ext in ["mid", "rtp-stream-id", "repaired-rtp-stream-id"] {
                me.register_header_extension(
                    RTCRtpHeaderExtensionCapability::default()
                        .with_uri(format!("urn:ietf:params:rtp-hdrext:sdes:{ext}")),
                    RtpCodecKind::Video,
                    None,
                )?;
            }
        }
        let reports = Arc::new(Mutex::new(Reports::default()));
        let mut registry = if matches!(case, "reports_custom" | "sender_report") {
            Registry::new()
                .with(
                    Slot::ReceiverReport,
                    ReceiverReportBuilder::new()
                        .with_interval(Duration::from_millis(100))
                        .build(),
                )
                .with(
                    Slot::SenderReport,
                    SenderReportBuilder::new()
                        .with_interval(Duration::from_millis(100))
                        .build(),
                )
        } else {
            register_default_interceptors(Registry::new(), &mut me)?
        };
        // The wire-side observer sees generated reports. The application-side
        // observer runs after the standard feedback consumers.
        registry = registry
            .with(
                Slot::Wire.app_side(1),
                Observer {
                    counts: reports.clone(),
                    ..Default::default()
                },
            )
            .with(
                Slot::App.wire_side(1),
                Observer {
                    counts: Arc::default(),
                    deliver: true,
                    requests_only: case == "feedback",
                    ..Default::default()
                },
            );
        let mut settings = SettingEngineBuilder::new();
        if let Some((min, max)) = dtls.versions {
            settings = settings.with_dtls_version_range(min, max);
        }
        if dtls.hybrid {
            settings = settings.with_dtls_named_curves(vec![NamedCurve::X25519MlKem768]);
        }
        if dtls.sped {
            settings = settings.with_ice_sped(IceSpedMode::Negotiated);
        }
        if case.starts_with("gather_") {
            settings = settings
                .with_multicast_dns_mode(MulticastDnsMode::QueryAndGather)
                .with_multicast_dns_local_name("rtc-test.local".into())
                .with_multicast_dns_local_ip(Some(addr.ip()));
        }
        let mut pc = RTCPeerConnectionBuilder::new()
            .with_media_engine(me)
            .with_interceptor_registry(registry)
            .with_setting_engine(settings.build())
            .build(Instant::now())?;
        let cand = CandidateHostConfig::default()
            .with_base_config(
                CandidateConfig::default()
                    .with_network("udp".into())
                    .with_address(addr.ip().to_string())
                    .with_port(addr.port())
                    .with_component(1),
            )
            .new_candidate_host()?;
        pc.add_local_candidate(RTCIceCandidate::from(&cand).to_json()?)?;
        let mut video = None;
        match case {
            "disk_before" => {
                add_track(&mut pc, true, 1001)?;
                add_track(&mut pc, false, 1002)?;
            }
            "red_rtc" => {
                pc.add_track(MediaStreamTrack::new(
                    "stream".into(),
                    "track1002".into(),
                    "track1002".into(),
                    RtpCodecKind::Audio,
                    vec![
                        RTCRtpEncodingParameters::default()
                            .with_rtp_coding_parameters(
                                RTCRtpCodingParameters::default().with_ssrc(1002),
                            )
                            .with_codec(
                                RTCRtpCodec::default()
                                    .with_mime_type(MIME_TYPE_RED.into())
                                    .with_clock_rate(48000)
                                    .with_channels(2)
                                    .with_sdp_fmtp_line("111/111".into()),
                            ),
                    ],
                ))?;
            }
            "reports_custom" | "reports_default" | "sender_report" | "feedback" | "reflect_rtc"
            | "loss_rtc" | "reflect_browser" | "exact_echo" => add_track(&mut pc, true, 1001)?,
            "replace" | "replace_renegotiate" | "replace_refused" => {
                add_track(&mut pc, true, 1001)?
            }
            "prefs_rtc" | "prefs_browser" | "prefs_bundle" => {
                add_track(&mut pc, false, 1002)?;
                add_track(&mut pc, true, 1001)?;
                set_preferences(&mut pc, case)?;
            }
            "prefs_reoffer" => {
                add_track(&mut pc, true, 1001)?;
                add_track(&mut pc, true, 1003)?;
                set_feedback_preferences(&mut pc, 0, &["transport-cc"])?;
                set_feedback_preferences(&mut pc, 1, &["transport-cc"])?;
            }
            "prefs_answer" => {
                add_track(&mut pc, true, 1001)?;
                add_track(&mut pc, true, 1003)?;
                set_feedback_preferences(&mut pc, 1, &["transport-cc"])?;
            }
            "offer_new_type" | "statistics" => {
                add_track(&mut pc, true, 1001)?;
                add_track(&mut pc, false, 1002)?;
            }
            case if case.starts_with("offer_") => add_track(&mut pc, true, 1001)?,
            "prefs_formats" => {
                add_track(&mut pc, true, 1001)?;
                set_format_preferences(&mut pc)?;
            }
            "nack_rtc" => {
                let encoding = RTCRtpEncodingParameters::default()
                    .with_rtp_coding_parameters(RTCRtpCodingParameters::default().with_ssrc(1001));
                pc.add_transceiver_from_kind(
                    RtpCodecKind::Video,
                    Some(
                        RTCRtpTransceiverInit::default()
                            .with_direction(Dir::Sendonly)
                            .with_send_encodings(vec![encoding]),
                    ),
                )?;
            }
            "rtcp_rtc" => {
                pc.add_transceiver_from_kind(
                    RtpCodecKind::Video,
                    Some(RTCRtpTransceiverInit::default().with_direction(Dir::Recvonly)),
                )?;
            }
            "send_layers" => {
                let encodings = ["low", "mid", "high"]
                    .into_iter()
                    .enumerate()
                    .map(|(i, rid)| {
                        RTCRtpEncodingParameters::default()
                            .with_rtp_coding_parameters(
                                RTCRtpCodingParameters::default()
                                    .with_rid(rid.into())
                                    .with_ssrc(2001 + i as u32),
                            )
                            .with_codec(
                                RTCRtpCodec::default()
                                    .with_mime_type("video/VP8".into())
                                    .with_clock_rate(90000),
                            )
                    })
                    .collect();
                pc.add_track(MediaStreamTrack::new(
                    "stream".into(),
                    "layers".into(),
                    "layers".into(),
                    RtpCodecKind::Video,
                    encodings,
                ))?;
            }
            "before" | "single" | "hold" | "recycle" | "reverse" | "tag" | "tag_reverse" => {
                if !case.starts_with("tag") && case != "single" {
                    add_track(&mut pc, false, 1002)?;
                }
                add_track(&mut pc, true, 1001)?;
                video = pc.get_transceivers().last();
                if case.starts_with("tag") {
                    add_track(&mut pc, false, 1002)?;
                }
                if case == "before" {
                    pc.rtp_transceiver(video.unwrap()).unwrap().stop()?;
                }
            }
            "channel_rtc"
            | "close_rtc"
            | "close_browser"
            | "trickle_rtc"
            | "restart_rtc"
            | "query_rtc"
            | "gather_rtc"
            | "refused_by_browser_rtc"
            | "refused_by_rtc_rtc" => {
                pc.create_data_channel("data", None)?;
            }
            _ => {}
        }
        Ok(Self {
            pc,
            socket,
            case: case.into(),
            video,
            seq: 0,
            connected: false,
            channel: None,
            state: RTCPeerConnectionState::New,
            opened: 0,
            errors: 0,
            closed: 0,
            messages: vec![],
            responder: None,
            resolved: false,
            reports,
            playback: if case.starts_with("disk_") {
                Some(Playback::new()?)
            } else {
                None
            },
            recording: if case == "record" {
                Some(Recording::new(dir)?)
            } else {
                None
            },
            receivers: HashMap::new(),
            sources: HashMap::new(),
            rids: HashMap::new(),
            opens: vec![],
            video_packets: 0,
            audio_packets: 0,
            rtcp: 0,
            sent: 0,
            rtp: 0,
            simulcast: false,
            arrived: [0; 2],
            dropped: HashSet::new(),
            red_packetizer: None,
            red_seen: HashSet::new(),
            red_primary: 0,
            red_recovered: 0,
            dtls,
            handshake_datagrams: 0,
        })
    }

    pub fn command(&mut self, op: Command, arg: String) -> Result<Value> {
        let now = Instant::now();
        let pc = &mut self.pc;
        // Without one of its own, the peer takes the first one of the browser's offer.
        let video = self.video.or_else(|| pc.get_transceivers().next());
        match op {
            Command::Offer => {
                if arg == "restart" {
                    pc.restart_ice();
                }
                let o = pc.create_offer(None)?;
                pc.set_local_description(now, o.clone())?;
                return Ok(json!(o.sdp));
            }
            Command::Answer => {
                if self.case == "send_layers" {
                    self.simulcast = arg.contains("a=simulcast:recv low;mid;high");
                    eprintln!("Peer accepted simultaneous encodings: {}", self.simulcast);
                }
                pc.set_remote_description(now, RTCSessionDescription::answer(arg)?)?
            }
            Command::Remote => {
                let result = pc.set_remote_description(now, RTCSessionDescription::offer(arg)?);
                if let Err(err) = &result
                    && self.case == "offer_refused"
                {
                    return Ok(json!({"refused": err.to_string()}));
                }
                result?;
                if self.case == "disk_after" {
                    add_track(pc, true, 1001)?;
                    add_track(pc, false, 1002)?;
                }
                let a = pc.create_answer(None)?;
                pc.set_local_description(now, a.clone())?;
                return Ok(json!(a.sdp));
            }
            Command::Candidate => {
                if self.case.starts_with("gather_") || self.case.starts_with("query_") {
                    let name = arg.split_whitespace().nth(4).context("missing mDNS name")?;
                    ensure!(name.ends_with(".local"));
                    self.responder = Some(Mdns::new(
                        now,
                        MdnsConfig::default()
                            .with_local_names(vec![name.to_owned()])
                            .with_local_ip(self.socket.local_addr()?.ip()),
                    ));
                }
                pc.add_remote_candidate(RTCIceCandidateInit::default().with_candidate(arg))?;
            }
            Command::End => pc.add_remote_candidate(RTCIceCandidateInit::default())?,
            Command::Send | Command::Close => {
                let mut dc = pc
                    .data_channel(self.channel.context("channel not open")?)
                    .context("no channel")?;
                if matches!(op, Command::Close) {
                    dc.close()?;
                } else {
                    dc.send_text(now, arg)?;
                }
            }
            Command::Snapshot => return Ok(self.snapshot()),
            Command::Stop => pc.rtp_transceiver(video.unwrap()).unwrap().stop()?,
            Command::Hold | Command::Resume => pc
                .rtp_transceiver(video.unwrap())
                .unwrap()
                .set_direction(if matches!(op, Command::Hold) {
                    Dir::Inactive
                } else {
                    Dir::Sendrecv
                }),
            Command::New if self.case == "prefs_reoffer" => set_feedback_preferences(pc, 1, &[])?,
            Command::New => add_track(pc, true, 1003)?,
            Command::Replace => {
                // A track in another stream, sent on the same SSRC, on another SSRC, or of
                // another kind. The reply is the refusal, if any.
                let (video, ssrc) = match arg.as_str() {
                    "same" => (true, 1001),
                    "ssrc" => (true, 1003),
                    "audio" => (false, 1001),
                    _ => anyhow::bail!("unknown replacement {arg}"),
                };
                let id = pc.get_senders().next().context("no sender to replace")?;
                let mut sender = pc.rtp_sender(id).context("no sender to replace")?;
                let replacement = track("other", "camera", video, ssrc);
                return Ok(match sender.replace_track(replacement) {
                    Ok(()) => Value::Null,
                    Err(err) => json!(format!("{err:?}")),
                });
            }
            _ => unreachable!(),
        }
        Ok(Value::Null)
    }

    pub fn snapshot(&mut self) -> Value {
        let report = self.pc.get_stats(Instant::now(), StatsSelector::None);
        let stats: Vec<Value> = if self.case == "statistics" {
            report.iter().filter_map(stats_json).collect()
        } else {
            vec![]
        };
        // The loss in Chrome's reports, as in the statistics.
        let remote_lost = report
            .iter()
            .filter_map(|entry| match entry {
                RTCStatsReportEntry::RemoteInboundRtp(stream) => {
                    stream.received_rtp_stream_stats.packets_lost
                }
                _ => None,
            })
            .sum::<i64>();
        let counts = self.reports.lock().unwrap();
        json!({"video":self.video_packets,"audio":self.audio_packets,"rtcp":self.rtcp,
            "tracks":self.receivers.len(),"opens":self.opens,"sources":self.sources,"rids":self.rids,"sent":self.sent,"rtp":self.rtp,
            "dropped":self.dropped.len(),"recovered":counts.recovered.len(),"nacks":counts.nacks,"lateNacks":counts.late_nacks,
            "reportedLost":self.sources.keys().filter_map(|ssrc| counts.reported_lost.get(ssrc)).sum::<i32>(),"remoteLost":remote_lost,"stats":stats,
            "redPrimary":self.red_primary,"redRecovered":self.red_recovered,
            "sr":counts.sr,"rr":counts.rr,"inboundSR":counts.inbound_sr,"requests":counts.requests,
            "connected":self.connected,"state":self.state.to_string(),"opened":self.opened,"errors":self.errors,"closed":self.closed,"messages":self.messages,"resolved":self.resolved})
    }

    pub fn finish(&mut self) -> Result<()> {
        if self.connected || self.responder.is_some() {
            let stats = self.pc.get_stats(Instant::now(), StatsSelector::None);
            let transport = stats.transport().context("no transport")?;
            let tls_version = transport.tls_version.as_deref().unwrap_or_default();
            eprintln!("DTLS {tls_version} {:?}", transport.dtls_cipher);
            ensure!(tls_version == self.dtls.expected(), "DTLS version");
            let selected = transport.selected_candidate_pair_id.as_deref();
            if self.dtls.sped {
                let sctp = self.pc.sctp().context("no SCTP transport")?;
                let outcome = sctp.transport().ice_sped_outcome();
                ensure!(outcome == RTCIceSpedOutcome::Embedded, "SPED {outcome:?}");
            }
            let pair = stats
                .candidate_pairs()
                .find(|p| Some(p.stats.id.as_str()) == selected)
                .context("no selected pair")?;
            let Some(RTCStatsReportEntry::RemoteCandidate(remote)) =
                stats.get(&pair.remote_candidate_id)
            else {
                anyhow::bail!("no remote candidate")
            };
            eprintln!("Selected remote type {:?}", remote.candidate_type);
            // mDNS and trickle cases must use the signaled candidate, not one
            // learned from Chrome's connectivity checks.
            let signaled = self.responder.is_some() || self.case.starts_with("trickle_");
            ensure!(
                !signaled || remote.candidate_type == RTCIceCandidateType::Host,
                "signaled candidate bypassed via {:?}",
                remote.candidate_type
            );
        }
        if let Some(recording) = self.recording.take() {
            recording.check()?;
        }
        self.pc.close(Instant::now())?;
        Ok(())
    }

    pub async fn drain(&mut self) -> Result<()> {
        loop {
            let mut progress = false;
            while let Some(event) = self.pc.poll_event() {
                progress = true;
                match event {
                    RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnOpen(init)) => {
                        self.opens.push(json!([init.track_id, init.stream_ids]));
                        self.receivers.insert(init.track_id, init.receiver_id);
                    }
                    RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                        eprintln!("rtc {state:?}");
                        self.connected = state == RTCPeerConnectionState::Connected;
                        self.state = state;
                    }
                    RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) => {
                        let dc = self.pc.data_channel(id).context("missing channel")?;
                        ensure!(dc.label() == "data");
                        self.opened += 1;
                        self.channel = Some(id);
                    }
                    RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnError(event)) => {
                        let detail = event.error.error_detail;
                        ensure!(detail == RTCErrorDetailType::SctpFailure, "{}", event.error);
                        self.errors += 1
                    }
                    RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnClose(_)) => {
                        self.closed += 1
                    }
                    _ => {}
                }
            }
            while let Some(msg) = self.pc.poll_read() {
                progress = true;
                match msg.message {
                    RTCMessage::RtpPacket(track, mut packet) => {
                        let id = *self
                            .receivers
                            .get(&track)
                            .context("RTP before track opened")?;
                        let mut receiver = self.pc.rtp_receiver(id).context("missing receiver")?;
                        let video = receiver.track().kind() == RtpCodecKind::Video;
                        let ssrc = packet.header.ssrc;
                        *self.sources.entry(ssrc).or_default() += 1;
                        if self.dropped.contains(&packet.header.sequence_number) {
                            let mut counts = self.reports.lock().unwrap();
                            counts.recovered.insert(packet.header.sequence_number);
                        }
                        if let Some(rid) = receiver.track().rid(ssrc) {
                            let previous = self.rids.insert(rid.to_string(), ssrc);
                            ensure!(
                                previous.is_none_or(|old| old == ssrc),
                                "RID changed primary SSRC"
                            );
                        }
                        if self.case == "exact_echo" {
                            ensure!(packet.payload.as_ref() == VP8, "altered RTP payload");
                        }
                        if video {
                            self.video_packets += 1;
                        } else {
                            self.audio_packets += 1;
                            if self.case == "red_browser" {
                                let (red_pt, opus_pt) = red_and_opus_pts(
                                    &receiver.get_parameters().rtp_parameters.codecs,
                                )
                                .context("missing negotiated audio/red or audio/opus")?;
                                ensure!(
                                    packet.header.payload_type == red_pt,
                                    "expected RED PT {red_pt}, got {}",
                                    packet.header.payload_type
                                );
                                for block in depacketize_packet(&packet)? {
                                    if block.payload_type != opus_pt
                                        || !self
                                            .red_seen
                                            .insert((block.payload_type, block.timestamp))
                                    {
                                        continue;
                                    }
                                    ensure!(!block.payload.is_empty(), "empty Opus RED block");
                                    if block.is_primary {
                                        self.red_primary += 1;
                                    } else {
                                        self.red_recovered += 1;
                                    }
                                }
                            }
                        }
                        if let Some(rec) = &mut self.recording {
                            rec.push(video, &packet)?;
                        }
                        if self.case == "reflect_browser" {
                            let id = self.pc.get_senders().next().context("reflect sender")?;
                            let mut sender = self.pc.rtp_sender(id).context("reflect sender")?;
                            packet.header.ssrc = 1001;
                            packet.header.extension = false;
                            packet.header.extensions.clear();
                            packet.header.payload_type = sender
                                .get_parameters()
                                .rtp_parameters
                                .codecs
                                .iter()
                                .find(|c| c.rtp_codec.mime_type.eq_ignore_ascii_case("video/vp8"))
                                .context("VP8")?
                                .payload_type;
                            sender.write_rtp(Instant::now(), packet)?;
                        }
                    }
                    RTCMessage::RtcpPacket(track, packets) => {
                        if self.case == "feedback" {
                            ensure!(
                                track == "track1001"
                                    && !packets.is_empty()
                                    && packets.iter().all(|p| keyframe(p.as_ref())),
                                "wrong feedback or track {track}"
                            );
                        }
                        self.rtcp += 1;
                    }
                    RTCMessage::DataChannelMessage(id, data) => {
                        let text = String::from_utf8(data.data.to_vec())?;
                        ensure!(self.messages.len() < 32 && self.closed == 0);
                        if !self.case.starts_with("close_") && !self.case.ends_with("_rtc") {
                            self.pc
                                .data_channel(id)
                                .context("missing echo channel")?
                                .send_text(Instant::now(), text.clone())?;
                        }
                        self.messages.push(text);
                    }
                    _ => {}
                }
            }
            while let Some(mut packet) = self.pc.poll_write() {
                progress = true;
                let addr = packet.transport.peer_addr;
                if addr == MDNS_DEST_ADDR {
                    if let Some(responder) = self.responder.as_mut() {
                        let local = "127.0.0.1:5353".parse()?;
                        packet.transport.local_addr = local;
                        packet.transport.peer_addr = local;
                        responder.handle_read(packet)?;
                        if let Some(mut answer) = responder.poll_write() {
                            answer.transport.local_addr = local;
                            answer.transport.peer_addr = local;
                            self.pc.handle_read(answer)?;
                            self.resolved = true;
                        }
                    }
                } else if addr.ip().is_loopback() {
                    // Version 2, and not RTCP (RFC 5761 section 4), whose headers are readable.
                    let is_rtp = matches!(packet.message[..], [128..192, payload_type, ..] if !(64..96).contains(&(payload_type & 0x7f)));
                    if is_rtp {
                        self.rtp += 1;
                    }
                    // For `red_rtc`, drop every 5th outbound RED RTP packet after warmup so Chrome
                    // must recover lost Opus frames from the redundant blocks we send.
                    let drop_outbound_red = self.case == "red_rtc"
                        && is_rtp
                        && self.rtp > 5
                        && self.rtp.is_multiple_of(5);
                    if !self.is_lost_handshake(&packet.message)
                        && !self.is_lost_video(&packet.message)
                        && !drop_outbound_red
                    {
                        self.socket.send_to(&packet.message, addr).await?;
                    }
                }
            }
            if !progress {
                return Ok(());
            }
        }
    }
    pub fn media(&mut self, now: Instant) -> Result<()> {
        let pc = &mut self.pc;
        if !self.connected || self.case == "reflect_browser" {
            return Ok(());
        }
        self.seq += 1;
        let seq = self.seq;
        let ids = pc.get_senders().collect::<Vec<_>>();
        for id in ids {
            let Some(mut sender) = pc.rtp_sender(id) else {
                continue;
            };
            let Some(ssrc) = sender.track().ssrcs().next() else {
                continue;
            };
            let video = ssrc != 1002;
            if video && self.playback.is_none() && !seq.is_multiple_of(5) {
                continue;
            }
            if self.case == "red_rtc" {
                let Some((red_pt, opus_pt)) =
                    red_and_opus_pts(&sender.get_parameters().rtp_parameters.codecs)
                else {
                    continue;
                };
                if self.red_packetizer.is_none() {
                    let payloader = RedPayloader::new(opus_pt)?.with_depth(2);
                    self.red_packetizer = Some(Box::new(new_packetizer(
                        now,
                        1200,
                        red_pt,
                        ssrc,
                        Box::new(payloader),
                        Box::new(new_fixed_sequencer(1)),
                        48000,
                    )));
                }
                let packetizer = self.red_packetizer.as_mut().unwrap();
                let opus = bytes::Bytes::from_static(&[0xf8, 0xff, 0xfe]);
                for pkt in packetizer.packetize(now, &opus, 960)? {
                    sender.write_rtp(now, pkt)?;
                    self.sent += 1;
                }
                continue;
            }
            let Some(pt) = sender
                .get_parameters()
                .rtp_parameters
                .codecs
                .iter()
                .find(|c| {
                    c.rtp_codec.mime_type.eq_ignore_ascii_case(if video {
                        "video/vp8"
                    } else {
                        "audio/opus"
                    })
                })
                .map(|c| c.payload_type)
            else {
                continue;
            };
            if let Some(disk) = &mut self.playback {
                for mut p in disk.packets(now, seq, video)? {
                    p.header.payload_type = pt;
                    sender.write_rtp(now, p)?;
                }
                continue;
            }
            let mut p = rtc::rtp::Packet::default();
            p.header.version = 2;
            p.header.ssrc = ssrc;
            p.header.payload_type = pt;
            p.header.sequence_number = if video { seq / 5 } else { seq } as u16;
            if self.case == "statistics" {
                // Wraps soon, so that it is not the number of packets.
                p.header.sequence_number = p.header.sequence_number.wrapping_add(65_500);
            }
            p.header.timestamp = seq * if video { 1800 } else { 960 };
            p.header.marker = video;

            // One VP8 frame every 100 ms and 20 ms Opus silence packets.
            p.payload = bytes::Bytes::from_static(if video { VP8 } else { &[0xf8, 0xff, 0xfe] });
            if self.case == "send_layers" {
                let params = sender.get_parameters();
                let extension = |suffix: &str| {
                    params
                        .rtp_parameters
                        .header_extensions
                        .iter()
                        .find(|ext| ext.uri.ends_with(suffix))
                        .map(|ext| ext.id as u8)
                        .context("missing negotiated video extension")
                };
                // A single bundled video section uses MID 0. A peer declining
                // simulcast receives only the first encoding.
                p.header
                    .set_extension(extension(":mid")?, bytes::Bytes::from_static(b"0"))?;
                let rid_id = extension(":rtp-stream-id")?;
                let layers = if self.simulcast { 3 } else { 1 };
                for (i, rid) in ["low", "mid", "high"].into_iter().take(layers).enumerate() {
                    let mut packet = p.clone();
                    packet.header.ssrc = 2001 + i as u32;
                    if self.simulcast {
                        packet
                            .header
                            .set_extension(rid_id, bytes::Bytes::from_static(rid.as_bytes()))?;
                    }
                    sender.write_rtp(now, packet)?;
                    self.sent += 1;
                }
            } else {
                sender.write_rtp(now, p)?;
                self.sent += 1;
            }
        }
        Ok(())
    }

    /// In a lossy case, loses one datagram in three until rtc is connected. With SPED those are the
    /// connectivity checks.
    fn is_lost_handshake(&mut self, data: &[u8]) -> bool {
        let carries_it = matches!(data, [20..=63, ..]) || self.dtls.sped;
        if !self.dtls.lossy || self.connected || !carries_it {
            return false;
        }
        self.handshake_datagrams += 1;
        self.handshake_datagrams % 3 == 1
    }

    /// Lose one media packet in eight, and one retransmission in four, so that some packets have to
    /// be requested more than once. The headers are readable, and the only media is one video
    /// track: what does not have the SSRC of the track is RTX.
    fn is_lost(&mut self, data: &[u8]) -> bool {
        let [first @ 128..192, payload_type, a, b, _, _, _, _, ssrc @ ..] = data else {
            return false;
        };
        let Some(ssrc) = ssrc.first_chunk() else {
            return false;
        };
        if (64..96).contains(&(payload_type & 0x7f))
            || self.sources.is_empty()
            || (self.case == "red_browser" && first & 0x20 != 0)
        {
            return false;
        }
        let is_media = self.sources.contains_key(&u32::from_be_bytes(*ssrc));
        let arrived = &mut self.arrived[usize::from(!is_media)];
        *arrived += 1;
        let is_lost = arrived.is_multiple_of(if is_media { 8 } else { 4 });
        if is_lost && is_media {
            self.dropped.insert(u16::from_be_bytes([*a, *b]));
        }
        is_lost
    }

    /// In `loss_rtc`, one video packet in eight never reaches Chrome, however often it is sent again.
    /// In `nack_rtc` it is only lost the first time.
    fn is_lost_video(&mut self, data: &[u8]) -> bool {
        let [128..192, payload_type, a, b, _, _, _, _, 0, 0, 3, 0xe9, ..] = data else {
            return false;
        };
        let number = u16::from_be_bytes([*a, *b]);
        if (64..96).contains(&(payload_type & 0x7f)) || !number.is_multiple_of(8) {
            return false;
        }
        match self.case.as_str() {
            "loss_rtc" => {
                self.dropped.insert(number);
                true
            }
            "nack_rtc" => self.dropped.insert(number),
            _ => false,
        }
    }

    pub fn receive(&mut self, data: &[u8], peer_addr: std::net::SocketAddr) -> Result<()> {
        use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
        ensure!(peer_addr.ip().is_loopback());
        if self.is_lost_handshake(data)
            || matches!(self.case.as_str(), "loss_browser" | "red_browser") && self.is_lost(data)
        {
            return Ok(());
        }
        self.pc.handle_read(TaggedBytesMut::new(
            Instant::now(),
            TransportContext::new(self.socket.local_addr()?, peer_addr, TransportProtocol::UDP),
            data.into(),
        ))?;
        Ok(())
    }
}

mod native;
