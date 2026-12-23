use anyhow::Result;
use bytes::BytesMut;
use clap::Parser;
use env_logger::Target;
use log::{debug, error, trace};
use rtc::interceptor::{
    Attribute, Interceptor, Packet, StreamInfo, TaggedInterceptorEvent, TaggedPacket,
};
use rtc::interceptor::{Registry, Slot};
use rtc::peer_connection::RTCPeerConnectionBuilder;
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::interceptor_registry::register_default_interceptors;
use rtc::peer_connection::configuration::media_engine::{
    MIME_TYPE_OPUS, MIME_TYPE_VP8, MediaEngine,
};
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::event::RTCTrackEvent;
use rtc::peer_connection::event::{RTCEvent, RTCPeerConnectionEvent, TaggedRTCEvent};
use rtc::peer_connection::message::TaggedRTCMessage;
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::peer_connection::state::RTCPeerConnectionState;
use rtc::peer_connection::transport::RTCDtlsRole;
use rtc::peer_connection::transport::RTCIceServer;
use rtc::peer_connection::transport::{CandidateConfig, CandidateHostConfig, RTCIceCandidate};
use rtc::rtcp::payload_feedbacks::full_intra_request::FullIntraRequest;
use rtc::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use rtc::rtp_transceiver::rtp_sender::RTCRtpCodecParameters;
use rtc::rtp_transceiver::rtp_sender::RtpCodecKind;
use rtc::sansio::Protocol;
use rtc::shared::error::Error;
use rtc::shared::marshal::Marshal;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use signal;
use std::collections::{HashMap, VecDeque};
use std::fs::OpenOptions;
use std::io::Write;
use std::str::FromStr;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc::channel;

const DEFAULT_TIMEOUT_DURATION: Duration = Duration::from_secs(86400); // 1 day

// ============================================================================
// RTCP Forwarder Interceptor
// ============================================================================

/// Builder for the [`RtcpForwarderInterceptor`].
#[derive(Default)]
struct RtcpForwarderBuilder;

impl RtcpForwarderBuilder {
    /// Create a new registry.
    pub fn new() -> Self {
        Self
    }

    /// Build the interceptor.
    pub fn build(self) -> RtcpForwarderInterceptor {
        RtcpForwarderInterceptor {
            read_queue: VecDeque::new(),
            write_queue: VecDeque::new(),
        }
    }
}

/// Passes inbound keyframe requests — PLI and FIR — on to the application, and drops every other
/// inbound RTCP packet.
///
/// # Why a forwarder wants exactly this
///
/// The rest of the inbound RTCP is for the interceptors: a receiver report feeds the sender
/// statistics, a NACK is answered by the responder, transport-wide feedback drives the bandwidth
/// estimate. Handing all of that to the application would give it a stream of control traffic it
/// cannot act on, mixed in with its media.
///
/// A keyframe request is the exception. It is about a stream this program is only relaying, so the
/// only thing that can answer it is the application — which knows where the publisher is. That is
/// what the PLI loop below does on a timer today; with this interceptor it could do it when
/// somebody actually asks.
///
/// # Where it belongs
///
/// **Last**, so every interceptor that reads RTCP has already seen the whole of it before this one
/// narrows it down.
///
/// What it keeps, it marks with [`Attribute::DeliverToApplication`]; without that the terminus
/// drops it like any other inbound RTCP. Re-emitting a copy would not work — on the belt, a packet
/// an interceptor emits rejoins the list *behind* itself, so there is no position from which to
/// forward past the end of the chain. Marking is what gets past it, and it keeps the judgement
/// per-packet: everything this does not mark still stops at the terminus, which is the point.
struct RtcpForwarderInterceptor {
    read_queue: VecDeque<TaggedPacket>,
    write_queue: VecDeque<TaggedPacket>,
}

/// Whether an RTCP packet is a request for a keyframe.
fn is_keyframe_request(packet: &Box<dyn rtc::rtcp::Packet>) -> bool {
    let payload = packet.as_any();
    payload.is::<PictureLossIndication>() || payload.is::<FullIntraRequest>()
}

impl Protocol<TaggedPacket, TaggedPacket, TaggedInterceptorEvent> for RtcpForwarderInterceptor {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = TaggedInterceptorEvent;
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, mut msg: TaggedPacket) -> Result<(), Self::Error> {
        if let Packet::Rtcp(packets) = &msg.message.packet {
            let requests: Vec<Box<dyn rtc::rtcp::Packet>> = packets
                .iter()
                .filter(|packet| is_keyframe_request(packet))
                .cloned()
                .collect();
            if requests.is_empty() {
                // Not the application's business, and the interceptors have already acted on it.
                return Ok(());
            }
            msg.message.packet = Packet::Rtcp(requests);
            // Inbound RTCP stops at the terminus unless something vouches for it. This is that.
            msg.message.add(Attribute::DeliverToApplication);
        }
        self.read_queue.push_back(msg);
        Ok(())
    }

    fn poll_read(&mut self) -> Option<Self::Rout> {
        self.read_queue.pop_front()
    }

    fn handle_write(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
        self.write_queue.push_back(msg);
        Ok(())
    }

    fn poll_write(&mut self) -> Option<Self::Wout> {
        self.write_queue.pop_front()
    }
}

impl Interceptor for RtcpForwarderInterceptor {
    fn bind_local_stream(&mut self, _info: &StreamInfo) {}
    fn unbind_local_stream(&mut self, _info: &StreamInfo) {}
    fn bind_remote_stream(&mut self, _info: &StreamInfo) {}
    fn unbind_remote_stream(&mut self, _info: &StreamInfo) {}
}

#[derive(Parser)]
#[command(name = "rtp-forwarder")]
#[command(author = "Rusty Rain <y@liu.mx>")]
#[command(version = "0.1.0")]
#[command(about = "An example of RTP forwarder")]
struct Cli {
    #[arg(short, long)]
    debug: bool,
    #[arg(short, long, default_value_t = format!("INFO"))]
    log_level: String,
    #[arg(short, long, default_value_t = format!(""))]
    input_sdp_file: String,
    #[arg(short, long, default_value_t = format!(""))]
    output_log_file: String,
    /// The versions of DTLS to allow.
    #[arg(long, value_enum, default_value_t)]
    dtls: signal::DtlsVersions,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let dtls = cli.dtls;
    let input_sdp_file = cli.input_sdp_file;
    let output_log_file = cli.output_log_file;
    let log_level = log::LevelFilter::from_str(&cli.log_level)?;

    if cli.debug {
        env_logger::Builder::new()
            .target(if !output_log_file.is_empty() {
                Target::Pipe(Box::new(
                    OpenOptions::new()
                        .create(true)
                        .write(true)
                        .truncate(true)
                        .open(output_log_file)?,
                ))
            } else {
                Target::Stdout
            })
            .format(|buf, record| {
                writeln!(
                    buf,
                    "{}:{} [{}] {} - {}",
                    record.file().unwrap_or("unknown"),
                    record.line().unwrap_or(0),
                    record.level(),
                    chrono::Local::now().format("%H:%M:%S.%6f"),
                    record.args()
                )
            })
            .filter(None, log_level)
            .init();
    }

    // Wait for the offer to be pasted
    println!("Paste your offer here:");
    let line = if input_sdp_file.is_empty() {
        signal::must_read_stdin()?
    } else {
        std::fs::read_to_string(&input_sdp_file)?
    };
    let desc_data = signal::decode(line.as_str())?;
    let offer = serde_json::from_str::<RTCSessionDescription>(&desc_data)?;
    println!("Offer received: {}", offer);

    // Prepare UDP forwarder connections
    let audio_socket = UdpSocket::bind("127.0.0.1:0").await?;
    audio_socket.connect("127.0.0.1:4000").await?;
    println!("Audio will be forwarded to 127.0.0.1:4000");

    let video_socket = UdpSocket::bind("127.0.0.1:0").await?;
    video_socket.connect("127.0.0.1:4002").await?;
    println!("Video will be forwarded to 127.0.0.1:4002");

    // Run the peer connection with event loop
    run_peer_connection(offer, audio_socket, video_socket, dtls).await?;

    Ok(())
}

async fn run_peer_connection(
    offer: RTCSessionDescription,
    audio_socket: UdpSocket,
    video_socket: UdpSocket,
    dtls: signal::DtlsVersions,
) -> Result<()> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let local_addr = socket.local_addr()?;

    let setting_engine = SettingEngineBuilder::new()
        .with_dtls_version_range(dtls.min_version(), dtls.max_version())
        .with_answering_dtls_role(RTCDtlsRole::Server)
        .build();

    let mut media_engine = MediaEngine::default();

    // Register VP8 codec for video
    media_engine.register_codec(
        RTCRtpCodecParameters::default()
            .with_rtp_codec(
                rtc::rtp_transceiver::rtp_sender::RTCRtpCodec::default()
                    .with_mime_type(MIME_TYPE_VP8.to_string())
                    .with_clock_rate(90000)
                    .with_channels(0),
            )
            .with_payload_type(96),
        RtpCodecKind::Video,
    )?;

    // Register Opus codec for audio
    media_engine.register_codec(
        RTCRtpCodecParameters::default()
            .with_rtp_codec(
                rtc::rtp_transceiver::rtp_sender::RTCRtpCodec::default()
                    .with_mime_type(MIME_TYPE_OPUS.to_string())
                    .with_clock_rate(48000)
                    .with_channels(2),
            )
            .with_payload_type(111),
        RtpCodecKind::Audio,
    )?;

    // Inbound RTCP is for the interceptors by default; a keyframe request is about a stream this
    // program only relays, so the application has to see that one.
    let registry = Registry::new();

    // Use the default set of Interceptors
    let registry = register_default_interceptors(registry, &mut media_engine)?;

    // Closest to the application, so every interceptor has already seen the whole of the inbound
    // RTCP before this one narrows it to keyframe requests.
    let registry = registry.with(Slot::App.wire_side(1), RtcpForwarderBuilder::new().build());

    let config = RTCConfigurationBuilder::new()
        .with_ice_servers(vec![
            RTCIceServer::default().with_urls(vec!["stun:stun.l.google.com:19302".to_string()]),
        ])
        .build();

    let mut peer_connection = RTCPeerConnectionBuilder::new()
        .with_configuration(config)
        .with_setting_engine(setting_engine)
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .build(Instant::now())?;

    // Add transceivers for receiving audio and video
    peer_connection.add_transceiver_from_kind(RtpCodecKind::Audio, None)?;
    peer_connection.add_transceiver_from_kind(RtpCodecKind::Video, None)?;

    peer_connection.set_remote_description(Instant::now(), offer)?;

    let candidate = CandidateHostConfig::default()
        .with_base_config(
            CandidateConfig::default()
                .with_network("udp".to_owned())
                .with_address(local_addr.ip().to_string())
                .with_port(local_addr.port())
                .with_component(1),
        )
        .new_candidate_host()?;
    let local_candidate_init = RTCIceCandidate::from(&candidate).to_json()?;
    peer_connection.add_local_candidate(local_candidate_init)?;

    let answer = peer_connection.create_answer(None)?;
    peer_connection.set_local_description(Instant::now(), answer.clone())?;

    println!("RTP forwarder listening on {}...", socket.local_addr()?);

    // Output the answer
    let json_str = serde_json::to_string(&answer)?;
    let b64 = signal::encode(&json_str);
    println!("\nPaste this answer in your browser:\n{}\n", b64);

    let (_event_tx, mut event_rx) = channel::<RTCEvent>(8);

    let mut buf = vec![0; 2000];
    let mut pli_last_sent = Instant::now();
    let mut ssrc2kind: HashMap<u32, RtpCodecKind> = HashMap::new(); // track ssrc -> kind
    let audio_payload_type = 111u8;
    let video_payload_type = 96u8;

    println!("Press Ctrl-C to stop");

    // Event loop
    // One listener for the whole loop: a SIGINT that arrives while the loop is busy outside
    // `select!` is lost by a listener created anew in each `select!`.
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    'EventLoop: loop {
        while let Some(msg) = peer_connection.poll_write() {
            match socket.send_to(&msg.message, msg.transport.peer_addr).await {
                Ok(n) => {
                    trace!(
                        "socket write to {} with {} bytes",
                        msg.transport.peer_addr, n
                    );
                }
                Err(err) => {
                    error!("socket write error: {}", err);
                }
            }
        }

        while let Some(event) = peer_connection.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                    println!("Peer Connection State: {}", state);
                    if state == RTCPeerConnectionState::Failed {
                        println!("Connection failed, exiting...");
                        break 'EventLoop;
                    } else if state == RTCPeerConnectionState::Connected {
                        println!("Connection established!");
                    }
                }
                RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnOpen(init)) => {
                    println!(
                        "OnTrack::OnOpen - receiver_id: {:?}, track_id: {}",
                        init.receiver_id, init.track_id
                    );

                    if let Some(receiver) = peer_connection.rtp_receiver(init.receiver_id) {
                        let track = receiver.track();
                        println!(
                            "Track kind: {}, codec: {}",
                            track.kind(),
                            track
                                .codec(
                                    track
                                        .ssrcs()
                                        .next()
                                        .ok_or(Error::ErrRTPReceiverForSSRCTrackStreamNotFound)?,
                                )
                                .ok_or(Error::ErrCodecNotFound)?
                                .mime_type
                        );
                        ssrc2kind.insert(
                            track
                                .ssrcs()
                                .last()
                                .ok_or(Error::ErrRTPReceiverForSSRCTrackStreamNotFound)?,
                            track.kind(),
                        );
                    }
                }
                RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnEnded(_track_id)) => {}
                _ => {}
            }
        }

        // Poll for incoming RTP/RTCP packets from tracks
        while let Some(TaggedRTCMessage { message, .. }) = peer_connection.poll_read() {
            match message {
                rtc::peer_connection::message::RTCMessage::RtpPacket(_track_id, mut rtp_packet) => {
                    // Determine which socket to forward to based on payload type

                    let kind = ssrc2kind
                        .get(&rtp_packet.header.ssrc)
                        .ok_or(Error::ErrTrackNotExisted)?;

                    // Determine type based on original payload type
                    let target_socket = if kind == &RtpCodecKind::Video {
                        rtp_packet.header.payload_type = video_payload_type;
                        &video_socket
                    } else {
                        rtp_packet.header.payload_type = audio_payload_type;
                        &audio_socket
                    };

                    // Marshal and forward the RTP packet
                    let mut marshal_buf = vec![0u8; 1500];
                    if let Ok(n) = rtp_packet.marshal_to(&mut marshal_buf) {
                        if let Err(err) = target_socket.send(&marshal_buf[..n]).await {
                            if !err.to_string().contains("Connection refused") {
                                error!("Forward {} error: {}", kind, err);
                            }
                        } else {
                            trace!("Forwarded {} packet, {} bytes", kind, n);
                        }
                    }
                }
                rtc::peer_connection::message::RTCMessage::RtcpPacket(track_id, rtcp_packets) => {
                    // The forwarder passes nothing but keyframe requests, so anything arriving
                    // here is a viewer asking for one. A real forwarder would relay it to
                    // whoever is publishing the stream; this one has only the publisher it is
                    // already asking on a timer below, so it just says so.
                    debug!(
                        "Received {} keyframe request(s) for track {}",
                        rtcp_packets.len(),
                        track_id
                    );
                }
                rtc::peer_connection::message::RTCMessage::DataChannelMessage(_, _) => {}
                _ => {}
            }
        }

        // Poll peer_connection to get next timeout
        let eto = peer_connection
            .poll_timeout()
            .unwrap_or(Instant::now() + DEFAULT_TIMEOUT_DURATION);

        let delay_from_now = eto
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::from_secs(0));
        if delay_from_now.is_zero() {
            peer_connection.handle_timeout(Instant::now())?;
            continue;
        }

        let timer = tokio::time::sleep(delay_from_now);
        tokio::pin!(timer);

        tokio::select! {
                    biased;

                    _ = &mut ctrl_c => {
                        println!("\nCtrl-C received, shutting down...");
                        break 'EventLoop;
                    }
                    res = event_rx.recv() => {
                        match res {
                            Some(event) => {
                                peer_connection.handle_event(TaggedRTCEvent::new(Instant::now(), event))?;
                            }
                            None => {
                                eprintln!("event_rx closed");
                                break 'EventLoop;
                            }
                        }
                    }
                    _ = timer.as_mut() => {
                        let now = Instant::now();
                        peer_connection.handle_timeout(now)?;

                        if now > pli_last_sent + Duration::from_secs(3) {
                            // Send a PLI on an interval so that the publisher is pushing a keyframe every rtcpPLIInterval
                            // This is a temporary fix until we implement incoming RTCP events,
                            // then we would push a PLI only when a viewer requests it
                            for (ssrc, kind) in &ssrc2kind {
                                debug!("Sending PLI for {} track (SSRC: {})", kind, ssrc);
                                let receiver_ids: Vec<_> = peer_connection.get_receivers().collect();
                                for receiver_id in receiver_ids {
                                    if let Some(mut rtp_receiver) = peer_connection.rtp_receiver(receiver_id) {
                                        let _ = rtp_receiver.write_rtcp(Instant::now(), vec![Box::new(PictureLossIndication::default()
        .with_sender_ssrc(0)
        .with_media_ssrc(*ssrc))]);
                                    }
                                }
                            }

                            pli_last_sent = now;
                        }
                    }
                    res = socket.recv_from(&mut buf) => {
                        match res {
                            Ok((n, peer_addr)) => {
                                trace!("socket read {} bytes from {}", n, peer_addr);
                                peer_connection.handle_read(TaggedBytesMut::new(Instant::now(), TransportContext::new(local_addr, peer_addr, TransportProtocol::UDP), BytesMut::from(&buf[..n])))?;
                            }
                            Err(err) => {
                                eprintln!("socket read error {}", err);
                                break 'EventLoop;
                            }
                        }
                    }
                }
    }

    peer_connection.close(Instant::now())?;
    println!("Event loop exited");
    Ok(())
}
