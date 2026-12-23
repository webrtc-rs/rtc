use anyhow::Result;
use bytes::BytesMut;
use clap::Parser;
use env_logger::Target;
use log::{debug, error, trace};
use rtc::interceptor::Registry;
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::RTCPeerConnectionBuilder;
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::interceptor_registry::register_default_interceptors;
use rtc::peer_connection::configuration::media_engine::{MIME_TYPE_VP8, MediaEngine};
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::event::RTCPeerConnectionEvent;
use rtc::peer_connection::event::RTCTrackEvent;
use rtc::peer_connection::message::{RTCMessage, TaggedRTCMessage};
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::peer_connection::state::RTCIceConnectionState;
use rtc::peer_connection::state::RTCPeerConnectionState;
use rtc::peer_connection::transport::RTCDtlsRole;
use rtc::peer_connection::transport::RTCIceServer;
use rtc::peer_connection::transport::{CandidateConfig, CandidateHostConfig, RTCIceCandidate};
use rtc::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpHeaderExtensionCapability, RtpCodecKind,
};
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodecParameters, RTCRtpCodingParameters, RTCRtpEncodingParameters,
};
use rtc::sansio::Protocol;
use rtc::shared::error::Error;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::str::FromStr;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::broadcast;

const DEFAULT_TIMEOUT_DURATION: Duration = Duration::from_secs(86400); // 1 day duration

#[derive(Parser)]
#[command(name = "simulcast_bidirection")]
#[command(author = "Rain Liu <yliu@webrtc.rs>")]
#[command(version = "0.1.0")]
#[command(about = "An example of simulcast using sans-I/O architecture.")]
struct Cli {
    #[arg(short, long)]
    debug: bool,
    #[arg(short, long, default_value_t = format!("INFO"))]
    log_level: String,
    #[arg(short, long, default_value_t = format!(""))]
    input_sdp_file: String,
    #[arg(short, long, default_value_t = format!(""))]
    output_log_file: String,
    #[arg(long, default_value_t = format!("127.0.0.1"))]
    host: String,
    #[arg(long, default_value_t = 0)]
    port: u16,
    /// The versions of DTLS to allow.
    #[arg(long, value_enum, default_value_t)]
    dtls: signal::DtlsVersions,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let dtls = cli.dtls;
    let host = cli.host;
    let port = cli.port;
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

    let (stop_tx, stop_rx) = broadcast::channel::<()>(1);

    println!("Press Ctrl-C to stop");
    std::thread::spawn(move || {
        let mut stop_tx = Some(stop_tx);
        ctrlc::set_handler(move || {
            if let Some(stop_tx) = stop_tx.take() {
                let _ = stop_tx.send(());
            }
        })
        .expect("Error setting Ctrl-C handler");
    });

    if let Err(err) = run(stop_rx, input_sdp_file, host, port, dtls).await {
        eprintln!("run got error: {}", err);
    }

    Ok(())
}

async fn run(
    mut stop_rx: broadcast::Receiver<()>,
    input_sdp_file: String,
    host: String,
    port: u16,
    dtls: signal::DtlsVersions,
) -> Result<()> {
    // Everything below is the RTC API! Thanks for using it ❤️.
    let socket = UdpSocket::bind(format!("{host}:{port}")).await?;
    let local_addr = socket.local_addr()?;

    let setting_engine = SettingEngineBuilder::new()
        .with_dtls_version_range(dtls.min_version(), dtls.max_version())
        .with_answering_dtls_role(RTCDtlsRole::Server)
        .build();

    // Create a MediaEngine object to configure the supported codec
    let mut media_engine = MediaEngine::default();

    // Enable VP8 codec for video
    let video_codec = RTCRtpCodecParameters::default()
        .with_rtp_codec(
            RTCRtpCodec::default()
                .with_mime_type(MIME_TYPE_VP8.to_owned())
                .with_clock_rate(90000)
                .with_channels(0),
        )
        .with_payload_type(96);

    media_engine.register_codec(video_codec.clone(), RtpCodecKind::Video)?;

    // Enable Extension Headers needed for Simulcast
    for extension in [
        "urn:ietf:params:rtp-hdrext:sdes:mid",
        "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id",
        "urn:ietf:params:rtp-hdrext:sdes:repaired-rtp-stream-id",
    ] {
        media_engine.register_header_extension(
            RTCRtpHeaderExtensionCapability::default().with_uri(extension.to_owned()),
            RtpCodecKind::Video,
            None,
        )?;
    }

    let registry = Registry::new();

    // Use the default set of Interceptors
    let registry = register_default_interceptors(registry, &mut media_engine)?;

    // Create RTC peer connection configuration
    let config = RTCConfigurationBuilder::new()
        .with_ice_servers(vec![
            RTCIceServer::default().with_urls(vec!["stun:stun.l.google.com:19302".to_string()]),
        ])
        .build();

    // Create a new RTCPeerConnection
    let mut peer_connection = RTCPeerConnectionBuilder::new()
        .with_configuration(config)
        .with_setting_engine(setting_engine)
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .build(Instant::now())?;

    // Wait for the offer to be pasted
    println!("Paste offer from browser and press Enter:");
    let line = if input_sdp_file.is_empty() {
        signal::must_read_stdin()?
    } else {
        std::fs::read_to_string(&input_sdp_file)?
    };
    let desc_data = signal::decode(line.as_str())?;
    let offer = serde_json::from_str::<RTCSessionDescription>(&desc_data)?;
    println!("Offer received: {}", offer);

    // Chrome generally offers send simulcast only. In that case return
    // one continuous quarter-size stream, without inventing receive RIDs.
    // Only the first video section is considered: that is the one the
    // track added below is matched with.
    let layers = [("q", "low"), ("h", "mid"), ("f", "high")];
    let video_section: Vec<&str> = offer
        .sdp
        .lines()
        .skip_while(|l| !l.starts_with("m=video"))
        .enumerate()
        .take_while(|(i, l)| *i == 0 || !l.starts_with("m="))
        .map(|(_, l)| l)
        .collect();
    let simulcast = video_section
        .iter()
        .any(|l| l.starts_with("a=simulcast:") && l.contains("recv "));
    let mut routes = HashMap::new();
    let mut codings = vec![];
    for (input, output) in layers {
        if simulcast
            && !video_section.iter().any(|l| {
                l.split_whitespace()
                    .take(2)
                    .eq([format!("a=rid:{output}").as_str(), "recv"])
            })
        {
            continue;
        }
        if !simulcast && input != "q" {
            continue;
        }
        let rid = simulcast.then_some(output);
        let ssrc = rand::random::<u32>();
        routes.insert(input, (ssrc, rid));
        let mut coding = RTCRtpCodingParameters::default().with_ssrc(ssrc);
        coding.rid = rid.map(str::to_owned);
        codings.push(
            RTCRtpEncodingParameters::default()
                .with_rtp_coding_parameters(coding)
                .with_codec(video_codec.rtp_codec.clone()),
        );
    }
    anyhow::ensure!(
        !codings.is_empty(),
        "expected low, mid or high receive RIDs"
    );
    let output_track = MediaStreamTrack::new(
        format!("rtc-rs_simulcast"),
        format!("video_simulcast"),
        format!("video_simulcast"),
        RtpCodecKind::Video,
        codings,
    );
    let sender_id = peer_connection.add_track(output_track)?;

    // Set the remote SessionDescription
    peer_connection.set_remote_description(Instant::now(), offer)?;

    // Add local candidate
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

    // Create an answer
    let answer = peer_connection.create_answer(None)?;

    // Sets the LocalDescription
    peer_connection.set_local_description(Instant::now(), answer)?;

    // The MID header extension carries the identification tag of the media
    // section this sender was matched with (RFC 8843 section 15).
    let mid = peer_connection
        .rtp_transceiver(sender_id.into())
        .and_then(|t| t.mid().map(str::to_owned))
        .ok_or_else(|| anyhow::anyhow!("the video sender has no negotiated mid"))?;

    // Output the answer in base64 so we can paste it in browser
    if let Some(local_desc) = peer_connection.local_description() {
        println!("answer created: {}", local_desc);
        let json_str = serde_json::to_string(&local_desc)?;
        let b64 = signal::encode(&json_str);
        println!("{b64}");
    } else {
        println!("generate local_description failed!");
        return Err(Error::ErrPeerConnLocalDescriptionNil.into());
    }

    println!("listening {}...", socket.local_addr()?);

    // Track incoming simulcast layers
    let mut track_id2_receiver_id = HashMap::new();
    let mut ssrc2rid = HashMap::new();
    let mut pli_last_sent = Instant::now();

    let mut buf = vec![0; 2000];

    'EventLoop: loop {
        // Poll write - send outgoing packets
        while let Some(msg) = peer_connection.poll_write() {
            match socket.send_to(&msg.message, msg.transport.peer_addr).await {
                Ok(n) => {
                    trace!(
                        "socket write to {} with bytes {}",
                        msg.transport.peer_addr, n
                    );
                }
                Err(err) => {
                    error!(
                        "socket write to {} with error {}",
                        msg.transport.peer_addr, err
                    );
                }
            }
        }

        // Poll events - handle state changes
        while let Some(event) = peer_connection.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnIceConnectionStateChangeEvent(ice_connection_state) => {
                    println!("ICE Connection State has changed: {ice_connection_state}");
                    if ice_connection_state == RTCIceConnectionState::Failed {
                        eprintln!("ICE Connection State has gone to failed! Exiting...");
                        break 'EventLoop;
                    }
                }
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(peer_connection_state) => {
                    println!("Peer Connection State has changed: {peer_connection_state}");
                    if peer_connection_state == RTCPeerConnectionState::Failed {
                        eprintln!("Peer Connection State has gone to failed! Exiting...");
                        break 'EventLoop;
                    }
                }
                RTCPeerConnectionEvent::OnTrack(track_event) => match track_event {
                    RTCTrackEvent::OnOpen(init) => {
                        track_id2_receiver_id.insert(init.track_id.clone(), init.receiver_id);

                        if let Some(rid) = init.rid.as_ref() {
                            println!("Track Open with rid: {}", rid);
                        }
                    }
                    RTCTrackEvent::OnClose(track_id) => {
                        println!("Track closed: {}", track_id);
                        track_id2_receiver_id.remove(&track_id);
                    }
                    _ => {}
                },
                _ => {}
            }
        }

        // Poll read - receive application messages
        while let Some(TaggedRTCMessage { message, .. }) = peer_connection.poll_read() {
            match message {
                RTCMessage::RtpPacket(track_id, mut rtp_packet) => {
                    // Get the receiver for this track
                    let receiver_id = track_id2_receiver_id
                        .get(&track_id)
                        .ok_or(Error::ErrRTPReceiverNotExisted)?
                        .clone();
                    let inbound_payload_type = rtp_packet.header.payload_type;

                    let (rid, incoming_codec) = {
                        let mut rtp_receiver = peer_connection
                            .rtp_receiver(receiver_id)
                            .ok_or(Error::ErrRTPReceiverNotExisted)?;

                        let incoming_codec = rtp_receiver
                            .get_parameters()
                            .rtp_parameters
                            .codecs
                            .iter()
                            .find(|codec| codec.payload_type == inbound_payload_type)
                            .map(|codec| codec.rtp_codec.clone())
                            .ok_or(Error::ErrCodecNotFound)?;
                        let rid = rtp_receiver
                            .track()
                            .rid(rtp_packet.header.ssrc)
                            .ok_or(Error::ErrRTPReceiverForRIDTrackStreamNotFound)?
                            .to_owned();
                        (rid, incoming_codec)
                    };

                    ssrc2rid.insert(rtp_packet.header.ssrc, (rid.clone(), receiver_id));

                    let Some(&(ssrc, output)) = routes.get(rid.as_str()) else {
                        continue;
                    };
                    // Forward to corresponding output encoding
                    let mut rtp_sender = peer_connection
                        .rtp_sender(sender_id)
                        .ok_or(Error::ErrRTPSenderNotExisted)?;

                    debug!(
                        "forwarding rtp packet for rid={}, media_ssrc={}",
                        rid, rtp_packet.header.ssrc
                    );

                    rtp_packet.header.payload_type = {
                        let parameters = rtp_sender.get_parameters();
                        parameters
                            .rtp_parameters
                            .codecs
                            .iter()
                            .find(|candidate| {
                                candidate
                                    .rtp_codec
                                    .mime_type
                                    .eq_ignore_ascii_case(&incoming_codec.mime_type)
                                    && candidate.rtp_codec.sdp_fmtp_line
                                        == incoming_codec.sdp_fmtp_line
                            })
                            .or_else(|| {
                                parameters.rtp_parameters.codecs.iter().find(|candidate| {
                                    candidate
                                        .rtp_codec
                                        .mime_type
                                        .eq_ignore_ascii_case(&incoming_codec.mime_type)
                                })
                            })
                            .map(|candidate| candidate.payload_type)
                            .ok_or(Error::ErrRTPTransceiverCodecUnsupported)?
                    };
                    rtp_packet.header.ssrc = ssrc;
                    // Extensions belong to a leg. Rebuild MID/RID with the
                    // negotiated outgoing IDs instead of copying the input RID.
                    rtp_packet.header.extensions.clear();
                    rtp_packet.header.extension = false;
                    for ext in &rtp_sender.get_parameters().rtp_parameters.header_extensions {
                        let value = if ext.uri.ends_with(":mid") {
                            mid.as_str()
                        } else if ext.uri.ends_with(":rtp-stream-id")
                            && let Some(output) = output
                        {
                            output
                        } else {
                            continue;
                        };
                        rtp_packet.header.set_extension(
                            ext.id as u8,
                            bytes::Bytes::copy_from_slice(value.as_bytes()),
                        )?;
                    }
                    debug!("forwarding rid={rid} as {output:?}, sender_ssrc={ssrc}");
                    rtp_sender.write_rtp(Instant::now(), rtp_packet)?;
                }
                RTCMessage::RtcpPacket(_, _) => {
                    // RTCP packets are handled internally
                }
                RTCMessage::DataChannelMessage(_, _) => {}
                _ => {}
            }
        }

        // Poll timeout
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

        // Event loop with tokio::select!
        tokio::select! {
                    biased;

                    _ = stop_rx.recv() => {
                        trace!("received stop signal, exiting event loop");
                        break 'EventLoop;
                    }

                    _ = timer.as_mut() => {
                        let now = Instant::now();
                        peer_connection.handle_timeout(now)?;

                        // Send PLI periodically for each incoming stream
                        if now > pli_last_sent + Duration::from_secs(3) {
                            // Send a PLI on an interval so that the publisher is pushing a keyframe every rtcpPLIInterval
                            // This is a temporary fix until we implement incoming RTCP events,
                            // then we would push a PLI only when a viewer requests it
                            for (&media_ssrc, (rid, receiver_id)) in &ssrc2rid {
                                let mut rtp_receiver = peer_connection
                                    .rtp_receiver(*receiver_id)
                                    .ok_or(Error::ErrRTPReceiverNotExisted)?;

                                println!("sending PLI rtcp packet with rid: {}, media_ssrc: {}", rid, media_ssrc);
                                rtp_receiver.write_rtcp(Instant::now(), vec![Box::new(PictureLossIndication::default()
        .with_sender_ssrc(0)
        .with_media_ssrc(media_ssrc))])?;
                            }
                            pli_last_sent = now;
                        }
                    }

                    res = socket.recv_from(&mut buf) => {
                        match res {
                            Ok((n, peer_addr)) => {
                                trace!("socket read {} bytes", n);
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

    Ok(())
}
