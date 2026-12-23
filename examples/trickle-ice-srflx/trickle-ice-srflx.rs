//! trickle-ice-srflx demonstrates the Trickle ICE APIs.
//!
//! ICE is the subsystem WebRTC uses to establish connectivity.
//! Trickle ICE is the process of sharing addresses as soon as they are gathered.
//! This parallelizes establishing a connection with a remote peer and starting
//! sessions with TURN servers.

use anyhow::Result;
use bytes::BytesMut;
use clap::Parser;
use env_logger::Target;
use futures_util::{SinkExt, StreamExt};
use hyper::service::{make_service_fn, service_fn};
use hyper::{Body, Method, Response, Server, StatusCode};
use ice::candidate::candidate_server_reflexive::CandidateServerReflexiveConfig;
use log::{error, info, trace};
use rtc::data_channel::RTCDataChannelId;
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::event::RTCDataChannelEvent;
use rtc::peer_connection::event::RTCPeerConnectionEvent;
use rtc::peer_connection::message::{RTCMessage, TaggedRTCMessage};
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::peer_connection::state::RTCIceConnectionState;
use rtc::peer_connection::state::RTCPeerConnectionState;
use rtc::peer_connection::transport::RTCDtlsRole;
use rtc::peer_connection::transport::RTCIceCandidateInit;
use rtc::peer_connection::transport::RTCIceServer;
use rtc::peer_connection::transport::{CandidateConfig, RTCIceCandidate};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::sansio::Protocol;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtc::stun::agent::StunEvent;
use rtc::stun::{client::*, message::*, xoraddr::*};
use shared::error::Error;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use std::{fs::OpenOptions, io::Write, str::FromStr};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;

const DEFAULT_TIMEOUT_DURATION: Duration = Duration::from_secs(86400);

#[derive(Parser)]
#[command(name = "trickle-ice-srflx")]
#[command(author = "Rain Liu <yliu@webrtc.rs>")]
#[command(version = "0.1.0")]
#[command(about = "An example of how to add ServerReflexive (STUN) type local candidate.", long_about = None)]
struct Cli {
    #[arg(short, long)]
    debug: bool,
    #[arg(short, long, default_value_t = format!("INFO"))]
    log_level: String,
    #[arg(short, long, default_value_t = format!(""))]
    output_log_file: String,
    /// HTTP address serving the demo page.
    #[arg(long, default_value_t = format!("0.0.0.0:8080"))]
    http_addr: String,
    /// WebSocket signaling address. The page takes a non-default port as `?wsPort=`.
    #[arg(long, default_value_t = format!("0.0.0.0:8081"))]
    ws_addr: String,
    /// STUN server used to discover the server reflexive address.
    #[arg(long, default_value_t = format!("stun.l.google.com:19302"))]
    stun_server: String,
    /// The versions of DTLS to allow.
    #[arg(long, value_enum, default_value_t)]
    dtls: signal::DtlsVersions,
}

static INDEX: &str = "examples/trickle-ice-srflx/index.html";

// Messages from WebSocket handler
#[derive(Debug)]
enum WsMessage {
    Offer(RTCSessionDescription),
    IceCandidate(RTCIceCandidateInit),
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let dtls = cli.dtls;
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

    // Start HTTP server in background
    let http_addr = SocketAddr::from_str(&cli.http_addr)?;
    let ws_addr = SocketAddr::from_str(&cli.ws_addr)?;
    tokio::spawn(run_http_server(http_addr));

    if ws_addr.port() == 8081 {
        println!(
            "Open http://localhost:{} to access this demo",
            http_addr.port()
        );
    } else {
        println!(
            "Open http://localhost:{}/?wsPort={} to access this demo",
            http_addr.port(),
            ws_addr.port()
        );
    }
    println!("Press ctrl-c to stop");

    // Run the main event loop with WebSocket handling
    run_main_loop(ws_addr, cli.stun_server, dtls).await
}

async fn run_http_server(addr: SocketAddr) {
    let make_svc = make_service_fn(|_| async {
        Ok::<_, hyper::Error>(service_fn(|req| async move {
            match (req.method(), req.uri().path()) {
                (&Method::GET, "/") | (&Method::GET, "/index.html") => {
                    match tokio::fs::read_to_string(INDEX).await {
                        Ok(content) => Ok::<_, hyper::Error>(
                            Response::builder()
                                .header("Content-Type", "text/html")
                                .body(Body::from(content))
                                .unwrap(),
                        ),
                        Err(_) => Ok(Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Body::from("Not Found"))
                            .unwrap()),
                    }
                }
                _ => Ok(Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Body::from("Not Found"))
                    .unwrap()),
            }
        }))
    });

    let server = Server::bind(&addr).serve(make_svc);
    if let Err(e) = server.await {
        eprintln!("HTTP server error: {e}");
    }
}

async fn run_main_loop(
    ws_addr: SocketAddr,
    stun_server: String,
    dtls: signal::DtlsVersions,
) -> Result<()> {
    // WebSocket server listener (separate port for WebSocket)
    let ws_listener = TcpListener::bind(ws_addr).await?;
    println!(
        "WebSocket server listening on ws://localhost:{}",
        ws_addr.port()
    );

    let udp_socket = UdpSocket::bind("0:0").await?;
    let srflx = gather_srflx_candidate(&udp_socket, stun_server.as_str()).await?;
    let local_addr = udp_socket.local_addr()?;
    println!("Connecting to: {stun_server} with local_addr: {local_addr} and srflx_addr: {srflx}");

    // State for the main loop
    let mut peer_connection: Option<RTCPeerConnection> = None;
    let mut data_channel_id: Option<RTCDataChannelId> = None;
    let mut last_send = Instant::now();
    let mut ws_stream: Option<WebSocketStream<TcpStream>> = None;
    // A new offer on the open socket replaces the peer connection.
    let mut pending_offer: Option<String> = None;
    let mut buf = vec![0; 2000];

    // One listener for the whole loop: a SIGINT that arrives while the loop is busy outside
    // `select!` is lost by a listener created anew in each `select!`.
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    loop {
        // Process peer connection if it exists
        if let Some(pc) = peer_connection.as_mut() {
            // Poll writes
            while let Some(msg) = pc.poll_write() {
                if let Err(err) = udp_socket
                    .send_to(&msg.message, msg.transport.peer_addr)
                    .await
                {
                    error!("udp_socket write error: {}", err);
                }
            }

            // Poll events
            while let Some(event) = pc.poll_event() {
                match event {
                    RTCPeerConnectionEvent::OnIceConnectionStateChangeEvent(state) => {
                        println!("ICE Connection State has changed: {}", state);
                        if state == RTCIceConnectionState::Failed {
                            println!("ICE Connection failed");
                        }
                    }
                    RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                        println!("Peer Connection State has changed: {}", state);
                        if state == RTCPeerConnectionState::Failed {
                            println!("Peer Connection failed");
                        } else if state == RTCPeerConnectionState::Connected {
                            println!("Peer Connection connected!");
                        }
                    }
                    RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(
                        channel_id,
                    )) => {
                        if let Some(dc) = pc.data_channel(channel_id) {
                            println!(
                                "{} - Data channel '{}'-'{:?}' open",
                                chrono::Local::now().format("%H:%M:%S"),
                                dc.label(),
                                dc.id()
                            );
                            data_channel_id = Some(channel_id);
                            last_send = Instant::now();
                        }
                    }
                    _ => {}
                }
            }

            // Poll reads (data channel messages)
            while let Some(TaggedRTCMessage { message, .. }) = pc.poll_read() {
                match message {
                    RTCMessage::RtpPacket(_, _) => {}
                    RTCMessage::RtcpPacket(_, _) => {}
                    RTCMessage::DataChannelMessage(_channel_id, data_channel_message) => {
                        let msg_str = String::from_utf8(data_channel_message.data.to_vec())
                            .unwrap_or_default();
                        println!("Message from DataChannel: '{}'", msg_str);
                    }
                    _ => {}
                }
            }

            // Send periodic messages through data channel (every 3 seconds)
            if let Some(channel_id) = data_channel_id {
                if Instant::now().duration_since(last_send) >= Duration::from_secs(3) {
                    if let Some(mut dc) = pc.data_channel(channel_id) {
                        let message = chrono::Local::now().to_string();
                        if let Err(e) = dc.send_text(Instant::now(), message) {
                            println!(
                                "{} - DataChannel closed, stopping send loop: {}",
                                chrono::Local::now().format("%H:%M:%S"),
                                e
                            );
                            data_channel_id = None;
                        }
                        last_send = Instant::now();
                    }
                }
            }

            // Get next timeout
            let timeout = pc
                .poll_timeout()
                .unwrap_or(Instant::now() + DEFAULT_TIMEOUT_DURATION);
            let delay = timeout.saturating_duration_since(Instant::now());

            if delay.is_zero() {
                pc.handle_timeout(Instant::now()).ok();
                continue;
            }

            let timer = tokio::time::sleep(delay.min(Duration::from_millis(100)));
            tokio::pin!(timer);

            tokio::select! {
                _ = timer => {
                    pc.handle_timeout(Instant::now()).ok();
                }
                // Handle UDP data
                res = udp_socket.recv_from(&mut buf) => {
                    if let Ok((n, peer_addr)) = res {
                        trace!("udp_socket read {} bytes from {} to {}", n, peer_addr, udp_socket.local_addr()?);
                        pc.handle_read(TaggedBytesMut::new(Instant::now(), TransportContext::new(local_addr, peer_addr, TransportProtocol::UDP), BytesMut::from(&buf[..n])))?;
                    }
                }
                // Handle WebSocket messages
                msg = async {
                    if let Some(ref mut ws) = ws_stream {
                        ws.next().await
                    } else {
                        std::future::pending().await
                    }
                } => {
                    match msg {
                        Some(Ok(Message::Text(text))) => {
                            if let Some(ws_msg) = parse_ws_message(&text) {
                                match ws_msg {
                                    WsMessage::IceCandidate(candidate) => {
                                        println!("Adding remote ICE candidate: {}", candidate.candidate);
                                        if let Err(e) = pc.add_remote_candidate(candidate) {
                                            eprintln!("Failed to add ICE candidate: {}", e);
                                        }
                                    }
                                    WsMessage::Offer(_) => {
                                        println!("Received a new offer, replacing the peer connection");
                                        if let Some(mut old) = peer_connection.take() {
                                            let _ = old.close(Instant::now());
                                        }
                                        data_channel_id = None;
                                        pending_offer = Some(text.to_string());
                                    }
                                }
                            }
                        }
                        Some(Ok(Message::Close(_))) | None => {
                            info!("WebSocket closed, cleaning up");
                            ws_stream = None;
                            peer_connection = None;
                            data_channel_id = None;
                        }
                        Some(Err(e)) => {
                            error!("WebSocket error: {}", e);
                            ws_stream = None;
                        }
                        _ => {}
                    }
                }
                // Accept new WebSocket connections
                Ok((stream, addr)) = ws_listener.accept() => {
                    info!("New WebSocket connection from {}", addr);
                    // Only accept if we don't have an active connection
                    if ws_stream.is_none() {
                        match tokio_tungstenite::accept_async(stream).await {
                            Ok(ws) => {
                                ws_stream = Some(ws);
                                info!("WebSocket handshake completed");
                            }
                            Err(e) => error!("WebSocket handshake failed: {}", e),
                        }
                    } else {
                        info!("Rejecting connection, already have active WebSocket");
                    }
                }
                _ = &mut ctrl_c => {
                    println!();
                    break;
                }
            }
        } else {
            // No peer connection yet, wait for offer
            tokio::select! {
                            // Handle WebSocket messages (waiting for offer)
                            msg = async {
                                if let Some(text) = pending_offer.take() {
                                    return Some(Ok(Message::Text(text.into())));
                                }
                                if let Some(ref mut ws) = ws_stream {
                                    ws.next().await
                                } else {
                                    std::future::pending().await
                                }
                            } => {
                                match msg {
                                    Some(Ok(Message::Text(text))) => {
                                        if let Some(ws_msg) = parse_ws_message(&text) {
                                            match ws_msg {
                                                WsMessage::Offer(offer) => {
                                                    println!("Received offer, creating peer connection");

                                                    let setting_engine = SettingEngineBuilder::new()
                                                        .with_dtls_version_range(dtls.min_version(), dtls.max_version())
                                                        .with_answering_dtls_role(RTCDtlsRole::Server)
                                                        .build();

                                                    let config = RTCConfigurationBuilder::new()
                                                        .with_ice_servers(vec![RTCIceServer::default()
            .with_urls(vec![format!("stun:{}", stun_server)])])

                                                        .build();

                                                    let mut pc = RTCPeerConnectionBuilder::new().with_configuration(config)
                                                      .with_setting_engine(setting_engine).build(Instant::now())?;
                                                    println!("Created peer connection");

                                                    // Set remote description
                                                    println!("Setting remote description {}", offer);
                                                    pc.set_remote_description(Instant::now(), offer)?;

                                                    // Create answer
                                                    let answer = pc.create_answer(None)?;
                                                    pc.set_local_description(Instant::now(), answer.clone())?;
                                                    println!("Created and set answer {}", answer);

                                                    // Now that both local and remote descriptions are set,
                                                    // gather and add local host candidate (simulates trickle ICE gathering)
                                                    let candidate = CandidateServerReflexiveConfig::default()
            .with_base_config(CandidateConfig::default()
            .with_network("udp".to_owned())
            .with_address(srflx.ip.to_string())
            .with_port(srflx.port)
            .with_component(1))
            .with_rel_addr(local_addr.ip().to_string())
            .with_rel_port(local_addr.port())
                                                    .new_candidate_server_reflexive()?;
                                                    let local_candidate_init = RTCIceCandidate::from(&candidate).to_json()?;

                                                    // Add to peer connection after SDP exchange
                                                    pc.add_local_candidate(local_candidate_init.clone())?;
                                                    println!("Added local ServerReflexive ICE candidate: {}", local_candidate_init.candidate);

                                                    // Send answer to browser
                                                    if let Some(ref mut ws) = ws_stream {
                                                        let json = serde_json::to_string(&answer)?;
                                                        info!("Sending SDP answer");
                                                        ws.send(Message::Text(json.into())).await?;

                                                        // Send our local ICE candidate to browser (trickle ICE)
                                                        let json = serde_json::to_string(&local_candidate_init)?;
                                                        info!("Sending local ICE candidate: {}", local_candidate_init.candidate);
                                                        ws.send(Message::Text(json.into())).await?;
                                                    }

                                                    peer_connection = Some(pc);
                                                }
                                                WsMessage::IceCandidate(candidate) => {
                                                    info!("Received ICE candidate before offer, ignoring: {}", candidate.candidate);
                                                }
                                            }
                                        }
                                    }
                                    Some(Ok(Message::Close(_))) | None => {
                                        info!("WebSocket closed");
                                        ws_stream = None;
                                    }
                                    Some(Err(e)) => {
                                        error!("WebSocket error: {}", e);
                                        ws_stream = None;
                                    }
                                    _ => {}
                                }
                            }
                            // Accept new WebSocket connections
                            Ok((stream, addr)) = ws_listener.accept() => {
                                info!("New WebSocket connection from {}", addr);
                                if ws_stream.is_none() {
                                    match tokio_tungstenite::accept_async(stream).await {
                                        Ok(ws) => {
                                            ws_stream = Some(ws);
                                            info!("WebSocket handshake completed");
                                        }
                                        Err(e) => error!("WebSocket handshake failed: {}", e),
                                    }
                                }
                            }
                            _ = &mut ctrl_c => {
                                println!();
                                break;
                            }
                        }
        }
    }

    if let Some(mut pc) = peer_connection {
        pc.close(Instant::now())?;
    }

    Ok(())
}

async fn gather_srflx_candidate(
    stun_udp_socket: &UdpSocket,
    stun_server: &str,
) -> Result<XorMappedAddress, Error> {
    let transport_context = TransportContext::default();
    let local_addr = stun_udp_socket.local_addr()?;
    let mut client = ClientBuilder::new().build(
        Instant::now(),
        local_addr,
        transport_context.peer_addr,
        TransportProtocol::UDP,
    )?;
    let mut msg = rtc::stun::message::Message::new();
    msg.build(&[Box::<TransactionId>::default(), Box::new(BINDING_REQUEST)])?;
    client.handle_write(TaggedMessage::new(Instant::now(), msg))?;
    while let Some(transmit) = client.poll_write() {
        stun_udp_socket
            .send_to(&transmit.message, stun_server)
            .await?;
    }

    let mut buf = vec![0u8; 1500];
    let (n, peer_addr) = stun_udp_socket.recv_from(&mut buf).await?;
    client.handle_read(TaggedBytesMut::new(
        Instant::now(),
        TransportContext::new(local_addr, peer_addr, TransportProtocol::UDP),
        BytesMut::from(&buf[..n]),
    ))?;

    let xor_addr = if let Some(event) = client.poll_event() {
        if let StunEvent::Message(msg) = event {
            let mut xor_addr = XorMappedAddress::default();
            xor_addr.get_from(&msg)?;
            println!("Got response: {xor_addr}");
            xor_addr
        } else {
            return Err(Error::ErrStunQuery);
        }
    } else {
        return Err(Error::ErrStunQuery);
    };

    client.close(Instant::now())?;
    Ok(xor_addr)
}

fn parse_ws_message(text: &str) -> Option<WsMessage> {
    // Try to parse as SessionDescription first
    if let Ok(offer) = serde_json::from_str::<RTCSessionDescription>(text) {
        if !offer.sdp.is_empty() {
            return Some(WsMessage::Offer(offer));
        }
    }

    // Try to parse as ICE candidate
    if let Ok(candidate) = serde_json::from_str::<RTCIceCandidateInit>(text) {
        if !candidate.candidate.is_empty() {
            return Some(WsMessage::IceCandidate(candidate));
        }
    }

    trace!("Unknown WebSocket message: {}", text);
    None
}
