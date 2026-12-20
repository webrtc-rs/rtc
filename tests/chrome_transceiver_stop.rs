//! Run with `cargo test -p rtc --test chrome_transceiver_stop -- --ignored --nocapture`.
//! Set CHROME_BIN to override the local Google Chrome executable.
use anyhow::{Context, Result, bail, ensure};
use futures_util::{SinkExt, StreamExt};
use rtc::{
    media_stream::MediaStreamTrack,
    peer_connection::{
        RTCPeerConnection, RTCPeerConnectionBuilder,
        configuration::media_engine::MediaEngine,
        sdp::RTCSessionDescription,
        state::RTCPeerConnectionState,
        transport::{CandidateConfig, CandidateHostConfig, RTCIceCandidate},
    },
    rtp_transceiver::{
        RTCRtpTransceiverDirection as Dir,
        rtp_sender::{RTCRtpCodec, RTCRtpCodingParameters, RTCRtpEncodingParameters, RtpCodecKind},
    },
    sansio::Protocol,
    shared::{TaggedBytesMut, TransportContext, TransportProtocol},
};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, UdpSocket};
use tokio::process::Command;
use tokio_tungstenite::{accept_async, tungstenite::Message};

fn add_track(pc: &mut RTCPeerConnection, video: bool, ssrc: u32) -> Result<()> {
    let (kind, mime, clock_rate, channels) = if video {
        (RtpCodecKind::Video, "video/VP8", 90000, 0)
    } else {
        (RtpCodecKind::Audio, "audio/opus", 48000, 2)
    };
    pc.add_track(MediaStreamTrack::new(
        "stream".into(),
        format!("track{ssrc}"),
        format!("track{ssrc}"),
        kind,
        vec![RTCRtpEncodingParameters {
            rtp_coding_parameters: RTCRtpCodingParameters {
                ssrc: Some(ssrc),
                ..Default::default()
            },
            codec: RTCRtpCodec {
                mime_type: mime.into(),
                clock_rate,
                channels,
                ..Default::default()
            },
            ..Default::default()
        }],
    ))?;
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

struct Peer {
    pc: RTCPeerConnection,
    socket: UdpSocket,
    video: usize,
    seq: u32,
    connected: bool,
}

impl Peer {
    async fn new(mode: &str) -> Result<Self> {
        let mut me = MediaEngine::default();
        me.register_default_codecs()?;
        let mut pc = RTCPeerConnectionBuilder::new()
            .with_media_engine(me)
            .build(Instant::now())?;
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = socket.local_addr()?;
        let cand = CandidateHostConfig {
            base_config: CandidateConfig {
                network: "udp".into(),
                address: addr.ip().to_string(),
                port: addr.port(),
                component: 1,
                ..Default::default()
            },
            ..Default::default()
        }
        .new_candidate_host()?;
        pc.add_local_candidate(RTCIceCandidate::from(&cand).to_json()?)?;

        let audio_first = !mode.starts_with("tag") && mode != "single";
        if audio_first {
            add_track(&mut pc, false, 1002)?;
        }
        add_track(&mut pc, true, 1001)?;
        if mode.starts_with("tag") {
            add_track(&mut pc, false, 1002)?;
        }
        let video = usize::from(audio_first);
        if mode == "before" {
            pc.rtp_transceiver(video).unwrap().stop()?;
        }
        Ok(Self {
            pc,
            socket,
            video,
            seq: 0,
            connected: false,
        })
    }

    fn signal(&mut self, cmd: &str, arg: String) -> Result<String> {
        let pc = &mut self.pc;
        let now = Instant::now();
        match cmd {
            "offer" => {
                let o = pc.create_offer(None)?;
                pc.set_local_description(now, o.clone())?;
                return Ok(o.sdp);
            }
            "answer" => pc.set_remote_description(now, RTCSessionDescription::answer(arg)?)?,
            "remote" => {
                pc.set_remote_description(now, RTCSessionDescription::offer(arg)?)?;
                let a = pc.create_answer(None)?;
                pc.set_local_description(now, a.clone())?;
                return Ok(a.sdp);
            }
            "stop" => pc.rtp_transceiver(self.video).unwrap().stop()?,
            "hold" | "resume" => {
                pc.rtp_transceiver(self.video)
                    .unwrap()
                    .set_direction(if cmd == "hold" {
                        Dir::Inactive
                    } else {
                        Dir::Sendrecv
                    })
            }
            "new" => add_track(pc, true, 1003)?,
            _ => bail!("unexpected command {cmd}"),
        }
        Ok(String::new())
    }

    fn media(&mut self, now: Instant) -> Result<()> {
        let pc = &mut self.pc;
        if !self.connected {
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
            if video && !seq.is_multiple_of(5) {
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
            let mut p = rtc::rtp::Packet::default();
            p.header.version = 2;
            p.header.ssrc = ssrc;
            p.header.payload_type = pt;
            p.header.sequence_number = if video { seq / 5 } else { seq } as u16;
            p.header.timestamp = seq * if video { 1800 } else { 960 };
            p.header.marker = video;

            // One VP8 frame every 100 ms and 20 ms Opus silence packets.
            p.payload = bytes::Bytes::from_static(if video { VP8 } else { &[0xf8, 0xff, 0xfe] });
            sender.write_rtp(now, p)?;
        }
        Ok(())
    }
}

async fn drive(listener: TcpListener, token: &str) -> Result<()> {
    use rtc::peer_connection::event::RTCPeerConnectionEvent;
    let mut ws = accept_async(listener.accept().await?.0).await?;
    let hello: (String, String) =
        serde_json::from_str(ws.next().await.context("Chrome disconnected")??.to_text()?)?;
    ensure!(hello.0 == "hello" && hello.1 == token);
    ws.send(Message::Text("ok".into())).await?;
    let mut tick = tokio::time::interval(Duration::from_millis(20));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut buf = vec![0; 65536];
    loop {
        let (cmd, mode): (String, String) =
            serde_json::from_str(ws.next().await.context("Chrome disconnected")??.to_text()?)?;
        if cmd == "done" {
            ensure!(mode.is_empty(), "{mode}");
            return Ok(());
        }
        ensure!(cmd == "start");
        eprintln!("Running {mode}");
        let mut peer = Peer::new(&mode).await?;
        ws.send(Message::Text("ok".into())).await?;
        loop {
            tokio::select! {
                msg = ws.next() => {
                    let (cmd, arg): (String, String) =
                        serde_json::from_str(msg.context("Chrome disconnected")??.to_text()?)?;
                    if cmd == "passed" || cmd == "failed" {
                        eprintln!("{cmd}: {arg}");
                        ws.send(Message::Text("ok".into())).await?;
                        break;
                    }
                    let response = peer.signal(&cmd, arg)?;
                    ws.send(Message::Text(response.into())).await?;
                }
                incoming = peer.socket.recv_from(&mut buf) => {
                    let (n, peer_addr) = incoming?;
                    if !peer_addr.ip().is_loopback() {
                        continue;
                    }
                    peer.pc.handle_read(TaggedBytesMut {
                        now: Instant::now(),
                        transport: TransportContext {
                            local_addr: peer.socket.local_addr()?,
                            peer_addr,
                            ecn: None,
                            transport_protocol: TransportProtocol::UDP,
                        },
                        message: (&buf[..n]).into(),
                    })?;
                }
                _ = tick.tick() => peer.media(Instant::now())?,
            }
            let now = Instant::now();
            if peer.pc.poll_timeout().is_some_and(|d| d <= now) {
                peer.pc.handle_timeout(now)?;
            }
            while let Some(event) = peer.pc.poll_event() {
                if let RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) = event {
                    peer.connected = state == RTCPeerConnectionState::Connected;
                }
            }
            while peer.pc.poll_read().is_some() {}
            while let Some(m) = peer.pc.poll_write() {
                if m.transport.peer_addr.ip().is_loopback() {
                    peer.socket
                        .send_to(&m.message, m.transport.peer_addr)
                        .await?;
                }
            }
        }
    }
}

#[tokio::test]
#[ignore = "requires Google Chrome"]
async fn chrome_transceiver_stop() -> Result<()> {
    let bin = std::env::var_os("CHROME_BIN").unwrap_or_else(|| {
        if cfg!(target_os = "macos") {
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".into()
        } else {
            "google-chrome".into()
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let token = format!("{:032x}", rand::random::<u128>());
    let dir = std::env::temp_dir().join(format!("rtc-chrome-{:016x}", rand::random::<u64>()));
    std::fs::create_dir(&dir)?;
    let page = dir.join("test.html");
    std::fs::write(
        &page,
        include_str!("chrome/transceiver_stop.html")
            .replace("PORT", &listener.local_addr()?.port().to_string())
            .replace("TOKEN", &token),
    )?;
    let mut chrome = Command::new(bin)
        .args([
            "--headless=new",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-gpu",
            "--autoplay-policy=no-user-gesture-required",
        ])
        .arg(format!("--user-data-dir={}", dir.join("profile").display()))
        .arg(page)
        .kill_on_drop(true)
        .stdout(Stdio::null())
        .spawn()?;
    let result = tokio::time::timeout(Duration::from_secs(100), drive(listener, &token)).await;
    let _ = chrome.kill().await;
    let _ = std::fs::remove_dir_all(dir);
    result?
}
