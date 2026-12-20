//! Wave C: playback from disk, recording to disk, renegotiation, playlist
//! control and insertable streams.
use crate::{
    cdp::Page,
    flows::{Input, Session, fiddle_offer, js, local_offer},
    media,
    process::fixture,
};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::path::PathBuf;

/// A temporary directory for inputs or outputs of one case.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new() -> Result<Self> {
        let dir = std::env::temp_dir().join(format!("rtc-media-{:032x}", rand::random::<u128>()));
        std::fs::create_dir(&dir)?;
        Ok(Self(dir))
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What a playback case sends.
#[derive(Clone, Copy)]
struct Play {
    /// The expected video MIME type and the fixture to send.
    video: Option<(&'static str, &'static str)>,
    audio: bool,
}

/// Wait until Chrome decodes the requested kinds with the expected codecs,
/// and check that nothing else arrives.
async fn check_playback(page: &Page, play: Play) -> Result<()> {
    if let Some((mime, _)) = play.video {
        page.wait(
            "__sum('inbound-rtp', 'video', 'framesDecoded').then(n => n > 30)",
            "decoded video frames",
            30,
        )
        .await?;
        let codecs: Vec<String> =
            serde_json::from_value(page.eval("__codecs('inbound-rtp')").await?)?;
        ensure!(
            codecs.iter().any(|c| c == mime),
            "Chrome decoded {codecs:?}, expected {mime}"
        );
        let size = page
            .eval(
                "__stats('inbound-rtp').then(s => s.filter(x => x.kind === 'video')\
                 .map(x => [x.frameWidth, x.frameHeight])[0])",
            )
            .await?;
        ensure!(size == serde_json::json!([176, 144]), "frame size {size}");
        let first = page
            .eval("__sum('inbound-rtp', 'video', 'framesDecoded')")
            .await?
            .as_f64()
            .unwrap_or(0.0);
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let later = page
            .eval("__sum('inbound-rtp', 'video', 'framesDecoded')")
            .await?
            .as_f64()
            .unwrap_or(0.0);
        ensure!(later > first + 10.0, "video stalled at {first}..{later}");
    } else {
        let packets = page
            .eval("__sum('inbound-rtp', 'video', 'packetsReceived')")
            .await?;
        ensure!(packets == 0, "unrequested video arrived: {packets} packets");
    }
    if play.audio {
        page.wait(
            "__sum('inbound-rtp', 'audio', 'totalSamplesReceived').then(n => n > 48000)",
            "a second of audio",
            30,
        )
        .await?;
        let energy = page
            .eval("__sum('inbound-rtp', 'audio', 'totalAudioEnergy')")
            .await?;
        ensure!(energy.as_f64().unwrap_or(0.0) > 0.0, "silent audio");
        let codecs: Vec<String> =
            serde_json::from_value(page.eval("__codecs('inbound-rtp')").await?)?;
        ensure!(
            codecs.iter().any(|c| c == "audio/opus"),
            "audio codecs {codecs:?}"
        );
    } else {
        let packets = page
            .eval("__sum('inbound-rtp', 'audio', 'packetsReceived')")
            .await?;
        ensure!(packets == 0, "unrequested audio arrived: {packets} packets");
    }
    Ok(())
}

/// Arguments selecting the inputs, with a short audio prefix so a case can
/// reach end of stream.
fn play_args(play: Play, scratch: &Scratch, extra: &[&str]) -> Result<Vec<String>> {
    let mut args: Vec<String> = extra.iter().map(|s| s.to_string()).collect();
    if let Some((_, file)) = play.video {
        args.push("--video".into());
        args.push(fixture(file).display().to_string());
    }
    if play.audio {
        let short = scratch.path("audio.ogg");
        media::ogg_prefix(&fixture("output.ogg"), 4.0, &short)?;
        args.push("--audio".into());
        args.push(short.display().to_string());
    }
    Ok(args)
}

/// Playback must end on its own once every requested stream reaches its end.
async fn finish_at_eof(mut s: Session) -> Result<()> {
    s.ex.wait_line("All media streaming completed", 40)
        .await
        .context("the example never finished its streams")?;
    let status = s.ex.wait_exit(10).await?;
    ensure!(status.success(), "exited with {status}");
    s.page.check_clean(&[])?;
    Ok(())
}

/// C01 play-from-disk-vpx through its demo page.
async fn play_vpx(case: &str, play: Play, extra: &[&str]) -> Result<()> {
    let scratch = Scratch::new()?;
    let mut args = play_args(play, &scratch, extra)?;
    if matches!(play.video, Some(("video/vp9", _))) {
        args.push("--vp9".into());
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let s = fiddle_offer(case, "play-from-disk-vpx", &args, Input::Stdin, "").await?;
    s.connected(&args).await?;
    check_playback(&s.page, play).await?;
    finish_at_eof(s).await
}

const VP8: Option<(&str, &str)> = Some(("video/vp8", "output_vp8.ivf"));
const VP9: Option<(&str, &str)> = Some(("video/vp9", "output_vp9.ivf"));
const H264: Option<(&str, &str)> = Some(("video/h264", "output.264"));
const H265: Option<(&str, &str)> = Some(("video/h265", "output.265"));

example_test!(
    c01_play_vp8_opus,
    60,
    play_vpx(
        "c01",
        Play {
            video: VP8,
            audio: true
        },
        &[]
    )
);
example_test!(
    c01_play_vp8_opus_client,
    60,
    play_vpx(
        "c01c",
        Play {
            video: VP8,
            audio: true
        },
        &["--client"]
    )
);
example_test!(
    c01_play_vp9_opus,
    60,
    play_vpx(
        "c01v9",
        Play {
            video: VP9,
            audio: true
        },
        &[]
    )
);
example_test!(
    c01_play_vp8_only,
    60,
    play_vpx(
        "c01v",
        Play {
            video: VP8,
            audio: false
        },
        &[]
    )
);
example_test!(
    c01_play_vp9_only,
    60,
    play_vpx(
        "c01v9o",
        Play {
            video: VP9,
            audio: false
        },
        &[]
    )
);
example_test!(
    c01_play_opus_only,
    60,
    play_vpx(
        "c01a",
        Play {
            video: None,
            audio: true
        },
        &[]
    )
);

/// A page that offers to receive one audio and one video stream.
const RECV_AV: &str = r#"
    const pc = new RTCPeerConnection();
    // Chrome counts received audio, and its energy, only while an unmuted
    // element plays it.
    pc.ontrack = e => { const el = sink(e.track); el.muted = false; };
    pc.addTransceiver("video", {direction: "recvonly"});
    pc.addTransceiver("audio", {direction: "recvonly"});
"#;

/// Whether this Chrome can receive HEVC.
async fn chrome_hevc() -> Result<bool> {
    let chrome = crate::cdp::Chrome::launch("hevc-probe", &[]).await?;
    let page = chrome.open_local("hevc-probe", "").await?;
    Ok(page
        .eval(
            "RTCRtpReceiver.getCapabilities('video').codecs.some(c => c.mimeType === 'video/H265')",
        )
        .await?
        == true)
}

/// C02 play-from-disk-h26x through a local page.
async fn play_h26x(case: &str, play: Play, extra: &[&str]) -> Result<()> {
    let scratch = Scratch::new()?;
    let mut args = play_args(play, &scratch, extra)?;
    let hevc = matches!(play.video, Some(("video/h265", _)));
    if hevc {
        args.push("--hevc".into());
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if hevc && !chrome_hevc().await? {
        // Without HEVC in the offer the example must refuse rather than fall
        // back to H.264.
        let err = match local_offer(
            case,
            "play-from-disk-h26x",
            &args,
            Input::Stdin,
            RECV_AV,
            &[],
        )
        .await
        {
            Ok(s) => anyhow::bail!("answered without HEVC: {}", s.answer),
            Err(e) => format!("{e:#}"),
        };
        ensure!(
            err.contains("RTPSender created with no codecs"),
            "unexpected failure: {err}"
        );
        eprintln!("{case}: this Chrome cannot receive HEVC; the example refused");
        return Ok(());
    }
    let s = local_offer(
        case,
        "play-from-disk-h26x",
        &args,
        Input::Stdin,
        RECV_AV,
        &[],
    )
    .await?;
    s.connected(&args).await?;
    if let Err(e) = check_playback(&s.page, play).await {
        let out: Vec<String> =
            s.ex.lines()
                .into_iter()
                .map(|l| l.text)
                .filter(|t| !t.starts_with("a="))
                .collect();
        return Err(e.context(out.join("\n")));
    }
    if let Some((_, file)) = play.video {
        // Parameter sets lead the input, so decoding proves they arrived.
        let types = media::annexb_nal_types(&std::fs::read(fixture(file))?, hevc);
        let leading: Vec<u8> = types.iter().take(4).copied().collect();
        eprintln!("{case}: input starts with NAL types {leading:?}");
    }
    finish_at_eof(s).await
}

example_test!(
    c02_play_h264_opus,
    60,
    play_h26x(
        "c02",
        Play {
            video: H264,
            audio: true
        },
        &[]
    )
);
example_test!(
    c02_play_h264_opus_client,
    60,
    play_h26x(
        "c02c",
        Play {
            video: H264,
            audio: true
        },
        &["--client"]
    )
);
example_test!(
    c02_play_h264_only,
    60,
    play_h26x(
        "c02v",
        Play {
            video: H264,
            audio: false
        },
        &[]
    )
);
example_test!(
    c02_play_hevc_opus,
    60,
    play_h26x(
        "c02h",
        Play {
            video: H265,
            audio: true
        },
        &[]
    )
);
example_test!(
    c02_play_hevc_only,
    60,
    play_h26x(
        "c02ho",
        Play {
            video: H265,
            audio: false
        },
        &[]
    )
);
example_test!(
    c02_play_opus_only,
    60,
    play_h26x(
        "c02a",
        Play {
            video: None,
            audio: true
        },
        &[]
    )
);

/// C01 with a broken input: a file that is not IVF, or an IVF cut inside a
/// frame. The example reports or stops at the damage and still finishes.
async fn play_vpx_damaged(case: &str, truncated: bool) -> Result<()> {
    let scratch = Scratch::new()?;
    let video = scratch.path("video.ivf");
    if truncated {
        let data = std::fs::read(fixture("output_vp8.ivf"))?;
        std::fs::write(&video, &data[..data.len() / 3 + 7])?;
    } else {
        std::fs::write(&video, b"not an ivf file at all")?;
    }
    let video = video.display().to_string();
    let args = ["--video", video.as_str()];
    let s = fiddle_offer(case, "play-from-disk-vpx", &args, Input::Stdin, "").await?;
    if truncated {
        s.connected(&args).await?;
        s.page
            .wait(
                "__sum('inbound-rtp', 'video', 'framesDecoded').then(n => n > 30)",
                "frames before the cut",
                30,
            )
            .await?;
        s.ex.wait_line("All video frames parsed and sent", 30)
            .await?;
    } else {
        s.ex.wait_line("video streaming error", 30).await?;
    }
    let mut s = s;
    s.ex.wait_line("All media streaming completed", 30).await?;
    ensure!(s.ex.wait_exit(10).await?.success(), "unclean exit");
    Ok(())
}

example_test!(c01_play_truncated_ivf, 60, play_vpx_damaged("c01t", true));
example_test!(c01_play_invalid_ivf, 60, play_vpx_damaged("c01i", false));

/// Chrome's outbound counters after recording for a while.
async fn record(s: &Session, args: &[&str], video: bool, audio: bool) -> Result<Value> {
    s.connected(args).await?;
    if video {
        s.page
            .wait(
                "__sum('outbound-rtp', 'video', 'framesEncoded').then(n => n > 60)",
                "encoded video",
                30,
            )
            .await?;
    }
    if audio {
        s.page
            .wait(
                "__sum('outbound-rtp', 'audio', 'packetsSent').then(n => n > 100)",
                "sent audio",
                30,
            )
            .await?;
    }
    s.page
        .run(
            r#"
            const out = (await __stats("outbound-rtp")).filter(s => s.kind === "video");
            return {frames: out.reduce((n, s) => n + (s.framesEncoded || 0), 0),
                    width: out[0] && out[0].frameWidth, height: out[0] && out[0].frameHeight,
                    audioPackets: await __sum("outbound-rtp", "audio", "packetsSent")};
            "#,
        )
        .await
}

/// Stop recording with Ctrl-C; the example must close its files.
async fn stop_recording(s: &mut Session) -> Result<()> {
    let status = s.ex.interrupt(15).await?;
    ensure!(status.success(), "exited with {status}");
    s.page.check_clean(&[])?;
    Ok(())
}

/// Checks the recorded IVF against what Chrome encoded.
fn check_recorded_ivf(path: &std::path::Path, fourcc: &[u8; 4], sent: &Value) -> Result<()> {
    let (frames, size) = media::check_ivf(path, fourcc)?;
    let encoded = sent["frames"].as_u64().unwrap_or(0) as usize;
    ensure!(
        frames >= 30 && frames <= encoded + 5,
        "{}: {frames} frames, Chrome encoded {encoded}",
        path.display()
    );
    if let Some((w, h)) = size {
        ensure!(
            sent["width"] == w && sent["height"] == h,
            "keyframe {w}x{h}, Chrome sent {sent}"
        );
    }
    eprintln!("{}: {frames} frames of {encoded}", path.display());
    Ok(())
}

/// C03 save-to-disk-vpx through its demo page (fake camera and microphone).
async fn save_vpx(case: &str, vp9: bool, audio: bool, extra: &[&str]) -> Result<()> {
    let scratch = Scratch::new()?;
    let video = scratch.path("video.ivf").display().to_string();
    let ogg = scratch.path("audio.ogg").display().to_string();
    let mut args: Vec<&str> = extra.to_vec();
    args.extend(["--video", video.as_str()]);
    if audio {
        args.extend(["--audio", ogg.as_str()]);
    }
    if vp9 {
        args.push("--vp9");
    }
    let mut s = fiddle_offer(case, "save-to-disk-vpx", &args, Input::Stdin, "").await?;
    let sent = record(&s, &args, true, audio).await?;
    let codec = if vp9 { "VP9" } else { "VP8" };
    s.ex.wait_line(&format!("Got {codec} track, saving to disk as {video}"), 5)
        .await?;
    stop_recording(&mut s).await?;
    s.ex.wait_line("Closing video file", 1).await?;
    check_recorded_ivf(
        std::path::Path::new(&video),
        if vp9 { b"VP90" } else { b"VP80" },
        &sent,
    )?;
    if audio {
        s.ex.wait_line("Closing audio file", 1).await?;
        let seconds = media::check_ogg_opus(std::path::Path::new(&ogg))?;
        ensure!(seconds > 1.0, "{seconds} s of audio");
    } else {
        ensure!(
            !std::path::Path::new(&ogg).exists(),
            "audio written unasked"
        );
    }
    Ok(())
}

example_test!(c03_save_vp8_opus, 60, save_vpx("c03", false, true, &[]));
example_test!(
    c03_save_vp8_opus_client,
    60,
    save_vpx("c03c", false, true, &["--client"])
);
example_test!(c03_save_vp9_opus, 60, save_vpx("c03v9", true, true, &[]));
example_test!(c03_save_vp8_only, 60, save_vpx("c03v", false, false, &[]));
example_test!(c03_save_vp9_only, 60, save_vpx("c03v9o", true, false, &[]));

/// C03 with no paths: the video goes to the default output.ivf in the
/// working directory, and audio stays off.
async fn save_vpx_default_path() -> Result<()> {
    let mut s = fiddle_offer("c03d", "save-to-disk-vpx", &[], Input::Stdin, "").await?;
    let sent = record(&s, &[], true, false).await?;
    s.ex.wait_line("Got VP8 track, saving to disk as output.ivf", 5)
        .await?;
    stop_recording(&mut s).await?;
    check_recorded_ivf(&s.ex.path("output.ivf"), b"VP80", &sent)?;
    Ok(())
}

example_test!(c03_save_default_path, 60, save_vpx_default_path());

/// A page sending the fake camera, optionally the fake microphone, with the
/// video codec pinned to `mime`.
fn send_page(mime: &str, audio: bool) -> String {
    format!(
        r#"
        const pc = new RTCPeerConnection();
        const stream = await navigator.mediaDevices.getUserMedia({{video: true, audio: {audio}}});
        for (const t of stream.getTracks()) {{
            const tr = pc.addTransceiver(t, {{direction: "sendonly", streams: [stream]}});
            if (t.kind === "video") prefer(tr, {mime});
        }}
        "#,
        mime = js(mime)
    )
}

/// C03 with a codec the writer did not ask for: VP8 offered to a VP9
/// recorder must be rejected, not recorded.
async fn save_vpx_mismatch() -> Result<()> {
    let scratch = Scratch::new()?;
    let video = scratch.path("video.ivf").display().to_string();
    let args = ["--video", video.as_str(), "--vp9"];
    let mut s = local_offer(
        "c03m",
        "save-to-disk-vpx",
        &args,
        Input::Stdin,
        &send_page("video/VP8", false),
        &[],
    )
    .await?;
    let answer = s.answer["sdp"].as_str().unwrap_or("").to_owned();
    let video_section = answer
        .split("m=")
        .find(|m| m.starts_with("video"))
        .unwrap_or("");
    ensure!(
        video_section.starts_with("video 0 ") || video_section.contains("a=inactive"),
        "VP8 was accepted by a VP9 recorder: {video_section}"
    );
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    ensure!(s.ex.count("Got VP") == 0, "a mismatched track was recorded");
    let _ = s.ex.interrupt(15).await;
    let frames = media::read_ivf(std::path::Path::new(&video))
        .map(|i| i.frames.len())
        .unwrap_or(0);
    ensure!(frames == 0, "{frames} frames recorded");
    Ok(())
}

example_test!(c03_save_codec_mismatch, 60, save_vpx_mismatch());

/// Whether this Chrome can send `mime`.
async fn chrome_sends(mime: &str) -> Result<bool> {
    let chrome = crate::cdp::Chrome::launch("send-probe", &[]).await?;
    let page = chrome.open_local("send-probe", "").await?;
    Ok(page
        .eval(&format!(
            "RTCRtpSender.getCapabilities('video').codecs.some(c => c.mimeType.toLowerCase() === {})",
            js(mime.to_lowercase())
        ))
        .await?
        == true)
}

/// C04 save-to-disk-h26x: Chrome sends H.264 (or HEVC where it can).
async fn save_h26x(case: &str, hevc: bool, audio: bool, extra: &[&str]) -> Result<()> {
    let mime = if hevc { "video/H265" } else { "video/H264" };
    if !chrome_sends(mime).await? {
        eprintln!("{case}: this Chrome cannot send {mime}; not recorded");
        return Ok(());
    }
    let scratch = Scratch::new()?;
    let video = scratch.path("video.bin").display().to_string();
    let ogg = scratch.path("audio.bin").display().to_string();
    let mut args: Vec<&str> = extra.to_vec();
    args.extend(["--video", video.as_str()]);
    if audio {
        args.extend(["--audio", ogg.as_str()]);
    }
    if hevc {
        args.push("--hevc");
    }
    let mut s = local_offer(
        case,
        "save-to-disk-h26x",
        &args,
        Input::Stdin,
        &send_page(mime, audio),
        &[],
    )
    .await?;
    record(&s, &args, true, audio).await?;
    stop_recording(&mut s).await?;
    s.ex.wait_line("Closing video file", 1).await?;
    let data = std::fs::read(&video)?;
    let types = media::annexb_nal_types(&data, hevc);
    let (sps, pps, idr): (&[u8], &[u8], &[u8]) = if hevc {
        (&[33], &[34], &[19, 20])
    } else {
        (&[7], &[8], &[5])
    };
    let first_idr = types.iter().position(|t| idr.contains(t));
    ensure!(
        first_idr.is_some()
            && types[..first_idr.unwrap()].iter().any(|t| sps.contains(t))
            && types[..first_idr.unwrap()].iter().any(|t| pps.contains(t)),
        "no parameter sets before the first random-access frame: {:?}",
        &types[..types.len().min(12)]
    );
    // Keyframes exceed one packet, so a whole one proves reassembly.
    let largest = data
        .windows(4)
        .enumerate()
        .filter(|(_, w)| w[..3] == [0, 0, 1])
        .map(|(i, _)| i)
        .collect::<Vec<_>>()
        .windows(2)
        .map(|w| w[1] - w[0])
        .max()
        .unwrap_or(0);
    ensure!(largest > 1500, "largest NAL unit {largest} bytes");
    if audio {
        s.ex.wait_line("Closing audio file", 1).await?;
        media::check_ogg_opus(std::path::Path::new(&ogg))?;
    }
    eprintln!("{case}: {} NAL units, largest {largest} bytes", types.len());
    Ok(())
}

example_test!(c04_save_h264_opus, 60, save_h26x("c04", false, true, &[]));
example_test!(
    c04_save_h264_opus_client,
    60,
    save_h26x("c04c", false, true, &["--client"])
);
example_test!(c04_save_h264_only, 60, save_h26x("c04v", false, false, &[]));
example_test!(c04_save_hevc_opus, 60, save_h26x("c04h", true, true, &[]));
example_test!(c04_save_hevc_only, 60, save_h26x("c04ho", true, false, &[]));

/// OBU types in an AV1 temporal unit.
fn obu_types(mut tu: &[u8]) -> Vec<u8> {
    let mut types = vec![];
    while let Some(&header) = tu.first() {
        types.push((header >> 3) & 0x0f);
        let ext = header & 0x04 != 0;
        let mut at = 1 + ext as usize;
        if header & 0x02 == 0 {
            break;
        }
        let (mut size, mut shift) = (0usize, 0);
        loop {
            let Some(&b) = tu.get(at) else { return types };
            size |= ((b & 0x7f) as usize) << shift;
            at += 1;
            shift += 7;
            if b & 0x80 == 0 {
                break;
            }
        }
        let Some(rest) = tu.get(at + size..) else {
            break;
        };
        tu = rest;
    }
    types
}

/// C05 save-to-disk-av1: Chrome must send AV1, and the IVF must start with a
/// sequence header.
async fn save_av1(case: &str, extra: &[&str]) -> Result<()> {
    if !chrome_sends("video/AV1").await? {
        eprintln!("{case}: this Chrome cannot send AV1; not recorded");
        return Ok(());
    }
    let scratch = Scratch::new()?;
    let video = scratch.path("video.av1").display().to_string();
    let mut args: Vec<&str> = extra.to_vec();
    args.extend(["--video", video.as_str()]);
    let mut s = local_offer(
        case,
        "save-to-disk-av1",
        &args,
        Input::Stdin,
        &send_page("video/AV1", false),
        &[],
    )
    .await?;
    let sent = record(&s, &args, true, false).await?;
    s.ex.wait_line("Got AV1 track, saving to disk as", 5)
        .await?;
    stop_recording(&mut s).await?;
    s.ex.wait_line("Closing video file", 1).await?;
    let (frames, _) = media::check_ivf(std::path::Path::new(&video), b"AV01")?;
    let ivf = media::read_ivf(std::path::Path::new(&video))?;
    let first = obu_types(&ivf.frames[0].1);
    ensure!(
        first.contains(&1),
        "first temporal unit has OBU types {first:?}, no sequence header"
    );
    let encoded = sent["frames"].as_u64().unwrap_or(0) as usize;
    ensure!(
        frames >= 30 && frames <= encoded + 5,
        "{frames} of {encoded}"
    );
    Ok(())
}

example_test!(c05_save_av1, 60, save_av1("c05", &[]));
example_test!(c05_save_av1_client, 60, save_av1("c05c", &["--client"]));

/// C05 with no path: the default output.ivf in the working directory.
async fn save_av1_default_path() -> Result<()> {
    if !chrome_sends("video/AV1").await? {
        return Ok(());
    }
    let mut s = local_offer(
        "c05d",
        "save-to-disk-av1",
        &[],
        Input::Stdin,
        &send_page("video/AV1", false),
        &[],
    )
    .await?;
    record(&s, &[], true, false).await?;
    stop_recording(&mut s).await?;
    media::check_ivf(&s.ex.path("output.ivf"), b"AV01")?;
    Ok(())
}

example_test!(c05_save_av1_default_path, 60, save_av1_default_path());
