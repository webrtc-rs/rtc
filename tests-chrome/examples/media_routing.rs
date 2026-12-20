//! Media routing, feedback and multiple peers.
use crate::{
    cdp::Page,
    flows::{Input, Session, fiddle_offer, local_offer},
};
use anyhow::{Result, ensure};
use serde_json::Value;
use std::time::Duration;

/// A page sending a magenta moving bar and a 523 Hz tone, showing whatever
/// comes back in elements of its own (never the local tracks).
const SEND_AV: &str = r#"
    const pc = new RTCPeerConnection();
    const v = pattern("magenta", 320, 240), a = tone(523);
    const stream = new MediaStream([v.track, a.track]);
    pc.addTrack(v.track, stream);
    pc.addTrack(a.track, stream);
    window.__rx = {};
    pc.ontrack = e => {
        const el = sink(e.track);
        if (e.track.kind === "audio") el.muted = false;
        window.__rx[e.track.kind] = el;
    };
"#;

/// Checks the reflected picture: the sent colour, a moving bar, and the
/// page's own video never shown.
pub async fn check_reflected_video(page: &Page, color: [i64; 3]) -> Result<()> {
    page.wait(
        "window.__rx.video && window.__rx.video.videoWidth > 0 && \
         __sum('inbound-rtp', 'video', 'framesDecoded').then(n => n > 20)",
        "reflected video",
        20,
    )
    .await?;
    let first = page.eval("frameInfo(window.__rx.video)").await?;
    tokio::time::sleep(Duration::from_millis(700)).await;
    let second = page.eval("frameInfo(window.__rx.video)").await?;
    let bg: Vec<i64> = serde_json::from_value(second["bg"].clone())?;
    ensure!(
        bg.iter().zip(color).all(|(a, b)| (a - b).abs() < 60),
        "reflected background {bg:?}, sent {color:?}"
    );
    ensure!(
        first["bar"].as_i64() >= Some(0)
            && second["bar"].as_i64() >= Some(0)
            && first["bar"] != second["bar"],
        "the bar did not move: {first} then {second}"
    );
    let local = page
        .eval("window.__rx.video.srcObject.getTracks()[0].id === window.__pcs[0].getSenders().find(s => s.track && s.track.kind === 'video').track.id")
        .await?;
    ensure!(local == false, "the page shows its own video");
    Ok(())
}

/// Checks the reflected tone.
pub async fn check_reflected_audio(page: &Page, hz: i64) -> Result<()> {
    page.wait(
        "window.__rx.audio && __sum('inbound-rtp', 'audio', 'packetsReceived').then(n => n > 50)",
        "reflected audio",
        20,
    )
    .await?;
    let mut last = Value::Null;
    for _ in 0..10 {
        last = page
            .eval("peakHz(window.__rx.audio.srcObject.getTracks()[0])")
            .await?;
        if (last["hz"].as_i64().unwrap_or(0) - hz).abs() <= 12
            && last["db"].as_i64().unwrap_or(-200) > -70
        {
            return Ok(());
        }
    }
    anyhow::bail!("reflected tone {last}, sent {hz} Hz")
}

/// Chrome's inbound SSRC of `kind`, which the answer must announce as the
/// example's own, distinct from what Chrome sends.
async fn check_ssrc_routing(s: &Session, kind: &str) -> Result<()> {
    let ssrcs = s
        .page
        .eval(&format!(
            "Promise.all([__stats('inbound-rtp'), __stats('outbound-rtp')]).then(([i, o]) => \
             [i.filter(x => x.kind === '{kind}').map(x => x.ssrc), o.filter(x => x.kind === '{kind}').map(x => x.ssrc)])"
        ))
        .await?;
    let inbound = ssrcs[0][0].as_u64().unwrap_or(0);
    let outbound = ssrcs[1][0].as_u64().unwrap_or(0);
    ensure!(inbound != 0 && inbound != outbound, "{kind} SSRCs {ssrcs}");
    let sdp = s.answer["sdp"].as_str().unwrap_or("");
    ensure!(
        sdp.contains(&format!("a=ssrc:{inbound} ")),
        "the answer does not announce {kind} SSRC {inbound}"
    );
    Ok(())
}

/// D01 reflect on a local page: what comes back is what was sent.
async fn reflect(case: &str, audio: bool, video: bool, extra: &[&str]) -> Result<()> {
    let mut args = extra.to_vec();
    if audio {
        args.push("--audio");
    }
    if video {
        args.push("--video");
    }
    let s = local_offer(case, "reflect", &args, Input::Stdin, SEND_AV, &[]).await?;
    let sdp = s.answer["sdp"].as_str().unwrap_or("").to_owned();
    for (kind, wanted) in [("audio", audio), ("video", video)] {
        let section = sdp.split("m=").find(|m| m.starts_with(kind)).unwrap_or("");
        let rejected = section.starts_with(&format!("{kind} 0 ")) || section.contains("a=inactive");
        ensure!(
            wanted != rejected,
            "{kind} section with {args:?}: {section}"
        );
    }
    if !audio && !video {
        // Nothing to reflect: every section is refused, and the example
        // still stops cleanly.
        let mut s = s;
        let status = s.ex.interrupt(10).await?;
        ensure!(status.success(), "exited with {status}");
        return Ok(());
    }
    s.connected(&args).await?;
    if video {
        check_reflected_video(&s.page, [255, 0, 255]).await?;
        check_ssrc_routing(&s, "video").await?;
        // Keyframes on request: the example asks every two seconds.
        let plis = |page: &Page| {
            let page = page.clone();
            async move {
                page.eval("__sum('outbound-rtp', 'video', 'pliCount')")
                    .await
                    .map(|v| v.as_i64().unwrap_or(0))
            }
        };
        let before = plis(&s.page).await?;
        tokio::time::sleep(Duration::from_millis(4500)).await;
        let after = plis(&s.page).await?;
        ensure!(after >= before + 2, "PLIs {before} then {after}");
        let codecs = s.page.eval("__codecs('inbound-rtp')").await?;
        ensure!(codecs.to_string().contains("video/vp8"), "codecs {codecs}");
    }
    if audio {
        check_reflected_audio(&s.page, 523).await?;
        check_ssrc_routing(&s, "audio").await?;
        if !video {
            let plis = s
                .page
                .eval("__sum('outbound-rtp', 'audio', 'pliCount')")
                .await?;
            ensure!(plis == 0, "audio got {plis} PLIs");
        }
    }
    for (kind, wanted) in [("audio", audio), ("video", video)] {
        if !wanted {
            let n = s
                .page
                .eval(&format!(
                    "__sum('inbound-rtp', '{kind}', 'packetsReceived')"
                ))
                .await?;
            ensure!(n == 0, "{n} {kind} packets came back unasked");
        }
    }
    s.finish(&[]).await
}

example_test!(d01_reflect_av, 60, reflect("d01", true, true, &[]));
example_test!(
    d01_reflect_av_client,
    60,
    reflect("d01c", true, true, &["--client"])
);
example_test!(d01_reflect_audio, 60, reflect("d01a", true, false, &[]));
example_test!(d01_reflect_video, 60, reflect("d01v", false, true, &[]));
example_test!(d01_reflect_nothing, 60, reflect("d01n", false, false, &[]));

/// D01 through the demo page with the fake camera and microphone.
async fn reflect_fiddle() -> Result<()> {
    let args = ["-a", "-v"];
    let s = fiddle_offer("d01f", "reflect", &args, Input::Stdin, "").await?;
    s.connected(&args).await?;
    s.page
        .wait(
            "__sum('inbound-rtp', 'video', 'framesDecoded').then(n => n > 30)",
            "reflected camera",
            20,
        )
        .await?;
    s.page
        .wait(
            "__sum('inbound-rtp', 'audio', 'totalSamplesReceived').then(n => n > 48000)",
            "reflected microphone",
            20,
        )
        .await?;
    let shown = s
        .page
        .eval("document.querySelectorAll('#remoteVideos video, #remoteVideos audio').length")
        .await?;
    ensure!(shown == 2, "{shown} remote elements");
    s.finish(&[]).await
}

example_test!(d01_reflect_fiddle, 60, reflect_fiddle());

/// Posts a base64 offer to an example's /sdp endpoint and returns the next
/// base64 answer it prints after `header`.
async fn post_offer(
    ex: &crate::process::Example,
    port: u16,
    offer_b64: &str,
    header: &str,
) -> Result<Value> {
    let from = ex.lines().len();
    let (status, _) = crate::http::post(&format!("http://127.0.0.1:{port}/sdp"), offer_b64).await?;
    ensure!(status == 200, "/sdp answered {status}");
    let at = ex.wait_after(from, header, 20).await?;
    Ok(ex.wait_sdp_after(at, "answer", 10).await?.1)
}

/// A broadcast viewer on the demo page: joins, signals and shows the video.
async fn join_viewer(
    chrome: &crate::cdp::Chrome,
    ex: &crate::process::Example,
    port: u16,
    n: usize,
) -> Result<Page> {
    let page = chrome.open_fiddle("broadcast", "").await?;
    page.click("button[onclick='window.createSession(false)']")
        .await?;
    page.wait(
        "document.getElementById('localSessionDescription').value.length > 0",
        "the viewer offer",
        15,
    )
    .await?;
    let offer = page
        .eval_str("document.getElementById('localSessionDescription').value")
        .await?;
    let answer = post_offer(ex, port, &offer, &format!("[Viewer {n}] Answer:")).await?;
    page.set_value(
        "#remoteSessionDescription",
        &crate::process::encode_sdp(&answer),
    )
    .await?;
    page.click("button[onclick='window.startSession()']")
        .await?;
    Ok(page)
}

/// Frames decoded by a page's (only) peer.
async fn decoded(page: &Page) -> Result<f64> {
    Ok(page
        .eval("__sum('inbound-rtp', 'video', 'framesDecoded')")
        .await?
        .as_f64()
        .unwrap_or(0.0))
}

/// Whether a page keeps decoding over a second.
async fn still_decoding(page: &Page) -> Result<bool> {
    let a = decoded(page).await?;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    Ok(decoded(page).await? > a + 10.0)
}

/// Waits for a viewer page to show the publisher's magenta picture.
async fn viewer_shows_publisher(page: &Page, what: &str) -> Result<()> {
    page.wait(
        "document.getElementById('video1').videoWidth > 0 && \
         __sum('inbound-rtp', 'video', 'framesDecoded').then(n => n > 10)",
        what,
        20,
    )
    .await?;
    let info = page
        .eval("frameInfo(document.getElementById('video1'))")
        .await?;
    let bg: Vec<i64> = serde_json::from_value(info["bg"].clone())?;
    ensure!(
        bg.iter()
            .zip([255, 0, 255])
            .all(|(a, b)| (a - b).abs() < 60),
        "{what} shows {info}"
    );
    Ok(())
}

/// Bytes a page's peers sent or received over a second.
async fn byte_rate(page: &Page, field: &str, kind: &str) -> Result<f64> {
    let expr = format!("__sum('{kind}', 'video', '{field}')");
    let a = page.eval(&expr).await?.as_f64().unwrap_or(0.0);
    tokio::time::sleep(Duration::from_secs(2)).await;
    Ok((page.eval(&expr).await?.as_f64().unwrap_or(0.0) - a) / 2.0)
}

/// D02 broadcast: a publisher, two viewers, a late one, a viewer leaving and
/// the publisher leaving.
async fn broadcast() -> Result<()> {
    let port = crate::http::free_port();
    let p = port.to_string();
    let mut ex = crate::process::Example::spawn("broadcast", &["--port", &p]).await?;
    crate::http::wait_listening(port, 30).await?;
    let r = broadcast_steps(&mut ex, port).await;
    r.with_context(|| ex.transcript())
}

use anyhow::Context;

async fn broadcast_steps(ex: &mut crate::process::Example, port: u16) -> Result<()> {
    let chrome = crate::cdp::Chrome::launch("d02", &[]).await?;
    let publisher = chrome.open_local("d02-publisher", "").await?;
    let offer = publisher
        .run(
            "const pc = new RTCPeerConnection(); const v = pattern('magenta', 320, 240);\
             pc.addTrack(v.track, new MediaStream([v.track]));\
             await pc.setLocalDescription(); await gathered(pc); window.pc = pc;\
             return encodeSdp(pc.localDescription);",
        )
        .await?;
    let answer = post_offer(
        ex,
        port,
        offer.as_str().unwrap_or(""),
        "Broadcast receiver answer:",
    )
    .await?;
    publisher
        .run(&format!("await pc.setRemoteDescription({answer});"))
        .await?;
    publisher
        .wait("pc.connectionState === 'connected'", "the publisher", 20)
        .await?;

    let v1 = join_viewer(&chrome, ex, port, 1).await?;
    let v2 = join_viewer(&chrome, ex, port, 2).await?;
    viewer_shows_publisher(&v1, "viewer 1").await?;
    viewer_shows_publisher(&v2, "viewer 2").await?;

    // One upload however many watch.
    let up = byte_rate(&publisher, "bytesSent", "outbound-rtp").await?;
    let down = byte_rate(&v1, "bytesReceived", "inbound-rtp").await?;
    let streams = publisher
        .eval("__stats('outbound-rtp').then(s => s.length)")
        .await?;
    ensure!(streams == 1, "the publisher sends {streams} streams");
    ensure!(
        up > 0.0 && up < down * 1.6,
        "publisher sends {up:.0} B/s for a viewer receiving {down:.0} B/s"
    );

    // A late viewer gets a keyframe and starts quickly.
    let joined = std::time::Instant::now();
    let v3 = join_viewer(&chrome, ex, port, 3).await?;
    let signaled = joined.elapsed().as_secs_f64();
    v3.wait(
        "window.__pcs[0].connectionState === 'connected'",
        "the late viewer's connection",
        15,
    )
    .await?;
    let connected = joined.elapsed().as_secs_f64();
    viewer_shows_publisher(&v3, "the late viewer").await?;
    let took = joined.elapsed().as_secs_f64();
    ensure!(
        took - connected < 5.0,
        "the late viewer: signaled {signaled:.1} s, connected {connected:.1} s, decoding {took:.1} s"
    );
    let plis = publisher
        .eval("__sum('outbound-rtp', 'video', 'pliCount')")
        .await?;
    ensure!(
        plis.as_i64().unwrap_or(0) > 0,
        "no keyframe requests reached the publisher"
    );

    // A viewer leaving does not disturb the others.
    v1.eval("window.__pcs[0].close(); true").await?;
    ensure!(
        still_decoding(&v2).await?,
        "viewer 2 stalled after viewer 1 left"
    );
    ensure!(
        still_decoding(&v3).await?,
        "viewer 3 stalled after viewer 1 left"
    );

    // The publisher leaving stops the picture everywhere, without errors.
    publisher.eval("pc.close(); true").await?;
    tokio::time::sleep(Duration::from_secs(1)).await;
    ensure!(!still_decoding(&v2).await?, "viewer 2 kept getting video");
    ensure!(ex.count("Error") == 0, "errors: {}", ex.transcript());
    for page in [&v2, &v3] {
        page.check_clean(&[])?;
    }
    let status = ex.interrupt(15).await?;
    ensure!(status.success(), "exited with {status}");
    ex.wait_line("Broadcast server shut down successfully", 5)
        .await?;
    Ok(())
}

example_test!(d02_broadcast, 120, broadcast());

/// D02 entirely through the demo page: fake camera publisher and a viewer.
async fn broadcast_pages() -> Result<()> {
    let port = crate::http::free_port();
    let p = port.to_string();
    let mut ex = crate::process::Example::spawn("broadcast", &["--port", &p]).await?;
    crate::http::wait_listening(port, 30).await?;
    let chrome = crate::cdp::Chrome::launch("d02p", &[]).await?;
    let publisher = chrome.open_fiddle("broadcast", "").await?;
    publisher
        .click("button[onclick='window.createSession(true)']")
        .await?;
    publisher
        .wait(
            "document.getElementById('localSessionDescription').value.length > 0",
            "the publisher offer",
            15,
        )
        .await?;
    let offer = publisher
        .eval_str("document.getElementById('localSessionDescription').value")
        .await?;
    let answer = post_offer(&ex, port, &offer, "Broadcast receiver answer:").await?;
    publisher
        .set_value(
            "#remoteSessionDescription",
            &crate::process::encode_sdp(&answer),
        )
        .await?;
    publisher
        .click("button[onclick='window.startSession()']")
        .await?;
    let viewer = join_viewer(&chrome, &ex, port, 1).await?;
    viewer
        .wait(
            "__sum('inbound-rtp', 'video', 'framesDecoded').then(n => n > 30)",
            "the camera at the viewer",
            20,
        )
        .await?;
    publisher.check_clean(&[])?;
    viewer.check_clean(&[])?;
    let status = ex.interrupt(15).await?;
    ensure!(status.success(), "exited with {status}");
    Ok(())
}

example_test!(d02_broadcast_pages, 60, broadcast_pages());

/// The demo page's canvas colours, in the order it adds their tracks.
const SWAP_COLORS: [[i64; 3]; 3] = [[0x00, 0x66, 0x99], [0xcf, 0x63, 0x5f], [0x46, 0xc2, 0x40]];

/// One sample of the swap-tracks page: which canvas the returned video
/// shows, and the receiving side's stream identity and counters.
async fn swap_sample(page: &Page) -> Result<(Option<usize>, Value)> {
    let v = page
        .run(
            r#"
            const el = document.getElementById("serverVideo");
            const px = el.videoWidth ? __pixel(el, el.videoWidth / 2, el.videoHeight / 2) : null;
            const s = (await __stats("inbound-rtp")).filter(x => x.kind === "video");
            return {px, streams: s.length, ssrc: s[0] && s[0].ssrc, keys: s[0] && s[0].keyFramesDecoded,
                    lost: s[0] && s[0].packetsLost, decoded: s[0] && s[0].framesDecoded,
                    tracks: window.__ontracks};
            "#,
        )
        .await?;
    let px: Option<Vec<i64>> = serde_json::from_value(v["px"].clone()).ok();
    let which = px.and_then(|px| {
        SWAP_COLORS
            .iter()
            .position(|c| c.iter().zip(&px).all(|(a, b)| (a - b).abs() < 45))
    });
    Ok((which, v))
}

/// Samples for `seconds` and returns the shown sources as (start, source)
/// runs, checking that the stream stays the same one.
async fn swap_runs(
    page: &Page,
    seconds: f64,
    ssrc: &mut Option<u64>,
) -> Result<(Vec<(f64, usize)>, Value)> {
    let start = std::time::Instant::now();
    let mut runs: Vec<(f64, usize)> = vec![];
    let mut last = Value::Null;
    while start.elapsed().as_secs_f64() < seconds {
        let (which, v) = swap_sample(page).await?;
        ensure!(v["streams"] == 1, "{} inbound streams", v["streams"]);
        let now = v["ssrc"].as_u64();
        ensure!(
            ssrc.is_none() || *ssrc == now,
            "the outgoing SSRC changed: {ssrc:?} then {now:?}"
        );
        *ssrc = now;
        if let Some(w) = which
            && runs.last().is_none_or(|r| r.1 != w)
        {
            runs.push((start.elapsed().as_secs_f64(), w));
        }
        last = v;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Ok((runs, last))
}

/// D03 swap-tracks through its demo page.
async fn swap_tracks() -> Result<()> {
    let init = "window.__ontracks = 0; addEventListener('DOMContentLoaded', () => \
                window.__pcs[0] && window.__pcs[0].addEventListener('track', () => window.__ontracks++));";
    let s = fiddle_offer("d03", "swap-tracks", &[], Input::Stdin, init).await?;
    s.connected(&[]).await?;
    s.page
        .wait(
            "__sum('inbound-rtp', 'video', 'framesDecoded').then(n => n > 10)",
            "the returned video",
            20,
        )
        .await?;
    let mut ssrc = None;
    let (runs, last) = swap_runs(&s.page, 17.0, &mut ssrc).await?;
    let order: Vec<usize> = runs.iter().map(|r| r.1).collect();
    ensure!(order.len() >= 4, "sources shown {runs:?}");
    // A fixed cycle through all three, in the example's receiver order.
    let step = (order[1] + 3 - order[0]) % 3;
    for w in order.windows(2) {
        ensure!(
            step != 0 && w[1] == (w[0] + step) % 3,
            "out of order: {runs:?}"
        );
    }
    for w in runs.windows(2).skip(1) {
        let held = w[1].0 - w[0].0;
        ensure!(
            (3.8..6.5).contains(&held),
            "a source held {held:.1} s: {runs:?}"
        );
    }
    let keys = last["keys"].as_u64().unwrap_or(0);
    ensure!(
        keys as usize >= runs.len(),
        "{keys} keyframes for {} switches",
        runs.len()
    );
    ensure!(
        last["lost"].as_i64().unwrap_or(0) <= 3,
        "sequence gaps: {last}"
    );
    ensure!(s.ex.count("Switched from track") >= 3, "no switches logged");

    // One source stops: the rotation skips it and the picture keeps going.
    let gone = (order.last().unwrap() + step) % 3;
    s.page
        .eval(&format!("streams[{gone}].getVideoTracks()[0].stop(); true"))
        .await?;
    let (runs, _) = swap_runs(&s.page, 13.0, &mut ssrc).await?;
    ensure!(
        runs.iter().all(|r| r.1 != gone) && runs.len() >= 2,
        "after source {gone} stopped: {runs:?}"
    );
    ensure!(still_decoding(&s.page).await?, "the picture stopped");
    s.finish(&[]).await
}

example_test!(d03_swap_tracks, 90, swap_tracks());
