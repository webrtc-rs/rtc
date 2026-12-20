//! Real FlexFEC binaries. The loss filter runs after the encoder. Receiver
//! diagnostics come from above the decoder, before the IVF writer.
use crate::{
    cdp::Chrome,
    flows::{Input, local_offer, start_with_offer},
    media,
    process::{Example, encode_sdp, fixture},
};
use anyhow::{Context, Result, ensure};

const PLAY: &str = "play-from-disk-fec";
const SAVE: &str = "save-to-disk-fec";
const DEBUG: &[&str] = &["--debug", "--log-level", "debug"];

async fn play(
    interval: Option<u32>,
    protected: bool,
    burst: bool,
    file_answer: bool,
) -> Result<Example> {
    let file = fixture("output_vp8.ivf");
    let n = interval.unwrap_or_default().to_string();
    let mut args = DEBUG.to_vec();
    args.extend(["--no-nack", "--video", file.to_str().unwrap()]);
    if file_answer {
        args.extend(["--client", "--input-sdp-file", "answer.txt"]);
    }
    if interval.is_some() {
        args.extend(["--drop-one-in", &n]);
    }
    if burst {
        args.extend(["--burst", "3"]);
    }
    if !protected {
        args.push("--no-fec");
    }
    Example::spawn(PLAY, &args).await
}

fn events(ex: &Example, what: &str) -> Vec<String> {
    ex.stdout()
        .iter()
        .filter_map(|l| {
            l.split_once(&format!(" - {what} "))
                .map(|(_, v)| v.to_string())
        })
        .collect()
}

async fn check_file(ex: &Example) -> Result<()> {
    let path = ex.path("output.ivf");
    ensure!(media::check_ivf(&path, b"VP80")?.0 >= 10);
    let status = tokio::process::Command::new("ffmpeg")
        .args(["-v", "error", "-xerror", "-i"])
        .arg(path)
        .args(["-frames:v", "10", "-f", "null", "-"])
        .kill_on_drop(true)
        .status()
        .await?;
    ensure!(status.success(), "recorded VP8 did not decode");
    Ok(())
}

async fn pair(interval: Option<u32>, protected: bool, burst: bool) -> Result<()> {
    let mut tx = play(interval, protected, burst, false).await?;
    let offer = tx.wait_sdp("offer", 15).await?;
    let mut rx = start_with_offer(SAVE, DEBUG, Input::Stdin, &encode_sdp(&offer)).await?;
    let answer = rx.wait_sdp("answer", 15).await?;
    for desc in [&offer, &answer] {
        let sdp = desc["sdp"].as_str().unwrap();
        ensure!(sdp.to_lowercase().contains("a=rtpmap:49 flexfec-03/90000") == protected);
        ensure!(!sdp.to_lowercase().contains(" rtx/"));
    }
    tx.write_line(&encode_sdp(&answer)).await?;
    tx.wait_line("Stats: Media: 100,", 18).await?;
    ensure!(tx.interrupt(5).await?.success());
    ensure!(rx.interrupt(5).await?.success());
    let lost = events(&tx, "lost");
    let rebuilt = events(&rx, "rebuilt");
    let repair = events(&tx, "repair");
    let arrived = events(&rx, "arrived");
    eprintln!(
        "loss {}, repairs {}, rebuilt {}, arrived {}",
        lost.len(),
        repair.len(),
        rebuilt.len(),
        arrived.len()
    );
    let n = interval.unwrap_or(5);
    ensure!(lost.len() >= 100 / n.max(1) as usize || n == 0);
    ensure!(arrived.len() >= 40);
    ensure!(lost.iter().all(|packet| {
        !arrived.contains(
            &packet
                .split_whitespace()
                .take(2)
                .collect::<Vec<_>>()
                .join(" "),
        )
    }));
    if protected {
        let group = offer["sdp"]
            .as_str()
            .unwrap()
            .lines()
            .find_map(|l| l.strip_prefix("a=ssrc-group:FEC-FR "))
            .context("no FEC group")?;
        let (primary, fec) = group.split_once(' ').unwrap();
        ensure!(
            rx.count(&format!(
                "media SSRC {primary} protected by repair SSRC {fec}"
            )) > 0
        );
        ensure!(repair.len() >= 9 && repair.iter().all(|r| r == &format!("{fec} pt=49")));
        if n == 10 && !burst {
            ensure!(
                rebuilt.len() >= 9 && rebuilt.iter().all(|packet| lost.contains(packet)),
                "recovered payload mismatch"
            );
        } else if n == 0 {
            ensure!(lost.is_empty() && rebuilt.is_empty());
        } else {
            ensure!(rebuilt.len() < lost.len());
        }
    } else {
        ensure!(rx.count("no FEC for media SSRC") > 0 && rebuilt.is_empty() && repair.is_empty());
    }
    if protected && !burst && (n == 10 || n == 0) {
        check_file(&rx).await?;
    }
    Ok(())
}

async fn browser_receive(n: u32, file_answer: bool, protected: bool) -> Result<()> {
    let mut tx = play(Some(n), protected, false, file_answer).await?;
    let offer = tx.wait_sdp("offer", 15).await?;
    let chrome = Chrome::launch("e01", &[]).await?;
    let page = chrome.open_local("fec", "").await?;
    let answer = page
        .run(&format!(
            r#"
        window.pc=new RTCPeerConnection();
        pc.ontrack=e=>window.video=sink(e.track);
        await pc.setRemoteDescription({offer});
        await pc.setLocalDescription(await pc.createAnswer());
        return (await gathered(pc)).toJSON();"#
        ))
        .await?;
    let fec = answer["sdp"]
        .as_str()
        .unwrap()
        .to_lowercase()
        .contains("flexfec-03");
    if file_answer {
        std::fs::write(tx.path("answer.txt"), format!("{}\n", encode_sdp(&answer)))?;
        tx.write_line("ready").await?;
    } else {
        tx.write_line(&encode_sdp(&answer)).await?;
    }
    tx.wait_line("Stats: Media: 100,", 15).await?;
    page.wait("window.video?.videoWidth && __stats('inbound-rtp').then(s=>s.some(v=>v.framesDecoded>=10))","VP8 decode",5).await?;
    let count = page
        .eval("__stats('inbound-rtp').then(s=>s[0].fecPacketsReceived)")
        .await?;
    eprintln!("Chrome negotiated FlexFEC: {fec}, received {count}");
    let lost = events(&tx, "lost");
    if n == 0 {
        ensure!(lost.is_empty());
    } else {
        ensure!(lost.len() >= 100 / n as usize);
    }
    if !protected {
        ensure!(!fec && events(&tx, "repair").is_empty());
        ensure!(count.as_u64().unwrap_or_default() == 0);
    } else if fec {
        ensure!(!events(&tx, "repair").is_empty() && count.as_u64().is_none_or(|v| v > 0));
    }
    ensure!(tx.interrupt(5).await?.success());
    page.check_clean(&[])
}

async fn browser_send(file: bool) -> Result<()> {
    let mut args = DEBUG.to_vec();
    let input = if file {
        args.push("--client");
        Input::File
    } else {
        Input::Stdin
    };
    let mut s=local_offer("e02",SAVE,&args,input,r#"
        const pc=new RTCPeerConnection();
        const source=pattern();
        const t=pc.addTransceiver(source.track,{direction:"sendonly"});
        t.setCodecPreferences(RTCRtpSender.getCapabilities("video").codecs.filter(c=>/video\/(vp8|flexfec-03)$/i.test(c.mimeType)));
    "#,&[]).await?;
    s.connected(&args).await?;
    s.ex.wait_line("Stats: Media: 100", 15).await?;
    ensure!(s.ex.count("FEC negotiated:") + s.ex.count("no FEC for media") > 0);
    ensure!(s.ex.interrupt(5).await?.success());
    check_file(&s.ex).await
}

example_test!(e01_browser_no_loss, 60, browser_receive(0, false, true));
example_test!(e01_browser_loss, 60, browser_receive(10, false, true));
example_test!(
    e01_browser_unprotected,
    60,
    browser_receive(10, false, false)
);
example_test!(e02_browser_sender, 60, browser_send(false));
example_test!(e02_no_loss, 60, pair(Some(0), true, false));
example_test!(e02_repair, 60, pair(Some(10), true, false));
example_test!(e02_default_loss, 60, pair(None, true, false));
example_test!(e02_excess_loss, 60, pair(Some(2), true, false));
example_test!(e02_unprotected, 60, pair(Some(10), false, false));

example_test!(e02_burst_loss, 60, pair(Some(10), true, true));

example_test!(e01_client_file, 60, browser_receive(0, true, true));
example_test!(e02_client_file, 60, browser_send(true));

/// A burst as long as the loss interval is refused before any signaling.
async fn burst_too_long() -> Result<()> {
    let file = fixture("output_vp8.ivf");
    let args = [
        "--video",
        file.to_str().unwrap(),
        "--drop-one-in",
        "3",
        "--burst",
        "3",
    ];
    let mut ex = Example::spawn(PLAY, &args).await?;
    ensure!(
        !ex.wait_exit(20).await?.success(),
        "an all-loss burst was accepted"
    );
    ensure!(
        ex.count("must be shorter than --drop-one-in") == 1 && ex.count("offer") == 0,
        "{}",
        ex.transcript()
    );
    Ok(())
}
example_test!(e01_burst_too_long, 45, burst_too_long());
