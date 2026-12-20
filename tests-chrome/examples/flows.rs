//! Signaling flows shared by several examples.
use crate::{
    cdp::{Chrome, Page},
    process::{Example, encode_sdp, setup},
};
use anyhow::{Result, ensure};
use serde_json::{Value, json};

/// How the base64 offer reaches an example that reads one.
#[derive(Clone, Copy, PartialEq)]
pub enum Input {
    Stdin,
    /// `--input-sdp-file`, written with the trailing newline an editor adds.
    File,
}

pub struct Session {
    pub chrome: Chrome,
    pub page: Page,
    pub ex: Example,
    pub offer: Value,
    pub answer: Value,
}

/// The DTLS role an answering example must take: `--client` answers active.
/// Examples that leave the answering DTLS role to the library, which answers
/// `a=setup:active` (RFC 8842 §5.3 defers the answer's `setup` value to the
/// RFC 4145 procedures).
const DEFAULT_ROLE: &[&str] = &["rtp-to-webrtc", "rtcp-processing"];

/// The `a=setup` an example's answer must carry: `passive` (DTLS server)
/// unless `--client` asks otherwise or the example keeps the library default.
pub fn answer_setup(example: &str, args: &[&str]) -> &'static str {
    if args.contains(&"--client") || DEFAULT_ROLE.contains(&example) {
        "active"
    } else {
        "passive"
    }
}

/// Hand an offer to an example through stdin or `--input-sdp-file`.
pub async fn start_with_offer(
    example: &str,
    args: &[&str],
    input: Input,
    offer_b64: &str,
) -> Result<Example> {
    let mut args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let dir = std::env::temp_dir().join(format!("rtc-run-{:032x}", rand::random::<u128>()));
    std::fs::create_dir(&dir)?;
    if input == Input::File {
        let file = dir.join("offer.txt");
        std::fs::write(&file, format!("{offer_b64}\n"))?;
        args.push("--input-sdp-file".into());
        args.push(file.display().to_string());
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut ex = Example::spawn_in(example, &refs, dir).await?;
    if input == Input::Stdin {
        ex.write_line(offer_b64).await?;
    }
    Ok(ex)
}

/// Load the example's checked-in jsfiddle demo, which offers. Paste the offer
/// into the example, paste its answer back and press Start Session.
pub async fn fiddle_offer(
    case: &str,
    example: &str,
    args: &[&str],
    input: Input,
    init: &str,
) -> Result<Session> {
    fiddle_offer_in(case, example, args, input, init, &[]).await
}

/// [`fiddle_offer`] with extra Chrome launch flags.
pub async fn fiddle_offer_in(
    case: &str,
    example: &str,
    args: &[&str],
    input: Input,
    init: &str,
    chrome_args: &[&str],
) -> Result<Session> {
    crate::process::build(example).await?;
    let chrome = Chrome::launch(case, chrome_args).await?;
    let page = chrome.open_fiddle(example, init).await?;
    page.wait(
        "document.getElementById('localSessionDescription').value",
        "the demo's browser SDP",
        20,
    )
    .await?;
    let offer_b64 = page
        .eval_str("document.getElementById('localSessionDescription').value")
        .await?;
    let offer = crate::process::decode_sdp(&offer_b64)
        .ok_or_else(|| anyhow::anyhow!("demo produced an undecodable SDP"))?;
    ensure!(offer["type"] == "offer", "demo did not offer");
    let ex = start_with_offer(example, args, input, &offer_b64).await?;
    let answer = ex.wait_sdp("answer", 30).await?;
    let sdp = answer["sdp"].as_str().unwrap_or_default();
    ensure!(
        setup(sdp) == answer_setup(example, args),
        "{example} {args:?} answered a=setup:{}",
        setup(sdp)
    );
    page.set_value("#remoteSessionDescription", &encode_sdp(&answer))
        .await?;
    page.click("[onclick*='startSession']").await?;
    Ok(Session {
        chrome,
        page,
        ex,
        offer,
        answer,
    })
}

impl Session {
    /// Wait for Chrome's peer to connect and check its DTLS role against the
    /// role the example negotiated.
    pub async fn connected(&self, args: &[&str]) -> Result<()> {
        self.page
            .wait(
                "window.__pcs[0] && window.__pcs[0].connectionState === 'connected'",
                "Chrome peer connection",
                30,
            )
            .await?;
        let role = self
            .page
            .eval_str("window.__stats('transport').then(t => t[0].dtlsRole)")
            .await?;
        let expected = if answer_setup(&self.ex.name, args) == "active" {
            "server"
        } else {
            "client"
        };
        ensure!(
            role == expected,
            "Chrome DTLS role {role}, expected {expected}"
        );
        Ok(())
    }

    /// Stop the example with Ctrl-C and require a clean exit.
    pub async fn finish(mut self, allowed: &[&str]) -> Result<()> {
        self.page.check_clean(allowed)?;
        let status = self.ex.interrupt(15).await?;
        ensure!(status.success(), "{} exited with {status}", self.ex.name);
        let errors: Vec<_> = self
            .ex
            .lines()
            .into_iter()
            .filter(|l| l.err && l.text.contains("error"))
            .map(|l| l.text)
            .collect();
        ensure!(
            errors.is_empty(),
            "{} reported errors: {errors:?}",
            self.ex.name
        );
        Ok(())
    }
}

pub fn js(v: impl serde::Serialize) -> String {
    json!(v).to_string()
}

/// Like [`fiddle_offer`] for examples without a demo page: `page_setup` is the
/// body of an async function that builds `pc` on a local page; its gathered
/// offer goes to the example and the answer comes back.
pub async fn local_offer(
    case: &str,
    example: &str,
    args: &[&str],
    input: Input,
    page_setup: &str,
    chrome_args: &[&str],
) -> Result<Session> {
    crate::process::build(example).await?;
    let chrome = Chrome::launch(case, chrome_args).await?;
    let page = chrome.open_local(case, "").await?;
    let offer = page
        .run(&format!(
            "{page_setup}\nawait pc.setLocalDescription(await pc.createOffer());\n\
             await gathered(pc);\nwindow.pc = pc;\nreturn pc.localDescription.toJSON();"
        ))
        .await?;
    ensure!(offer["type"] == "offer", "the page did not offer: {offer}");
    let ex = start_with_offer(example, args, input, &encode_sdp(&offer)).await?;
    let answer = ex.wait_sdp("answer", 30).await?;
    let sdp = answer["sdp"].as_str().unwrap_or_default();
    // An answer that rejects every section carries no DTLS role at all.
    ensure!(
        setup(sdp) == answer_setup(example, args) || !sdp.contains("a=setup:"),
        "{example} {args:?} answered a=setup:{}",
        setup(sdp)
    );
    page.run(&format!("await pc.setRemoteDescription({answer});"))
        .await?;
    Ok(Session {
        chrome,
        page,
        ex,
        offer,
        answer,
    })
}
