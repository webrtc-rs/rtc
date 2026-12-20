//! The copy-and-paste signaling contract of every example that reads a base64
//! session description from stdin or `--input-sdp-file`. These checks need no
//! browser: each bad input must end the example within a bound and report it.
use crate::process::Example;
use anyhow::{Result, ensure};

/// Feed one bad description and require a bounded, reported failure.
async fn rejects(example: &str, args: &[&str], stdin: Option<&str>, what: &str) -> Result<()> {
    // Keep setup errors from masquerading as rejected SDP.
    let scratch = crate::playback_recording::Scratch::new()?;
    let file = crate::process::fixture("output_vp8.ivf");
    let mut args = args.to_vec();
    match example {
        "play-from-disk-fec" | "insertable-streams" => {
            args.extend(["--video", file.to_str().unwrap()])
        }
        "bandwidth-estimation-from-disk" => {
            for name in ["low", "med", "high"] {
                std::fs::copy(&file, scratch.path(&format!("{name}.ivf")))?;
            }
            args.extend(["--video-dir", scratch.0.to_str().unwrap()]);
        }
        _ => {}
    }
    let mut ex = Example::spawn(example, &args).await?;
    if let Some(line) = stdin {
        // An offering example prints its offer before reading the answer.
        ex.write_line(line).await?;
    } else if example == "play-from-disk-fec" {
        ex.write_line("ready").await?;
    }
    ex.close_stdin();
    let status = ex.wait_exit(20).await?;
    ensure!(
        ex.count("Usage:") == 0 && ex.count("panicked") == 0,
        "{example} failed before rejecting {what}: {}",
        ex.transcript()
    );
    let reported = ex
        .lines()
        .iter()
        .any(|l| l.err && (l.text.contains("error") || l.text.contains("Error")));
    ensure!(
        reported || !status.success(),
        "{example} accepted {what} silently (status {status})"
    );
    Ok(())
}

async fn contract(example: &str) -> Result<()> {
    let missing =
        std::env::temp_dir().join(format!("rtc-missing-{:032x}.txt", rand::random::<u128>()));
    rejects(
        example,
        &["--input-sdp-file", &missing.display().to_string()],
        None,
        "a missing --input-sdp-file",
    )
    .await?;
    rejects(example, &[], Some("not base64 at all!"), "invalid base64").await?;
    let garbage = signal::encode(r#"{"type":"offer","sdp":"v=0\r\nnot an sdp\r\n"}"#);
    rejects(example, &[], Some(&garbage), "an invalid SDP").await?;
    let not_json = signal::encode("not json");
    rejects(example, &[], Some(&not_json), "an undecodable description").await
}

macro_rules! contract {
    ($case:ident, $example:literal) => {
        #[tokio::test]
        #[ignore = "builds and runs example binaries"]
        async fn $case() -> Result<()> {
            contract($example).await
        }
    };
}

contract!(
    signaling_bandwidth_estimation_from_disk,
    "bandwidth-estimation-from-disk"
);
contract!(signaling_data_channels, "data-channels");
contract!(signaling_data_channels_close, "data-channels-close");
contract!(signaling_data_channels_create, "data-channels-create");
contract!(signaling_insertable_streams, "insertable-streams");
contract!(signaling_mdns_query_and_gather, "mdns-query-and-gather");
contract!(signaling_play_from_disk_fec, "play-from-disk-fec");
contract!(signaling_play_from_disk_h26x, "play-from-disk-h26x");
contract!(signaling_play_from_disk_vpx, "play-from-disk-vpx");
contract!(signaling_reflect, "reflect");
contract!(signaling_rtcp_processing, "rtcp-processing");
contract!(signaling_rtp_forwarder, "rtp-forwarder");
contract!(signaling_rtp_to_webrtc, "rtp-to-webrtc");
contract!(signaling_save_to_disk_av1, "save-to-disk-av1");
contract!(signaling_save_to_disk_fec, "save-to-disk-fec");
contract!(signaling_save_to_disk_h26x, "save-to-disk-h26x");
contract!(signaling_save_to_disk_vpx, "save-to-disk-vpx");
contract!(signaling_simulcast, "simulcast");
contract!(signaling_simulcast_bidirection, "simulcast_bidirection");
contract!(signaling_stats, "stats");
contract!(signaling_swap_tracks, "swap-tracks");

/// `--debug` logs to stdout by default. The base64 answer must still be a
/// line of its own that decodes.
#[tokio::test]
#[ignore = "requires Google Chrome"]
async fn signaling_debug_logging_keeps_answer_intact() -> Result<()> {
    let s = crate::flows::fiddle_offer(
        "sigdebug",
        "data-channels",
        &["--debug", "--log-level", "TRACE"],
        crate::flows::Input::Stdin,
        "",
    )
    .await?;
    s.connected(&[]).await?;
    ensure!(s.ex.stdout().len() > 20, "debug logging produced no output");
    Ok(())
}
