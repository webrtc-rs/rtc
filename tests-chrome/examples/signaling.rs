//! Signaling through the copy-and-paste contract while the example logs.
use anyhow::{Result, ensure};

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
