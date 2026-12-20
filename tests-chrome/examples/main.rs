//! Example coverage against real headless Chrome. See tests-chrome/examples/README.md.
// Shared helpers are used by some waves and not others.
#![allow(dead_code)]
mod cdp;
#[path = "../chrome_bin.rs"]
mod chrome_bin;
mod flows;
mod http;
mod media;
mod net;
mod process;

/// Declare a browser-driven example case with its own deadline.
macro_rules! example_test {
    ($case:ident, $seconds:expr, $body:expr) => {
        #[tokio::test]
        #[ignore = "requires Google Chrome"]
        async fn $case() -> anyhow::Result<()> {
            tokio::time::timeout(std::time::Duration::from_secs($seconds), $body)
                .await
                .map_err(|_| {
                    anyhow::anyhow!("{} exceeded {} seconds", stringify!($case), $seconds)
                })?
        }
    };
}

// Cases, grouped by what the examples exercise.
mod adaptation;
mod data_channels;
mod ice;
mod media_routing;
mod negotiation;
mod playback_recording;
mod recovery;
mod signaling;
mod simulcast;
