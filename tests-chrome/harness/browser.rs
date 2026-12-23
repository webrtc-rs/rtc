use anyhow::{Context, Result};
use std::{
    fs,
    path::PathBuf,
    process::{Child, Command, Stdio},
};

/// Makes Chrome carry the DTLS handshake in connectivity checks.
const SPED_FIELD_TRIAL: &str = "--force-fieldtrials=WebRTC-IceHandshakeDtls/Enabled/";

pub(super) struct Browser {
    pub dir: PathBuf,
    child: Option<Child>,
}

impl Browser {
    pub fn launch(port: u16, token: &str, case: &str, dtls: super::Dtls) -> Result<Self> {
        let (bin, version) = super::chrome_bin::resolve()?;
        eprintln!("{case} using {} ({version})", bin.display());
        let dir = std::env::temp_dir().join(format!("rtc-chrome-{:032x}", rand::random::<u128>()));
        fs::create_dir(&dir)?;
        let mut browser = Self { dir, child: None };
        let page = browser.dir.join("index.html");
        fs::write(
            &page,
            format!(
                r#"<!doctype html><meta charset="utf-8"><body>
<script>const port={port}, token="{token}", scenario="{case}", tlsVersion="{}";</script>
<script src="media.js"></script><script src="offers.js"></script><script src="peer.js"></script>"#,
                dtls.expected()
            ),
        )?;
        fs::write(browser.dir.join("peer.js"), include_str!("../web/peer.js"))?;
        fs::write(
            browser.dir.join("offers.js"),
            include_str!("../web/offers.js"),
        )?;
        fs::write(
            browser.dir.join("media.js"),
            include_str!("../web/media.js"),
        )?;
        browser.child = Some(
            Command::new(bin)
                .args([
                    "--headless=new",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--disable-background-networking",
                    "--disable-gpu",
                    "--autoplay-policy=no-user-gesture-required",
                ])
                .arg(format!(
                    "--user-data-dir={}",
                    browser.dir.join("profile").display()
                ))
                .args(dtls.sped.then_some(SPED_FIELD_TRIAL))
                .arg(page)
                .stdout(Stdio::null())
                .stderr(fs::File::create(super::chrome_bin::log(&browser.dir))?)
                .spawn()
                .context("starting headless Google Chrome")?,
        );
        eprintln!("CHROME_STARTED {case}");
        Ok(browser)
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Err(e) = fs::remove_dir_all(&self.dir) {
            eprintln!("Chrome profile cleanup failed: {e}");
        }
    }
}
