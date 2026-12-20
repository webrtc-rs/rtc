# Testing the example binaries

The `chrome_examples` Cargo target exercises the 37 root-package example binaries in [examples](../../examples). Each case launches the executable Cargo reports, uses an isolated working directory and drives its CLI, page or signaling endpoint. [coverage.toml](../coverage.toml) maps each target to exact test names. The [peer integration suite](../README.md) runs separately.

## Run locally

Use macOS or Linux with a normal user account, the default Cargo features, Google Chrome, FFmpeg with libvpx and the standard `ps` and `kill` utilities. Chrome discovery checks `CHROME_BIN`, the standard macOS app path and `google-chrome` on PATH. Set `CHROME_BIN` to an executable path to override discovery.

Allow loopback TCP and UDP and local multicast for mDNS. Leave UDP ports 4000, 4002 and 5004 free for the RTP examples. Run cases serially on one host. The suite supplies its own STUN and TURN endpoints, fake camera and Web Audio source. It needs no public signaling service or capture hardware.

From the repository root, use Python 3.11 or newer for the inventory helper. It checks Cargo targets against the manifest and compares the registered cases with libtest discovery. With `--run`, it builds the selected binaries before case deadlines start and verifies the final test count.

```bash
python3 tests-chrome/examples/inventory.py
python3 tests-chrome/examples/inventory.py --run E F
python3 tests-chrome/examples/inventory.py --run A B C D E F
```

Cargo can also run the suite directly. Prebuild on a cold checkout to avoid spending a case's deadline on compilation.

```bash
cargo build -p rtc --examples
cargo build -p rtc-turn --example turn_server_udp
cargo test -p rtc --test chrome_examples -- --ignored --nocapture --test-threads=1
cargo test -p rtc --test chrome_examples -- --ignored --exact recovery::e02_repair --nocapture
cargo test -p rtc --test chrome_examples --example bandwidth-estimation-from-disk
```

The last command runs browser-independent checks, including bitrate boundaries and what happens when switching at the end of a file. Ordinary Cargo runs leave the external-process cases ignored.

## What the waves exercise

| Wave | IDs | Evidence |
|---|---|---|
| A | A01–A07 | Data-channel messages, close events, flow control under a stalled browser, paired binaries and signaling errors |
| B | B01–B09 | ICE restart, trickle candidates, local STUN and TURN, mDNS, active and passive ICE-TCP |
| C | C01–C08 | Playback and recording, decoded media, file structure, renegotiation, playlist control and encoded transforms |
| D | D01–D08 | Reflection, broadcast, track changes, RTP input and output, RTCP, stats and simulcast |
| E | E01–E03 | FlexFEC with controlled loss, packet identity on recovery and bitrate transitions across a shaped link |
| F | F01–F02 | Competing offers in both roles, browser-controlled Rust peers and bidirectional simulcast on one video section |

When a demo includes a local page the harness can drive its controls through the Chrome DevTools Protocol. Other cases use local pages that implement the demo's signaling contract. A browser controlling Rust peers does not prove browser interoperability. For example, F01 also negotiates a data channel directly with Chrome. Native peers check packet recovery and individual return RIDs when browser statistics cannot show them. Malformed signaling cases exercise the CLI without starting Chrome.

Codec support varies by host. Without HEVC reception the playback test checks rejection. When Chrome cannot encode a requested codec the recording case reports the limitation and checks that a VP8-only offer is rejected. Read the capability report before counting successful codec paths. Use a host advertising H.265 send and receive to validate positive HEVC paths.

## CI and maintenance

The cargo workflow runs A, B, C, D and E/F on separate Ubuntu runners. Check the failing case and child output in the job log or download the failure artifact. Reproduce a case with its fully qualified name and `--exact`. For timing failures check the browser version, machine load and local port use.

When adding an example, add its Cargo target, a positive case prefixed with the lowercase group ID and an entry in the manifest. Include negative and companion cases there too. The inventory rejects missing or unlisted targets and tests. Only the two native offer/answer and active/passive pairs share a test between entries.
