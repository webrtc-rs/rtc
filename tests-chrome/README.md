# Integration Tests with Headless Chrome

Use the [regression runner](examples/README.md#regression-checks) for recorded API and example results, capability selection, and CI checks.

See [Testing the example binaries](examples/README.md) for the separate `chrome_examples` suite.

Each case pairs an rtc peer with a real Google Chrome RTCPeerConnection. Cargo builds one target from [main.rs](main.rs). The 98 browser cases are ignored in ordinary Cargo runs. GitHub Actions runs them serially in **Integration Tests with Headless Chrome** and compares discovery against [cases.txt](cases.txt).

## Run locally

Install Google Chrome and use a normal user account with loopback TCP and UDP access. Leave `CHROME_BIN` unset for automatic discovery. On macOS the harness uses the standard application path below. On Linux it looks for `google-chrome` on PATH. A nonempty override takes priority and must point to the executable. Paths with spaces work.

```bash
# macOS
export CHROME_BIN="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
# Alternatively, on Linux
export CHROME_BIN="$(command -v google-chrome)"
# Return to automatic discovery
unset CHROME_BIN
```

From the repository root, list the cases, run the suite, or select a single module or test.

```bash
cargo test -p rtc --test chrome_integration -- --ignored --list
cargo test -p rtc --test chrome_integration -- --ignored --nocapture --test-threads=1
cargo test -p rtc --test chrome_integration chrome_transceiver_stop:: -- --ignored --nocapture --test-threads=1
cargo test -p rtc --test chrome_integration chrome_ice_restart_by_rtc::restart_rtc -- --ignored --exact --nocapture
```

An explicitly requested run fails on a missing executable or invalid override with
“Google Chrome must be installed. Set CHROME_BIN to the Google Chrome executable.”
Check the attempted path and run that binary with `--version`. On other platforms set `CHROME_BIN` explicitly. The browser job targets Linux. Local development also exercises macOS.

## What the tests measure

* Channels and ICE check creation, ordered payloads, close events, trickle, restart and both offer directions. The four mDNS cases need Chrome host hiding enabled. A test-local responder maps Chrome's actual random .local name to loopback. rtc must query it and select a host candidate. This exercises the resolver independently of LAN multicast. The trickle cases send Chrome's candidate with its loopback address and also require a host pair, proving rtc applied it. Other cases may select peer-reflexive candidates.
* Video and audio use a moving canvas, Web Audio, a VP8 keyframe and the checked-in [media fixtures](../examples/test-data). No camera, microphone or external server is needed. Playback checks decoded frames and audio samples. Recording reopens the IVF and Ogg files.
* RTCP feedback requires a recent Chrome with RTCRtpScriptTransform and sendKeyFrameRequest. The browser requests keyframes on its receiving stream. Simulcast activates each browser RID in turn to avoid bandwidth-dependent starvation. Chrome may decline simultaneous reception. Native tests in the same target check simultaneous RID delivery, exact RTP reflection and selective delivery of injected PLI feedback.
* Seven transceiver cases exercise stopping before or after negotiation, hold/resume, recycling and BUNDLE tag changes.
* Seven msid cases rewrite Chrome's offer the way a sender following RFC 9429 writes it: no track id in `a=msid`, for one track, three RID layers, or three sections without `a=ssrc` lines identified by MID alone; the track id dropped only on renegotiation; and `a=msid` after the `a=ssrc` lines. rtc opens each track once, in Chrome's stream, with an id it assigns (or Chrome's, where named), and keeps it across renegotiation while media flows. That includes moving the track to another stream with setStreams, and a section that moves to a new SSRC, which takes over the track.
* Fourteen offer cases rewrite Chrome's offer the way endpoints other than browsers write it (webrtc#994 to webrtc#1001): another fingerprint at session level, `a=setup:active` or `passive`, no direction, no BUNDLE group, sections with several transports or without one that rtc can use, `sendonly` without `a=ssrc`, a section of an unknown or a changed type, a disabled data section, and offers rtc has to refuse on an established connection. Chrome applies each answer, and media flows exactly in the negotiated directions, which the hold case also checks by counting the RTP packets rtc sends.
* Three packet loss cases drop video packets on purpose, from Chrome or from rtc. Every packet that Chrome sent has to come back through RTX, without needless requests. The loss that one side reports has to appear in the statistics of the other, and must not be above the number of dropped packets. Chrome reports 0 instead of a negative loss, so only unit tests cover that. In the third case the sender of rtc has an encoding without a codec, and has to send again what Chrome requests.
* Two audio RED cases (RFC 2198) drop audio packets on purpose: every eighth from Chrome, or every fifth from rtc. rtc has to get the lost Opus frames out of the redundant blocks, and Chrome must conceal less than a tenth of what it plays.
* One statistics case sends audio and video both ways, with sequence numbers of rtc that wrap. The jitter, round trip time and packet count that rtc reports have to be close to those of Chrome, in the same units, and each member has the type that it has in Chrome. An audio stream must not have members that are only for video.
* Three replace_track cases replace rtc's sending track with one in another stream. Chrome keeps decoding on the same track and stream without renegotiation, and after renegotiating, which keeps the msid. Tracks on another SSRC or of another kind are refused and the video continues.
* Three codec preference cases set rtc's preferences once: Opus with sprop-stereo=1 and without NACK, and VP8 without RTX. Each rtc offer and answer must carry exactly those, with Chrome's payload types, through renegotiation by both sides while media flows both ways. One of them prefers a single payload type for both codecs, which rtc must not offer. A fourth case prefers VP8 under the payload type H.264 is registered with, and H.264 without one. Chrome first takes only VP8, then H.264 from rtc's next offer, then a lower H.264 level that rtc must not raise, and finally only an H.264 packetization mode that rtc does not prefer, which rtc must reject. A fifth sends two VP8 tracks with one payload type, then changes the preferred RTCP feedback of one: that one must get another payload type, and Chrome must go on decoding both. In a sixth, Chrome offers two videos and only the second has preferences in rtc: the sections of the answer must describe VP8 identically, and when Chrome renumbers the first section, media must follow both ways.
* Every other case runs with the defaults of both sides, which give DTLS 1.3. Nineteen DTLS cases run the channel, video and ICE restart cases in other ways, in both DTLS roles: with rtc allowing DTLS 1.2 only or 1.3 only, with a third of the handshake datagrams lost, with the key exchange X25519MLKEM768, and with the handshake in connectivity checks (SPED, with either version). In eight more, Chrome or rtc gets a wrong fingerprint and refuses the certificate of the other, with either version and in both roles, and both must report that the connection has failed. After every case that connects, the statistics of both sides must show the expected DTLS version.

See the [migration ledger](migration.md) for the individual assertions and differences between peers. Run `cargo test -p rtc --test chrome_integration` for the browser-free checks.

## Diagnose failures

Use `--nocapture` to see the executable, version, state changes and selected remote candidate type. Check the failing action and packet counters first. Missing browser capabilities, blocked loopback traffic and missing .local candidates fail the relevant cases. Use a current Chrome build with default WebRTC policies. Run serially to limit contention.

Each case uses ephemeral loopback ports, a private profile and a fresh page. The Rust driver owns the browser process and removes the temporary directory on exit. The launch handshake has a 15-second timeout and each session has a 90-second deadline. CI retains the test log on failure. When adding a browser case, register its chrome_ module in main.rs and update the sorted case list.
