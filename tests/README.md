# Native integration tests

Run from the repository root with Rust and Cargo. These tests use local peers, loopback sockets and SDP fixtures. No browser or external signaling service is required.

```bash
cargo test -p rtc --lib --tests
cargo test -p rtc --test media_rejection
cargo test -p rtc --test flexfec03_encoder_decoder
cargo test -p rtc --no-default-features --features crypto-aws-lc-rs --tests
```

Cargo discovers files in this directory automatically. Run `cargo test -p rtc --tests -- --list` to find individual cases. Coverage includes offer/answer and renegotiation, codec selection, RTP and RTCP, ICE, DTLS, failure handling and recovery.

The explicit [headless Chrome target](../tests-chrome/README.md) also compiles in the default run. Its browser-free companion checks run normally. Its browser cases require `--ignored` and run separately in GitHub Actions.
