# Bidirectional simulcast

The example receives one VP8 track with three encodings. A peer requesting
receive simulcast gets a separate return SSRC and RID per encoding. The
mapping is `q → low`, `h → mid` and `f → high`. A browser offering only send
simulcast gets a single continuous quarter-resolution stream. The example
sends keyframe requests for the individual incoming SSRCs.

The browser will not send higher quality streams unless it has the available bandwidth. You can look at
the bandwidth estimation in `chrome://webrtc-internals`. It is under `VideoBwe` when
`Read Stats From: Legacy non-Standard`
is selected.

## Instructions

### Build simulcast

```shell
cargo build --example simulcast_bidirection
```

### Open simulcast example page

[jsfiddle.net](https://jsfiddle.net/1ksh29cv/3/) you should see two text-areas and a 'Start Session' button.

### Run simulcast, with your browsers SessionDescription as stdin

In the jsfiddle the top textarea is your browser, copy that and:

#### Linux/macOS

Run `echo $BROWSER_SDP | cargo run --example simulcast_bidirection`

#### Windows

1. Paste the SessionDescription into a file.
1. Run `cargo run --example simulcast < my_file`

### Input simulcast's SessionDescription into your browser

Copy the text that `simulcast` just emitted and copy into second text area

### Hit 'Start Session' in jsfiddle, enjoy your video!

Your browser should send a simulcast track to WebRTC.rs, and then all 3 incoming streams will be relayed back.

Congrats, you have used WebRTC.rs!
