# play-from-disk-renegotiation

play-from-disk-renegotiation demonstrates WebRTC.rs's renegotiation abilities.

For a simpler example of playing a file from disk we also have [examples/play-from-disk-vpx](/examples/play-from-disk-vpx)

## Instructions

### Create IVF named `output.ivf` that contains a VP8 track

```shell
ffmpeg -i $INPUT_FILE -g 30 output.ivf
```

### Run play-from-disk-renegotiation

Run it from the repository root, where it finds its page, and pass the file with `--video`:

```shell
cargo run --example play-from-disk-renegotiation -- --video output.ivf
```

Without `--video` added tracks carry no media. `--http-addr` changes where the page is served
(default `0.0.0.0:8080`).

### Open the Web UI

Open [http://localhost:8080](http://localhost:8080) and you should have an `Add Video` and a `Remove Video` button. Press these to add as many videos as you want, or to remove as many as you wish. Each removal stops the oldest video; the next added video reuses its section.

Congrats, you have used WebRTC.rs!
