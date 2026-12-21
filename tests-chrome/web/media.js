// Real-time media without devices or a permission prompt.
function pattern() {
    const canvas = document.createElement("canvas");
    canvas.width = 640;
    canvas.height = 360;
    const ctx = canvas.getContext("2d");
    let frame = 0;
    function draw() {
        ctx.fillStyle = "lime";
        ctx.fillRect(0, 0, 640, 360);
        ctx.fillStyle = "black";
        ctx.fillRect(80 + frame++ % 520, 100, 40, 100);
    }
    draw();
    const timer = setInterval(draw, 33);
    const track = canvas.captureStream(30).getVideoTracks()[0];
    return {track, stop() {clearInterval(timer); track.stop();}};
}

function tone() {
    const ctx = new AudioContext();
    const dest = ctx.createMediaStreamDestination();
    const wave = ctx.createOscillator();
    wave.connect(dest);
    wave.start();
    return {track:dest.stream.getAudioTracks()[0], stop() {wave.stop(); ctx.close();}};
}

function preferVP8(t) {
    const codecs = RTCRtpReceiver.getCapabilities("video").codecs;
    t.setCodecPreferences(codecs.filter(c => c.mimeType.toLowerCase() === "video/vp8"));
}

async function mediaTest(mode) {
    const sources = [];
    const video = document.createElement("video");
    video.muted = video.autoplay = true;
    document.body.append(video);
    const sink = document.createElement("audio");
    sink.autoplay = true;
    sink.volume = 0;
    document.body.append(sink);
    pc.ontrack = ({track}) => {
        if (track.kind === "audio") sink.srcObject = new MediaStream([track]);
        if (track.kind === "video") video.srcObject = new MediaStream([track]);
    };
    const rtcOffers = ["rtcp_rtc", "reflect_rtc", "reports_custom", "sender_report",
        "reports_default", "send_layers", "feedback"].includes(mode);
    const loop = ["reflect_rtc", "reports_custom", "reports_default"].includes(mode);
    function transmit(source, init = {}) {
        sources.push(source);
        const t = pc.addTransceiver(source.track, {direction:"sendonly", ...init});
        if (source.track.kind === "video") preferVP8(t);
    }
    try {
        if (rtcOffers) {
            const sdp = await call("offer");
            await pc.setRemoteDescription({type:"offer", sdp});
            const t = pc.getTransceivers().find(t => t.receiver.track.kind === "video");
            preferVP8(t);
            if (mode === "feedback") {
                const script = new Blob([`
                    self.onrtctransform = ({transformer}) => {
                        transformer.readable.pipeTo(transformer.writable);
                        setInterval(() => transformer.sendKeyFrameRequest(), 500);
                    };
                `], {type:"text/javascript"});
                const url = URL.createObjectURL(script);
                const worker = new Worker(url);
                t.receiver.transform = new RTCRtpScriptTransform(worker);
                sources.push({stop() {worker.terminate(); URL.revokeObjectURL(url);}});
            } else if (mode === "rtcp_rtc") {
                const source = pattern();
                sources.push(source);
                t.direction = "sendonly";
                await t.sender.replaceTrack(source.track);
            } else if (loop) {
                t.direction = "sendrecv";
                await t.sender.replaceTrack(t.receiver.track);
            }
            await pc.setLocalDescription(await pc.createAnswer());
            await call("answer", pc.localDescription.sdp);
        } else {
            if (mode.startsWith("disk_")) {
                preferVP8(pc.addTransceiver("video", {direction:"recvonly"}));
                pc.addTransceiver("audio", {direction:"recvonly"});
            } else if (mode === "receive_layers") {
                transmit(pattern(), {sendEncodings: [
                    {rid:"low", maxBitrate:40000, scaleResolutionDownBy:8},
                    {rid:"mid", maxBitrate:70000, scaleResolutionDownBy:4},
                    {rid:"high", maxBitrate:130000, scaleResolutionDownBy:2}
                ]});
            } else if (mode === "three_tracks") {
                for (let i=0; i<3; ++i) transmit(pattern());
            } else {
                transmit(pattern(), {direction:mode === "reflect_browser" ? "sendrecv" : "sendonly"});
                if (["record","reject_audio"].includes(mode)) transmit(tone());
            }
            await pc.setLocalDescription(await pc.createOffer());
            const sdp = await call("remote", pc.localDescription.sdp);
            if (mode === "reject_audio") {
                check(/^m=audio 0 /m.test(sdp) && /^m=video [1-9]/m.test(sdp), "audio rejection");
            }
            if (mode.startsWith("disk_")) {
                check(sdp.match(/^m=/gm).length === 2, "unexpected media section");
            }
            await pc.setRemoteDescription({type:"answer", sdp});
        }

        if (mode.endsWith("layers")) {
            const offer = mode === "send_layers" ? pc.remoteDescription : pc.localDescription;
            const answer = mode === "send_layers" ? pc.localDescription : pc.remoteDescription;
            check(offer.sdp.includes("a=simulcast:send low;mid;high") &&
                answer.sdp.includes(":rtp-stream-id"), "RID negotiation");
            if (mode === "receive_layers")
                check(answer.sdp.includes("a=simulcast:recv low;mid;high"), "missing receive layers");
        }
        await waitFor(() => pc.connectionState === "connected", "media transport", 20);
        if (mode === "receive_layers") {
            // Activate each RID independently so bandwidth adaptation cannot starve a layer.
            const sender = pc.getSenders()[0];
            for (const rid of ["low","mid","high"]) {
                const params = sender.getParameters();
                for (const e of params.encodings) e.active = e.rid === rid;
                await sender.setParameters(params);
                await waitFor(async () => {
                    const s = await snapshot();
                    return s.sources[s.rids[rid]] >= 25;
                }, "missing layer " + rid);
            }
        }
        switch (mode) {
        case "video_only":
        case "reject_audio":
            await waitFor(async () => {
                const s = await snapshot();
                return s.tracks === 1 && s.video >= 20 && s.audio === 0;
            }, "video-only receive");
            break;
        case "disk_before":
        case "disk_after":
            await waitFor(async () => await frames() >= 2 && await audio() >= 20 &&
                await received("video","packetsReceived") >= 20 &&
                await received("audio","totalSamplesReceived") > 0, "disk playback");
            break;
        case "record":
            await waitFor(async () => {
                const s = await snapshot();
                return s.video >= 20 && s.audio >= 20;
            }, "recording");
            break;
        case "reflect_browser": {
            await waitFor(async () => await frames() >= 5 && video.videoWidth > 0, "reflected video");
            const c = document.createElement("canvas").getContext("2d");
            c.drawImage(video,0,0);
            const [r,g,b] = c.getImageData(5,5,1,1).data;
            check(g > 150 && r < 80 && b < 80, "incorrect reflected color");
            break;
        }
        case "reflect_rtc":
        case "reports_custom":
        case "reports_default":
            await waitFor(async () => {
                const s = await snapshot();
                return s.video >= 5 && video.videoWidth === 64 && video.videoHeight === 48 && (mode === "reflect_rtc" || (s.sr && s.rr));
            }, "Chrome loopback or outgoing reports");
            break;
        case "sender_report":
            await waitFor(async () => {
                const s = await snapshot();
                return s.sent >= 10 && s.sr >= 1 && await frames() > 0;
            }, "sender report");
            break;
        case "rtcp_browser":
        case "rtcp_rtc":
            await waitFor(async () => {
                const s = await snapshot();
                return s.video >= 10 && s.rtcp >= 2 && s.inboundSR > 0;
            }, "incoming reports");
            break;
        case "feedback":
            await waitFor(async () => (await snapshot()).rtcp >= 2, "sender keyframe feedback");
            break;
        case "send_layers":
            await waitFor(async () => (await snapshot()).sent >= 30 && await frames() >= 10, "RID video decode");
            break;
        case "three_tracks":
        case "receive_layers":
            await waitFor(async () => {
                const s = await snapshot();
                const counts = Object.values(s.sources);
                const mapped = ["low","mid","high"].map(r => s.rids[r]);
                return counts.length === 3 && counts.every(n => n >= 25) &&
                    (mode === "three_tracks" ? s.tracks === 3 :
                        mapped.every(Boolean) && new Set(mapped).size === 3);
            }, "three active sources");
            break;
        default: throw new Error("unknown scenario");
        }
    } finally {
        sources.forEach(s => s.stop());
        video.remove();
        sink.remove();
    }
}

// rtc sends one video track, track1001 in stream "stream", and replaces it on its sender with
// a track in stream "other". Chrome must keep receiving on the same track in the same stream:
// a replacement goes out on the negotiated RTP stream and does not change the msid.
async function replaceTest(mode) {
    const events = [];
    let removed = 0;
    const video = document.createElement("video");
    video.autoplay = video.muted = true;
    document.body.append(video);
    pc.ontrack = ({track, streams}) => {
        events.push({track, streams: streams.map(s => s.id)});
        for (const stream of streams) stream.onremovetrack = () => ++removed;
        video.srcObject = new MediaStream([track]);
    };
    async function decoding(message) {
        const previous = await frames();
        await waitFor(async () => await frames() >= previous + 3, message);
    }
    function unchanged(message) {
        check(events.length === 1 && events[0].track.readyState === "live" &&
            events[0].streams.join() === "stream" && !removed, message);
    }
    const msid = sdp => sdp.match(/^a=msid:(.*)$/gm)?.join();
    try {
        const offer = await exchange();
        check(msid(offer) === "a=msid:stream track1001", "unexpected initial msid");
        await waitFor(async () => await frames() >= 2, "initial VP8 decode");
        if (mode === "replace_refused") {
            const ssrc = await call("replace", "ssrc");
            check(ssrc === "ErrRTPSenderNewTrackHasIncorrectEnvelope",
                `a track on another SSRC was not refused: ${ssrc}`);
            const kind = await call("replace", "audio");
            check(kind === "ErrRTPSenderNewTrackHasIncorrectKind",
                `an audio track was not refused: ${kind}`);
            await decoding("a refused replacement stopped the video");
            unchanged("a refused replacement changed Chrome's track");
            return;
        }
        const refusal = await call("replace", "same");
        check(refusal === null, `a track on the sender's SSRC was refused: ${refusal}`);
        await decoding("no video after the replacement");
        unchanged("the replacement changed Chrome's track");
        if (mode === "replace_renegotiate") {
            const next = await exchange();
            await decoding("no video after renegotiating");
            unchanged("renegotiating after the replacement changed Chrome's track or stream");
            check(msid(next) === "a=msid:stream track1001", "the replacement changed the msid");
        }
    } finally {
        video.remove();
    }
}
