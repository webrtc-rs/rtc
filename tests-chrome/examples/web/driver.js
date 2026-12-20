// Helpers for local pages that stand in for a demo without a checked-in page.
"use strict";
const delay = ms => new Promise(r => setTimeout(r, ms));
const encodeSdp = desc => btoa(JSON.stringify({type: desc.type, sdp: desc.sdp}));
const decodeSdp = b64 => JSON.parse(atob(b64.trim()));

async function waitFor(predicate, what, seconds = 15) {
    const until = performance.now() + seconds * 1000;
    while (performance.now() < until) {
        if (await predicate()) return;
        await delay(50);
    }
    throw new Error("timed out waiting for " + what);
}

async function gathered(pc) {
    if (pc.iceGatheringState !== "complete")
        await new Promise(r => pc.addEventListener("icegatheringstatechange",
            () => pc.iceGatheringState === "complete" && r()));
    return pc.localDescription;
}

// A moving pattern on a solid background, so content can be sampled.
function pattern(color = "lime", width = 640, height = 360, fps = 30) {
    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext("2d");
    let frame = 0;
    const draw = () => {
        ctx.fillStyle = color;
        ctx.fillRect(0, 0, width, height);
        ctx.fillStyle = "black";
        ctx.fillRect(width / 8 + (frame++ * 4) % (width / 2), height / 4, width / 16, height / 4);
    };
    draw();
    const timer = setInterval(draw, 1000 / fps);
    const track = canvas.captureStream(fps).getVideoTracks()[0];
    return {track, stop() { clearInterval(timer); track.stop(); }};
}

function tone(frequency = 440) {
    const ctx = new AudioContext();
    const dest = ctx.createMediaStreamDestination();
    const osc = ctx.createOscillator();
    osc.frequency.value = frequency;
    osc.connect(dest);
    osc.start();
    return {track: dest.stream.getAudioTracks()[0], stop() { osc.stop(); ctx.close(); }};
}

function prefer(transceiver, mime) {
    const kind = mime.split("/")[0];
    const codecs = RTCRtpReceiver.getCapabilities(kind).codecs
        .filter(c => c.mimeType.toLowerCase() === mime.toLowerCase());
    if (!codecs.length) throw new Error("Chrome cannot receive " + mime);
    transceiver.setCodecPreferences(codecs);
}

function sink(track) {
    const el = document.createElement(track.kind);
    el.muted = true;
    el.autoplay = true;
    el.srcObject = new MediaStream([track]);
    document.body.append(el);
    return el;
}

// The average audio level of a received track over a short window.
async function level(track, ms = 300) {
    const ctx = new AudioContext();
    const src = ctx.createMediaStreamSource(new MediaStream([track]));
    const an = ctx.createAnalyser();
    src.connect(an);
    const buf = new Float32Array(an.fftSize);
    let peak = 0;
    const until = performance.now() + ms;
    while (performance.now() < until) {
        an.getFloatTimeDomainData(buf);
        for (const v of buf) peak = Math.max(peak, Math.abs(v));
        await delay(20);
    }
    ctx.close();
    return peak;
}

