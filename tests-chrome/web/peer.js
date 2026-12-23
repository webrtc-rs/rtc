"use strict";
const ws = new WebSocket(`ws://127.0.0.1:${port}/`);
const pc = new RTCPeerConnection({iceServers: []});
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
let id = 0, generation = 0;
let failure;
window.onunhandledrejection = e => failure = e.reason;
window.onerror = message => failure = new Error(message);
function check(ok, message) {
    if (!ok) throw new Error(message);
}
async function waitFor(predicate, message, seconds = 15) {
    const until = performance.now() + seconds * 1000;
    while (performance.now() < until) {
        if (failure) throw failure;
        if (await predicate()) return;
        await delay(50);
    }
    throw new Error(`${message} (ICE ${pc.iceConnectionState}, PC ${pc.connectionState})`);
}

// A fresh page and authenticated connection identify one peer. Browser events
// update local observations independently of the serialized signaling RPCs.
function call(op, arg = "") {
    if (op === "offer" || op === "remote") ++generation;
    const request = {version: 1, session: token, id: ++id, generation, op, arg};
    return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`timeout: ${op}`)), 10000);
        ws.onmessage = e => {
            clearTimeout(timer);
            const reply = JSON.parse(e.data);
            if (reply.id !== request.id || reply.generation !== request.generation)
                return reject(new Error("stale signaling response"));
            resolve(reply.value);
        };
        ws.send(JSON.stringify(request));
    });
}
const snapshot = () => call("snapshot");
const received = async (kind, field) => [...(await pc.getStats()).values()]
    .filter(s => s.type === "inbound-rtp" && s.kind === kind)
    .reduce((n, s) => n + (s[field] || 0), 0);
const reported = async type => [...(await pc.getStats()).values()]
    .filter(s => s.type === type && s.kind === "video")
    .reduce((n, s) => n + (s.packetsLost || 0), 0);
const audio = () => received("audio", "packetsReceived");
const frames = () => received("video", "framesDecoded");

async function exchange() {
    const sdp = await call("offer");
    await pc.setRemoteDescription({type: "offer", sdp});
    await pc.setLocalDescription(await pc.createAnswer());
    await call("answer", pc.localDescription.sdp);
    return sdp;
}

async function checkTlsVersion() {
    if (pc.connectionState !== "connected") return;
    const versions = [...(await pc.getStats()).values()]
        .filter(s => s.type === "transport").map(s => s.tlsVersion);
    check(versions.length && versions.every(v => v === tlsVersion),
          `DTLS version ${versions}, expected ${tlsVersion}`);
}

function credentials(sdp) {
    return ["ufrag", "pwd"].map(k => sdp.match(new RegExp("a=ice-" + k + ":(\\S+)"))[1]);
}

async function channelTest(mode) {
    const rtcCreates = mode.endsWith("_rtc") || mode === "close_browser";
    const mdns = /^(query|gather)_/.test(mode);
    const trickle = mode.startsWith("trickle_") || mdns;
    const close = mode.startsWith("close_");
    const messages = [];
    let dc, opens = 0, closes = 0;
    function observe(channel) {
        check(!dc && channel.label === "data", "duplicate or mislabeled channel");
        dc = channel;
        dc.onopen = () => ++opens;
        dc.onclose = () => ++closes;
        dc.onmessage = e => {
            check(!closes, "message after close");
            messages.push(e.data);
            if (rtcCreates && !close) dc.send(e.data);
        };
    }
    pc.ondatachannel = e => observe(e.channel);
    if (!rtcCreates) observe(pc.createDataChannel("data"));
    const candidates = [];
    pc.onicecandidate = e => { if (e.candidate) candidates.push(e.candidate); };
    const strip = sdp => sdp.replace(/^a=(?:candidate:.*|end-of-candidates)\r\n/gm, "");
    async function negotiate(restart) {
        let local, remote;
        if (rtcCreates) {
            remote = await call("offer", restart ? "restart" : "");
            await pc.setRemoteDescription({type: "offer", sdp: trickle ? strip(remote) : remote});
            await pc.setLocalDescription(await pc.createAnswer());
        } else {
            await pc.setLocalDescription(await pc.createOffer({iceRestart: restart}));
        }
        if (!trickle) await waitFor(() => pc.iceGatheringState === "complete", "ICE gathering");
        local = pc.localDescription.sdp;
        if (rtcCreates) {
            await call("answer", trickle ? strip(local) : local);
        } else {
            remote = await call("remote", trickle ? strip(local) : local);
            await pc.setRemoteDescription({type:"answer", sdp:trickle ? strip(remote) : remote});
        }
        if (trickle) {
            await waitFor(() => pc.iceGatheringState === "complete", "ICE gathering");
            const candidate = candidates.find(c => c.protocol === "udp" && c.type === "host");
            check(candidate, "missing browser UDP candidate");
            if (mdns) check(candidate.address.endsWith(".local"), "Chrome did not hide host");
            // Outside the mDNS cases, replace the hidden address with loopback on
            // Chrome's port, so the selected pair proves rtc applied this candidate.
            await call("candidate", mdns ? candidate.candidate
                : candidate.candidate.replace(candidate.address, "127.0.0.1"));
            await call("end");
            const rtcCandidate = remote.match(/^a=(candidate:.*)$/m)?.[1];
            check(rtcCandidate, "missing rtc candidate");
            check(rtcCandidate.includes(".local") === mode.startsWith("gather_"), "rtc mDNS policy");
            if (mdns) await waitFor(async () => (await snapshot()).resolved, "mDNS lookup");
            await pc.addIceCandidate({candidate:rtcCandidate, sdpMLineIndex:0});
            await pc.addIceCandidate(null);
        }
        await waitFor(async () => pc.connectionState === "connected" && dc?.readyState === "open"
            && (await snapshot()).opened === 1 && opens === 1, "channel open");
        await waitFor(async () => ["connected","completed"].includes(pc.iceConnectionState)
            && (await snapshot()).connected, "ICE nomination");
        return [...credentials(local), ...credentials(remote)];
    }
    const initial = await negotiate(false);
    const expected = [];
    async function sendBatch(prefix) {
        for (let i = 1; i <= 3; ++i) {
            const payload = prefix + i;
            expected.push(payload);
            if (rtcCreates && mode !== "close_browser") await call("send", payload);
            else dc.send(payload);
        }
        function exact(list) {
            check(list.every((message, i) => message === expected[i]), "wrong channel payload or order");
            return list.length === expected.length;
        }
        if (mode !== "close_browser") await waitFor(() => exact(messages), "Chrome receive order");
        if (mode !== "close_rtc") await waitFor(async () => exact((await snapshot()).messages), "rtc receive order");
    }
    await sendBatch("initial-");
    if (mode.startsWith("restart_")) {
        const next = await negotiate(true);
        check(next.every((value, i) => value !== initial[i]), "ICE credentials unchanged");
        await sendBatch("restart-");
        check(opens === 1 && !closes && (await snapshot()).opened === 1, "channel replaced");
    }
    if (close) {
        if (mode === "close_browser") dc.close();
        else await call("close");
        await waitFor(async () => closes === 1 && (await snapshot()).closed === 1, "channel close");
    }
}

// `refused_by_<who>_<offerer>`: one side gets a wrong fingerprint for the certificate of the other,
// and refuses it with an alert. Both must report that DTLS has failed.
async function refusedTest(mode) {
    const [, , by, offerer] = mode.split("_");
    const wrong = sdp => {
        const changed = sdp.replace(/(a=fingerprint:sha-256 )(..)/gi,
                                    (_, name, byte) => name + (byte === "00" ? "11" : "00"));
        check(changed !== sdp, "no fingerprint to change");
        return changed;
    };
    const toChrome = by === "browser" ? wrong : sdp => sdp;
    const toRtc = by === "rtc" ? wrong : sdp => sdp;
    const gathered = () => waitFor(() => pc.iceGatheringState === "complete", "ICE gathering");
    if (offerer === "rtc") {
        await pc.setRemoteDescription({type: "offer", sdp: toChrome(await call("offer"))});
        await pc.setLocalDescription(await pc.createAnswer());
        await gathered();
        await call("answer", toRtc(pc.localDescription.sdp));
    } else {
        pc.createDataChannel("data");
        await pc.setLocalDescription(await pc.createOffer());
        await gathered();
        const sdp = await call("remote", toRtc(pc.localDescription.sdp));
        await pc.setRemoteDescription({type: "answer", sdp: toChrome(sdp)});
    }
    await waitFor(async () => (await snapshot()).state === "failed", "rtc has not failed");
    await waitFor(() => pc.sctp.transport.state === "failed" && pc.connectionState === "failed",
                  "Chrome has not failed");
    const {opened, errors, closed} = await snapshot();
    // Only the channel that rtc creates is there before the handshake.
    const ended = offerer === "rtc" ? 1 : 0;
    check(!opened && errors === ended && closed === ended, `channels ${opened} ${errors} ${closed}`);
}

async function stopTest(mode) {
    const videos = [];
    let ended = 0;
    pc.ontrack = ({track}) => {
        if (track.kind !== "video") return;
        track.onended = () => ++ended;
        const video = document.createElement("video");
        video.autoplay = video.muted = true;
        video.srcObject = new MediaStream([track]);
        videos.push(video);
        document.body.append(video);
    };

    try {
        const initial = await exchange();
        if (mode === "before") {
            check(!initial.includes("m=video"), "stopped channel offered");
            return;
        }
        await waitFor(async () => await frames() >= 2, "initial VP8 decode failed");
        const track = videos[0].srcObject.getVideoTracks()[0];
        if (mode !== "single") await waitFor(async () => await audio() > 0, "no initial audio");
        if (mode === "hold") {
            await call("hold");
            await exchange();
            check(track.readyState === "live" && !ended, "hold ended video");
            const previous = await frames();
            await call("resume");
            await exchange();
            await waitFor(async () => await frames() > previous + 2, "resume failed");
            check(track.readyState === "live" && !ended, "track replaced");
            return;
        }
        if (mode.endsWith("reverse")) {
            pc.getTransceivers().find(t => t.receiver.track.kind === "video").stop();
            await pc.setLocalDescription(await pc.createOffer());
            const sdp = await call("remote", pc.localDescription.sdp);
            await pc.setRemoteDescription({type: "answer", sdp});
        } else {
            await call("stop");
            await exchange();
        }
        await waitFor(() => track.readyState === "ended" && ended === 1, "video never ended");
        check(!pc.getTransceivers().some(t => t.receiver.track.kind === "video"), "video retained");
        if (mode === "single") return;

        // Require fresh packets after the exchange, even if Chrome reset the stats.
        const previous = await audio();
        await waitFor(async () => pc.connectionState === "connected" && await audio() > previous + 15,
                      "audio stalled after stop");
        if (mode === "recycle") {
            await call("new");
            const next = await exchange();
            check(!next.includes("a=mid:1\r\n"), "old MID reused");
            await waitFor(() => videos.length === 2 && videos[1].videoWidth > 0, "no recycled video");
        }
    } finally {
        pc.close();
        videos.forEach(v => v.remove());
    }
}

ws.onopen = async () => {
    try {
        await call("hello");
        if (/^(channel|close|trickle|restart|query|gather)_/.test(scenario))
            await channelTest(scenario);
        else if (["before","single","hold","recycle","reverse","tag","tag_reverse"].includes(scenario))
            await stopTest(scenario);
        else if (scenario.startsWith("refused_")) await refusedTest(scenario);
        else if (scenario === "prefs_reoffer") await preferenceChangeTest();
        else if (scenario === "prefs_answer") await answeredPreferencesTest();
        else if (scenario === "prefs_formats") await preferredFormatsTest();
        else if (scenario.startsWith("prefs_")) await preferencesTest(scenario);
        else if (scenario.startsWith("replace")) await replaceTest(scenario);
        else if (scenario.startsWith("offer_")) await remoteOfferTest(scenario);
        else if (scenario.startsWith("msid_")) await msidTest(scenario);
        else await mediaTest(scenario);
        if (failure) throw failure;
        await checkTlsVersion();
        await call("done");
    } catch (e) {
        await call("failed", e.message);
    } finally {
        pc.close();
        ws.close();
    }
};
