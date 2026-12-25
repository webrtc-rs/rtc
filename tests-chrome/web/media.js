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

function preferVP8(t, ...others) {
    const codecs = RTCRtpReceiver.getCapabilities("video").codecs;
    t.setCodecPreferences(codecs.filter(c => ["video/vp8", ...others].includes(c.mimeType.toLowerCase())));
}

// Activate each RID independently so bandwidth adaptation cannot starve a layer.
async function activateLayersInTurn() {
    const sender = pc.getSenders()[0];
    for (const rid of LAYERS.map(l => l.rid)) {
        const params = sender.getParameters();
        for (const e of params.encodings) e.active = e.rid === rid;
        await sender.setParameters(params);
        await waitFor(async () => {
            const s = await snapshot();
            return s.sources[s.rids[rid]] >= 25;
        }, "missing layer " + rid);
    }
}

const LAYERS = [
    {rid:"low", maxBitrate:40000, scaleResolutionDownBy:8},
    {rid:"mid", maxBitrate:70000, scaleResolutionDownBy:4},
    {rid:"high", maxBitrate:130000, scaleResolutionDownBy:2}
];

// The statistics of rtc next to those of Chrome, for audio and video in both directions.
async function checkStatistics() {
    const find = (stats, type, kind) => stats.find(s => s.type === type && s.kind === kind);
    const kinds = ["audio", "video"];
    let rtc, chrome;
    // Chrome reports about audio every five seconds or so.
    await waitFor(async () => {
        rtc = (await snapshot()).stats;
        chrome = [...(await pc.getStats()).values()];
        return kinds.every(kind => [rtc, chrome].every(stats => {
            const remote = find(stats, "remote-inbound-rtp", kind);
            return remote?.roundTripTimeMeasurements >= 2 && find(stats, "remote-outbound-rtp", kind)
                && find(stats, "inbound-rtp", kind)?.jitter !== undefined;
        }));
    }, "round trip times", 40);
    const show = (...stats) => JSON.stringify(stats);

    for (const kind of kinds) {
        // What one side sends and the other receives, and the report about it.
        for (const [sender, receiver] of [[rtc, chrome], [chrome, rtc]]) {
            const sent = find(sender, "outbound-rtp", kind);
            const remote = find(sender, "remote-inbound-rtp", kind);
            const got = find(receiver, "inbound-rtp", kind);
            const all = show(sent, remote, got);
            check(sent.remoteId === remote.id && remote.localId === sent.id, "references: " + all);
            // On one host both take no time. In timestamp units a jitter of 1 ms is 48 or 90.
            for (const s of [remote, got]) check(s.jitter >= 0 && s.jitter < 0.2, "jitter: " + all);
            check(remote.roundTripTime >= 0 && remote.roundTripTime < 0.2 &&
                remote.totalRoundTripTime < 0.2 * remote.roundTripTimeMeasurements, "round trip time: " + all);
            if (remote.packetsReceived !== undefined) {
                // The report is older than the count of the receiver: at most ten seconds.
                const most = sent.packetsSent, least = most - (kind === "audio" ? 600 : 1500);
                check(remote.packetsReceived > 0 && remote.packetsReceived <= most &&
                    remote.packetsReceived >= least, "packets received: " + all);
            } else check(sender === chrome, "no packet count: " + all);
        }
        const from = find(rtc, "remote-outbound-rtp", kind);
        check(Math.abs(from.remoteTimestamp - Date.now()) < 20000, "remote timestamp: " + show(from));

        // rtc sends one frame per packet, and knows nothing of codecs and playout.
        const videoOnly = /^(frame|keyFrames|qpSum|firCount|pliCount|encodingIndex|rid|huge|quality|pause|freeze|total(Decode|Encode|InterFrame))/;
        for (const s of rtc.filter(s => s.kind === "audio")) {
            const extra = Object.keys(s).filter(name => videoOnly.test(name));
            check(extra.length === 0, "video members of audio: " + extra);
        }
        check(find(rtc, "outbound-rtp", "video").pliCount !== undefined, "no pliCount for video");
    }

    // A member that both have is of one type, and a time is in milliseconds.
    for (const ours of rtc) {
        check(Math.abs(ours.timestamp - Date.now()) < 20000, "timestamp: " + show(ours));
        check(Object.values(ours).every(value => value !== ""), "empty member: " + show(ours));
        const theirs = chrome.filter(s => s.type === ours.type && s.kind === ours.kind);
        for (const [name, value] of Object.entries(ours)) for (const s of theirs) {
            check(s[name] === undefined || s[name] === null || typeof s[name] === typeof value,
                `type of ${name}: ` + show(ours, s));
        }
    }

    // The priority is the one in the candidate line (RFC 8839 section 5.1), not a part of it.
    const line = pc.remoteDescription.sdp.match(/^a=candidate:\S+ 1 udp (\d+) /mi);
    const local = rtc.find(s => s.type === "local-candidate");
    check(line && local.priority === Number(line[1]), "priority: " + show(local, line?.[0]));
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
        "reports_default", "send_layers", "feedback", "loss_rtc", "nack_rtc", "statistics", "red_rtc"].includes(mode);
    const loop = ["reflect_rtc", "reports_custom", "reports_default"].includes(mode);
    function transmit(source, init = {}) {
        sources.push(source);
        const t = pc.addTransceiver(source.track, {direction:"sendonly", ...init});
        if (source.track.kind === "video") preferVP8(t, ...(mode === "loss_browser" ? ["video/rtx"] : []));
    }
    try {
        if (rtcOffers) {
            const sdp = await call("offer");
            await pc.setRemoteDescription({type:"offer", sdp});
            const t = pc.getTransceivers().find(t => t.receiver.track.kind === "video");
            if (t) preferVP8(t);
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
            } else if (mode === "statistics") {
                for (const t of pc.getTransceivers()) {
                    const source = t.receiver.track.kind === "video" ? pattern() : tone();
                    sources.push(source);
                    t.direction = "sendrecv";
                    await t.sender.replaceTrack(source.track);
                }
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
                transmit(pattern(), {sendEncodings: LAYERS});
            } else if (mode === "three_tracks") {
                for (let i=0; i<3; ++i) transmit(pattern());
            } else if (mode === "red_browser") {
                const source = tone();
                sources.push(source);
                const t = pc.addTransceiver(source.track, {direction:"sendonly"});
                const codecs = RTCRtpSender.getCapabilities("audio").codecs;
                const red = codecs.filter(c => c.mimeType.toLowerCase() === "audio/red");
                const opus = codecs.filter(c => c.mimeType.toLowerCase() === "audio/opus");
                t.setCodecPreferences([...red, ...opus]);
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
        if (mode === "receive_layers") await activateLayersInTurn();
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
        case "red_browser": {
            check(/ red\/48000\/2/.test(pc.remoteDescription.sdp), "RED not negotiated");
            let s;
            await waitFor(async () => {
                s = await snapshot();
                return s.dropped >= 8 && s.redRecovered >= s.dropped - 2 && s.redPrimary >= 30;
            }, "RED recovery of Chrome audio", 20);
            break;
        }
        case "red_rtc": {
            check(/ red\/48000\/2/.test(pc.remoteDescription.sdp) &&
                / opus\/48000\/2/.test(pc.remoteDescription.sdp), "RED+Opus not offered by rtc");
            check(/ red\/48000\/2/.test(pc.localDescription.sdp), "RED not accepted by Chrome");
            // Wait past initial jitter-buffer startup before measuring concealment so startup
            // buffering cannot mask RED recovery under 20% packet loss.
            await waitFor(async () => await audio() >= 15, "Chrome receiving rtc RED audio", 20);
            const baseTotal = await received("audio", "totalSamplesReceived");
            const baseConcealed = await received("audio", "concealedSamples");
            await waitFor(async () =>
                await received("audio", "totalSamplesReceived") >= baseTotal + 48000,
                "Chrome decoding rtc RED audio", 20);
            const deltaTotal = (await received("audio", "totalSamplesReceived")) - baseTotal;
            const deltaConcealed = (await received("audio", "concealedSamples")) - baseConcealed;
            check(deltaConcealed < deltaTotal * 0.10,
                `expected RED recovery on Chrome, concealed=${deltaConcealed} total=${deltaTotal}`);
            break;
        }
        case "loss_browser": {
            // Every lost packet comes back through RTX, and is not requested again after that.
            check(/ rtx\/90000/.test(pc.remoteDescription.sdp), "RTX not negotiated");
            let s;
            await waitFor(async () => {
                s = await snapshot();
                return s.dropped >= 30 && s.dropped - s.recovered <= 3;
            }, "recovery of lost packets", 30);
            check(s.lateNacks === 0, "requested after recovery: " + JSON.stringify(s));
            check(s.nacks >= s.recovered && s.nacks <= 6 * s.dropped, "requests: " + JSON.stringify(s));
            // Chrome reads the loss that rtc reports. Reports come about once a second.
            let lost;
            await waitFor(async () => {
                lost = await reported("remote-inbound-rtp");
                return lost > 0;
            }, "loss reported by rtc");
            s = await snapshot();
            check(lost <= s.dropped && s.reportedLost > 0 && s.reportedLost <= s.dropped,
                "loss reported by rtc: " + lost + " " + JSON.stringify(s));
            break;
        }
        case "loss_rtc": {
            // rtc reads the loss that Chrome reports. What is dropped never arrives.
            let s;
            await waitFor(async () => {
                s = await snapshot();
                return s.remoteLost >= 4;
            }, "loss reported by Chrome", 30);
            check(s.remoteLost <= s.dropped, "loss reported by Chrome: " + JSON.stringify(s));
            const lost = await reported("inbound-rtp");
            check(lost >= s.remoteLost, "loss counted by Chrome: " + lost + " " + JSON.stringify(s));
            break;
        }
        case "nack_rtc": {
            // The encoding names no codec. rtc still sends again what Chrome requests, and reports.
            // Every eighth packet is lost at first, so in the end at most the last one is missing.
            await waitFor(async () => {
                const s = await snapshot();
                return s.dropped >= 6 && s.sr >= 1 && await received("video", "nackCount") >= 5 &&
                    await reported("inbound-rtp") <= 1 && await frames() >= 10;
            }, "retransmissions of rtc", 30);
            break;
        }
        case "statistics":
            await checkStatistics();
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

// rtc#339. RFC 8830 makes the a=msid appdata (the track id) optional and RFC 9429 section 5.2.1
// has a sender omit it. Chrome still writes it, so its offer is rewritten the way such a sender
// would write it before rtc applies it; Chrome's own descriptions are unchanged. rtc must then
// assign the track id itself and keep it across renegotiation (RFC 8830 section 3.2.2), once per
// track, while Chrome's media keeps flowing.
//   msid_bare         one video track, appdata removed
//   msid_bare_layers  three RID layers of one track, appdata removed
//   msid_bare_mid     three video sections, appdata and every a=ssrc line removed, so the streams
//                     are identified by MID alone (RFC 9143 section 9.2)
//   msid_dropped      appdata present in the first offer and removed from the second
//   msid_moved        setStreams moves the track to another stream before the second offer, which
//                     has no appdata: the track must not open again
//   msid_new_ssrc     two sections as in msid_bare_mid; Chrome's second offer has the first
//                     section send from new SSRCs: the new stream must take over the track
//   msid_reordered    a=msid after the a=ssrc lines, which no longer name the track themselves
const bareMsid = sdp => sdp
    .replace(/^(a=msid:\S+) \S+\r$/gm, "$1\r")
    .replace(/^(a=ssrc:\d+ msid:\S+) \S+\r$/gm, "$1\r");
const noSsrc = sdp => sdp.replace(/^a=ssrc(?:-group)?:.*\r\n/gm, "");
const msidLast = sdp => sdp.split(/(?=^m=)/m).map(section => {
    const msid = section.match(/^a=msid:.*\r\n/gm) || [];
    return section.replace(/^a=msid:.*\r\n/gm, "").replace(/^a=ssrc:\d+ msid:.*\r\n/gm, "")
        + msid.join("");
}).join("");

async function msidTest(mode) {
    const munge = {msid_bare: bareMsid, msid_bare_layers: bareMsid, msid_bare_mid: s => noSsrc(bareMsid(s)),
        msid_dropped: s => s, msid_moved: s => s, msid_new_ssrc: s => noSsrc(bareMsid(s)),
        msid_reordered: msidLast}[mode];
    const renegotiated = ["msid_dropped", "msid_moved"].includes(mode) ? bareMsid : munge;
    const named = ["msid_dropped", "msid_moved", "msid_reordered"].includes(mode);
    const byMid = ["msid_bare_mid", "msid_new_ssrc"].includes(mode);
    const count = {msid_bare_mid: 3, msid_new_ssrc: 2}[mode] || 1;
    const stream = new MediaStream();
    const sources = [];
    for (let i = 0; i < count; ++i) {
        const source = pattern();
        sources.push(source);
        const init = {direction: "sendonly", streams: [stream]};
        if (mode === "msid_bare_layers") init.sendEncodings = LAYERS;
        preferVP8(pc.addTransceiver(source.track, init));
    }
    const chromeTracks = sources.map(s => s.track.id);
    // `rewriteLocal` changes Chrome's own offer, `rewrite` only the copy rtc gets.
    async function negotiate(rewrite, rewriteLocal = s => s) {
        const {sdp: created} = await pc.createOffer();
        await pc.setLocalDescription({type: "offer", sdp: rewriteLocal(created)});
        const offer = rewrite(pc.localDescription.sdp);
        check(/^a=msid:/m.test(offer), "offer without a=msid");
        check(named || !chromeTracks.some(id => offer.includes(id)), "appdata left in the offer");
        if (byMid) check(!/^a=ssrc/m.test(offer), "a=ssrc left in the offer");
        const sdp = await call("remote", offer);
        await pc.setRemoteDescription({type: "answer", sdp});
    }
    // 25 more packets reach rtc's application than `before` counted: on each source
    // when they are identified by MID, which only their media SSRCs may claim.
    async function flowing(before, message) {
        await waitFor(async () => {
            const s = await snapshot();
            if (s.opens.length < count) return false;
            if (!byMid) return s.video >= (before?.video || 0) + 25;
            const ssrcs = Object.keys(s.sources);
            return ssrcs.length === count && ssrcs.every(ssrc => s.sources[ssrc] >= (before?.sources[ssrc] || 0) + 25);
        }, message);
        return snapshot();
    }
    // Each open is [track id, stream ids]: one per track, or per RID layer of the one track, in
    // Chrome's stream, with the id Chrome named or else one rtc assigned.
    function checkOpens(s) {
        const opens = mode === "msid_bare_layers" ? LAYERS.length : count;
        check(s.opens.length === opens, "track opens: " + JSON.stringify(s.opens));
        const ids = s.opens.map(([track]) => track);
        check(new Set(ids).size === count && ids.every(Boolean), "track ids: " + ids);
        check(s.opens.every(([, streams]) => streams.length === 1 && streams[0] === stream.id),
              "stream ids: " + JSON.stringify(s.opens) + " expected " + stream.id);
        if (named) check(ids.every(id => chromeTracks.includes(id)), "track ids " + ids + " expected " + chromeTracks);
        else check(!ids.some(id => chromeTracks.includes(id)), "appdata reached rtc: " + ids);
    }
    try {
        await negotiate(munge);
        await waitFor(() => pc.connectionState === "connected", "media transport", 20);
        if (mode === "msid_bare_layers") {
            await activateLayersInTurn();
            const s = await snapshot();
            const mapped = LAYERS.map(l => s.rids[l.rid]);
            check(mapped.every(Boolean) && new Set(mapped).size === 3, "RID mapping: " + JSON.stringify(s.rids));
        }
        const first = await flowing(null, "media before renegotiation");
        checkOpens(first);

        if (mode === "msid_moved") {
            const other = new MediaStream();
            pc.getSenders()[0].setStreams(other);
            await negotiate(s => {
                check(s.includes("a=msid:" + other.id), "Chrome kept the stream");
                return bareMsid(s);
            });
        }
        if (mode === "msid_new_ssrc") {
            await negotiate(munge, sdp => {
                const section = sdp.split(/(?=^m=)/m)[1];
                const old = [...new Set([...section.matchAll(/^a=ssrc:(\d+)/gm)].map(m => m[1]))];
                return sdp.replace(section, old.reduce(
                    (s, ssrc) => s.replaceAll(ssrc, String((ssrc ^ 0x10000) >>> 0)), section));
            });
            const ssrc = pc.localDescription.sdp.match(/^a=ssrc:(\d+)/m)[1];
            check(!(ssrc in first.sources), "Chrome kept the SSRC");
            await waitFor(async () => (await snapshot()).sources[ssrc] >= 25, "no media from the new SSRC");
            const {opens} = await snapshot();
            const track = opens[opens.length - 1][0];
            check(opens.length === 3 && first.opens.some(([id]) => id === track),
                  "track opens: " + JSON.stringify(first.opens) + " then " + JSON.stringify(opens));
            return;
        }

        await negotiate(renegotiated);
        const second = await flowing(first, "media after renegotiation");
        checkOpens(second);
        check(JSON.stringify(second.opens) === JSON.stringify(first.opens),
              "renegotiation changed the tracks: " + JSON.stringify(first.opens) + " then " + JSON.stringify(second.opens));
    } finally {
        sources.forEach(s => s.stop());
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

// rtc#328. rtc prefers Opus with sprop-stereo=1 and without NACK, and VP8 without RTX, once, on
// both sending transceivers. Every description it writes must have exactly that, whatever Chrome
// describes, with VP8 and Opus flowing both ways throughout.
//   prefs_rtc      rtc offers first, then again, then Chrome does
//   prefs_bundle   the same, where rtc prefers one payload type for both codecs
//   prefs_browser  Chrome offers first, where rtc prefers payload types Chrome does not use
async function preferencesTest(mode) {
    const sources = {audio: tone(), video: pattern()};
    const video = document.createElement("video");
    video.autoplay = video.muted = true;
    document.body.append(video);
    pc.ontrack = ({track, transceiver}) => {
        if (track.kind === "video") video.srcObject = new MediaStream([track]);
        if (transceiver.sender.track) return;
        transceiver.direction = "sendrecv";
        transceiver.sender.replaceTrack(sources[track.kind].track);
    };
    const section = (sdp, kind) => sdp.split(/(?=^m=)/m).find(s => s.startsWith("m=" + kind));
    // The payload types Chrome gives the codecs, or takes over from rtc's offer.
    const payloadType = (sdp, name) => sdp.match(new RegExp(`^a=rtpmap:(\\d+) ${name}/`, "mi"))[1];
    function checkPreferred(sdp, chrome) {
        const audio = section(sdp, "audio"), vp8 = section(sdp, "video");
        const opus = payloadType(section(chrome, "audio"), "opus");
        const pt = payloadType(section(chrome, "video"), "VP8");
        check(opus !== pt, "one payload type for two codecs: " + sdp);
        check(audio.startsWith("m=audio 9 UDP/TLS/RTP/SAVPF " + opus + "\r\n"), "audio codecs: " + audio);
        check(new RegExp(`^a=fmtp:${opus} .*sprop-stereo=1`, "m").test(audio), "sprop-stereo lost: " + audio);
        check(/^a=rtcp-fb:\d+ transport-cc/m.test(audio) && !/^a=rtcp-fb:\d+ nack/m.test(audio),
              "audio feedback: " + audio);
        check(vp8.startsWith("m=video 9 UDP/TLS/RTP/SAVPF " + pt + "\r\n"), "video codecs: " + vp8);
        check(!/rtx|ssrc-group:FID/.test(vp8), "RTX added: " + vp8);
    }
    async function rtcOffers() {
        const sdp = await exchange();
        checkPreferred(sdp, pc.localDescription.sdp);
        check(!/^a=rtpmap:\d+ rtx/mi.test(section(pc.localDescription.sdp, "video")), "Chrome answered RTX");
    }
    async function chromeOffers() {
        await pc.setLocalDescription(await pc.createOffer());
        const sdp = await call("remote", pc.localDescription.sdp);
        check(/^a=rtpmap:\d+ rtx/mi.test(pc.localDescription.sdp), "Chrome did not offer RTX");
        checkPreferred(sdp, pc.localDescription.sdp);
        await pc.setRemoteDescription({type: "answer", sdp});
    }
    async function flowing(message) {
        const first = await snapshot(), decoded = await frames(), heard = await audio();
        await waitFor(async () => {
            const s = await snapshot();
            return s.video >= first.video + 25 && s.audio >= first.audio + 25
                && await frames() >= decoded + 3 && await audio() >= heard + 25;
        }, "no media " + message);
    }
    try {
        if (mode === "prefs_browser") {
            for (const kind of ["audio", "video"]) pc.addTransceiver(sources[kind].track);
            await chromeOffers();
        } else {
            await rtcOffers();
        }
        await flowing("after the first exchange");
        await rtcOffers();
        await flowing("after rtc offered again");
        await chromeOffers();
        await flowing("after Chrome offered");
    } finally {
        Object.values(sources).forEach(s => s.stop());
        video.remove();
    }
}

// rtc#328. rtc prefers VP8 as payload type 102, which its media engine has for H.264, and H.264 in
// packetization mode 1 without a payload type. Chrome's answers and offers choose between them.
async function preferredFormatsTest() {
    const source = pattern();
    let transceiver;
    pc.ontrack = event => {
        transceiver = event.transceiver;
        transceiver.direction = "sendrecv";
        transceiver.sender.replaceTrack(source.track);
    };
    const codecs = RTCRtpReceiver.getCapabilities("video").codecs;
    const vp8 = codecs.filter(c => c.mimeType === "video/VP8");
    const h264 = mode => codecs.filter(c => c.mimeType === "video/H264"
        && c.sdpFmtpLine.includes("packetization-mode=" + mode) && c.sdpFmtpLine.includes("42001f"));
    check(h264(0).length && h264(1).length, "Chrome has no H.264 Baseline");
    const rtx = codecs.filter(c => c.mimeType === "video/rtx");
    const formats = sdp => sdp.match(/^m=video .*/m)[0].split(" ").slice(3);
    async function rtcOffers(choice) {
        const sdp = await call("offer");
        await pc.setRemoteDescription({type: "offer", sdp});
        transceiver.setCodecPreferences(choice);
        await pc.setLocalDescription(await pc.createAnswer());
        await call("answer", pc.localDescription.sdp);
        return {offer: sdp, answer: pc.localDescription.sdp};
    }
    // Chrome sends with the codec, and rtc knows its payload type.
    async function sending(mimeType) {
        const codec = async () => {
            const stats = await pc.getStats();
            const sent = [...stats.values()].find(s => s.type === "outbound-rtp" && s.kind === "video");
            return stats.get(sent?.codecId);
        };
        await waitFor(async () => (await codec())?.mimeType === mimeType, "Chrome does not send " + mimeType);
        const first = (await snapshot()).video;
        await waitFor(async () => (await snapshot()).video >= first + 25, "rtc receives no " + mimeType);
        return String((await codec()).payloadType);
    }
    try {
        const first = await rtcOffers(vp8);
        const offered = formats(first.offer);
        check(offered.length === 4 && new Set(offered).size === 4, "payload types: " + offered);
        const h264Type = offered[2];
        check(/^a=rtpmap:102 VP8\//m.test(first.offer)
            && new RegExp(`^a=rtpmap:${h264Type} H264/`, "m").test(first.offer)
            && new RegExp(`^a=fmtp:${offered[3]} apt=${h264Type}`, "m").test(first.offer),
              "codecs: " + first.offer);
        check(formats(first.answer).join() === "102", "Chrome answered " + formats(first.answer));
        check(await sending("video/VP8") === "102", "VP8 payload type");

        // H.264 was not answered, but is offered again, and now taken.
        const second = await rtcOffers([...h264(1), ...rtx]);
        check(formats(second.offer).join() === offered.join(), "later offer: " + formats(second.offer));
        check(second.offer.includes("a=ssrc-group:FID 1001 "), "no RTX flow: " + second.offer);
        check(formats(second.answer).join() === offered.slice(2).join(), "Chrome answered " + formats(second.answer));

        // Chrome goes on sending the offer's first codec, whatever it answered, so it has to offer
        // H.264 itself to send it. rtc answers with the payload types it gave.
        await pc.setLocalDescription(await pc.createOffer());
        const third = await call("remote", pc.localDescription.sdp);
        check(formats(third).join() === offered.slice(2).join(), "rtc answered " + formats(third));
        await pc.setRemoteDescription({type: "answer", sdp: third});
        check(await sending("video/H264") === h264Type, "H.264 payload type");

        // rtc prefers Level 3.1, but must not answer with it if only a lower one is offered and
        // the levels must not differ. Only to look at the answer: Chrome does not apply these.
        const offer = (await pc.createOffer()).sdp;
        const low = offer.replace(/level-asymmetry-allowed=1;(.*)=42001f/g, "level-asymmetry-allowed=0;$1=42000d");
        check(low !== offer, "no H.264 level in " + offer);
        for (const [sdp, level] of [[low, "42000d"], [offer, "42001f"]]) {
            const levels = (await call("remote", sdp)).match(/profile-level-id=\w+/g);
            check(levels?.join() === "profile-level-id=" + level, "level: " + levels);
        }

        // Another packetization mode is not what rtc prefers.
        transceiver.setCodecPreferences(h264(0));
        await pc.setLocalDescription(await pc.createOffer());
        check(/packetization-mode=0/.test(pc.localDescription.sdp)
            && !/packetization-mode=1/.test(pc.localDescription.sdp), "Chrome offered mode 1");
        const answer = await call("remote", pc.localDescription.sdp);
        check(/^m=video 0 /m.test(answer), "not rejected: " + answer);
    } finally {
        source.stop();
    }
}

// rtc#328. rtc sends two VP8 tracks with one payload type, then prefers other RTCP feedback for the
// second. Bundled sections must describe a payload type identically (RFC 8859 section 4.7), so the
// second gets another one, the first keeps its own, and Chrome goes on decoding both.
async function preferenceChangeTest() {
    const videos = [];
    pc.ontrack = ({track}) => {
        const video = document.createElement("video");
        video.autoplay = video.muted = true;
        video.srcObject = new MediaStream([track]);
        document.body.append(video);
        videos.push(video);
    };
    const formats = sdp => [...sdp.matchAll(/^m=video 9 UDP\/TLS\/RTP\/SAVPF (.*?)\r?$/gm)].map(m => m[1]);
    // The decoded frames and the payload type of each received stream, by its SSRC.
    async function streams() {
        const stats = await pc.getStats();
        return Object.fromEntries([...stats.values()]
            .filter(s => s.type === "inbound-rtp" && s.kind === "video")
            .map(s => [s.ssrc, {frames: s.framesDecoded, type: String(stats.get(s.codecId)?.payloadType)}]));
    }
    async function decoding(types) {
        const first = await streams();
        await waitFor(async () => {
            const now = await streams();
            return [1001, 1003].every((ssrc, i) => now[ssrc]?.type === types[i]
                && now[ssrc].frames >= (first[ssrc]?.frames || 0) + 5);
        }, "not decoding both tracks as " + types + ": " + JSON.stringify(await streams()));
    }
    try {
        let types = formats(await exchange());
        check(types.join() === "96,96", "payload types: " + types);
        await decoding(types);

        await call("new");
        const sdp = await exchange();
        types = formats(sdp);
        check(types.length === 2 && types[0] === "96" && types[1] !== "96", "payload types: " + types);
        check(sdp.includes("a=rtcp-fb:96 transport-cc") && !sdp.includes("a=rtcp-fb:" + types[1] + " "),
              "feedback: " + sdp);
        check(formats(pc.localDescription.sdp).join() === types.join(),
              "Chrome answered " + formats(pc.localDescription.sdp));
        await decoding(types);

        // It stays that way.
        check(formats(await exchange()).join() === types.join(), "payload types changed again");
        await decoding(types);
    } finally {
        videos.forEach(video => video.remove());
    }
}

// rtc#328. Chrome offers two videos, and rtc has preferences for the second only. The sections of an
// answer must describe a payload type identically (RFC 8859 section 4.7). Then Chrome offers the
// first with other payload types, which rtc has to answer and send with (RFC 9429 section 5.11).
async function answeredPreferencesTest() {
    const sources = [pattern(), pattern()], videos = [];
    pc.ontrack = ({track}) => {
        const video = document.createElement("video");
        video.autoplay = video.muted = true;
        video.srcObject = new MediaStream([track]);
        document.body.append(video);
        videos.push(video);
    };
    const sections = sdp => sdp.split(/(?=^m=)/m).filter(s => s.startsWith("m=video 9 "));
    const vp8 = section => section.match(/^a=rtpmap:(\d+) VP8\//m)?.[1];
    const describe = (section, type) => section.split("\r\n")
        .filter(line => new RegExp(`^a=(rtpmap|fmtp|rtcp-fb):${type} `).test(line)).sort().join("\n");
    // The payload types and frames of the VP8 streams, sent in the order of the sections, received
    // by SSRC.
    async function streams() {
        const stats = await pc.getStats(), of = {};
        for (const s of stats.values()) {
            if (!["inbound-rtp", "outbound-rtp"].includes(s.type) || s.kind !== "video") continue;
            const key = s.type === "inbound-rtp" ? s.ssrc : "sent" + s.mid;
            of[key] = {frames: s.framesDecoded ?? s.framesEncoded, type: String(stats.get(s.codecId)?.payloadType)};
        }
        return of;
    }
    async function flowing(types) {
        const mids = pc.getTransceivers().map(t => "sent" + t.mid);
        const first = await streams(), packets = (await snapshot()).video;
        const expected = [[1001, types[0]], [1003, types[1]], [mids[0], types[0]], [mids[1], types[1]]];
        await waitFor(async () => {
            const now = await streams();
            return expected.every(([key, type]) => now[key]?.type === type
                    && now[key].frames >= (first[key]?.frames || 0) + 5)
                && (await snapshot()).video >= packets + 10;
        }, "no media as " + types + ": " + JSON.stringify(await streams()));
    }
    async function chromeOffers(munge) {
        const {sdp} = await pc.createOffer();
        await pc.setLocalDescription({type: "offer", sdp: munge(sdp)});
        const answer = await call("remote", pc.localDescription.sdp);
        const offered = sections(pc.localDescription.sdp), answered = sections(answer);
        check(answered.length === 2, "sections: " + answer);
        const types = answered.map(vp8);
        check(types.join() === offered.map(vp8).join(), "offered " + offered.map(vp8) + ", answered " + types);
        await pc.setRemoteDescription({type: "answer", sdp: answer});
        return {types, described: answered.map((section, i) => describe(section, types[i]))};
    }
    try {
        for (const source of sources) {
            const transceiver = pc.addTransceiver(source.track);
            transceiver.setCodecPreferences(RTCRtpReceiver.getCapabilities("video").codecs
                .filter(c => ["video/VP8", "video/rtx"].includes(c.mimeType)));
        }
        const {types, described} = await chromeOffers(sdp => sdp);
        check(types[0] === types[1], "Chrome offered " + types);
        check(described[0] === described[1] && described[0].includes("transport-cc")
              && !described[0].includes("nack"), "described: " + described.join(" | "));
        await flowing(types);

        const {types: moved} = await chromeOffers(sdp => {
            const [session, first, ...others] = sdp.split(/(?=^m=)/m);
            const rtx = first.match(new RegExp(`^a=fmtp:(\\d+) apt=${types[0]}\\r?$`, "m"))[1];
            const renumber = (text, from, to) => text
                .replace(new RegExp(`^(m=video .*SAVPF.*) ${from}\\b`, "m"), `$1 ${to}`)
                .replace(new RegExp(`^(a=(rtpmap|fmtp|rtcp-fb):)${from} `, "gm"), `$1${to} `)
                .replace(new RegExp(`apt=${from}\\b`), `apt=${to}`);
            return [session, renumber(renumber(first, types[0], "120"), rtx, "121"), ...others].join("");
        });
        check(moved.join() === ["120", types[1]].join(), "payload types: " + moved);
        await flowing(moved);
    } finally {
        sources.forEach(source => source.stop());
        videos.forEach(video => video.remove());
    }
}
