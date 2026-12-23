// Installed before page scripts by Page.addScriptToEvaluateOnNewDocument.
(() => {
    if (window.__rtcInit) return;
    window.__rtcInit = true;
    window.__pcs = [];
    window.__alerts = [];
    window.__errors = [];
    // A system microphone can be unavailable even when Chrome supplies a
    // fake camera. Use a continuous Web Audio source for microphone requests.
    if (navigator.mediaDevices) {
        const capture = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
        navigator.mediaDevices.getUserMedia = async constraints => {
            if (!constraints.audio) return capture(constraints);
            const stream = constraints.video
                ? await capture({...constraints, audio: false}) : new MediaStream();
            const ctx = new AudioContext();
            const dest = ctx.createMediaStreamDestination();
            const source = ctx.createOscillator();
            source.connect(dest);
            source.start();
            stream.addTrack(dest.stream.getAudioTracks()[0]);
            return stream;
        };
    }
    const Native = window.RTCPeerConnection;
    if (Native) {
        // Record every peer and replace public ICE servers with the case's
        // local ones (none by default).
        const Wrapped = function (config = {}, ...rest) {
            const servers = window.__iceServers || [];
            const policy = window.__iceTransportPolicy;
            const c = Object.assign({}, config, {iceServers: servers});
            if (policy) c.iceTransportPolicy = policy;
            const pc = new Native(c, ...rest);
            window.__pcs.push(pc);
            pc.addEventListener("connectionstatechange", async () => {
                // Chrome can answer with a report from just before the handshake was complete.
                while (pc.connectionState === "connected") {
                    const versions = [...(await pc.getStats()).values()]
                        .filter(s => s.type === "transport" && s.tlsVersion).map(s => s.tlsVersion);
                    versions.forEach(v => console.debug("CHROME_DTLS", v));
                    if (versions.length) return;
                    await new Promise(r => setTimeout(r, 50));
                }
            });
            return pc;
        };
        Wrapped.prototype = Native.prototype;
        Object.setPrototypeOf(Wrapped, Native);
        window.RTCPeerConnection = Wrapped;
    }
    window.alert = m => window.__alerts.push(String(m));
    window.confirm = m => { window.__alerts.push(String(m)); return true; };
    window.addEventListener("error", e => window.__errors.push(String(e.message)));
    window.addEventListener("unhandledrejection", e => window.__errors.push(String(e.reason)));
    window.__state = () => JSON.stringify({
        pcs: window.__pcs.map(pc => [pc.signalingState, pc.iceConnectionState, pc.connectionState]),
        alerts: window.__alerts,
        errors: window.__errors,
    });

    const pcs = () => window.__pcs.filter(pc => pc.connectionState !== "closed");
    // Sum a stats field over every open peer.
    window.__sum = async (type, kind, field) => {
        let n = 0;
        for (const pc of pcs()) {
            for (const s of (await pc.getStats()).values()) {
                if (s.type === type && (!kind || s.kind === kind)) n += s[field] || 0;
            }
        }
        return n;
    };
    window.__stats = async (type, pc = window.__pcs[0]) =>
        [...(await pc.getStats()).values()].filter(s => s.type === type);
    // Codec MIME types actually used by inbound or outbound RTP.
    window.__codecs = async (direction, pc = window.__pcs[0]) => {
        const report = await pc.getStats();
        const out = [];
        for (const s of report.values()) {
            if (s.type === direction && s.codecId && report.get(s.codecId))
                out.push(report.get(s.codecId).mimeType.toLowerCase());
        }
        return out;
    };
    // The nominated pair's candidate types and protocol.
    window.__pair = async (pc = window.__pcs[0]) => {
        const report = await pc.getStats();
        for (const s of report.values()) {
            if (s.type !== "transport" || !s.selectedCandidatePairId) continue;
            const p = report.get(s.selectedCandidatePairId);
            const l = report.get(p.localCandidateId), r = report.get(p.remoteCandidateId);
            return {local: l.candidateType, remote: r.candidateType, protocol: l.protocol,
                    remoteAddress: r.address, remotePort: r.port, relayProtocol: l.relayProtocol,
                    localAddress: l.address, localPort: l.port, tcpType: l.tcpType};
        }
        return null;
    };
    // Sample a pixel of a playing video element.
    window.__pixel = (video, x, y) => {
        const c = document.createElement("canvas");
        c.width = video.videoWidth;
        c.height = video.videoHeight;
        const ctx = c.getContext("2d");
        ctx.drawImage(video, 0, 0);
        return [...ctx.getImageData(x, y, 1, 1).data];
    };
    // The loudest frequency of a track and its level in dB.
    window.peakHz = async function (track, ms = 600) {
        const ctx = new AudioContext();
        await ctx.resume();
        const an = ctx.createAnalyser();
        an.fftSize = 8192;
        ctx.createMediaStreamSource(new MediaStream([track])).connect(an);
        await new Promise(r => setTimeout(r, ms));
        const d = new Float32Array(an.frequencyBinCount);
        an.getFloatFrequencyData(d);
        let m = 1;
        for (let i = 2; i < d.length; i++) if (d[i] > d[m]) m = i;
        const hz = Math.round(m * ctx.sampleRate / an.fftSize);
        ctx.close();
        return {hz, db: Math.round(d[m])};
    };

    // The background colour and the left edge of the black bar that `pattern`
    // draws, as a video element shows them.
    window.frameInfo = function (video) {
        const c = document.createElement("canvas");
        c.width = video.videoWidth;
        c.height = video.videoHeight;
        const g = c.getContext("2d");
        g.drawImage(video, 0, 0);
        const bg = [...g.getImageData(2, 2, 1, 1).data].slice(0, 3);
        const row = g.getImageData(0, Math.floor(c.height * 3 / 8), c.width, 1).data;
        let bar = -1;
        for (let x = 0; x < c.width; x++) {
            if (row[x * 4] < 70 && row[x * 4 + 1] < 70 && row[x * 4 + 2] < 70) { bar = x; break; }
        }
        return {bg, bar, width: c.width, height: c.height};
    };
})();
