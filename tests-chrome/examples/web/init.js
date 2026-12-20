// Installed before page scripts by Page.addScriptToEvaluateOnNewDocument.
(() => {
    if (window.__rtcInit) return;
    window.__rtcInit = true;
    window.__pcs = [];
    window.__alerts = [];
    window.__errors = [];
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
})();
