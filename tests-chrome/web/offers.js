// webrtc#994 to webrtc#1001. Offers as endpoints other than browsers make them: Chrome's own,
// edited on the way to rtc. Chrome has to be able to apply the answer, and media has to go exactly
// where it was negotiated to. rtc writes media all the time.
async function remoteOfferTest(mode) {
    const video = pattern(), audioSource = tone();
    const sink = document.createElement("video");
    sink.autoplay = sink.muted = true;
    document.body.append(sink);
    pc.ontrack = ({track}) => {
        if (track.kind === "video") sink.srcObject = new MediaStream([track]);
    };
    const split = sdp => sdp.split(/(?=^m=)/m);
    const line = (sdp, start) => sdp.split("\r\n").find(l => l.startsWith(start)) || "";
    const without = (sdp, pattern) =>
        sdp.split("\r\n").filter(l => !pattern.test(l)).join("\r\n");
    const direction = /^a=(sendrecv|sendonly|recvonly|inactive)$/;
    // Edits the nth media section.
    const edit = (sdp, n, change) =>
        split(sdp).map((part, i) => i === n + 1 ? change(part) : part).join("");

    // Chrome offers, rtc gets `change` of the offer, and Chrome `restore` of the answer.
    async function chromeOffers(change, restore = sdp => sdp) {
        await pc.setLocalDescription(await pc.createOffer());
        const offer = pc.localDescription.sdp, changed = change ? change(offer) : offer;
        check(!change || changed !== offer, "nothing edited: " + offer);
        const answer = await call("remote", changed);
        check(typeof answer === "string", "refused: " + JSON.stringify(answer));
        check(split(answer).length === split(offer).length, "sections: " + answer);
        await pc.setRemoteDescription({type: "answer", sdp: restore(answer)});
        return answer;
    }
    // Whether video arrives at Chrome and at rtc. If not, not one packet is sent.
    async function flowing(toChrome, toRtc, message) {
        await waitFor(() => pc.connectionState === "connected", "no connection " + message);
        await delay(300);
        const sent = (await snapshot()).rtp, got = (await snapshot()).video;
        const decoded = await frames();
        await waitFor(async () => (!toChrome || await frames() >= decoded + 5)
            && (!toRtc || (await snapshot()).video >= got + 20), "no media " + message);
        if (!toChrome) {
            await delay(1000);
            const now = (await snapshot()).rtp;
            check(now === sent, `rtc sent ${now - sent} packets ${message}`);
        }
        if (!toRtc) check((await snapshot()).video === got, "Chrome sent " + message);
    }
    try {
        const transceiver = pc.addTransceiver(video.track);
        preferVP8(transceiver);
        if (["offer_unknown_type", "offer_new_type", "offer_transports", "offer_bundled_transports", "offer_bundle_only"].includes(mode))
            pc.addTransceiver(audioSource.track);

        if (mode === "offer_fingerprint") {
            const bogus = "a=fingerprint:sha-256 " + Array(32).fill("11").join(":") + "\r\n";
            await chromeOffers(sdp => {
                check(!split(sdp)[0].includes("a=fingerprint"), "Chrome's is at session level");
                return edit(sdp, -1, session => session + bogus);
            });
            await flowing(true, true, "with a fingerprint at session level");
        } else if (mode.startsWith("offer_setup_")) {
            // Chrome itself leaves the role open, so it takes the one the answer leaves it.
            const offered = mode.split("_")[2];
            const answer = await chromeOffers(sdp => sdp.replace("a=setup:actpass", "a=setup:" + offered));
            const expected = offered === "active" ? "passive" : "active";
            check(line(answer, "a=setup:") === "a=setup:" + expected, "role: " + answer);
            await flowing(true, true, "with setup " + offered);
        } else if (mode === "offer_hold") {
            for (const [offered, answered, toChrome, toRtc] of [
                ["sendrecv", "sendrecv", true, true],
                ["sendonly", "recvonly", false, true],
                ["inactive", "inactive", false, false],
                ["recvonly", "sendonly", true, false],
                ["sendrecv", "sendrecv", true, true],
            ]) {
                transceiver.direction = offered;
                await chromeOffers();
                check(transceiver.currentDirection === offered,
                      `${offered} became ${transceiver.currentDirection}, expected answer ${answered}`);
                await flowing(toChrome, toRtc, "when Chrome offers " + offered);
            }
        } else if (mode === "offer_sendonly") {
            // rtc has a track of its own, which waits for its own offer.
            transceiver.direction = "sendonly";
            await chromeOffers(sdp => without(sdp, /^a=(ssrc|msid)/));
            await flowing(false, true, "without a=ssrc");
            const {opens} = await snapshot();
            check(opens.length === 1 && opens[0][0] && opens[0][1][0], "opened: " + JSON.stringify(opens));
            const sdp = await exchange();
            check(split(sdp).length === 3, "rtc's track is not offered: " + sdp);
            await flowing(true, true, "after rtc offered its track");
        } else if (mode === "offer_no_direction") {
            const answer = await chromeOffers(sdp => without(sdp, direction));
            check(/^a=sendrecv$/m.test(answer.replace(/\r/g, "")), "direction: " + answer);
            await flowing(true, true, "without a direction");
        } else if (mode === "offer_no_group") {
            const answer = await chromeOffers(sdp => without(sdp, /^a=group:/));
            check(!answer.includes("a=group:") && answer.includes("m=video 9 "), "answer: " + answer);
            await flowing(true, true, "without a BUNDLE group");
        } else if (mode === "offer_transports" || mode === "offer_bundled_transports") {
            // The second section has a transport of its own. In a group it is not used, and without
            // one the section is rejected.
            const isBundled = mode === "offer_bundled_transports";
            const own = isBundled ? /^a=(ice-ufrag|ice-pwd|candidate):/
                : /^a=(ice-ufrag|ice-pwd|candidate|fingerprint):/;
            const other = `a=ice-ufrag:other\r\na=ice-pwd:${"o".repeat(24)}\r\n`
                + "a=candidate:1 1 udp 2130706431 127.0.0.1 9 typ host\r\n"
                + (isBundled ? "" : `a=fingerprint:sha-256 ${Array(32).fill("22").join(":")}\r\n`);
            const answer = await chromeOffers(sdp => {
                const changed = edit(sdp, 1, section => without(section, own) + other);
                return isBundled ? changed : without(changed, /^a=group:/);
            });
            check(answer.includes("m=video 9 "), "video section: " + answer);
            check(answer.includes(`m=audio ${isBundled ? 9 : 0} `), "audio section: " + answer);
            check(answer.includes("a=group:") === isBundled, "group: " + answer);
            await flowing(true, true, "beside another transport");
        } else if (mode === "offer_bundle_only") {
            // The only section with a transport has no codec for rtc, so the other has none to use.
            const answer = await chromeOffers(sdp => {
                const changed = edit(sdp, 0, section => without(section, /^a=(rtpmap|fmtp|rtcp-fb):/)
                    .replace(/^m=video .*/, "m=video 9 UDP/TLS/RTP/SAVPF 77") + "a=rtpmap:77 none/90000\r\n");
                return edit(changed, 1, section => without(section, /^a=(ice-ufrag|ice-pwd|candidate|setup):/)
                    .replace(/^m=audio \d+/, "m=audio 0") + "a=bundle-only\r\n");
            });
            check(answer.includes("m=video 0 ") && answer.includes("m=audio 0 "), "sections: " + answer);
            check(!/^a=(group:|bundle-only)/m.test(answer), "group: " + answer);
            const [first, second] = pc.getTransceivers();
            check(!first && !second, "Chrome did not stop its transceivers");
            // The next offer is as good as any. rtc's track was in the section it rejected.
            preferVP8(pc.addTransceiver(video.track));
            await chromeOffers();
            await flowing(false, true, "after everything was rejected");
        } else if (mode === "offer_unknown_type" || mode === "offer_new_type") {
            const type = mode === "offer_new_type" ? "video" : "text";
            if (mode === "offer_new_type") {
                await chromeOffers();
                await flowing(true, true, "before the type changes");
                check(pc.getTransceivers()[1].currentDirection === "sendrecv", "no audio");
            }
            const answer = await chromeOffers(
                sdp => edit(sdp, 1, section => section.replace("m=audio ", `m=${type} `)),
                sdp => edit(sdp, 1, section => section.replace(`m=${type} `, "m=audio ")));
            const section = split(answer)[2];
            check(section.startsWith(`m=${type} 0 `), "section: " + section);
            check(!/^a=(candidate|ice-ufrag)/m.test(section), "transport: " + section);
            check(pc.getTransceivers().length === 1, "audio is not rejected");
            await flowing(true, true, "beside a rejected section");
        } else if (mode === "offer_disabled_data") {
            const channel = pc.createDataChannel("data");
            const answer = await chromeOffers(sdp => sdp.replace(/^m=application \d+/m, "m=application 0"));
            check(answer.includes("m=application 0 "), "data section: " + answer);
            await flowing(true, true, "beside a disabled data section");
            check(channel.readyState !== "open" && !(await snapshot()).opened, "the channel opened");
        } else if (mode === "offer_refused") {
            await chromeOffers();
            await flowing(true, true, "at first");
            await pc.setLocalDescription(await pc.createOffer());
            const good = pc.localDescription.sdp;
            for (const [what, bad] of [
                ["without ufrag, inactive", without(good, /^a=ice-ufrag/).replace("a=sendrecv", "a=inactive")],
                ["without pwd", without(good, /^a=ice-pwd/)],
                ["without mid", without(good, /^a=mid/)],
                ["with a bad candidate", good + "a=candidate:nonsense\r\n"],
            ]) {
                const reply = await call("remote", bad);
                check(reply.refused, "accepted " + what);
                await flowing(true, true, "after an offer " + what);
            }
            const answer = await call("remote", good);
            check(typeof answer === "string", "the next offer is refused: " + JSON.stringify(answer));
            await pc.setRemoteDescription({type: "answer", sdp: answer});
            check(transceiver.currentDirection === "sendrecv", "direction: " + answer);
            await flowing(true, true, "after the next offer");
        } else {
            throw new Error("unknown case " + mode);
        }
    } finally {
        video.stop();
        audioSource.stop();
        sink.remove();
    }
}
