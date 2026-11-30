import RFB from "https://esm.sh/gh/novnc/noVNC@v1.6.0/core/rfb.js";

// build.json is served next to this page: <site>/demo/build.json.
// Any image URL in it is authored relative to the page (<site>/demo/<name>).
const BUILD_URL = "./demo/build.json";
const COMMIT_URL = "https://git.strat9-os.org/strat9-os/strat9-os/-/commit/";

const $ = (id) => document.getElementById(id);
const screenEl = $("demo-screen");
const statusEl = $("demo-status");
const connectBtn = $("demo-connect");
const disconnectBtn = $("demo-disconnect");
const fullscreenBtn = $("demo-fullscreen");
const cadBtn = $("demo-ctrlcaltdel");
const passwordEl = $("demo-password");
const passwordField = $("demo-password-field");
const controlsEl = $("demo-controls");
const offlineEl = $("demo-offline");
const downloadEl = $("demo-download");
const buildEl = $("demo-build");

let rfb = null;
let config = null;
let pwRequired = false;

function setStatus(text) {
    statusEl.textContent = "Status: " + text;
}

function mib(bytes) {
    return typeof bytes === "number" ? (bytes / (1024 * 1024)).toFixed(1) + " MiB" : "\u2014";
}

function shortSha(sha) {
    return sha ? sha.slice(0, 12) : "\u2014";
}

function row(label, value) {
    const tr = document.createElement("tr");
    const th = document.createElement("th");
    th.textContent = label;
    const td = document.createElement("td");
    if (typeof value === "string" || typeof value === "number") {
        td.textContent = String(value);
    } else if (value) {
        td.append(value);
    }
    tr.append(th, td);
    return tr;
}

function shaCell(sha) {
    if (!sha) return "\u2014";
    const code = document.createElement("code");
    code.textContent = shortSha(sha) + "\u2026";
    code.title = sha;
    return code;
}

function renderBuild(data) {
    const git = data.git || {};
    const qemu = data.qemu || {};

    const describe = document.createElement("span");
    describe.textContent = git.describe || "\u2014";
    if (git.dirty) {
        const badge = document.createElement("span");
        badge.className = "badge dirty";
        badge.textContent = "dirty";
        describe.append(" ", badge);
    }

    let commit = "\u2014";
    if (git.commit) {
        const link = document.createElement("a");
        link.href = COMMIT_URL + git.commit;
        link.textContent = git.commit_short || shortSha(git.commit);
        link.rel = "noopener";
        commit = link;
    }

    const table = document.createElement("table");
    const body = document.createElement("tbody");
    body.append(
        row("Image build", data.image?.build_ref || git.describe || "\u2014"),
        row("Published from", describe),
        row("Branch", git.branch || "\u2014"),
        row("Commit", commit),
        row("Commit date", git.commit_date || "\u2014"),
        row("Image", data.image?.name || "\u2014"),
        row("Image size", mib(data.image?.size)),
        row("Image sha256", shaCell(data.image?.sha256)),
        row("Kernel sha256", shaCell(data.kernel?.sha256)),
        row("Bootloader sha256", shaCell(data.bootloader?.sha256)),
        row("Generated (UTC)", data.generated_at || "\u2014"),
        row(
            "QEMU",
            [qemu.machine, qemu.cpu, qemu.smp ? qemu.smp + " vCPU" : null, qemu.mem, qemu.firmware]
                .filter(Boolean)
                .join(" / ") || "\u2014",
        ),
    );
    table.append(body);
    buildEl.replaceChildren(table);
}

function applyControls() {
    const live = config?.live || {};
    const configured = Boolean(live.wss);

    pwRequired = Boolean(live.password_required);
    controlsEl.hidden = !configured;
    passwordField.hidden = !pwRequired;
    passwordEl.disabled = !pwRequired || !configured;
    connectBtn.disabled = !configured || Boolean(rfb);
    disconnectBtn.disabled = !rfb;
    fullscreenBtn.disabled = !rfb;
    cadBtn.disabled = !rfb;

    if (!configured) {
        setStatus("no live endpoint configured.");
    } else if (!rfb) {
        if (live.password_required) setStatus("ready \u2014 enter the password, then Connect.");
        else setStatus("ready \u2014 click Connect.");
    }
}

function connect() {
    if (!config?.live?.wss) return;
    setStatus("connecting\u2026");
    connectBtn.disabled = true;
    const credentials = pwRequired ? { password: passwordEl.value } : undefined;
    try {
        rfb = new RFB(screenEl, config.live.wss, credentials ? { credentials } : {});
    } catch (err) {
        setStatus("connection failed: " + err.message);
        rfb = null;
        applyControls();
        return;
    }
    rfb.scaleViewport = true;
    rfb.resizeSession = true;
    rfb.addEventListener("connect", () => {
        applyControls();
        setStatus("connected.");
    });
    rfb.addEventListener("disconnect", (e) => {
        rfb = null;
        applyControls();
        setStatus(e.detail?.clean ? "disconnected." : "disconnected unexpectedly.");
    });
    rfb.addEventListener("securityfailure", (e) => {
        setStatus("security failure: " + (e.detail?.reason || "authentication rejected"));
    });
    rfb.addEventListener("credentialsrequired", () => {
        pwRequired = true;
        passwordField.hidden = false;
        passwordEl.disabled = false;
        setStatus("password required.");
    });
    applyControls();
    setStatus("connecting\u2026");
}

connectBtn.addEventListener("click", connect);

disconnectBtn.addEventListener("click", () => {
    if (rfb) rfb.disconnect();
});

fullscreenBtn.addEventListener("click", () => {
    screenEl.requestFullscreen?.().catch((err) => setStatus("fullscreen failed: " + err.message));
});

cadBtn.addEventListener("click", () => {
    rfb?.sendCtrlAltDel();
});

screenEl.addEventListener("click", () => {
    rfb?.focus?.();
});

async function main() {
    try {
        const res = await fetch(BUILD_URL, { cache: "no-store" });
        if (!res.ok) throw new Error("HTTP " + res.status);
        config = await res.json();
    } catch (err) {
        buildEl.replaceChildren();
        const p = document.createElement("p");
        p.textContent = "Build reference unavailable (demo/build.json missing).";
        buildEl.append(p);
        offlineEl.hidden = false;
        setStatus("build reference unavailable (" + err.message + ").");
        return;
    }

    renderBuild(config);

    const imageUrl = config.image?.url;
    if (imageUrl) {
        downloadEl.href = imageUrl;
        downloadEl.textContent = "Download " + (config.image.name || "the image");
        downloadEl.hidden = false;
    }

    if (!config.live?.wss) {
        offlineEl.hidden = false;
        controlsEl.hidden = true;
        connectBtn.disabled = true;
        setStatus("no live endpoint configured.");
        return;
    }

    offlineEl.hidden = true;
    applyControls();
}

main();
