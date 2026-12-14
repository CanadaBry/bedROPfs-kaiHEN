#!/usr/bin/env node
// run-dump.mjs — PC-side receiver for bedrop-fs dump probe v5 (ACKed).
//
// Usage: node run-dump.mjs <console-ip> [port] [outfile]
//
// Protocol:
//   <- [24B header: total u64 LE, sdk_base u64 LE, main_base u64 LE]
//   <- chunk bytes (64 KiB chunks; segment-tail chunks smaller)
//   -> [8B LE ack: cumulative confirmed bytes] after each chunk
//
// Stream layout (must match probe/sdk-dump-probe.js SEGMENTS):
//   [0x000000, 0x010000) : "main"   [main_base, main_base+0x10000)
//   [0x010000, 0x590000) : "sdkext" [sdk_base+0x680000, sdk_base+0xC00000)
//
// Writes <outfile> plus a <outfile>.json sidecar with the segment mapping
// and absolute base addresses.

import net from "node:net";
import {createHash} from "node:crypto";
import {mkdirSync, openSync, writeSync, closeSync, writeFileSync} from "node:fs";
import path from "node:path";

const consoleIp = process.argv[2];
const port = Number(process.argv[3] || 9027);
if (!consoleIp) {
    console.error("usage: node run-dump.mjs <console-ip> [port] [outfile]");
    process.exit(2);
}

// Must match probe/sdk-dump-probe.js SEGMENTS exactly.
const SEGMENTS = [
    {label: "main",   fileStart: 0x00000, size: 0x010000, src: "main_base"},
    {label: "sdkext", fileStart: 0x10000, size: 0x580000, src: "sdk_base+0x680000"},
];
const TOTAL = SEGMENTS.reduce((a, s) => a + s.size, 0); // 0x590000
const CHUNK = 0x10000;

const ts = new Date().toISOString().replace(/[:.]/g, "-").replace("T", "-").slice(0, 15);
const outFile = process.argv[4] || path.join("logs", `sdk-dump3-${ts}.bin`);
mkdirSync(path.dirname(outFile), {recursive: true});

const CONNECT_TIMEOUT_MS = 10 * 60 * 1000;
const IDLE_TIMEOUT_MS = 60 * 1000;

function log(msg) {
    console.log(`[${new Date().toISOString().slice(11, 23)}] ${msg}`);
}

function readExact(sock, n, timeoutMs) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        let got = 0;
        let done = false;
        const finish = (err, val) => {
            if (done) return;
            done = true;
            clearTimeout(timer);
            sock.removeListener("data", onData);
            sock.removeListener("error", onError);
            sock.removeListener("close", onClose);
            if (err) reject(err); else resolve(val);
        };
        const timer = setTimeout(() => {
            sock.destroy();
            finish(new Error(`idle timeout after ${got}/${n} bytes`));
        }, timeoutMs);
        const onData = (buf) => {
            chunks.push(buf);
            got += buf.length;
            if (got >= n) finish(null, Buffer.concat(chunks).subarray(0, n));
        };
        const onError = (err) => finish(err);
        const onClose = () => finish(new Error(`connection closed after ${got}/${n} bytes`));
        sock.on("data", onData);
        sock.on("error", onError);
        sock.on("close", onClose);
    });
}

function connectOnce(ip, p) {
    return new Promise((resolve, reject) => {
        const sock = new net.Socket();
        sock.setTimeout(3000);
        let settled = false;
        const fail = (err) => { if (!settled) { settled = true; cleanup(); reject(err); } };
        const cleanup = () => { sock.removeAllListeners(); sock.destroy(); };
        sock.once("connect", () => {
            if (!settled) {
                settled = true;
                sock.setTimeout(0);
                sock.removeAllListeners();
                resolve(sock);
            }
        });
        sock.once("error", fail);
        sock.once("timeout", () => fail(new Error("timeout")));
        sock.connect(p, ip);
    });
}

async function main() {
    const deadline = Date.now() + CONNECT_TIMEOUT_MS;
    let sock = null;
    let attempt = 0;
    while (!sock && Date.now() < deadline) {
        attempt++;
        try {
            sock = await connectOnce(consoleIp, port);
            log(`connected to ${consoleIp}:${port} (attempt ${attempt})`);
        } catch (err) {
            if (Date.now() >= deadline) throw err;
            if (attempt % 20 === 0) log(`still waiting for payload bind (attempt ${attempt})...`);
            await new Promise((r) => setTimeout(r, 500));
        }
    }
    if (!sock) throw new Error("connect timeout");

    const fd = openSync(outFile, "w");
    try {
        const hdr = await readExact(sock, 24, IDLE_TIMEOUT_MS);
        const total = hdr.readBigUInt64LE(0);
        const sdkBase = hdr.readBigUInt64LE(8);
        const mainBase = hdr.readBigUInt64LE(16);
        log(`header: total=0x${total.toString(16)} sdk_base=0x${sdkBase.toString(16)} main_base=0x${mainBase.toString(16)}`);
        if (total !== BigInt(TOTAL)) {
            log(`WARNING: header total 0x${total.toString(16)} != expected 0x${TOTAL.toString(16)}`);
        }

        const hash = createHash("sha256");
        let written = 0;
        let fileOff = 0;             // cumulative confirmed bytes (ACK value)
        const t0 = Date.now();

        // Walk the stream in segment order; chunk boundaries derived from sizes.
        let segIdx = 0;
        let segOff = 0;
        while (fileOff < TOTAL) {
            const seg = SEGMENTS[segIdx];
            const len = Math.min(CHUNK, seg.size - segOff);
            const buf = await readExact(sock, len, IDLE_TIMEOUT_MS);
            writeSync(fd, buf);
            hash.update(buf);
            segOff += buf.length;
            written += buf.length;
            fileOff += buf.length;
            // ACK: cumulative confirmed bytes
            const ack = Buffer.alloc(8);
            ack.writeBigUInt64LE(BigInt(fileOff));
            sock.write(ack);
            const sdkRef = seg.label === "main"
                ? "main+0x" + segOff.toString(16)
                : "sdk+0x" + (0x680000 + segOff).toString(16);
            log(`acked ${sdkRef} (${fileOff}/${TOTAL}, ${((Date.now() - t0) / 1000).toFixed(1)}s)`);
            if (segOff >= seg.size) {
                log(`segment ${seg.label} COMPLETE`);
                segIdx++;
                segOff = 0;
            }
        }

        const sha = hash.digest("hex");
        log(`DONE: ${outFile} (${written} bytes) sha256=${sha}`);
        writeFileSync(outFile + ".json", JSON.stringify({
            file: outFile,
            sdkBase: "0x" + sdkBase.toString(16),
            mainBase: "0x" + mainBase.toString(16),
            total: total.toString(),
            sha256: sha,
            segments: SEGMENTS.map((s) => ({
                label: s.label,
                fileStart: "0x" + s.fileStart.toString(16),
                size: "0x" + s.size.toString(16),
                src: s.src,
            })),
        }, null, 2) + "\n");
        log(`sidecar -> ${outFile}.json`);
    } finally {
        closeSync(fd);
        sock.destroy();
    }
}

main().catch((err) => {
    log(`FATAL: ${err.message}`);
    process.exit(1);
});