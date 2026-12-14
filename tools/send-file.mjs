#!/usr/bin/env node
// Send a payload file to a Remote JS Loader (BedROP / CivSwitch compatible
// protocol: connect, write payload, half-close, stream logs until server
// closes).
//
// Usage:
//   node send-file.mjs <payload-file> <console-ip> [port] [--save-logs]
//
// Env:
//   SEND_TIMEOUT_MS  receive timeout (default 240000)
//
// The loader reads until EOF (your socket.end()), eval()s the code, and
// streams every log() line back over the same connection.

import net from "node:net";
import {closeSync, mkdirSync, openSync, readFileSync, writeSync} from "node:fs";
import path from "node:path";
import {StringDecoder} from "node:string_decoder";

const TIMEOUT_MS = Number(process.env.SEND_TIMEOUT_MS) || 240_000;
const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");

function formatLogTimestamp(date = new Date()) {
    const pad = (value, width = 2) => String(value).padStart(width, "0");
    return `[${pad(date.getHours())}:${pad(date.getMinutes())}:` +
        `${pad(date.getSeconds())}.${pad(date.getMilliseconds(), 3)}] `;
}

function writeFileFully(fileDescriptor, text) {
    const bytes = Buffer.from(text, "utf8");
    let offset = 0;
    while (offset < bytes.length) {
        const written = writeSync(fileDescriptor, bytes, offset,
            bytes.length - offset);
        if (written <= 0) throw new Error("Could not write the log file.");
        offset += written;
    }
}

function createTimestampedLogFile() {
    const logDirectory = path.join(ROOT, "logs");
    mkdirSync(logDirectory, {recursive: true});
    const timestamp = new Date().toISOString()
        .replace(/[-:]/g, "")
        .replace("T", "-")
        .replace(".", "-");
    for (let suffix = 0; ; suffix++) {
        let filename = timestamp + ".log";
        if (suffix > 0) filename = timestamp + "-" + suffix + ".log";
        const filePath = path.join(logDirectory, filename);
        try {
            return {fileDescriptor: openSync(filePath, "wx"), filePath};
        } catch (error) {
            if (error?.code !== "EEXIST") throw error;
        }
    }
}

function send(host, port, code, logFileDescriptor = null) {
    return new Promise(resolve => {
        const decoder = new StringDecoder("utf8");
        let pendingLine = "";
        let settled = false;
        let socket;
        let logFileError = null;

        function writeOutput(text) {
            if (logFileDescriptor === null) {
                process.stdout.write(text);
                return;
            }
            if (logFileError) return;
            try {
                writeFileFully(logFileDescriptor, text);
            } catch (error) {
                logFileError = error;
                process.stderr.write("log file write error: " +
                    String(error?.message || error) + "\n");
                process.exitCode = 1;
                socket?.destroy();
                finish();
            }
        }

        function writeTimestamped(text) {
            pendingLine += text;
            let newlineIndex;
            const timestampedLines = [];
            while ((newlineIndex = pendingLine.indexOf("\n")) >= 0) {
                const line = pendingLine.slice(0, newlineIndex + 1);
                timestampedLines.push(formatLogTimestamp() + line);
                pendingLine = pendingLine.slice(newlineIndex + 1);
            }
            if (timestampedLines.length) writeOutput(timestampedLines.join(""));
        }

        function finish() {
            if (settled) return;
            settled = true;
            writeTimestamped(decoder.end());
            if (pendingLine) {
                writeOutput(formatLogTimestamp() + pendingLine);
                pendingLine = "";
            }
            resolve(logFileError === null);
        }

        socket = net.createConnection({host, port}, () => {
            socket.write(code, () => socket.end());
        });
        socket.setTimeout(TIMEOUT_MS);
        socket.on("data", chunk => {
            writeTimestamped(decoder.write(chunk));
        });
        socket.on("end", finish);
        socket.on("timeout", () => {
            console.error("receive timeout");
            process.exitCode = 1;
            socket.destroy();
            finish();
        });
        socket.on("error", error => {
            console.error("connection error:", error.message);
            process.exitCode = 1;
            finish();
        });
        socket.on("close", finish);
    });
}

function usage() {
    return "Usage: node send-file.mjs <payload-file> <console-ip> [port] [--save-logs]";
}

const args = process.argv.slice(2);
const flags = args.filter(a => a.startsWith("--"));
const positional = args.filter(a => !a.startsWith("--"));

if (positional.length < 2 || positional.length > 3) {
    console.error(usage());
    process.exit(1);
}
if (flags.some(f => f !== "--save-logs")) {
    console.error("Unknown option; only --save-logs is supported.");
    process.exit(1);
}

const [payloadFile, host, maybePort] = positional;
let port = 9026;
if (maybePort && /^\d+$/.test(maybePort)) port = Number.parseInt(maybePort, 10);
if (!Number.isInteger(port) || port < 1 || port > 65535) {
    console.error("Invalid port");
    process.exit(1);
}

const code = readFileSync(payloadFile);
if (code.length > 500 * 1024) {
    console.error(`payload is ${code.length} bytes; loader cap is 512000`);
    process.exit(1);
}
console.log(`-- sending ${payloadFile} to ${host}:${port} (${code.length} bytes) --`);

let logFile = null;
if (flags.includes("--save-logs")) logFile = createTimestampedLogFile();

let logsWritten = true;
try {
    logsWritten = await send(host, port, code, logFile?.fileDescriptor ?? null);
} finally {
    if (logFile) closeSync(logFile.fileDescriptor);
}
if (logFile && logsWritten) {
    console.log("-- logs saved to " + path.relative(ROOT, logFile.filePath) + " --");
}
console.log("\n-- done --");