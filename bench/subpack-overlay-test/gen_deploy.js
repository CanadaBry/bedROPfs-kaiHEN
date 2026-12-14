#!/usr/bin/env node
// ============================================================================
// gen_deploy.js — build the subpack-overlay bench-test deploy payload.
//
//   node gen_deploy.js
//
// Reads (same directory):
//   deploy_template.js      payload skeleton with __MARKER_B64__ / __MANIFEST_B64__
//   marker-main.js          the inert DOM marker that overrides hbui/main.js
//   manifest-subpack.json   the new pack manifest (format_version 2 + subpacks)
//
// Writes:
//   deploy_subpack_test.js  self-contained :9026 payload, base64-embedded
//
// The base64 round-trip is verified before writing, so the bytes that land on
// the console are byte-identical to the canonical files here.
// ============================================================================
"use strict";

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const DIR = __dirname;
function read(name) { return fs.readFileSync(path.join(DIR, name)); }
function sha256(b) { return crypto.createHash("sha256").update(b).digest("hex"); }

const template = read("deploy_template.js").toString("utf8");
const marker = read("marker-main.js");
const manifest = read("manifest-subpack.json");

console.log("marker-main.js        " + String(marker.length).padStart(6) + " B  sha256 " + sha256(marker));
console.log("manifest-subpack.json " + String(manifest.length).padStart(6) + " B  sha256 " + sha256(manifest));

const MARKER_B64 = marker.toString("base64");
const MANIFEST_B64 = manifest.toString("base64");

// verify base64 round-trip is lossless
if (Buffer.compare(Buffer.from(MARKER_B64, "base64"), marker) !== 0)
  throw new Error("marker base64 round-trip FAILED");
if (Buffer.compare(Buffer.from(MANIFEST_B64, "base64"), manifest) !== 0)
  throw new Error("manifest base64 round-trip FAILED");

// literal token substitution (split/join avoids any $-pattern interpretation)
if (!template.includes("__MARKER_B64__")) throw new Error("template missing __MARKER_B64__");
if (!template.includes("__MANIFEST_B64__")) throw new Error("template missing __MANIFEST_B64__");
const payload = template
  .split("__MARKER_B64__").join(MARKER_B64)
  .split("__MANIFEST_B64__").join(MANIFEST_B64);

const out = path.join(DIR, "deploy_subpack_test.js");
fs.writeFileSync(out, payload);
console.log("wrote " + path.basename(out) + " " + String(payload.length).padStart(6) + " B");

// sanity: the emitted payload must still parse as JS
new (require("vm").Script)(payload, { filename: out });
console.log("syntax check: OK");