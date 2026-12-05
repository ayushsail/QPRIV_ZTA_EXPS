#!/usr/bin/env node
/*
 * Persistent Groth16 verification service for E8.
 *
 * Loads the verification key once and then reads newline-delimited JSON
 * requests from stdin. Each request has the shape
 *
 *   {"id": 1, "proof": {...}, "public_signals": ["...", ...]}
 *
 * and receives one response line
 *
 *   {"id": 1, "ok": true, "verified": true}
 *   {"id": 1, "ok": false, "error": "..."}
 *
 * Keeping the key and the Node process warm avoids paying process startup for
 * every replay attempt. Verification still runs through snarkjs; nothing about
 * the proof check is simulated.
 */
"use strict";

const fs = require("fs");
const path = require("path");
const readline = require("readline");

const snarkjs = require(path.join(
  __dirname,
  "..",
  "circuits",
  "node_modules",
  "snarkjs"
));

function respond(payload) {
  process.stdout.write(JSON.stringify(payload) + "\n");
}

function fail(message) {
  process.stderr.write(String(message) + "\n");
  process.exit(1);
}

if (process.argv.length < 3) {
  fail("usage: node e8_verifier.js <verification_key.json>");
}

let vk;
try {
  vk = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
} catch (error) {
  fail(`cannot read verification key: ${error.message}`);
}

const rl = readline.createInterface({
  input: process.stdin,
  crlfDelay: Infinity,
});

let chain = Promise.resolve();
let closing = false;

rl.on("line", (line) => {
  if (closing) {
    return;
  }
  const text = line.trim();
  if (!text) {
    return;
  }
  chain = chain.then(async () => {
    let request;
    try {
      request = JSON.parse(text);
    } catch (error) {
      respond({ ok: false, error: `invalid JSON: ${error.message}` });
      return;
    }
    if (request.shutdown) {
      closing = true;
      respond({ id: request.id, ok: true, shutdown: true });
      rl.close();
      return;
    }
    try {
      const verified = await snarkjs.groth16.verify(
        vk,
        request.public_signals,
        request.proof
      );
      respond({
        id: request.id,
        ok: true,
        verified: Boolean(verified),
      });
    } catch (error) {
      // A malformed or invalid proof is a verification rejection, not a
      // transport failure. The Python side distinguishes this from a crashed
      // service by the presence of a well-formed response.
      respond({
        id: request.id,
        ok: false,
        error: String(error && error.message ? error.message : error),
      });
    }
  });
});

rl.on("close", () => {
  chain.finally(() => process.exit(0));
});

respond({ ok: true, ready: true });
