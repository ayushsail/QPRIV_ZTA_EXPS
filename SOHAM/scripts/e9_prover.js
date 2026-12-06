#!/usr/bin/env node
/*
 * Persistent Groth16 prover/verifier service for E9.
 *
 * Usage:
 *   node e9_prover.js <qpriv_auth.wasm> <qpriv_auth_final.zkey> <verification_key.json>
 *
 * The service reads newline-delimited JSON requests from stdin and writes one
 * response per line. Modes:
 *
 *   {"id":1,"mode":"prove","input":"...","wtns":"...","proof":"...","public":"..."}
 *   {"id":2,"mode":"verify","proof":"...","public":"..."}
 *   {"id":3,"mode":"shutdown"}
 *
 * Witness generation and proof generation are real snarkjs operations. The
 * service only keeps the process and verification key warm; it does not cache
 * or reuse witnesses or proofs.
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

if (process.argv.length < 5) {
  fail(
    "usage: node e9_prover.js <wasm> <zkey> <verification_key.json>"
  );
}

const wasmPath = process.argv[2];
const zkeyPath = process.argv[3];
const vkPath = process.argv[4];

let vk;
try {
  vk = JSON.parse(fs.readFileSync(vkPath, "utf8"));
} catch (error) {
  fail(`cannot read verification key: ${error.message}`);
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function toJsonable(value) {
  if (typeof value === "bigint") {
    return value.toString();
  }
  if (Array.isArray(value)) {
    return value.map(toJsonable);
  }
  if (value && typeof value === "object") {
    const result = {};
    for (const [key, item] of Object.entries(value)) {
      result[key] = toJsonable(item);
    }
    return result;
  }
  return value;
}

function writeJson(file, value) {
  fs.writeFileSync(file, JSON.stringify(value, null, 1) + "\n");
}

async function runProve(request) {
  let input;
  try {
    input = readJson(request.input);
  } catch (error) {
    return {
      ok: false,
      phase: "witness",
      error: `cannot read witness input: ${error.message}`,
    };
  }
  try {
    await snarkjs.wtns.calculate(input, wasmPath, request.wtns);
  } catch (error) {
    return {
      ok: false,
      phase: "witness",
      error: String(error && error.message ? error.message : error),
    };
  }
  let result;
  try {
    result = await snarkjs.groth16.prove(zkeyPath, request.wtns);
  } catch (error) {
    return {
      ok: false,
      phase: "prove",
      error: String(error && error.message ? error.message : error),
    };
  }
  const proof = toJsonable(result.proof);
  const publicSignals = toJsonable(result.publicSignals);
  try {
    writeJson(request.proof, proof);
    writeJson(request.public, publicSignals);
  } catch (error) {
    return {
      ok: false,
      phase: "prove",
      error: `cannot write proof output: ${error.message}`,
    };
  }
  return {
    ok: true,
    public_signals: publicSignals,
    proof_bytes: fs.statSync(request.proof).size,
  };
}

async function runVerify(request) {
  let proof;
  let publicSignals;
  try {
    proof = readJson(request.proof);
    publicSignals = readJson(request.public);
  } catch (error) {
    return {
      ok: false,
      phase: "verify",
      error: `cannot read proof input: ${error.message}`,
    };
  }
  try {
    const verified = await snarkjs.groth16.verify(
      vk,
      publicSignals,
      proof
    );
    return { ok: true, verified: Boolean(verified) };
  } catch (error) {
    return {
      ok: false,
      phase: "verify",
      error: String(error && error.message ? error.message : error),
    };
  }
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
      respond({ ok: false, phase: "service", error: `invalid JSON: ${error.message}` });
      return;
    }
    if (request.mode === "shutdown") {
      closing = true;
      respond({ id: request.id, ok: true, shutdown: true });
      rl.close();
      return;
    }
    try {
      let response;
      if (request.mode === "prove") {
        response = await runProve(request);
      } else if (request.mode === "verify") {
        response = await runVerify(request);
      } else {
        response = {
          ok: false,
          phase: "service",
          error: `unknown mode: ${request.mode}`,
        };
      }
      response.id = request.id;
      respond(response);
    } catch (error) {
      respond({
        id: request.id,
        ok: false,
        phase: "service",
        error: String(error && error.message ? error.message : error),
      });
    }
  });
});

rl.on("close", () => {
  chain.finally(() => process.exit(0));
});

respond({ ok: true, ready: true });
