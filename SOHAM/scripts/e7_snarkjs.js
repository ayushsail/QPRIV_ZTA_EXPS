#!/usr/bin/env node
/*
 * In-process snarkjs benchmark bridge for E7.
 *
 * Reads one JSON request from stdin and writes one JSON response to stdout.
 * Keeping the loop inside one Node process excludes Node startup from the
 * per-iteration timings; file reads performed by the snarkjs API itself are
 * included, exactly as they are for the CLI.
 *
 * Modes:
 *   witness     {wasm,input,wtns,iterations,warmup}
 *   prove       {zkey,wtns,proof,public,iterations,warmup}
 *   verify      {vk,proof,public,iterations,warmup}
 *   verify-case {vk,proof,public}
 */
"use strict";

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const snarkjs = require(path.join(
  __dirname,
  "..",
  "circuits",
  "node_modules",
  "snarkjs"
));

function nowMs() {
  return Number(process.hrtime.bigint()) / 1e6;
}

function sha256Text(text) {
  return crypto.createHash("sha256").update(text, "utf8").digest("hex");
}

function serializedProof(proof) {
  return JSON.stringify(proof, null, 1) + "\n";
}

function serializedPublicSignals(publicSignals) {
  return JSON.stringify(publicSignals, null, 1) + "\n";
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

function finiteCount(value, name, minimum) {
  const number = Number(value);
  if (!Number.isInteger(number) || number < minimum) {
    throw new Error(`${name} must be an integer >= ${minimum}`);
  }
  return number;
}

async function runWitness(request) {
  const input = readJson(request.input);
  const iterations = finiteCount(request.iterations, "iterations", 1);
  const warmup = finiteCount(request.warmup, "warmup", 0);
  for (let index = 0; index < warmup; index++) {
    await snarkjs.wtns.calculate(input, request.wasm, request.wtns);
  }
  const timings = [];
  for (let index = 0; index < iterations; index++) {
    const started = nowMs();
    await snarkjs.wtns.calculate(input, request.wasm, request.wtns);
    timings.push(nowMs() - started);
  }
  return {
    ok: true,
    timings_ms: timings,
    witness_bytes: fs.statSync(request.wtns).size,
  };
}

async function runProve(request) {
  const iterations = finiteCount(request.iterations, "iterations", 1);
  const warmup = finiteCount(request.warmup, "warmup", 0);
  let result = null;
  for (let index = 0; index < warmup; index++) {
    result = await snarkjs.groth16.prove(request.zkey, request.wtns);
  }
  const timings = [];
  const proofDigests = [];
  const publicDigests = [];
  for (let index = 0; index < iterations; index++) {
    const started = nowMs();
    result = await snarkjs.groth16.prove(request.zkey, request.wtns);
    timings.push(nowMs() - started);
    // Digest outside the timed region: each proof is randomized.
    const proof = toJsonable(result.proof);
    const publicSignals = toJsonable(result.publicSignals);
    proofDigests.push(sha256Text(serializedProof(proof)));
    publicDigests.push(sha256Text(serializedPublicSignals(publicSignals)));
  }
  if (!result) {
    throw new Error("prove loop produced no result");
  }
  const proof = toJsonable(result.proof);
  const publicSignals = toJsonable(result.publicSignals);
  fs.writeFileSync(request.proof, serializedProof(proof));
  fs.writeFileSync(request.public, serializedPublicSignals(publicSignals));
  return {
    ok: true,
    timings_ms: timings,
    proof_bytes: fs.statSync(request.proof).size,
    public_signals: publicSignals,
    proof_sha256: proofDigests,
    public_signals_sha256: publicDigests,
  };
}

async function verifyOnce(request) {
  const vk = readJson(request.vk);
  const proof = readJson(request.proof);
  const publicSignals = readJson(request.public);
  return snarkjs.groth16.verify(vk, publicSignals, proof);
}

async function runVerify(request) {
  const iterations = finiteCount(request.iterations, "iterations", 1);
  const warmup = finiteCount(request.warmup, "warmup", 0);
  for (let index = 0; index < warmup; index++) {
    await verifyOnce(request);
  }
  const timings = [];
  let verifiedCount = 0;
  for (let index = 0; index < iterations; index++) {
    const started = nowMs();
    if (await verifyOnce(request)) {
      verifiedCount++;
    }
    timings.push(nowMs() - started);
  }
  return {
    ok: true,
    timings_ms: timings,
    verified: verifiedCount === iterations,
    verified_count: verifiedCount,
    iterations,
  };
}

async function runVerifyCase(request) {
  return { ok: true, verified: Boolean(await verifyOnce(request)) };
}

async function main() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  const request = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  let response;
  switch (request.mode) {
    case "witness":
      response = await runWitness(request);
      break;
    case "prove":
      response = await runProve(request);
      break;
    case "verify":
      response = await runVerify(request);
      break;
    case "verify-case":
      response = await runVerifyCase(request);
      break;
    default:
      throw new Error(`unknown mode: ${request.mode}`);
  }
  process.stdout.write(JSON.stringify(response), () => process.exit(0));
}

main().catch((error) => {
  process.stdout.write(
    JSON.stringify({
      ok: false,
      error: String(error && error.message ? error.message : error),
    }),
    () => process.exit(1)
  );
});
