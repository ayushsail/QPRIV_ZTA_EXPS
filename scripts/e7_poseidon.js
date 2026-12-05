#!/usr/bin/env node
/*
 * Circomlib-compatible Poseidon bridge for E7 test-vector generation.
 *
 * Reads JSON from stdin:
 *   {"requests": [{"id": "commitment", "inputs": ["1", "2"]}, ...]}
 * Writes JSON to stdout:
 *   {"results": {"commitment": "..."}}
 *
 * Inputs and outputs are decimal strings so Python never has to reimplement
 * the BN254 field or Circomlib's Poseidon parameters.
 */
"use strict";

const path = require("path");
const { buildPoseidon } = require(
  path.join(__dirname, "..", "circuits", "node_modules", "circomlibjs")
);

async function main() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  const payload = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  if (!payload || !Array.isArray(payload.requests)) {
    throw new Error("expected a requests array");
  }
  const poseidon = await buildPoseidon();
  const results = {};
  for (const request of payload.requests) {
    if (!request || typeof request.id !== "string") {
      throw new Error("each request needs a string id");
    }
    if (!Array.isArray(request.inputs) || request.inputs.length === 0) {
      throw new Error(`request ${request.id} has no inputs`);
    }
    const inputs = request.inputs.map((value) => BigInt(value));
    const digest = poseidon(inputs);
    results[request.id] = poseidon.F.toString(digest);
  }
  process.stdout.write(JSON.stringify({ results }));
}

main().catch((error) => {
  process.stderr.write(String(error && error.stack ? error.stack : error));
  process.exitCode = 1;
});
