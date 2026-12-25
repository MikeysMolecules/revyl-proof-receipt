import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { safeJsonParse, resolveSafePath } from "../src/security.js";
import { parseReceipt } from "../src/parser.js";
import { handleMcpRequest } from "../src/mcpServer.js";

test("malformed JSON returns fixed error without leaking canary snippet", () => {
  const canary = "PROOF_SECRET_CANARY_774411";
  assert.throws(
    () => safeJsonParse(`{"verdict": ${canary} broken`),
    (err) => {
      assert.equal(err.message, "Malformed JSON");
      assert.ok(!err.message.includes(canary));
      return true;
    }
  );
});

test("rejects prototype pollution payloads", () => {
  assert.throws(() => safeJsonParse('{"__proto__":{"isAdmin":true}}'), /Forbidden object key/);
  assert.throws(() => safeJsonParse('{"constructor":{"prototype":{"x":1}}}'), /Forbidden object key/);
  assert.equal(({}).isAdmin, undefined);
});

test("rejects 100-level nested JSON payload", () => {
  const nested = "[".repeat(100) + "1" + "]".repeat(100);
  assert.throws(() => safeJsonParse(nested), /nesting depth/);
});

test("rejects 2.5 MB oversized payload", () => {
  const huge = '"' + "x".repeat(2.5 * 1024 * 1024) + '"';
  assert.throws(() => safeJsonParse(huge), /exceeds maximum size/);
});

test("rejects path traversal (.., absolute outside root, null byte, symlink)", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "revyl-proof-root-"));
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), "revyl-proof-out-"));
  try {
    const outFile = path.join(outside, "secret.json");
    fs.writeFileSync(outFile, "{}");
    const sym = path.join(root, "escape.json");
    fs.symlinkSync(outFile, sym);

    assert.throws(() => resolveSafePath(root, "../etc/passwd"), /escapes/);
    assert.throws(() => resolveSafePath(root, outFile), /escapes/);
    assert.throws(() => resolveSafePath(root, "foo\0bar"), /null byte/);
    assert.throws(() => resolveSafePath(root, "escape.json"), /Symlink/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test("200 KB crafted ReDoS Markdown input finishes in under 50 ms", () => {
  const crafted = "![shot](" + "https://app.revyl.ai/".repeat(5000) + ")\n" + "confidence: " + "9".repeat(100000);
  const start = performance.now();
  parseReceipt(crafted);
  const elapsed = performance.now() - start;
  assert.ok(elapsed < 50, `Expected <50ms, got ${elapsed.toFixed(2)}ms`);
});

test("MCP rejects invalid param types with -32602", () => {
  const bad1 = handleMcpRequest(JSON.stringify({
    jsonrpc: "2.0", id: 20, method: "tools/call",
    params: { name: "check_proof_policy", arguments: { minConfidence: "five" } }
  }));
  assert.equal(bad1.error.code, -32602);

  const bad2 = handleMcpRequest(JSON.stringify({
    jsonrpc: "2.0", id: 21, method: "tools/call",
    params: { name: "verify_proof_receipt", arguments: { filePath: 999 } }
  }));
  assert.equal(bad2.error.code, -32602);
});

test("persistent MCP stdio process survives malformed crash storm and still answers ping", () => {
  const input = [
    "{not valid json",
    '{"jsonrpc":"2.0","id":1,"method":null}',
    '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"verify_proof_receipt","arguments":{"expectedSha":123}}}',
    '{"jsonrpc":"2.0","id":3,"method":"ping"}'
  ].join("\n") + "\n";

  const proc = spawnSync(process.execPath, [path.resolve("bin/revyl-proof-receipt-mcp.js")], {
    input,
    encoding: "utf8"
  });
  assert.equal(proc.status, 0);
  const outLines = proc.stdout.trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(outLines.length, 4);
  assert.equal(outLines[0].error.code, -32700);
  assert.equal(outLines[1].error.code, -32600);
  assert.equal(outLines[2].error.code, -32602);
  assert.deepEqual(outLines[3], { jsonrpc: "2.0", id: 3, result: {} });
});
