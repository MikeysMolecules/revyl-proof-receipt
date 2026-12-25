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


import { verifyProofReceipt } from "../src/verifier.js";

test("RPR-01: numeric confidence 1, '1', and '1.0' stay 1/5 and fail closed (never promoted to 5/5)", () => {
  const base = {
    verdict: "Ready",
    commit_sha: "ad2dd2ea",
    recording_url: "https://app.revyl.ai/sessions/1/replay",
    proof_logs_url: "https://app.revyl.ai/sessions/1/logs",
    screenshots: ["https://app.revyl.ai/sessions/1/s1.png"]
  };
  for (const val of [1, "1", "1.0"]) {
    const res = verifyProofReceipt({ ...base, verification_confidence: val });
    assert.equal(res.verdict, "BLOCKED", `Confidence ${JSON.stringify(val)} must fail closed`);
    assert.equal(res.normalizedReceipt.confidence, 1);
    assert.ok(res.failures.some((f) => f.code === "CONFIDENCE_TOO_LOW"));
  }
  // Fractional ratio 0.8 still maps to 4/5 and passes
  const ratioRes = verifyProofReceipt({ ...base, verification_confidence: 0.8 });
  assert.equal(ratioRes.verdict, "VERIFIED");
  assert.equal(ratioRes.normalizedReceipt.confidence, 4);
});

test("RPR-02: prefers explicit verdict over status and blocks on conflicting verdicts", () => {
  const md = [
    "- Build status: Ready",
    "- **Verdict:** Partial coverage",
    "- **Verification confidence:** 5/5",
    "- **Commit:** ad2dd2ea",
    "- [Session recording](https://app.revyl.ai/s/replay)",
    "- [View proof logs](https://app.revyl.ai/s/logs)",
    "![shot](https://app.revyl.ai/s/1.png)"
  ].join("\n");
  const res = verifyProofReceipt(md, { expectedSha: "ad2dd2ea" });
  assert.equal(res.verdict, "BLOCKED");
  assert.ok(res.failures.some((f) => f.code === "VERDICT_CONFLICT"));
  assert.ok(res.failures.some((f) => f.code === "VERDICT_BLOCKED"));

  const jsonConflict = verifyProofReceipt({
    verdict: "Ready",
    status: "Failed",
    verification_confidence: "5/5",
    recording_url: "https://app.revyl.ai/r",
    proof_logs_url: "https://app.revyl.ai/l",
    screenshots: ["https://app.revyl.ai/s.png"]
  });
  assert.equal(jsonConflict.verdict, "BLOCKED");
  assert.ok(jsonConflict.failures.some((f) => f.code === "VERDICT_CONFLICT"));
});

test("RPR-03: multiple confidence lines in Markdown use lowest and fail closed on disagreement", () => {
  const md = [
    "- **Verdict:** Ready",
    "- Previous run confidence: 5/5",
    "- **Verification confidence:** 1/5",
    "- **Commit:** ad2dd2ea",
    "- [Session recording](https://app.revyl.ai/s/replay)",
    "- [View proof logs](https://app.revyl.ai/s/logs)",
    "![shot](https://app.revyl.ai/s/1.png)"
  ].join("\n");
  const res = verifyProofReceipt(md, { expectedSha: "ad2dd2ea" });
  assert.equal(res.verdict, "BLOCKED");
  assert.equal(res.normalizedReceipt.confidence, 1);
  assert.ok(res.failures.some((f) => f.code === "CONFIDENCE_CONFLICT"));
  assert.ok(res.failures.some((f) => f.code === "CONFIDENCE_TOO_LOW"));
});

test("RPR-04: multiple distinct commit SHAs on commit line fail closed as COMMIT_SHA_AMBIGUOUS", () => {
  const md = [
    "- **Verdict:** Ready",
    "- **Verification confidence:** 5/5",
    "- Compared against base commit deadbeef1234; head commit aaaaaaaaaaaa",
    "- [Session recording](https://app.revyl.ai/s/replay)",
    "- [View proof logs](https://app.revyl.ai/s/logs)",
    "![shot](https://app.revyl.ai/s/1.png)"
  ].join("\n");
  const res = verifyProofReceipt(md, { expectedSha: "deadbeef1234" });
  assert.equal(res.verdict, "BLOCKED");
  assert.ok(res.failures.some((f) => f.code === "COMMIT_SHA_AMBIGUOUS"));
});

test("RPR-05: non-object entries in targets/platforms fail closed with TARGET_MALFORMED", () => {
  const base = {
    verdict: "Ready",
    verification_confidence: "5/5",
    recording_url: "https://app.revyl.ai/r",
    proof_logs_url: "https://app.revyl.ai/l",
    screenshots: ["https://app.revyl.ai/s.png"]
  };
  for (const badTargets of [["ios: Failed"], [null], [123], [{ platform: "ios", verdict: "Ready", confidence: "5/5" }, "android: Failed"]]) {
    const res = verifyProofReceipt({ ...base, targets: badTargets });
    assert.equal(res.verdict, "BLOCKED");
    assert.ok(res.failures.some((f) => f.code === "TARGET_MALFORMED"));
  }
});

test("RPR-06: MCP stdio enforces 2 MB buffer cap BEFORE newline splitting and still answers ping", () => {
  const oversizedLine = "x".repeat(2 * 1024 * 1024 + 128) + "\n" + '{"jsonrpc":"2.0","id":77,"method":"ping"}\n';
  const proc = spawnSync(process.execPath, [path.resolve("bin/revyl-proof-receipt-mcp.js")], {
    input: oversizedLine,
    encoding: "utf8"
  });
  assert.equal(proc.status, 0);
  const outLines = proc.stdout.trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(outLines.length, 2);
  assert.equal(outLines[0].error.code, -32700);
  assert.match(outLines[0].error.message, /exceeds maximum size/);
  assert.deepEqual(outLines[1], { jsonrpc: "2.0", id: 77, result: {} });
});

test("RPR-10: rejects placeholder evidence strings (n/a, none, null, tbd, -, pending, unknown)", () => {
  for (const placeholder of ["n/a", "NA", "none", "null", "TBD", "todo", "-", "pending", "unknown"]) {
    const res = verifyProofReceipt({
      verdict: "Ready",
      verification_confidence: "5/5",
      recording_url: placeholder,
      proof_logs_url: placeholder,
      screenshots: [placeholder]
    });
    assert.equal(res.verdict, "BLOCKED", `Placeholder '${placeholder}' must fail closed`);
    assert.ok(res.failures.some((f) => f.code === "EVIDENCE_MISSING_REPLAY"));
    assert.ok(res.failures.some((f) => f.code === "EVIDENCE_MISSING_LOGS"));
    assert.ok(res.failures.some((f) => f.code === "EVIDENCE_MISSING_SCREENSHOTS"));
  }
});
