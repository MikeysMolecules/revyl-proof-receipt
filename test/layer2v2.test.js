import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { verifyProofReceipt } from "../src/verifier.js";

const EVIDENCE_MD = [
  "- **Verification confidence:** 5/5",
  "- **Commit:** ad2dd2ea",
  "- [Session recording](https://app.revyl.ai/s/replay)",
  "- [View proof logs](https://app.revyl.ai/s/logs)",
  "![shot](https://app.revyl.ai/s/1.png)"
].join("\n");

function mdReceipt(statusLines) {
  return statusLines.join("\n") + "\n" + EVIDENCE_MD + "\n";
}

const BASE_JSON = {
  verdict: "Ready",
  confidence: "5/5",
  commit_sha: "ad2dd2ea2f0488c68d80cd4871a1d56094eb2c34",
  recording_url: "https://app.revyl.ai/r",
  proof_logs_url: "https://app.revyl.ai/l",
  screenshots: ["https://app.revyl.ai/s.png"]
};

function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "rpr-v3-"));
}

test("NEW-01: markdown receipts with only disagreeing status lines fail closed", () => {
  const cases = [
    ["- status: Ready", "- status: Failed"],
    ["- Build status: Ready", "- Test status: Failed"],
    ["- status: Ready", "- Overall status: Partial coverage"],
    ["- status: Ready", "- status: Ready with issues"],
    ["- **status**: Ready", "- Status: Failed"],
    ["- status: Failed", "- status: Ready"]
  ];
  for (const lines of cases) {
    const res = verifyProofReceipt(mdReceipt(lines), { expectedSha: "ad2dd2ea" });
    assert.equal(res.verdict, "BLOCKED", lines.join(" | "));
    assert.equal(res.exitCode, 2, lines.join(" | "));
    assert.ok(res.failures.some((f) => f.code === "VERDICT_CONFLICT"), lines.join(" | "));
  }
  const same = verifyProofReceipt(mdReceipt(["- status: Ready", "- status: Ready"]), { expectedSha: "ad2dd2ea" });
  assert.equal(same.verdict, "VERIFIED");
  assert.equal(same.exitCode, 0);
});

test("NEW-02: disagreeing JSON confidence aliases use the lowest and fail closed", () => {
  const top = verifyProofReceipt({ ...BASE_JSON, confidence: "5/5", verification_confidence: "1/5" });
  assert.equal(top.verdict, "BLOCKED");
  assert.equal(top.exitCode, 2);
  assert.equal(top.normalizedReceipt.confidence, 1);
  assert.ok(top.failures.some((f) => f.code === "CONFIDENCE_CONFLICT"));

  const camel = verifyProofReceipt({ ...BASE_JSON, confidence: 5, verificationConfidence: 1 });
  assert.equal(camel.verdict, "BLOCKED");
  assert.equal(camel.normalizedReceipt.confidence, 1);
  assert.ok(camel.failures.some((f) => f.code === "CONFIDENCE_CONFLICT"));

  const reverse = verifyProofReceipt({ ...BASE_JSON, confidence: "1/5", verification_confidence: "5/5" });
  assert.equal(reverse.verdict, "BLOCKED");
  assert.ok(reverse.failures.some((f) => f.code === "CONFIDENCE_CONFLICT"));

  const target = verifyProofReceipt({
    ...BASE_JSON,
    targets: [{ platform: "ios", verdict: "Ready", confidence: 5, verification_confidence: 1 }]
  });
  assert.equal(target.verdict, "BLOCKED");
  assert.equal(target.exitCode, 2);
  assert.ok(target.failures.some((f) => f.code === "CONFIDENCE_CONFLICT"));

  const agree = verifyProofReceipt({ ...BASE_JSON, confidence: "5/5", verification_confidence: 5 });
  assert.equal(agree.verdict, "VERIFIED");
});

test("NEW-03: JSON target with contradicting verdict and status fails closed", () => {
  const res = verifyProofReceipt({
    ...BASE_JSON,
    targets: [{ platform: "ios", verdict: "Ready", status: "Failed", confidence: "5/5" }]
  });
  assert.equal(res.verdict, "BLOCKED");
  assert.equal(res.exitCode, 2);
  assert.ok(res.failures.some((f) => f.code === "TARGET_MALFORMED" || f.code === "VERDICT_CONFLICT"));

  const ok = verifyProofReceipt({
    ...BASE_JSON,
    targets: [{ platform: "ios", verdict: "Ready", status: "ready", confidence: "5/5" }]
  });
  assert.equal(ok.verdict, "VERIFIED");
});

test("NEW-04: piped --json output is not truncated by process.exit", () => {
  const dir = tmpDir();
  const shots = Array.from({ length: 1000 }, (_, i) => "https://app.revyl.ai/sessions/" + "x".repeat(180) + "/" + i + ".png");
  const file = path.join(dir, "big.json");
  fs.writeFileSync(file, JSON.stringify({ ...BASE_JSON, screenshots: shots }));
  const cli = path.resolve("bin/revyl-proof-receipt.js");
  const direct = spawnSync(process.execPath, [cli, file, "--json"], { encoding: null, maxBuffer: 20 * 1024 * 1024 });
  const piped = spawnSync("bash", ["-c", "\"$0\" \"$1\" \"$2\" --json | cat", process.execPath, cli, file], { encoding: null, maxBuffer: 20 * 1024 * 1024 });
  assert.equal(direct.status, 0);
  assert.equal(piped.status, 0);
  assert.ok(direct.stdout.length > 131072, "fixture must exceed pipe buffer, got " + direct.stdout.length);
  assert.equal(piped.stdout.length, direct.stdout.length);
  JSON.parse(piped.stdout.toString("utf8"));
});

test("NEW-05: MCP server exits cleanly when stdout closes early (EPIPE)", async () => {
  const mcp = path.resolve("bin/revyl-proof-receipt-mcp.js");
  const child = spawn("bash", ["-c", "yes '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}' | \"$0\" \"$1\" | head -c 10", process.execPath, mcp], {
    stdio: ["ignore", "pipe", "pipe"]
  });
  let stderr = "";
  child.stderr.on("data", (d) => { stderr += d.toString("utf8"); });
  const code = await new Promise((resolve) => child.on("close", resolve));
  assert.equal(code, 0, "stderr: " + stderr);
  assert.equal(stderr.includes("EPIPE"), false, stderr);
  assert.equal(stderr.includes("Error"), false, stderr);
});

test("NEW-06: 128k markdown confidence lines do not overflow the stack", () => {
  const lines = ["- status: Ready"];
  for (let i = 0; i < 128000; i++) lines.push("Confidence: 5/5");
  lines.push("- [Session recording](https://app.revyl.ai/s/replay)");
  lines.push("- [View proof logs](https://app.revyl.ai/s/logs)");
  lines.push("![shot](https://app.revyl.ai/s/1.png)");
  const text = lines.join("\n");
  assert.ok(Buffer.byteLength(text) < 2 * 1024 * 1024);
  const res = verifyProofReceipt(text);
  assert.equal(res.verdict, "VERIFIED");
  assert.equal(res.exitCode, 0);
});

test("RPR-07: hard links are rejected by CLI and MCP file reads", () => {
  const dir = tmpDir();
  const outside = path.join(dir, "outside.json");
  const root = path.join(dir, "root");
  fs.mkdirSync(root);
  fs.writeFileSync(outside, JSON.stringify({ ...BASE_JSON, commit_sha: "feedfacefeedface" }));
  const link = path.join(root, "linked.json");
  fs.linkSync(outside, link);

  const cli = spawnSync(process.execPath, [path.resolve("bin/revyl-proof-receipt.js"), link, "--json"], { encoding: "utf8" });
  assert.notEqual(cli.status, 0);
  assert.match(cli.stdout + cli.stderr, /Hard link rejected/);
  assert.equal((cli.stdout + cli.stderr).includes("feedfacefeedface"), false);

  const req = JSON.stringify({
    jsonrpc: "2.0", id: 1, method: "tools/call",
    params: { name: "verify_proof_receipt", arguments: { filePath: "linked.json" } }
  }) + "\n";
  const mcp = spawnSync(process.execPath, [path.resolve("bin/revyl-proof-receipt-mcp.js")], {
    input: req, encoding: "utf8", env: { ...process.env, REVYL_PROOF_ROOT: root }
  });
  assert.match(mcp.stdout, /Hard link rejected/);
  assert.equal(mcp.stdout.includes("feedfacefeedface"), false);
});

test("RPR-09: control, DEL, C1, bidi, zero-width and line separators are escaped in output", () => {
  const bad = "Ready\u001b[31m\u007f\u0085\u009b\u202e\u200b\u2028\u2029\u2066";
  const dir = tmpDir();
  const file = path.join(dir, "ctl.md");
  fs.writeFileSync(file, mdReceipt(["- **Verdict:** " + bad]));
  const cli = path.resolve("bin/revyl-proof-receipt.js");
  const human = spawnSync(process.execPath, [cli, file], { encoding: null });
  const json = spawnSync(process.execPath, [cli, file, "--json"], { encoding: null });
  const rawNeedles = [0x1b, 0x7f, 0xc2]; // C1 arrives as UTF-8 starting 0xc2
  for (const buf of [human.stdout, human.stderr, json.stdout]) {
    for (const b of [0x1b, 0x7f]) assert.equal(buf.includes(b), false, "raw byte " + b.toString(16));
    const text = buf.toString("utf8");
    for (const ch of ["\u0085", "\u009b", "\u202e", "\u200b", "\u2028", "\u2029", "\u2066"]) {
      assert.equal(text.includes(ch), false, "raw char " + ch.charCodeAt(0).toString(16));
    }
  }
  assert.match(human.stdout.toString("utf8") + human.stderr.toString("utf8"), /\\u001b/);

  const unknown = spawnSync(process.execPath, [cli, "--\u001b[31mnope"], { encoding: null });
  assert.equal(unknown.stderr.includes(0x1b), false);

  const req = JSON.stringify({ jsonrpc: "2.0", id: "x\u202e\u007f", method: "nope\u001b" }) + "\n";
  const mcp = spawnSync(process.execPath, [path.resolve("bin/revyl-proof-receipt-mcp.js")], { input: req, encoding: null });
  assert.equal(mcp.stdout.includes(0x1b), false);
  assert.equal(mcp.stdout.includes(0x7f), false);
  assert.equal(mcp.stdout.toString("utf8").includes("\u202e"), false);
});
