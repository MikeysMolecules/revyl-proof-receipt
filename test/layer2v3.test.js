import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { verifyProofReceipt } from "../src/verifier.js";
import { parseReceipt } from "../src/parser.js";

const HEAD = "deadbeef1234";
const OTHER = "aaaaaaaaaaaa";

const BASE = {
  verdict: "Ready",
  verification_confidence: "5/5",
  recording_url: "https://app.revyl.ai/r",
  proof_logs_url: "https://app.revyl.ai/l",
  screenshots: ["https://app.revyl.ai/s.png"]
};

function blockedAmbiguous(receipt, label) {
  const res = verifyProofReceipt(receipt, { expectedSha: HEAD });
  assert.equal(res.verdict, "BLOCKED", label);
  assert.equal(res.exitCode, 2, label);
  assert.ok(res.failures.some((f) => f.code === "COMMIT_SHA_AMBIGUOUS"), label + " " + JSON.stringify(res.failures));
  assert.equal(res.normalizedReceipt.commitShaAmbiguous, true, label);
}

function verified(receipt, label) {
  const res = verifyProofReceipt(receipt, { expectedSha: HEAD });
  assert.equal(res.verdict, "VERIFIED", label + " " + JSON.stringify(res.failures));
  assert.equal(res.exitCode, 0, label);
}

test("NEW-07: disagreeing commitSha and head_sha in a JSON receipt fail closed", () => {
  blockedAmbiguous({ ...BASE, commitSha: HEAD, head_sha: OTHER }, "commitSha+head_sha");
  blockedAmbiguous({ ...BASE, commitSha: OTHER, head_sha: HEAD }, "reversed");
  blockedAmbiguous({ ...BASE, commitSha: HEAD, headSha: OTHER }, "commitSha+headSha");
});

test("NEW-07: disagreeing commit_sha and commit in a JSON receipt fail closed", () => {
  blockedAmbiguous({ ...BASE, commit_sha: HEAD, commit: OTHER }, "commit_sha+commit");
  blockedAmbiguous({ ...BASE, commit: HEAD, commit_sha: OTHER }, "reversed");
  blockedAmbiguous({ ...BASE, git_sha: HEAD, commit: OTHER }, "git_sha+commit");
});

test("NEW-07: a later alias that disagrees is not hidden by the first alias", () => {
  const aliases = ["commitSha", "commit_sha", "head_sha", "headSha", "git_sha", "commit"];
  for (let i = 0; i < aliases.length; i++) {
    for (let j = i + 1; j < aliases.length; j++) {
      blockedAmbiguous({ ...BASE, [aliases[i]]: HEAD, [aliases[j]]: OTHER }, aliases[i] + "+" + aliases[j]);
    }
  }
  blockedAmbiguous({ ...BASE, commitSha: HEAD, commit_sha: HEAD, head_sha: HEAD, commit: OTHER }, "third alias disagrees");
});

test("NEW-07: agreeing aliases still pass, including case, whitespace and short/long forms", () => {
  verified({ ...BASE, commitSha: HEAD, head_sha: HEAD }, "same value");
  verified({ ...BASE, commitSha: "  DEADBEEF1234 ", head_sha: "deadbeef1234" }, "case and trim");
  verified({ ...BASE, commit_sha: "deadbeef", commit: "deadbeef1234" }, "short and long");
  verified({ ...BASE, commitSha: "deadbeef1234", commit_sha: "deadbeef", head_sha: "DEADBEEF12" }, "three agreeing forms");
  verified({ ...BASE, commit_sha: HEAD }, "single alias");
  const parsed = parseReceipt(JSON.stringify({ ...BASE, commit_sha: "deadbeef", commit: "deadbeef1234" }));
  assert.equal(parsed.commitShaAmbiguous, false);
  assert.equal(parsed.commitSha, "deadbeef1234");
});

test("NEW-07: nested evidence/artifacts commit aliases that disagree fail closed", () => {
  blockedAmbiguous({ ...BASE, commitSha: HEAD, evidence: { commit_sha: OTHER } }, "evidence.commit_sha");
  blockedAmbiguous({ ...BASE, commit_sha: HEAD, artifacts: { headSha: OTHER } }, "artifacts.headSha");
  verified({ ...BASE, commitSha: HEAD, evidence: { commit_sha: "deadbeef" } }, "nested agrees");
});

test("NEW-07: a present non-string commit alias beside a valid one fails closed", () => {
  blockedAmbiguous({ ...BASE, commitSha: HEAD, head_sha: 12345 }, "numeric alias");
  blockedAmbiguous({ ...BASE, commitSha: HEAD, commit: null }, "null alias");
  blockedAmbiguous({ ...BASE, commitSha: HEAD, head_sha: "" }, "blank alias");
});

test("NEW-07: CLI and MCP block disagreeing JSON commit aliases with exit 2", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rpr-new07-"));
  const file = path.join(dir, "receipt.json");
  fs.writeFileSync(file, JSON.stringify({ ...BASE, commitSha: HEAD, head_sha: OTHER }));
  const cli = spawnSync(process.execPath, [path.resolve("bin/revyl-proof-receipt.js"), file, "--expected-sha", HEAD, "--json"], { encoding: "utf8" });
  assert.equal(cli.status, 2, cli.stdout + cli.stderr);
  assert.match(cli.stdout, /COMMIT_SHA_AMBIGUOUS/);

  const okFile = path.join(dir, "ok.json");
  fs.writeFileSync(okFile, JSON.stringify({ ...BASE, commitSha: HEAD, head_sha: "DEADBEEF1234" }));
  const ok = spawnSync(process.execPath, [path.resolve("bin/revyl-proof-receipt.js"), okFile, "--expected-sha", HEAD, "--json"], { encoding: "utf8" });
  assert.equal(ok.status, 0, ok.stdout + ok.stderr);

  const req = JSON.stringify({
    jsonrpc: "2.0", id: 1, method: "tools/call",
    params: { name: "verify_proof_receipt", arguments: { receipt: { ...BASE, commit_sha: HEAD, commit: OTHER }, expectedSha: HEAD } }
  }) + "\n";
  const mcp = spawnSync(process.execPath, [path.resolve("bin/revyl-proof-receipt-mcp.js")], { input: req, encoding: "utf8" });
  assert.match(mcp.stdout, /COMMIT_SHA_AMBIGUOUS/);
  assert.match(mcp.stdout, /BLOCKED/);
});

test("NEW-07: a per-target commit alias that disagrees with the receipt commit fails closed", () => {
  blockedAmbiguous({ ...BASE, commitSha: HEAD, targets: [{ platform: "ios", verdict: "Ready", confidence: "5/5", commit_sha: OTHER }] }, "target commit_sha");
  blockedAmbiguous({ ...BASE, commitSha: HEAD, platforms: [{ platform: "android", verdict: "Ready", confidence: "5/5", head_sha: OTHER }] }, "platform head_sha");
  verified({ ...BASE, commitSha: HEAD, targets: [{ platform: "ios", verdict: "Ready", confidence: "5/5", commit_sha: "deadbeef" }] }, "target agrees");
});
