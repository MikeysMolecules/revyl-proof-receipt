import test from "node:test";
import assert from "node:assert/strict";
import { verifyProofReceipt } from "../src/verifier.js";
import { handleMcpRequest } from "../src/mcpServer.js";

const VALID_RECEIPT = {
  verdict: "Ready",
  verification_confidence: "5/5",
  commit_sha: "ad2dd2ea2f0488c68d80cd4871a1d56094eb2c34",
  recording_url: "https://app.revyl.ai/sessions/sess_123/replay",
  proof_logs_url: "https://app.revyl.ai/sessions/sess_123/logs",
  screenshots: [
    "https://app.revyl.ai/sessions/sess_123/screen_1.png",
    "https://app.revyl.ai/sessions/sess_123/screen_2.png"
  ]
};

test("passes valid Ready 5/5 receipt with matching PR head SHA", () => {
  const res = verifyProofReceipt(VALID_RECEIPT, { expectedSha: "ad2dd2ea" });
  assert.equal(res.verdict, "VERIFIED");
  assert.equal(res.exitCode, 0);
  assert.equal(res.failures.length, 0);
});

test("fails closed on Partial coverage and <= 2/5 confidence", () => {
  const partial = { ...VALID_RECEIPT, verdict: "Partial coverage", verification_confidence: "2/5" };
  const res = verifyProofReceipt(partial);
  assert.equal(res.verdict, "BLOCKED");
  assert.equal(res.exitCode, 2);
  assert.ok(res.failures.some((f) => f.code === "VERDICT_BLOCKED"));
  assert.ok(res.failures.some((f) => f.code === "CONFIDENCE_TOO_LOW"));
});

test("fails closed on Inconclusive, Not started, Failed, and missing verdict", () => {
  for (const v of ["Inconclusive", "Not started", "Failed", "Couldn't verify", ""]) {
    const res = verifyProofReceipt({ ...VALID_RECEIPT, verdict: v });
    assert.equal(res.verdict, "BLOCKED", `Expected BLOCKED for verdict '${v}'`);
    assert.equal(res.exitCode, 2);
  }
});

test("fails closed on missing replay, logs, or screenshots", () => {
  const stripped = {
    verdict: "Ready",
    verification_confidence: 4,
    commit_sha: "ad2dd2ea"
  };
  const res = verifyProofReceipt(stripped);
  assert.equal(res.verdict, "BLOCKED");
  assert.ok(res.failures.some((f) => f.code === "EVIDENCE_MISSING_REPLAY"));
  assert.ok(res.failures.some((f) => f.code === "EVIDENCE_MISSING_LOGS"));
  assert.ok(res.failures.some((f) => f.code === "EVIDENCE_MISSING_SCREENSHOTS"));
});

test("fails closed on commit SHA mismatch or missing SHA when expectedSha is provided", () => {
  const mismatch = verifyProofReceipt(VALID_RECEIPT, { expectedSha: "deadbeef1234" });
  assert.equal(mismatch.verdict, "BLOCKED");
  assert.ok(mismatch.failures.some((f) => f.code === "COMMIT_SHA_MISMATCH"));

  const noSha = { ...VALID_RECEIPT, commit_sha: undefined };
  const missing = verifyProofReceipt(noSha, { expectedSha: "ad2dd2ea" });
  assert.equal(missing.verdict, "BLOCKED");
  assert.ok(missing.failures.some((f) => f.code === "COMMIT_SHA_MISSING"));
});

test("fails closed when any platform target in multi-target proof is weak", () => {
  const multi = {
    verdict: "Ready",
    commit_sha: "ad2dd2ea",
    targets: [
      {
        platform: "ios",
        verdict: "Ready",
        confidence: "5/5",
        replay: "https://app.revyl.ai/ios/replay",
        logs: "https://app.revyl.ai/ios/logs",
        screenshots: ["https://app.revyl.ai/ios/s1.png"]
      },
      {
        platform: "android",
        verdict: "Inconclusive",
        confidence: "1/5",
        replay: "https://app.revyl.ai/android/replay",
        logs: "https://app.revyl.ai/android/logs",
        screenshots: ["https://app.revyl.ai/android/s1.png"]
      }
    ]
  };
  const res = verifyProofReceipt(multi, { expectedSha: "ad2dd2ea" });
  assert.equal(res.verdict, "BLOCKED");
  assert.ok(res.failures.some((f) => f.target === "android" && f.code === "VERDICT_BLOCKED"));
  assert.ok(res.failures.some((f) => f.target === "android" && f.code === "CONFIDENCE_TOO_LOW"));
});

test("parses realistic Revyl Markdown PR comment receipt", () => {
  const md = `## Proof of changes
- **Verdict:** Ready
- **Verification confidence:** 4/5
- **Commit:** ad2dd2ea2f0488c68d80cd4871a1d56094eb2c34
- [Session recording](https://app.revyl.ai/sessions/abc/replay)
- [View proof logs](https://app.revyl.ai/sessions/abc/logs)
![Driver sees offer](https://app.revyl.ai/sessions/abc/shot1.png)
`;
  const res = verifyProofReceipt(md, { expectedSha: "ad2dd2ea" });
  assert.equal(res.verdict, "VERIFIED");
  assert.equal(res.exitCode, 0);
});

test("MCP server supports verify_proof_receipt, check_proof_policy, and summarize_proof_gaps", () => {
  const listRes = handleMcpRequest(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }));
  assert.equal(listRes.result.tools.length, 3);

  const policyRes = handleMcpRequest(JSON.stringify({
    jsonrpc: "2.0", id: 2, method: "tools/call",
    params: { name: "check_proof_policy", arguments: { minConfidence: 4 } }
  }));
  const policyObj = JSON.parse(policyRes.result.content[0].text);
  assert.equal(policyObj.effectivePolicy.minConfidence, 4);

  const gapRes = handleMcpRequest(JSON.stringify({
    jsonrpc: "2.0", id: 3, method: "tools/call",
    params: {
      name: "summarize_proof_gaps",
      arguments: { receipt: { verdict: "Partial coverage", confidence: "2/5" } }
    }
  }));
  const gaps = JSON.parse(gapRes.result.content[0].text);
  assert.equal(gaps.verdict, "BLOCKED");
  assert.ok(gaps.missingEvidenceChecklist.length >= 4);
});
