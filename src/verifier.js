import { parseReceipt } from "./parser.js";

export const DEFAULT_POLICY = {
  minConfidence: 3,
  allowReadyWithPolish: true,
  allowReadyWithIssues: false,
  requireReplay: true,
  requireLogs: true,
  requireScreenshots: true,
  expectedSha: null
};

const PASSING_VERDICTS_BASE = new Set(["ready", "passed", "pass"]);
const POLISH_VERDICTS = new Set(["ready with polish"]);
const ISSUES_VERDICTS = new Set(["ready with issues"]);
const EXPLICIT_BLOCK_VERDICTS = new Set([
  "partial coverage",
  "partial",
  "inconclusive",
  "not started",
  "failed",
  "fail",
  "error",
  "couldn't verify",
  "couldn't fully verify",
  "could not verify",
  "found a problem",
  "blocked"
]);

const HEX_SHA_RE = /^[0-9a-f]{7,40}$/;

export function normalizePolicy(input = {}) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new Error("Policy must be an object");
  }
  const policy = { ...DEFAULT_POLICY };

  if (input.minConfidence !== undefined) {
    if (typeof input.minConfidence !== "number" || !Number.isFinite(input.minConfidence) || input.minConfidence < 1 || input.minConfidence > 5) {
      throw new Error("minConfidence must be a number between 1 and 5");
    }
    policy.minConfidence = input.minConfidence;
  }
  if (input.allowReadyWithPolish !== undefined) {
    if (typeof input.allowReadyWithPolish !== "boolean") {
      throw new Error("allowReadyWithPolish must be a boolean");
    }
    policy.allowReadyWithPolish = input.allowReadyWithPolish;
  }
  if (input.allowReadyWithIssues !== undefined) {
    if (typeof input.allowReadyWithIssues !== "boolean") {
      throw new Error("allowReadyWithIssues must be a boolean");
    }
    policy.allowReadyWithIssues = input.allowReadyWithIssues;
  }
  if (input.requireReplay !== undefined) {
    if (typeof input.requireReplay !== "boolean") {
      throw new Error("requireReplay must be a boolean");
    }
    policy.requireReplay = input.requireReplay;
  }
  if (input.requireLogs !== undefined) {
    if (typeof input.requireLogs !== "boolean") {
      throw new Error("requireLogs must be a boolean");
    }
    policy.requireLogs = input.requireLogs;
  }
  if (input.requireScreenshots !== undefined) {
    if (typeof input.requireScreenshots !== "boolean") {
      throw new Error("requireScreenshots must be a boolean");
    }
    policy.requireScreenshots = input.requireScreenshots;
  }
  if (input.expectedSha !== undefined && input.expectedSha !== null) {
    if (typeof input.expectedSha !== "string") {
      throw new Error("expectedSha must be a string");
    }
    const cleanSha = input.expectedSha.trim().toLowerCase();
    if (!HEX_SHA_RE.test(cleanSha)) {
      throw new Error("expectedSha must be a 7-40 character hex commit SHA");
    }
    policy.expectedSha = cleanSha;
  }

  return policy;
}

function isVerdictAllowed(verdict, policy) {
  if (!verdict || typeof verdict !== "string") return { allowed: false, reason: "Missing verdict" };
  const norm = verdict.trim().toLowerCase();
  if (PASSING_VERDICTS_BASE.has(norm)) return { allowed: true };
  if (POLISH_VERDICTS.has(norm)) {
    return policy.allowReadyWithPolish
      ? { allowed: true }
      : { allowed: false, reason: "Verdict 'Ready with polish' blocked by strict policy" };
  }
  if (ISSUES_VERDICTS.has(norm)) {
    return policy.allowReadyWithIssues
      ? { allowed: true }
      : { allowed: false, reason: "Verdict 'Ready with issues' blocked by fail-closed policy" };
  }
  if (EXPLICIT_BLOCK_VERDICTS.has(norm)) {
    return { allowed: false, reason: `Verdict '${verdict}' fails closed` };
  }
  return { allowed: false, reason: `Unknown verdict '${verdict}' fails closed` };
}

function commitsMatch(receiptSha, expectedSha) {
  const r = receiptSha.trim().toLowerCase();
  const e = expectedSha.trim().toLowerCase();
  if (!HEX_SHA_RE.test(r) || !HEX_SHA_RE.test(e)) return false;
  if (r === e) return true;
  if (r.length < e.length && e.startsWith(r)) return true;
  if (e.length < r.length && r.startsWith(e)) return true;
  return false;
}

function evaluateUnit(unit, label, policy, failures, checklist) {
  const vCheck = isVerdictAllowed(unit.verdict, policy);
  if (!vCheck.allowed) {
    failures.push({
      code: unit.verdict ? "VERDICT_BLOCKED" : "VERDICT_MISSING",
      target: label,
      message: vCheck.reason
    });
    checklist.push(`[${label}] Re-run Revyl Proof of Changes until verdict is 'Ready' (currently: ${unit.verdict || "missing"}).`);
  }

  if (unit.confidence === null || unit.confidence === undefined) {
    failures.push({
      code: "CONFIDENCE_MISSING",
      target: label,
      message: "Verification confidence score is missing or non-numeric."
    });
    checklist.push(`[${label}] Include a numeric verification confidence score >= ${policy.minConfidence}/5.`);
  } else if (unit.confidence < policy.minConfidence) {
    failures.push({
      code: "CONFIDENCE_TOO_LOW",
      target: label,
      message: `Verification confidence ${unit.confidence}/5 is below required minimum ${policy.minConfidence}/5.`
    });
    checklist.push(`[${label}] Resolve 'Out of reach' gaps so verification confidence reaches >= ${policy.minConfidence}/5 (currently ${unit.confidence}/5).`);
  }

  if (policy.requireReplay && !unit.replay) {
    failures.push({
      code: "EVIDENCE_MISSING_REPLAY",
      target: label,
      message: "Missing session replay/recording URL or path."
    });
    checklist.push(`[${label}] Attach the Revyl session recording / replay URL.`);
  }

  if (policy.requireLogs && !unit.logs) {
    failures.push({
      code: "EVIDENCE_MISSING_LOGS",
      target: label,
      message: "Missing proof logs URL or path."
    });
    checklist.push(`[${label}] Attach the Revyl proof logs URL.`);
  }

  if (policy.requireScreenshots && (!Array.isArray(unit.screenshots) || unit.screenshots.length === 0)) {
    failures.push({
      code: "EVIDENCE_MISSING_SCREENSHOTS",
      target: label,
      message: "Missing screenshot evidence (at least 1 screenshot required)."
    });
    checklist.push(`[${label}] Capture and attach at least one screenshot of the verified change.`);
  }
}

export function verifyProofReceipt(input, rawPolicy = {}) {
  const policy = normalizePolicy(rawPolicy);
  const receipt = parseReceipt(input);
  const failures = [];
  const missingEvidenceChecklist = [];

  // RPR-05: Fail closed on malformed targets/platforms entries
  if (Array.isArray(receipt.malformedTargets) && receipt.malformedTargets.length > 0) {
    for (const mt of receipt.malformedTargets) {
      failures.push({
        code: "TARGET_MALFORMED",
        target: `target[${mt.index}]`,
        message: mt.reason
      });
      missingEvidenceChecklist.push(`[target[${mt.index}]] Fix malformed target entry so every platform target is a structured object.`);
    }
  }

  // RPR-02: Fail closed on conflicting verdicts
  if (receipt.verdictConflict) {
    failures.push({
      code: "VERDICT_CONFLICT",
      target: "summary",
      message: `Conflicting verdict/status values detected (${receipt.verdictCandidates.join(", ")}); failing closed.`
    });
    missingEvidenceChecklist.push("[summary] Provide a single unambiguous Revyl Proof of Changes verdict.");
  }

  // RPR-03: Fail closed on conflicting confidence lines
  if (receipt.confidenceConflict) {
    failures.push({
      code: "CONFIDENCE_CONFLICT",
      target: "summary",
      message: `Conflicting verification confidence scores detected (${receipt.confidenceCandidates.join(", ")}); using lowest (${receipt.confidence}/5) and failing closed.`
    });
    missingEvidenceChecklist.push("[summary] Provide a single unambiguous verification confidence score.");
  }

  if (receipt.targets.length > 0) {
    for (const t of receipt.targets) {
      evaluateUnit(t, t.platform, policy, failures, missingEvidenceChecklist);
      // NEW-02: disagreeing confidence aliases on a target fail closed.
      if (t.confidenceConflict) {
        failures.push({
          code: "CONFIDENCE_CONFLICT",
          target: t.platform,
          message: `Conflicting verification confidence scores detected (${(t.confidenceCandidates || []).join(", ")}); using lowest (${t.confidence}/5) and failing closed.`
        });
        missingEvidenceChecklist.push(`[${t.platform}] Provide a single unambiguous verification confidence score.`);
      }
    }
    if (receipt.verdict) {
      const topCheck = isVerdictAllowed(receipt.verdict, policy);
      if (!topCheck.allowed && !failures.some((f) => f.code === "VERDICT_BLOCKED")) {
        failures.push({
          code: "VERDICT_BLOCKED",
          target: "summary",
          message: topCheck.reason
        });
        missingEvidenceChecklist.push(`[summary] Overall proof verdict must be 'Ready' (currently: ${receipt.verdict}).`);
      }
    }
  } else if (!receipt.malformedTargets || receipt.malformedTargets.length === 0) {
    evaluateUnit(receipt, "default", policy, failures, missingEvidenceChecklist);
  }

  // RPR-04: Fail closed on ambiguous commit SHAs
  if (receipt.commitShaAmbiguous) {
    failures.push({
      code: "COMMIT_SHA_AMBIGUOUS",
      target: "commit",
      message: `Multiple distinct commit SHAs found (${receipt.commitShaCandidates.join(", ")}); cannot unambiguously verify commit.`
    });
    missingEvidenceChecklist.push("[commit] Include a single unambiguous head commit SHA in the proof receipt.");
  } else if (policy.expectedSha) {
    if (!receipt.commitSha) {
      failures.push({
        code: "COMMIT_SHA_MISSING",
        target: "commit",
        message: `Receipt is missing a commit SHA; cannot verify against PR head ${policy.expectedSha}.`
      });
      missingEvidenceChecklist.push(`[commit] Re-run Proof of Changes against PR head ${policy.expectedSha} and include commitSha in the receipt.`);
    } else if (!commitsMatch(receipt.commitSha, policy.expectedSha)) {
      failures.push({
        code: "COMMIT_SHA_MISMATCH",
        target: "commit",
        message: `Receipt commit SHA '${receipt.commitSha}' does not match PR head '${policy.expectedSha}'.`
      });
      missingEvidenceChecklist.push(`[commit] Re-run Proof of Changes on latest PR head ${policy.expectedSha} (receipt was for ${receipt.commitSha}).`);
    }
  }

  const verified = failures.length === 0;
  return {
    verdict: verified ? "VERIFIED" : "BLOCKED",
    ok: verified,
    exitCode: verified ? 0 : 2,
    summary: verified
      ? "Proof of Changes receipt satisfies all fail-closed verification gates."
      : `Proof of Changes receipt BLOCKED (${failures.length} gate failure${failures.length === 1 ? "" : "s"}).`,
    policyApplied: policy,
    normalizedReceipt: receipt,
    failures,
    missingEvidenceChecklist
  };
}
