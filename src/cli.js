import path from "node:path";
import { readFileSafe } from "./security.js";
import { verifyProofReceipt } from "./verifier.js";

const VERSION = "1.0.0";

function printHelp() {
  console.log(`revyl-proof-receipt v${VERSION}
Fail-closed offline verifier for Revyl Proof of Changes receipts (JSON or Markdown).

Usage:
  revyl-proof-receipt [verify] <receipt-file> [options]

Options:
  --expected-sha <sha>        PR head commit SHA (7-40 hex chars) to enforce match
  --min-confidence <1-5>      Minimum verification confidence (default: 3)
  --allow-ready-with-issues   Allow 'Ready with issues' verdict (default: blocked)
  --json                      Output structured JSON verdict
  -h, --help                  Show this help message
  -v, --version               Show version
`);
}

function formatReviewCard(result) {
  const lines = [];
  lines.push(`revyl-proof-receipt: ${result.verdict}`);
  lines.push(result.summary);
  if (result.normalizedReceipt.commitSha) {
    lines.push(`Commit SHA: ${result.normalizedReceipt.commitSha}`);
  }
  if (result.failures.length > 0) {
    lines.push("");
    lines.push("Blocking Failures:");
    for (const f of result.failures) {
      lines.push(`  - [${f.code}] (${f.target}): ${f.message}`);
    }
    lines.push("");
    lines.push("Missing Evidence Checklist:");
    for (const item of result.missingEvidenceChecklist) {
      lines.push(`  [ ] ${item}`);
    }
  }
  return lines.join("\n");
}

export function runCli(argv = process.argv.slice(2)) {
  let jsonMode = false;
  let fileArg = null;
  const policy = {};

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      printHelp();
      return 0;
    }
    if (arg === "-v" || arg === "--version") {
      console.log(VERSION);
      return 0;
    }
    if (arg === "--json") {
      jsonMode = true;
      continue;
    }
    if (arg === "--allow-ready-with-issues") {
      policy.allowReadyWithIssues = true;
      continue;
    }
    if (arg === "--expected-sha") {
      const next = argv[++i];
      if (!next) {
        console.error("Missing value for --expected-sha");
        return 1;
      }
      policy.expectedSha = next;
      continue;
    }
    if (arg === "--min-confidence") {
      const next = argv[++i];
      const num = Number(next);
      if (!next || !Number.isFinite(num)) {
        console.error("Invalid value for --min-confidence");
        return 1;
      }
      policy.minConfidence = num;
      continue;
    }
    if (arg === "verify" && !fileArg) {
      continue;
    }
    if (arg.startsWith("-")) {
      console.error(`Unknown option: ${arg}`);
      return 1;
    }
    fileArg = arg;
  }

  if (!fileArg) {
    printHelp();
    return 1;
  }

  try {
    const absTarget = path.resolve(fileArg);
    const { content } = readFileSafe(path.dirname(absTarget), path.basename(absTarget));
    const result = verifyProofReceipt(content, policy);
    if (jsonMode) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(formatReviewCard(result));
    }
    return result.exitCode;
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Verification failed";
    if (jsonMode) {
      console.log(JSON.stringify({ verdict: "BLOCKED", ok: false, error: msg }));
    } else {
      console.error(`Error: ${msg}`);
    }
    return 1;
  }
}
