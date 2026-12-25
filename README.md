# revyl-proof-receipt

AI coding agents can treat a pull request as verified when a Revyl Proof of Changes run actually had partial coverage, low confidence, missing replays/logs/screenshots, or ran against an older commit. Run `revyl-proof-receipt` from your terminal—or connect it to your AI coding bot via CLI or local stdio MCP—to fail closed before merging or marking work done.

> Built as a zero-dependency MIT companion tool for the Revyl ecosystem (`@tryrevyl`, founded by `@LandseerEnga` and `@anamhira`). Runs 100% locally with zero network calls and zero runtime dependencies.

## Fail-Closed Policy Checks

`revyl-proof-receipt` accepts saved Revyl Proof of Changes JSON receipts or saved GitHub PR comment Markdown receipts and blocks (`exit 2`) on any of the following:

1. **Weak or Non-Passing Verdict:** Blocks `Partial coverage`, `Partial`, `Inconclusive`, `Not started`, `Failed`, `Error`, `Couldn't verify`, `Couldn't fully verify`, `Found a problem`, `Ready with issues` (unless explicitly allowed), or missing/unknown verdicts—across every build target in multi-platform proofs.
2. **Low Verification Confidence:** Blocks confidence `<= 2/5` (default threshold `>= 3/5`, configurable). Supports `5/5`, `"4/5"`, numeric `4`, or decimal `0.8`, and rejects missing or non-numeric confidence.
3. **Missing Evidence Artifacts:** Blocks when any required artifact is missing or invalid: session replay link/path, proof logs link/path, or at least one screenshot.
4. **Commit SHA Mismatch:** When `--expected-sha <PR_HEAD_SHA>` is supplied, blocks if the receipt is missing a commit SHA or was recorded against a different commit.

## Quick Start (CLI)

Requires Node.js 20+. Zero `npm install` needed.

```bash
# Verify a saved Revyl Proof of Changes receipt against the PR head commit
node ./bin/revyl-proof-receipt.js verify ./proof-receipt.json --expected-sha a1b2c3d4e5f6

# Emit structured JSON verdict (VERIFIED exit 0, BLOCKED exit 2)
node ./bin/revyl-proof-receipt.js verify ./pr-comment.md --expected-sha a1b2c3d4e5f6 --json

# Require 4/5 minimum confidence
node ./bin/revyl-proof-receipt.js verify ./proof-receipt.json --min-confidence 4
```

## Local Read-Only MCP Server

Start the stdio JSON-RPC 2.0 MCP server for Cursor, Claude Code, or any MCP-compatible coding agent:

```bash
node ./bin/revyl-proof-receipt-mcp.js
```

Available read-only tools:
- `verify_proof_receipt`: Verifies a JSON object, JSON/Markdown string, or workspace-contained file path against the fail-closed proof policy.
- `check_proof_policy`: Validates and returns the effective fail-closed verification policy thresholds.
- `summarize_proof_gaps`: Returns a crisp checklist of exact missing evidence and concrete steps required to make the proof pass.

## Security & Hardening

- Zero runtime dependencies (pure Node 20+ ESM).
- Strictly linear parsing (tested against 200 KB adversarial inputs in under 50 ms).
- 2 MB max payload cap, 64-level JSON nesting cap, prototype-pollution protection, and non-leaking `Malformed JSON` errors.
- Canonicalized `realpath` path containment with symlink and null-byte rejection.

## License

MIT
