import { MAX_PAYLOAD_BYTES, assertWithinSizeCap, safeJsonParse } from "./security.js";

/**
 * Parse confidence into a normalized 0..5 numeric score, or null if invalid/missing.
 * Supports: 5, "5/5", "3 / 5", 0.8 (0 < n <= 1 ratio -> n * 5), "80%".
 */
export function parseConfidence(raw) {
  if (raw === null || raw === undefined) return null;
  if (typeof raw === "number") {
    if (!Number.isFinite(raw)) return null;
    if (raw > 0 && raw <= 1) return Number((raw * 5).toFixed(2));
    if (raw >= 0 && raw <= 5) return Number(raw.toFixed(2));
    return null;
  }
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.length > 32) return null;
    const ratioMatch = /^(\d+(?:\.\d+)?)\s*\/\s*(\d+(?:\.\d+)?)$/.exec(trimmed);
    if (ratioMatch) {
      const num = Number(ratioMatch[1]);
      const den = Number(ratioMatch[2]);
      if (!Number.isFinite(num) || !Number.isFinite(den) || den <= 0 || num < 0 || num > den) {
        return null;
      }
      return Number(((num / den) * 5).toFixed(2));
    }
    const pctMatch = /^(\d+(?:\.\d+)?)%$/.exec(trimmed);
    if (pctMatch) {
      const pct = Number(pctMatch[1]);
      if (!Number.isFinite(pct) || pct < 0 || pct > 100) return null;
      return Number(((pct / 100) * 5).toFixed(2));
    }
    const numMatch = /^(\d+(?:\.\d+)?)$/.exec(trimmed);
    if (numMatch) {
      return parseConfidence(Number(numMatch[1]));
    }
  }
  return null;
}

function normalizeArtifactRef(val) {
  if (typeof val !== "string") return null;
  const s = val.trim();
  if (!s || s.length > 2048) return null;
  const lower = s.toLowerCase();
  if (lower.startsWith("javascript:") || lower.startsWith("data:")) return null;
  return s;
}

function extractScreenshots(obj) {
  const rawList = obj.screenshots || obj.evidence?.screenshots || obj.artifacts?.screenshots || [];
  if (!Array.isArray(rawList)) return [];
  const out = [];
  for (const item of rawList) {
    if (typeof item === "string") {
      const ref = normalizeArtifactRef(item);
      if (ref) out.push(ref);
    } else if (item && typeof item === "object") {
      const ref = normalizeArtifactRef(item.url || item.path || item.src || "");
      if (ref) out.push(ref);
    }
  }
  return out;
}

function normalizeJsonReceipt(obj) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    throw new Error("Receipt JSON must be an object");
  }

  const commitSha =
    typeof obj.commitSha === "string" ? obj.commitSha.trim() :
    typeof obj.commit_sha === "string" ? obj.commit_sha.trim() :
    typeof obj.head_sha === "string" ? obj.head_sha.trim() :
    typeof obj.headSha === "string" ? obj.headSha.trim() :
    typeof obj.git_sha === "string" ? obj.git_sha.trim() :
    typeof obj.commit === "string" ? obj.commit.trim() :
    null;

  const replay = normalizeArtifactRef(
    obj.replay || obj.replay_url || obj.replayUrl || obj.recording_url || obj.recordingUrl ||
    obj.session_url || obj.sessionUrl || obj.evidence?.replay || obj.evidence?.recording_url ||
    obj.artifacts?.replay || ""
  );

  const logs = normalizeArtifactRef(
    obj.logs || obj.logs_url || obj.logsUrl || obj.proof_logs_url || obj.proofLogsUrl ||
    obj.evidence?.logs || obj.evidence?.logs_url || obj.artifacts?.logs || ""
  );

  const screenshots = extractScreenshots(obj);

  const rawTargets = Array.isArray(obj.targets) ? obj.targets :
    Array.isArray(obj.platforms) ? obj.platforms : null;

  const targets = rawTargets
    ? rawTargets
        .filter((t) => t && typeof t === "object")
        .map((t, idx) => ({
          platform: typeof t.platform === "string" ? t.platform : (typeof t.target === "string" ? t.target : `target-${idx + 1}`),
          verdict: typeof t.verdict === "string" ? t.verdict.trim() : (typeof t.status === "string" ? t.status.trim() : null),
          confidence: parseConfidence(t.confidence ?? t.verification_confidence ?? t.verificationConfidence),
          replay: normalizeArtifactRef(t.replay || t.replay_url || t.recording_url || t.session_url || "") || replay,
          logs: normalizeArtifactRef(t.logs || t.logs_url || t.proof_logs_url || "") || logs,
          screenshots: extractScreenshots(t).length > 0 ? extractScreenshots(t) : screenshots
        }))
    : [];

  const topVerdict =
    typeof obj.verdict === "string" ? obj.verdict.trim() :
    typeof obj.status === "string" ? obj.status.trim() :
    typeof obj.coverage === "string" ? obj.coverage.trim() :
    null;

  const topConfidence = parseConfidence(
    obj.confidence ?? obj.verification_confidence ?? obj.verificationConfidence ?? obj.score
  );

  return {
    format: "json",
    verdict: topVerdict,
    confidence: topConfidence,
    commitSha: commitSha || null,
    replay,
    logs,
    screenshots,
    targets
  };
}

/**
 * Strictly linear O(n) parser for saved Revyl Proof of Changes Markdown PR comments.
 */
function parseMarkdownReceipt(text) {
  const lines = text.split(/\r?\n/);
  let verdict = null;
  let confidence = null;
  let commitSha = null;
  let replay = null;
  let logs = null;
  const screenshots = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    const lower = line.toLowerCase();

    // Verdict line: e.g. "Verdict: Ready" or "**Verdict:** Partial coverage"
    if (!verdict && (lower.includes("verdict:") || lower.includes("verdict**:") || lower.includes("status:"))) {
      const colonIdx = line.indexOf(":");
      if (colonIdx !== -1) {
        const val = line.slice(colonIdx + 1).replace(/\*/g, "").replace(/`/g, "").trim();
        if (val) verdict = val;
      }
    }

    // Verification confidence: e.g. "Verification confidence: 5/5" or "Confidence: 2/5"
    if (confidence === null && lower.includes("confidence")) {
      const cIdx = lower.indexOf("confidence");
      const windowStr = line.slice(cIdx, cIdx + 120);
      const m = /(\d{1,3}(?:\.\d{1,2})?\s{0,4}\/\s{0,4}\d{1,3}|\d{1,3}(?:\.\d{1,2})?%|0\.\d{1,4})/.exec(windowStr);
      if (m) {
        confidence = parseConfidence(m[1]);
      }
    }

    // Commit SHA: e.g. "Commit: a1b2c3d4" or "head_sha: ..."
    if (!commitSha && (lower.includes("commit") || lower.includes("head_sha") || lower.includes("sha:"))) {
      const shaMatch = /\b([0-9a-fA-F]{7,40})\b/.exec(line);
      if (shaMatch) {
        commitSha = shaMatch[1].toLowerCase();
      }
    }

    // Replay / recording link
    if (!replay && (lower.includes("replay") || lower.includes("recording") || lower.includes("open preview") || lower.includes("session recording"))) {
      const urlMatch = /https?:\/\/[^\s)"'>]+/.exec(line);
      if (urlMatch) replay = normalizeArtifactRef(urlMatch[0]);
    }

    // Proof logs link
    if (!logs && (lower.includes("proof logs") || lower.includes("view logs") || lower.includes("run logs") || lower.includes("logs:"))) {
      const urlMatch = /https?:\/\/[^\s)"'>]+/.exec(line);
      if (urlMatch) logs = normalizeArtifactRef(urlMatch[0]);
    }

    // Markdown image screenshots: ![alt](url)
    if (line.includes("![")) {
      let pos = 0;
      while (pos < line.length) {
        const imgStart = line.indexOf("![", pos);
        if (imgStart === -1) break;
        const mid = line.indexOf("](", imgStart + 2);
        if (mid === -1) break;
        const end = line.indexOf(")", mid + 2);
        if (end === -1) break;
        const ref = normalizeArtifactRef(line.slice(mid + 2, end));
        if (ref) screenshots.push(ref);
        pos = end + 1;
      }
    }
  }

  return {
    format: "markdown",
    verdict,
    confidence,
    commitSha,
    replay,
    logs,
    screenshots,
    targets: []
  };
}

/**
 * Parse either a receipt object, a JSON string, or a Markdown receipt string.
 */
export function parseReceipt(input) {
  if (input && typeof input === "object" && !Array.isArray(input)) {
    // Re-serialize and parse via safeJsonParse to enforce depth, size, and forbidden keys
    const raw = JSON.stringify(input);
    const clean = safeJsonParse(raw);
    return normalizeJsonReceipt(clean);
  }
  if (typeof input !== "string") {
    throw new Error("Receipt input must be a JSON object or string");
  }
  assertWithinSizeCap(input, MAX_PAYLOAD_BYTES);
  const trimmed = input.trim();
  if (!trimmed) {
    throw new Error("Receipt input is empty");
  }
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    const parsed = safeJsonParse(trimmed);
    return normalizeJsonReceipt(parsed);
  }
  return parseMarkdownReceipt(trimmed);
}
