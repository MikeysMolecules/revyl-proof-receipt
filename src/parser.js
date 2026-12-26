import { MAX_PAYLOAD_BYTES, assertWithinSizeCap, safeJsonParse } from "./security.js";

const PLACEHOLDER_REFS = new Set([
  "n/a", "na", "none", "null", "undefined", "tbd", "todo", "-", "--",
  "pending", "unknown", "missing", "empty", "false", "0"
]);

/**
 * Parse confidence into a normalized 0..5 numeric score, or null if invalid/missing.
 * RPR-01: Scale ratio confidence ONLY when 0 < raw < 1 (never scale numeric 1 / "1" / "1.0" to 5/5).
 */
export function parseConfidence(raw) {
  if (raw === null || raw === undefined) return null;
  if (typeof raw === "number") {
    if (!Number.isFinite(raw)) return null;
    if (raw > 0 && raw < 1) return Number((raw * 5).toFixed(2));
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

/**
 * RPR-10: Reject placeholder evidence strings ("n/a", "none", "null", "tbd", etc.) and unsafe schemes.
 */
function normalizeArtifactRef(val) {
  if (typeof val !== "string") return null;
  const s = val.trim();
  if (!s || s.length > 2048) return null;
  const lower = s.toLowerCase();
  if (PLACEHOLDER_REFS.has(lower)) return null;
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


/** NEW-06: iterative minimum so a huge confidence list cannot overflow the call stack. */
function minScore(scores) {
  let min = scores[0];
  for (let i = 1; i < scores.length; i++) {
    if (scores[i] < min) min = scores[i];
  }
  return min;
}

/**
 * NEW-02: read every present confidence alias. If parsed values disagree, flag a conflict
 * and keep the lowest parsed score. A present alias that does not parse counts as a disagreement.
 */
function collectConfidenceAliases(obj, keys) {
  const candidates = [];
  let sawInvalid = false;
  let sawValid = false;
  for (const key of keys) {
    if (!Object.prototype.hasOwnProperty.call(obj, key) || obj[key] === undefined) continue;
    const parsed = parseConfidence(obj[key]);
    if (parsed === null) {
      sawInvalid = true;
      candidates.push(null);
    } else {
      sawValid = true;
      candidates.push(parsed);
    }
  }
  const numeric = candidates.filter((v) => v !== null);
  const distinct = new Set(numeric);
  const conflict = distinct.size > 1 || (sawInvalid && sawValid) || (sawInvalid && candidates.length > 1 && !sawValid);
  const confidence = numeric.length > 0 ? minScore(numeric) : null;
  return { confidence, conflict, candidates: numeric };
}

const COMMIT_SHA_ALIASES = ["commitSha", "commit_sha", "head_sha", "headSha", "git_sha", "commit"];
const HEX_SHA_RE = /^[0-9a-f]{7,40}$/;

/** Two SHA strings name the same commit when equal (trimmed, case-insensitive) or one hex SHA is a prefix of the other. */
function sameCommitSha(a, b) {
  const x = a.toLowerCase();
  const y = b.toLowerCase();
  if (x === y) return true;
  if (!HEX_SHA_RE.test(x) || !HEX_SHA_RE.test(y)) return false;
  return x.length < y.length ? y.startsWith(x) : x.startsWith(y);
}

/**
 * NEW-07: read every present commit SHA alias (top level, plus the nested evidence/artifacts objects and each targets/platforms entry).
 * If any two present non-empty string values disagree, flag the commit as ambiguous so the verifier
 * fails closed with COMMIT_SHA_AMBIGUOUS. A present alias that is not a string (or is blank) counts
 * as a disagreement when another alias carries a value.
 */
function collectCommitShaAliases(obj) {
  const sources = [obj];
  for (const nestKey of ["evidence", "artifacts"]) {
    const nested = Object.prototype.hasOwnProperty.call(obj, nestKey) ? obj[nestKey] : null;
    if (nested && typeof nested === "object" && !Array.isArray(nested)) sources.push(nested);
  }
  // Per-target commit aliases (targets and platforms lists) join the same comparison.
  for (const listKey of ["targets", "platforms"]) {
    const list = Object.prototype.hasOwnProperty.call(obj, listKey) ? obj[listKey] : null;
    if (!Array.isArray(list)) continue;
    for (const t of list) {
      if (t && typeof t === "object" && !Array.isArray(t)) sources.push(t);
    }
  }
  const candidates = [];
  let sawUnusable = false;
  for (const src of sources) {
    for (const key of COMMIT_SHA_ALIASES) {
      if (!Object.prototype.hasOwnProperty.call(src, key) || src[key] === undefined) continue;
      const val = src[key];
      if (typeof val === "string" && val.trim()) {
        candidates.push(val.trim());
      } else {
        sawUnusable = true;
      }
    }
  }
  let ambiguous = sawUnusable && candidates.length > 0;
  outer: for (let i = 0; i < candidates.length; i++) {
    for (let j = i + 1; j < candidates.length; j++) {
      if (!sameCommitSha(candidates[i], candidates[j])) {
        ambiguous = true;
        break outer;
      }
    }
  }
  // Report the longest agreeing value so a short prefix never hides the full SHA.
  let commitSha = null;
  if (!ambiguous && candidates.length > 0) {
    commitSha = candidates[0];
    for (const c of candidates) if (c.length > commitSha.length) commitSha = c;
  }
  return { commitSha, ambiguous, candidates };
}

function normalizeJsonReceipt(obj) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    throw new Error("Receipt JSON must be an object");
  }

  // NEW-07: collect EVERY present commit SHA alias; disagreeing aliases fail closed as ambiguous.
  const commitInfo = collectCommitShaAliases(obj);
  const commitSha = commitInfo.commitSha;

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

  // RPR-05: Never silently drop malformed target entries; record them so verifier fails closed.
  const malformedTargets = [];
  const targets = [];
  const hasTargetsField = obj.targets !== undefined && obj.targets !== null;
  const hasPlatformsField = obj.platforms !== undefined && obj.platforms !== null;
  const rawTargets = hasTargetsField ? obj.targets : (hasPlatformsField ? obj.platforms : null);

  if (rawTargets !== null) {
    if (!Array.isArray(rawTargets)) {
      malformedTargets.push({ index: 0, reason: "targets/platforms field must be an array of objects" });
    } else {
      for (let idx = 0; idx < rawTargets.length; idx++) {
        const t = rawTargets[idx];
        if (!t || typeof t !== "object" || Array.isArray(t)) {
          malformedTargets.push({ index: idx, reason: `Target entry at index ${idx} is not an object` });
          continue;
        }
        // NEW-03: per-target verdict and status must not disagree.
        const tVerdict = typeof t.verdict === "string" ? t.verdict.trim() : null;
        const tStatus = typeof t.status === "string" ? t.status.trim() : null;
        if (tVerdict && tStatus && tVerdict.toLowerCase() !== tStatus.toLowerCase()) {
          malformedTargets.push({
            index: idx,
            reason: `Target verdict '${tVerdict}' conflicts with status '${tStatus}'`
          });
        }
        // NEW-02: parse every present confidence alias on the target.
        const tConf = collectConfidenceAliases(t, ["confidence", "verification_confidence", "verificationConfidence", "score"]);
        targets.push({
          platform: typeof t.platform === "string" ? t.platform : (typeof t.target === "string" ? t.target : `target-${idx + 1}`),
          verdict: tVerdict !== null && tVerdict !== "" ? tVerdict : (tStatus !== null && tStatus !== "" ? tStatus : null),
          confidence: tConf.confidence,
          confidenceConflict: tConf.conflict,
          confidenceCandidates: tConf.candidates,
          replay: normalizeArtifactRef(t.replay || t.replay_url || t.recording_url || t.session_url || "") || replay,
          logs: normalizeArtifactRef(t.logs || t.logs_url || t.proof_logs_url || "") || logs,
          screenshots: extractScreenshots(t).length > 0 ? extractScreenshots(t) : screenshots
        });
      }
    }
  }

  // RPR-02: Prefer explicit verdict over status/coverage; detect conflicting values.
  const verdictCandidates = [];
  if (typeof obj.verdict === "string" && obj.verdict.trim()) verdictCandidates.push(obj.verdict.trim());
  if (typeof obj.status === "string" && obj.status.trim()) verdictCandidates.push(obj.status.trim());
  if (typeof obj.coverage === "string" && obj.coverage.trim()) verdictCandidates.push(obj.coverage.trim());
  const distinctVerdicts = new Set(verdictCandidates.map((v) => v.toLowerCase()));
  const verdictConflict = distinctVerdicts.size > 1;
  const topVerdict = verdictCandidates.length > 0 ? verdictCandidates[0] : null;

  // NEW-02: parse every present confidence alias; disagreement fails closed on the lowest.
  const topConf = collectConfidenceAliases(obj, ["confidence", "verification_confidence", "verificationConfidence", "score"]);

  return {
    format: "json",
    verdict: topVerdict,
    verdictConflict,
    verdictCandidates,
    confidence: topConf.confidence,
    confidenceConflict: topConf.conflict,
    confidenceCandidates: topConf.candidates,
    commitSha: commitSha || null,
    commitShaAmbiguous: commitInfo.ambiguous,
    commitShaCandidates: commitInfo.candidates,
    replay,
    logs,
    screenshots,
    targets,
    malformedTargets
  };
}

/**
 * Strictly linear O(n) parser for saved Revyl Proof of Changes Markdown PR comments.
 * Hardened for RPR-02 (verdict > status + conflict detection), RPR-03 (multi-confidence lowest/conflict),
 * RPR-04 (multi-SHA ambiguity), and RPR-10 (placeholder rejection).
 */
function parseMarkdownReceipt(text) {
  const lines = text.split(/\r?\n/);
  const explicitVerdicts = [];
  const statusVerdicts = [];
  const confidenceScores = [];
  const commitShas = new Set();
  let replay = null;
  let logs = null;
  const screenshots = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    const lower = line.toLowerCase();

    // RPR-02: Separate explicit verdict labels from generic status labels
    if (lower.includes("verdict:") || lower.includes("verdict**:")) {
      const colonIdx = line.indexOf(":");
      if (colonIdx !== -1) {
        const val = line.slice(colonIdx + 1).replace(/\*/g, "").replace(/`/g, "").trim();
        if (val) explicitVerdicts.push(val);
      }
    } else if (lower.includes("status:") || lower.includes("status**:")) {
      const colonIdx = line.indexOf(":");
      if (colonIdx !== -1) {
        const val = line.slice(colonIdx + 1).replace(/\*/g, "").replace(/`/g, "").trim();
        if (val) statusVerdicts.push(val);
      }
    }

    // RPR-03: Collect EVERY confidence line (bounded 120-char window -> strictly O(n) linear)
    if (lower.includes("confidence")) {
      const cIdx = lower.indexOf("confidence");
      const windowStr = line.slice(cIdx, cIdx + 120);
      const m = /(\d{1,3}(?:\.\d{1,2})?\s{0,4}\/\s{0,4}\d{1,3}|\d{1,3}(?:\.\d{1,2})?%|0\.\d{1,4})/.exec(windowStr);
      if (m) {
        const parsedConf = parseConfidence(m[1]);
        if (parsedConf !== null) {
          confidenceScores.push(parsedConf);
        }
      }
    }

    // RPR-04: Collect ALL distinct 7-40 hex SHA tokens across commit/sha lines (bounded 512-char slice)
    if (lower.includes("commit") || lower.includes("head_sha") || lower.includes("sha:")) {
      const shaSlice = line.slice(0, 512);
      const matches = shaSlice.matchAll(/\b([0-9a-fA-F]{7,40})\b/g);
      for (const m of matches) {
        commitShas.add(m[1].toLowerCase());
      }
    }

    // Replay / recording link
    if (!replay && (lower.includes("replay") || lower.includes("recording") || lower.includes("open preview") || lower.includes("session recording"))) {
      const urlMatch = /https?:\/\/[^\s)"'>]{1,2048}/.exec(line);
      if (urlMatch) replay = normalizeArtifactRef(urlMatch[0]);
    }

    // Proof logs link
    if (!logs && (lower.includes("proof logs") || lower.includes("view logs") || lower.includes("run logs") || lower.includes("logs:"))) {
      const urlMatch = /https?:\/\/[^\s)"'>]{1,2048}/.exec(line);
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

  // RPR-02 verdict resolution: prefer explicit verdict; flag conflict if multiple verdicts disagree
  const chosenPool = explicitVerdicts.length > 0 ? explicitVerdicts : statusVerdicts;
  const allVerdictCandidates = [...explicitVerdicts, ...statusVerdicts];
  const distinctExplicit = new Set(explicitVerdicts.map((v) => v.toLowerCase()));
  const distinctAll = new Set(allVerdictCandidates.map((v) => v.toLowerCase()));
  const verdict = chosenPool.length > 0 ? chosenPool[0] : null;
  // NEW-01: any disagreement among verdict/status candidates is a conflict, including status-only receipts.
  const verdictConflict = distinctAll.size > 1;

  // RPR-03 confidence resolution: take lowest score across all lines and flag disagreement
  const distinctConf = new Set(confidenceScores);
  const confidence = confidenceScores.length > 0 ? minScore(confidenceScores) : null;
  const confidenceConflict = distinctConf.size > 1;

  // RPR-04 commit SHA ambiguity resolution
  const shaList = [...commitShas];
  const commitShaAmbiguous = shaList.length > 1;
  const commitSha = shaList.length === 1 ? shaList[0] : null;

  return {
    format: "markdown",
    verdict,
    verdictConflict,
    verdictCandidates: allVerdictCandidates,
    confidence,
    confidenceConflict,
    confidenceCandidates: confidenceScores,
    commitSha,
    commitShaAmbiguous,
    commitShaCandidates: shaList,
    replay,
    logs,
    screenshots,
    targets: [],
    malformedTargets: []
  };
}

export function parseReceipt(input) {
  if (input && typeof input === "object" && !Array.isArray(input)) {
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
