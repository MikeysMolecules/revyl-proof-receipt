import fs from "node:fs";
import path from "node:path";

export const MAX_PAYLOAD_BYTES = 2 * 1024 * 1024; // 2 MB
export const MAX_JSON_DEPTH = 64;
export const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export function assertWithinSizeCap(text, maxBytes = MAX_PAYLOAD_BYTES) {
  if (typeof text !== "string") {
    throw new Error("Invalid input type");
  }
  const byteLen = Buffer.byteLength(text, "utf8");
  if (byteLen > maxBytes) {
    throw new Error(`Payload exceeds maximum size of ${maxBytes} bytes`);
  }
}

function assertMaxDepth(root, maxDepth = MAX_JSON_DEPTH) {
  if (root === null || typeof root !== "object") return;
  const stack = [{ value: root, depth: 1 }];
  while (stack.length > 0) {
    const { value, depth } = stack.pop();
    if (depth > maxDepth) {
      throw new Error(`JSON nesting depth exceeds maximum of ${maxDepth}`);
    }
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i++) {
        const item = value[i];
        if (item !== null && typeof item === "object") {
          stack.push({ value: item, depth: depth + 1 });
        }
      }
    } else {
      const keys = Object.keys(value);
      for (let i = 0; i < keys.length; i++) {
        const k = keys[i];
        if (FORBIDDEN_KEYS.has(k)) {
          throw new Error("Forbidden object key detected");
        }
        const child = value[k];
        if (child !== null && typeof child === "object") {
          stack.push({ value: child, depth: depth + 1 });
        }
      }
    }
  }
}

function hasForbiddenKeyRaw(raw) {
  return (
    raw.includes('"__proto__"') ||
    raw.includes('"constructor"') ||
    raw.includes('"prototype"')
  );
}

export function safeJsonParse(raw, options = {}) {
  const maxBytes = typeof options.maxBytes === "number" ? options.maxBytes : MAX_PAYLOAD_BYTES;
  const maxDepth = typeof options.maxDepth === "number" ? options.maxDepth : MAX_JSON_DEPTH;
  assertWithinSizeCap(raw, maxBytes);

  let parsed;
  try {
    parsed = JSON.parse(raw, (key, value) => {
      if (FORBIDDEN_KEYS.has(key)) {
        return undefined;
      }
      return value;
    });
  } catch {
    throw new Error("Malformed JSON");
  }

  if (hasForbiddenKeyRaw(raw)) {
    throw new Error("Forbidden object key detected");
  }

  assertMaxDepth(parsed, maxDepth);
  return parsed;
}

export function resolveSafePath(rootDir, targetPath) {
  if (typeof rootDir !== "string" || typeof targetPath !== "string") {
    throw new Error("Path must be a string");
  }
  if (rootDir.includes("\0") || targetPath.includes("\0")) {
    throw new Error("Invalid path: null byte rejected");
  }
  const canonicalRoot = fs.realpathSync(rootDir);
  const candidate = path.isAbsolute(targetPath)
    ? path.resolve(targetPath)
    : path.resolve(canonicalRoot, targetPath);

  if (candidate !== canonicalRoot && !candidate.startsWith(canonicalRoot + path.sep)) {
    throw new Error("Path escapes allowed workspace root");
  }

  const lst = fs.lstatSync(candidate);
  if (lst.isSymbolicLink()) {
    throw new Error("Symlink path rejected");
  }

  const canonicalTarget = fs.realpathSync(candidate);
  if (canonicalTarget !== canonicalRoot && !canonicalTarget.startsWith(canonicalRoot + path.sep)) {
    throw new Error("Canonical path escapes allowed workspace root");
  }

  return canonicalTarget;
}

// RPR-09: C0 except tab/newline, DEL, C1, bidi controls, zero-width chars, and line/paragraph separators.
const DISPLAY_UNSAFE_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u061C\u200B-\u200F\u2028-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/g;

export function sanitizeForDisplay(text) {
  return String(text).replace(DISPLAY_UNSAFE_RE, (ch) => "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0"));
}

export function readFileSafe(rootDir, targetPath) {
  const safePath = resolveSafePath(rootDir, targetPath);
  const lst = fs.lstatSync(safePath);
  if (lst.isSymbolicLink()) {
    throw new Error("Symlink path rejected");
  }
  if (!lst.isFile()) {
    throw new Error("Target path must be a regular file");
  }
  const noFollow = fs.constants.O_NOFOLLOW || 0;
  const fd = fs.openSync(safePath, fs.constants.O_RDONLY | noFollow);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      throw new Error("Target path must be a regular file");
    }
    // RPR-07: a hard link can point at a receipt outside the workspace root.
    if (st.nlink > 1) {
      throw new Error("Hard link rejected");
    }
    if (st.size > MAX_PAYLOAD_BYTES) {
      throw new Error(`File exceeds maximum size of ${MAX_PAYLOAD_BYTES} bytes`);
    }
    return { safePath, content: fs.readFileSync(fd, "utf8") };
  } finally {
    fs.closeSync(fd);
  }
}
