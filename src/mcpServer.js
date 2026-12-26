import { MAX_PAYLOAD_BYTES, readFileSafe, safeJsonParse, sanitizeForDisplay } from "./security.js";
import { normalizePolicy, verifyProofReceipt } from "./verifier.js";

const SERVER_INFO = {
  name: "revyl-proof-receipt-mcp",
  version: "1.0.0"
};

const TOOLS = [
  {
    name: "verify_proof_receipt",
    description: "Fail-closed verifier for a Revyl Proof of Changes JSON/Markdown receipt (inline or workspace-contained filePath).",
    inputSchema: {
      type: "object",
      properties: {
        receipt: { description: "Receipt JSON object or JSON/Markdown string" },
        filePath: { type: "string", description: "Workspace-contained path to a saved receipt file" },
        expectedSha: { type: "string", description: "PR head commit SHA (7-40 hex chars)" },
        minConfidence: { type: "number", description: "Minimum verification confidence 1-5 (default: 3)" },
        allowReadyWithIssues: { type: "boolean", description: "Allow Ready with issues verdict (default: false)" }
      }
    }
  },
  {
    name: "check_proof_policy",
    description: "Validate and return the effective fail-closed Proof of Changes verification policy.",
    inputSchema: {
      type: "object",
      properties: {
        minConfidence: { type: "number" },
        allowReadyWithPolish: { type: "boolean" },
        allowReadyWithIssues: { type: "boolean" },
        requireReplay: { type: "boolean" },
        requireLogs: { type: "boolean" },
        requireScreenshots: { type: "boolean" },
        expectedSha: { type: "string" }
      }
    }
  },
  {
    name: "summarize_proof_gaps",
    description: "Return a concise missing-evidence checklist and remediation steps for a Revyl Proof of Changes receipt.",
    inputSchema: {
      type: "object",
      properties: {
        receipt: { description: "Receipt JSON object or JSON/Markdown string" },
        filePath: { type: "string" },
        expectedSha: { type: "string" },
        minConfidence: { type: "number" }
      }
    }
  }
];

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

function extractReceiptInput(args, workspaceRoot) {
  const hasInline = args.receipt !== undefined;
  const hasFile = args.filePath !== undefined;
  if (!hasInline && !hasFile) {
    throw new Error("Provide either 'receipt' or 'filePath'");
  }
  if (hasFile) {
    if (typeof args.filePath !== "string" || args.filePath.length === 0) {
      throw new Error("filePath must be a non-empty string");
    }
    const { content } = readFileSafe(workspaceRoot, args.filePath);
    return content;
  }
  if (typeof args.receipt !== "string" && (typeof args.receipt !== "object" || args.receipt === null || Array.isArray(args.receipt))) {
    throw new Error("receipt must be a string or JSON object");
  }
  return args.receipt;
}

function extractPolicyArgs(args) {
  const p = {};
  if (args.expectedSha !== undefined) p.expectedSha = args.expectedSha;
  if (args.minConfidence !== undefined) p.minConfidence = args.minConfidence;
  if (args.allowReadyWithPolish !== undefined) p.allowReadyWithPolish = args.allowReadyWithPolish;
  if (args.allowReadyWithIssues !== undefined) p.allowReadyWithIssues = args.allowReadyWithIssues;
  if (args.requireReplay !== undefined) p.requireReplay = args.requireReplay;
  if (args.requireLogs !== undefined) p.requireLogs = args.requireLogs;
  if (args.requireScreenshots !== undefined) p.requireScreenshots = args.requireScreenshots;
  return p;
}

export function handleMcpRequest(rawLine, options = {}) {
  const workspaceRoot = options.workspaceRoot || process.cwd();
  let msg;
  try {
    msg = safeJsonParse(rawLine, { maxBytes: MAX_PAYLOAD_BYTES });
  } catch (err) {
    return jsonRpcError(null, -32700, err instanceof Error ? err.message : "Malformed JSON");
  }

  if (!msg || typeof msg !== "object" || Array.isArray(msg)) {
    return jsonRpcError(null, -32600, "Invalid Request");
  }
  const id = msg.id !== undefined ? msg.id : null;
  const method = msg.method;
  if (typeof method !== "string") {
    return jsonRpcError(id, -32600, "Invalid Request: method must be a string");
  }

  if (method === "notifications/initialized") {
    return null;
  }
  if (method === "ping") {
    return jsonRpcResult(id, {});
  }
  if (method === "initialize") {
    return jsonRpcResult(id, {
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: SERVER_INFO
    });
  }
  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOLS });
  }
  if (method === "tools/call") {
    const params = msg.params;
    if (!params || typeof params !== "object" || Array.isArray(params)) {
      return jsonRpcError(id, -32602, "Invalid params: expected object");
    }
    const name = params.name;
    const args = params.arguments === undefined ? {} : params.arguments;
    if (typeof name !== "string") {
      return jsonRpcError(id, -32602, "Invalid params: tool name must be a string");
    }
    if (!args || typeof args !== "object" || Array.isArray(args)) {
      return jsonRpcError(id, -32602, "Invalid params: arguments must be an object");
    }

    if (name === "check_proof_policy") {
      try {
        const effectivePolicy = normalizePolicy(extractPolicyArgs(args));
        return jsonRpcResult(id, {
          content: [{ type: "text", text: JSON.stringify({ ok: true, effectivePolicy }, null, 2) }],
          isError: false
        });
      } catch (err) {
        return jsonRpcError(id, -32602, err instanceof Error ? err.message : "Invalid policy");
      }
    }

    if (name === "verify_proof_receipt") {
      try {
        const receiptInput = extractReceiptInput(args, workspaceRoot);
        const result = verifyProofReceipt(receiptInput, extractPolicyArgs(args));
        return jsonRpcResult(id, {
          content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
          isError: false
        });
      } catch (err) {
        return jsonRpcError(id, -32602, err instanceof Error ? err.message : "Verification failed");
      }
    }

    if (name === "summarize_proof_gaps") {
      try {
        const receiptInput = extractReceiptInput(args, workspaceRoot);
        const result = verifyProofReceipt(receiptInput, extractPolicyArgs(args));
        const gapSummary = {
          verdict: result.verdict,
          gapCount: result.failures.length,
          failures: result.failures,
          missingEvidenceChecklist: result.missingEvidenceChecklist
        };
        return jsonRpcResult(id, {
          content: [{ type: "text", text: JSON.stringify(gapSummary, null, 2) }],
          isError: false
        });
      } catch (err) {
        return jsonRpcError(id, -32602, err instanceof Error ? err.message : "Summary failed");
      }
    }

    return jsonRpcError(id, -32601, `Unknown tool: ${name}`);
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}

/**
 * Bounded streaming stdin reader: enforces MAX_PAYLOAD_BYTES BEFORE newline splitting (RPR-06).
 */
export function startMcpServer(options = {}) {
  const maxBytes = typeof options.maxBytes === "number" ? options.maxBytes : MAX_PAYLOAD_BYTES;
  const input = options.input || process.stdin;
  const output = options.output || process.stdout;
  let chunks = [];
  let bufferedBytes = 0;
  let discardingOversized = false;

  // NEW-05: a closed stdout pipe must not crash the MCP server with an unhandled EPIPE.
  output.on("error", (err) => {
    if (err && err.code === "EPIPE") {
      // The reader is gone, so stop quietly instead of spinning on stdin.
      process.exit(0);
    }
  });

  const emit = (resp) => {
    if (resp !== null) {
      output.write(sanitizeForDisplay(JSON.stringify(resp)) + "\n");
    }
  };

  const processLineBuffer = (buf) => {
    const trimmed = buf.toString("utf8").trim();
    if (!trimmed) return;
    emit(handleMcpRequest(trimmed, options));
  };

  input.on("data", (chunk) => {
    let offset = 0;
    while (offset < chunk.length) {
      const nlIdx = chunk.indexOf(0x0a, offset);
      if (discardingOversized) {
        if (nlIdx === -1) return;
        discardingOversized = false;
        offset = nlIdx + 1;
        continue;
      }

      if (nlIdx === -1) {
        const slice = offset === 0 ? chunk : chunk.subarray(offset);
        if (bufferedBytes + slice.length > maxBytes) {
          chunks = [];
          bufferedBytes = 0;
          discardingOversized = true;
          emit(jsonRpcError(null, -32700, `Payload exceeds maximum size of ${maxBytes} bytes`));
          return;
        }
        chunks.push(slice);
        bufferedBytes += slice.length;
        return;
      }

      const part = chunk.subarray(offset, nlIdx);
      if (bufferedBytes + part.length > maxBytes) {
        chunks = [];
        bufferedBytes = 0;
        emit(jsonRpcError(null, -32700, `Payload exceeds maximum size of ${maxBytes} bytes`));
      } else {
        chunks.push(part);
        const fullLine = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, bufferedBytes + part.length);
        chunks = [];
        bufferedBytes = 0;
        processLineBuffer(fullLine);
      }
      offset = nlIdx + 1;
    }
  });

  input.on("end", () => {
    if (!discardingOversized && bufferedBytes > 0) {
      const fullLine = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, bufferedBytes);
      chunks = [];
      bufferedBytes = 0;
      processLineBuffer(fullLine);
    }
  });
}
