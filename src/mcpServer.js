import readline from "node:readline";
import { MAX_PAYLOAD_BYTES, readFileSafe, safeJsonParse } from "./security.js";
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

export function startMcpServer(options = {}) {
  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity
  });

  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    const response = handleMcpRequest(trimmed, options);
    if (response !== null) {
      process.stdout.write(JSON.stringify(response) + "\n");
    }
  });
}
