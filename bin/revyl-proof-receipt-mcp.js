#!/usr/bin/env node
import { startMcpServer } from "../src/mcpServer.js";
startMcpServer({ workspaceRoot: process.env.REVYL_PROOF_ROOT || process.cwd() });
