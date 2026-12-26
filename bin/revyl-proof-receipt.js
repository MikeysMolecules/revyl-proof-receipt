#!/usr/bin/env node
import { runCli } from "../src/cli.js";

// NEW-04: set exitCode instead of process.exit() so piped stdout can drain fully.
function ignorePipeClose(err) {
  if (!err || err.code !== "EPIPE") throw err;
}
process.stdout.on("error", ignorePipeClose);
process.stderr.on("error", ignorePipeClose);

process.exitCode = runCli(process.argv.slice(2));
