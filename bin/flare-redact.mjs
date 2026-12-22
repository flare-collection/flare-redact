#!/usr/bin/env node
import { main } from '../dist/cli.js';

// A reader that stops early (`flare-redact --list | head`) closes the pipe;
// that is not an error, so end quietly instead of printing a stack trace.
process.stdout.on('error', (error) => {
  if (error && error.code === 'EPIPE') process.exit(0);
  throw error;
});

// Setting exitCode lets Node drain piped stdout/stderr before termination.
// process.exit() can truncate JSON and SARIF reports larger than the pipe buffer.
process.exitCode = await main(process.argv.slice(2));
