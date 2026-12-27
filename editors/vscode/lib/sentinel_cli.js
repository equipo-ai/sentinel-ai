'use strict';

const { execFile } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

/**
 * Quote-aware command line tokenizer matching ui/src-tauri/src/lib.rs.
 * Never invokes a shell (`sh -c`).
 */
function splitCommandLine(input) {
  if (typeof input !== 'string') {
    throw new Error('Command input must be a string.');
  }
  const args = [];
  let current = '';
  let inSingle = false;
  let inDouble = false;
  let escape = false;
  let tokenStarted = false;

  for (const ch of input) {
    if (escape) {
      current += ch;
      escape = false;
      tokenStarted = true;
      continue;
    }
    if (ch === '\\' && !inSingle) {
      escape = true;
      tokenStarted = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      tokenStarted = true;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      tokenStarted = true;
      continue;
    }
    if (/\s/.test(ch) && !inSingle && !inDouble) {
      if (tokenStarted) {
        args.push(current);
        current = '';
        tokenStarted = false;
      }
      continue;
    }
    current += ch;
    tokenStarted = true;
  }

  if (escape) {
    throw new Error('Trailing backslash escape in command.');
  }
  if (inSingle || inDouble) {
    throw new Error('Unclosed quote in command.');
  }
  if (tokenStarted) {
    args.push(current);
  }
  return args;
}

function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function resolveSentinelRoot(explicitRoot, fallbackDir) {
  const candidates = [];
  if (explicitRoot && explicitRoot.trim()) {
    candidates.push(explicitRoot.trim());
  }
  if (process.env.SENTINEL_ROOT) {
    candidates.push(process.env.SENTINEL_ROOT);
  }
  if (fallbackDir) {
    candidates.push(fallbackDir);
    candidates.push(path.resolve(fallbackDir, '..'));
    candidates.push(path.resolve(fallbackDir, '../..'));
  }
  candidates.push(process.cwd());

  for (const dir of candidates) {
    const bin = path.join(dir, 'bin', 'sentinel');
    if (fs.existsSync(bin)) {
      return dir;
    }
  }
  throw new Error('Could not locate Sentinel-IA binary (bin/sentinel). Set sentinel.rootPath or run `make build`.');
}

function runSentinelJson(rootDir, args, timeoutMs = 30000) {
  const bin = path.join(rootDir, 'bin', 'sentinel');
  return new Promise((resolve, reject) => {
    execFile(
      bin,
      args,
      { cwd: rootDir, timeout: timeoutMs, maxBuffer: 10 * 1024 * 1024 },
      (err, stdout, stderr) => {
        const out = String(stdout || '').trim();
        // Sentinel-IA exits with code 10 on policy DENY while printing valid JSON to stdout.
        if (out.length > 0) {
          try {
            return resolve(JSON.parse(out));
          } catch (parseErr) {
            if (!err) {
              return reject(new Error(`Invalid JSON from sentinel: ${parseErr.message}`));
            }
          }
        }
        if (err) {
          const detail = String(stderr || err.message).trim();
          return reject(new Error(`sentinel failed (code ${err.code ?? 'unknown'}): ${detail}`));
        }
        return reject(new Error('Empty output from sentinel.'));
      }
    );
  });
}

function runEval(rootDir, command, opts = {}) {
  const tokens = splitCommandLine(command);
  if (tokens.length === 0) {
    throw new Error('Command cannot be empty.');
  }
  const args = ['eval', '--os', opts.targetOS || 'auto'];
  if (opts.garden && opts.garden.trim()) {
    args.push('--garden', opts.garden.trim());
  }
  if (opts.targets && opts.targets.trim()) {
    args.push('--target', opts.targets.trim());
  }
  args.push('--', ...tokens);
  return runSentinelJson(rootDir, args);
}

function runAsk(rootDir, prompt, opts = {}) {
  const args = [
    'ask',
    '--model',
    opts.model || 'llama3.2',
    '--prompt',
    prompt
  ];
  if (opts.garden && opts.garden.trim()) {
    args.push('--garden', opts.garden.trim());
  }
  if (opts.targets && opts.targets.trim()) {
    args.push('--target', opts.targets.trim());
  }
  return runSentinelJson(rootDir, args, 60000);
}

function getAuditLogs(rootDir, limit = 100) {
  return runSentinelJson(rootDir, ['audit', '--limit', String(limit)]);
}

function searchMemories(rootDir, query, limit = 8) {
  return runSentinelJson(rootDir, ['memory', 'search', '--query', query, '--limit', String(limit)]);
}

function addMemory(rootDir, text) {
  return runSentinelJson(rootDir, ['memory', 'add', '--text', text]);
}

function getDoctorStatus(rootDir) {
  return runSentinelJson(rootDir, ['doctor', '--json']);
}

module.exports = {
  splitCommandLine,
  escapeHtml,
  resolveSentinelRoot,
  runSentinelJson,
  runEval,
  runAsk,
  getAuditLogs,
  searchMemories,
  addMemory,
  getDoctorStatus
};
