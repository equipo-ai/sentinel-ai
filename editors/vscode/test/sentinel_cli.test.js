'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const cli = require('../lib/sentinel_cli');

const REPO_ROOT = path.resolve(__dirname, '../../..');

test('splitCommandLine handles quotes and escapes', () => {
  const args = cli.splitCommandLine('nmap -sV "203.0.113.10" -oN \'scan report.txt\'');
  assert.deepEqual(args, ['nmap', '-sV', '203.0.113.10', '-oN', 'scan report.txt']);
});

test('splitCommandLine rejects unclosed quotes and trailing backslash', () => {
  assert.throws(() => cli.splitCommandLine('echo "unterminated'), /Unclosed quote/);
  assert.throws(() => cli.splitCommandLine('echo trailing\\'), /Trailing backslash/);
});

test('escapeHtml neutralizes HTML injection', () => {
  assert.equal(
    cli.escapeHtml('<script>alert("x")</script>'),
    '&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;'
  );
});

test('live sentinel CLI integration (doctor, eval ALLOW/DENY, memory, audit)', async () => {
  const root = cli.resolveSentinelRoot(REPO_ROOT);

  const doctor = await cli.getDoctorStatus(root);
  assert.equal(doctor.sentinel_policy.available, true);
  assert.equal(doctor.vector_memory.available, true);

  const allow = await cli.runEval(root, 'nmap -sV 203.0.113.10', {
    targetOS: 'auto',
    garden: '/Users/demo/Projects',
    targets: '203.0.113.0/24'
  });
  assert.equal(allow.allowed, true);
  assert.equal(allow.runtime, 'docker-kali-ebpf');

  const deny = await cli.runEval(root, 'rm -rf /', {
    targetOS: 'auto',
    garden: '/Users/demo/Projects',
    targets: '203.0.113.0/24'
  });
  assert.equal(deny.allowed, false);
  assert.equal(deny.rule_id, 'RULE_DESTRUCTIVE_OR_PRIVILEGED_CMD');

  const logs = await cli.getAuditLogs(root, 5);
  assert.ok(Array.isArray(logs) && logs.length > 0);

  const hits = await cli.searchMemories(root, '203.0.113.10', 3);
  assert.ok(Array.isArray(hits) && hits.length > 0);
});
