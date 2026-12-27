import { invoke } from '@tauri-apps/api/core';

function isTauri() {
  return typeof window !== 'undefined' && Boolean(window.__TAURI_INTERNALS__);
}

async function call(cmd, args = {}) {
  if (!isTauri()) {
    throw new Error(
      'Sentinel-IA UI is running outside the native Tauri shell. Launch it with `cd ui && npm run tauri dev`.'
    );
  }
  return invoke(cmd, args);
}

export async function runSentinelEval(command, scope = {}) {
  return call('run_sentinel_eval', {
    command,
    targetOs: scope.targetOS || 'auto',
    garden: scope.gardenPath || '',
    targets: scope.allowedTargets || ''
  });
}

export async function runSentinelAsk(prompt, scope = {}) {
  return call('run_sentinel_ask', {
    model: scope.ollamaModel || 'llama3.2',
    prompt,
    garden: scope.gardenPath || '',
    targets: scope.allowedTargets || ''
  });
}

export async function getAuditLogs(limit = 500) {
  return call('get_audit_logs', { limit });
}

export async function searchMemories(query, limit = 8) {
  return call('search_memories', { query, limit });
}

export async function addMemory(text) {
  return call('add_memory', { text });
}

export async function getDoctorStatus() {
  return call('get_doctor_status');
}
