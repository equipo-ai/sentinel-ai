import { writable } from 'svelte/store';

export const activeTab = writable('terminal');

export const doctorStatus = writable(null);

export const auditLogs = writable([]);

export const memories = writable([]);

export const roeScope = writable({
  allowedTargets: '203.0.113.0/24',
  gardenPath: '~/Projects',
  targetOS: 'auto',
  ollamaModel: 'llama3.2'
});

export const terminalEntries = writable([
  {
    id: 'boot-1',
    type: 'system',
    timestamp: new Date().toISOString(),
    text: 'Sentinel-IA Workbench ready. Commands are tokenized safely (no sh -c) and audited by The Conclave + Rust Policy Engine.'
  }
]);
