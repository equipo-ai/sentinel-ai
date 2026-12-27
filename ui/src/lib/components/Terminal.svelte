<script>
  import { tick } from 'svelte';
  import { terminalEntries, roeScope, auditLogs } from '../stores/sentinel.js';
  import { runSentinelEval, getAuditLogs } from '../tauri/bridge.js';

  let command = '';
  let isRunning = false;
  let history = [];
  let historyIndex = -1;
  let scrollEl;
  let expandedArtifacts = {};

  $: entries = $terminalEntries;
  $: scope = $roeScope;

  async function scrollToBottom() {
    await tick();
    if (scrollEl) {
      scrollEl.scrollTop = scrollEl.scrollHeight;
    }
  }

  function toggleArtifact(id) {
    expandedArtifacts = {
      ...expandedArtifacts,
      [id]: !expandedArtifacts[id]
    };
  }

  async function execute(cmd) {
    const trimmed = cmd.trim();
    if (!trimmed || isRunning) return;

    isRunning = true;
    history = [trimmed, ...history.filter((h) => h !== trimmed)].slice(0, 50);
    historyIndex = -1;

    const inputEntry = {
      id: `in-${Date.now()}`,
      type: 'input',
      timestamp: new Date().toISOString(),
      text: trimmed
    };
    terminalEntries.update((list) => [...list, inputEntry]);
    command = '';
    await scrollToBottom();

    try {
      const decision = await runSentinelEval(trimmed, scope);
      const outEntry = {
        id: `dec-${Date.now()}`,
        type: 'decision',
        timestamp: new Date().toISOString(),
        decision
      };
      terminalEntries.update((list) => [...list, outEntry]);

      // Refresh audit log store after evaluation
      try {
        const freshLogs = await getAuditLogs(500);
        auditLogs.set(freshLogs);
      } catch {
        // Ignore audit refresh errors
      }
    } catch (err) {
      terminalEntries.update((list) => [
        ...list,
        {
          id: `err-${Date.now()}`,
          type: 'error',
          timestamp: new Date().toISOString(),
          text: err?.message || String(err)
        }
      ]);
    } finally {
      isRunning = false;
      await scrollToBottom();
    }
  }

  function handleKeydown(e) {
    if (e.key === 'Enter') {
      e.preventDefault();
      execute(command);
    } else if (e.key === 'ArrowUp') {
      if (history.length > 0 && historyIndex < history.length - 1) {
        historyIndex += 1;
        command = history[historyIndex];
        e.preventDefault();
      }
    } else if (e.key === 'ArrowDown') {
      if (historyIndex > 0) {
        historyIndex -= 1;
        command = history[historyIndex];
      } else {
        historyIndex = -1;
        command = '';
      }
      e.preventDefault();
    }
  }

  function clearTerminal() {
    terminalEntries.set([
      {
        id: `clr-${Date.now()}`,
        type: 'system',
        timestamp: new Date().toISOString(),
        text: 'Terminal cleared.'
      }
    ]);
  }
</script>

<div class="terminal-shell">
  <div class="terminal-toolbar">
    <span class="toolbar-title">Conclave Policy Terminal</span>
    <div class="quick-actions">
      <button class="btn" on:click={() => (command = 'ls -la')}>ls -la</button>
      <button class="btn" on:click={() => (command = 'nmap -sV 203.0.113.10')}>nmap ROE</button>
      <button class="btn" on:click={() => (command = 'rm -rf /')}>test block</button>
      <button class="btn" on:click={clearTerminal}>Clear</button>
    </div>
  </div>

  <div class="log-container" bind:this={scrollEl}>
    {#each entries as entry (entry.id)}
      {#if entry.type === 'system'}
        <div class="entry entry-system">{entry.text}</div>
      {:else if entry.type === 'input'}
        <div class="entry entry-input">
          <span class="prompt-inline">sentinel $</span>
          <span>{entry.text}</span>
        </div>
      {:else if entry.type === 'error'}
        <div class="entry entry-error">[ERROR] {entry.text}</div>
      {:else if entry.type === 'decision'}
        {@const d = entry.decision}
        <div class="decision-card" class:allowed={d.allowed} class:denied={!d.allowed}>
          <div class="decision-header">
            <span class="badge {d.allowed ? 'badge-allow' : 'badge-deny'}">
              {d.allowed ? 'ALLOW' : 'DENY'}
            </span>
            <span class="badge {d.runtime === 'docker-kali-ebpf' ? 'badge-kali' : 'badge-seatbelt'}">
              {d.runtime || d.target_os}
            </span>
            <code class="rule-id">{d.rule_id}</code>
            <span class="risk">risk: {d.risk_level}</span>
            {#if d.seatbelt_profile || d.ebpf_policy}
              <button class="drawer-toggle" on:click={() => toggleArtifact(entry.id)}>
                {expandedArtifacts[entry.id] ? 'Hide Policy' : d.seatbelt_profile ? 'Seatbelt .sb' : 'eBPF Spec'}
              </button>
            {/if}
          </div>
          <div class="decision-reason">{d.reason}</div>
          {#if expandedArtifacts[entry.id]}
            <pre class="artifact-box">{d.seatbelt_profile || JSON.stringify(d.ebpf_policy, null, 2)}</pre>
          {/if}
        </div>
      {/if}
    {/each}
  </div>

  <div class="input-area">
    <span class="prompt">sentinel $</span>
    <input
      bind:value={command}
      on:keydown={handleKeydown}
      disabled={isRunning}
      placeholder="e.g. nmap -sV 203.0.113.10  (Enter to audit, ↑/↓ history)"
    />
    <button class="btn btn-primary" disabled={isRunning || !command.trim()} on:click={() => execute(command)}>
      {isRunning ? 'Auditing...' : 'Evaluate'}
    </button>
  </div>
</div>

<style>
  .terminal-shell {
    display: flex;
    flex-direction: column;
    height: 100%;
    background: var(--bg-input);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
  }

  .terminal-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0.65rem 1rem;
    background: var(--bg-elevated);
    border-bottom: 1px solid var(--border);
  }

  .toolbar-title {
    font-family: var(--mono);
    font-size: 0.8rem;
    color: var(--text-muted);
  }

  .quick-actions {
    display: flex;
    gap: 0.45rem;
  }

  .quick-actions .btn {
    padding: 0.25rem 0.6rem;
    font-size: 0.72rem;
    font-family: var(--mono);
  }

  .log-container {
    flex: 1;
    overflow-y: auto;
    padding: 1rem;
    font-family: var(--mono);
    font-size: 0.83rem;
    display: flex;
    flex-direction: column;
    gap: 0.65rem;
  }

  .entry-system {
    color: var(--text-muted);
    font-size: 0.78rem;
  }

  .entry-input {
    display: flex;
    gap: 0.5rem;
    color: #f8fafc;
  }

  .prompt-inline {
    color: var(--allow);
    font-weight: 600;
  }

  .entry-error {
    color: var(--deny);
    background: var(--deny-bg);
    padding: 0.55rem 0.75rem;
    border-radius: 6px;
    border: 1px solid rgba(244, 63, 94, 0.3);
  }

  .decision-card {
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-left: 3px solid var(--border-strong);
    border-radius: 8px;
    padding: 0.75rem;
  }

  .decision-card.allowed {
    border-left-color: var(--allow);
  }

  .decision-card.denied {
    border-left-color: var(--deny);
  }

  .decision-header {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 0.5rem;
  }

  .rule-id {
    color: var(--accent);
    font-size: 0.76rem;
  }

  .risk {
    font-size: 0.72rem;
    color: var(--text-muted);
    margin-left: auto;
  }

  .drawer-toggle {
    background: transparent;
    border: 1px solid var(--border-strong);
    color: var(--text-muted);
    font-family: var(--mono);
    font-size: 0.68rem;
    padding: 0.15rem 0.5rem;
    border-radius: 4px;
    cursor: pointer;
  }

  .drawer-toggle:hover {
    color: var(--text);
    border-color: var(--accent);
  }

  .decision-reason {
    margin-top: 0.45rem;
    color: var(--text);
    font-family: var(--sans);
    font-size: 0.84rem;
  }

  .artifact-box {
    margin: 0.65rem 0 0;
    padding: 0.75rem;
    background: #06090f;
    border: 1px solid var(--border);
    border-radius: 6px;
    color: #93c5fd;
    font-size: 0.73rem;
    overflow-x: auto;
    max-height: 240px;
  }

  .input-area {
    display: flex;
    align-items: center;
    gap: 0.65rem;
    padding: 0.75rem 1rem;
    background: var(--bg-elevated);
    border-top: 1px solid var(--border);
  }

  .prompt {
    font-family: var(--mono);
    color: var(--allow);
    font-weight: 700;
    font-size: 0.85rem;
    white-space: nowrap;
  }

  input {
    flex: 1;
    background: var(--bg-input);
    border: 1px solid var(--border-strong);
    border-radius: 6px;
    padding: 0.5rem 0.75rem;
    font-family: var(--mono);
    font-size: 0.84rem;
    outline: none;
  }

  input:focus {
    border-color: var(--accent);
  }
</style>
