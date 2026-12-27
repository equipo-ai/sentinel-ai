<script>
  import { onMount } from 'svelte';
  import Terminal from './lib/components/Terminal.svelte';
  import Chat from './lib/components/Chat.svelte';
  import LogViewer from './lib/components/LogViewer.svelte';
  import { activeTab, doctorStatus, roeScope } from './lib/stores/sentinel.js';
  import { getDoctorStatus } from './lib/tauri/bridge.js';

  const agents = [
    { role: 'Architect', stack: 'Go / Rust' },
    { role: 'Core Engineer', stack: 'Go / SQLite' },
    { role: 'Security Specialist', stack: 'Rust / Seatbelt / eBPF' },
    { role: 'Interface Designer', stack: 'Tauri v2 / Svelte' },
    { role: 'Integration Lead', stack: 'Docker / Ollama' }
  ];

  let doctorError = '';

  async function refreshDoctor() {
    doctorError = '';
    try {
      const status = await getDoctorStatus();
      doctorStatus.set(status);
    } catch (err) {
      doctorError = err?.message || String(err);
    }
  }

  onMount(refreshDoctor);
</script>

<div class="workbench">
  <aside class="sidebar">
    <div class="brand">
      <div class="logo">S</div>
      <div>
        <div class="brand-name">Sentinel-IA</div>
        <div class="brand-sub">Offensive Security Workbench</div>
      </div>
    </div>

    <section class="panel">
      <div class="panel-title">
        <span>System Health</span>
        <button class="mini-btn" on:click={refreshDoctor}>↻</button>
      </div>
      {#if $doctorStatus}
        <div class="health-list">
          <div class="health-item">
            <span class="dot" class:ok={$doctorStatus.sentinel_policy?.available}></span>
            <span>Rust Policy Engine</span>
          </div>
          <div class="health-item">
            <span class="dot" class:ok={$doctorStatus.macos_seatbelt?.available}></span>
            <span>macOS Seatbelt</span>
          </div>
          <div class="health-item">
            <span class="dot" class:ok={$doctorStatus.docker_kali?.available}></span>
            <span>Docker Kali (sentinel-net)</span>
          </div>
          <div class="health-item">
            <span class="dot" class:ok={$doctorStatus.ollama?.available}></span>
            <span>Ollama ({$doctorStatus.ollama?.models?.length || 0} models)</span>
          </div>
          <div class="health-item">
            <span class="dot" class:ok={$doctorStatus.vector_memory?.available}></span>
            <span>Vector Memory ({$doctorStatus.vector_memory?.count || 0})</span>
          </div>
        </div>
      {:else if doctorError}
        <div class="hint">{doctorError}</div>
      {:else}
        <div class="hint">Checking components...</div>
      {/if}
    </section>

    <section class="panel">
      <div class="panel-title">ROE Scope (Conclave)</div>
      <label class="field">
        <span>Allowed Targets (CIDR / Host)</span>
        <input bind:value={$roeScope.allowedTargets} placeholder="203.0.113.0/24" />
      </label>
      <label class="field">
        <span>User Garden Path</span>
        <input bind:value={$roeScope.gardenPath} placeholder="~/Projects" />
      </label>
      <label class="field">
        <span>Target OS / Routing</span>
        <select bind:value={$roeScope.targetOS}>
          <option value="auto">auto (Seatbelt / Kali)</option>
          <option value="macos">macos (Seatbelt)</option>
          <option value="linux">linux (Kali / eBPF)</option>
        </select>
      </label>
      <label class="field">
        <span>Ollama Model</span>
        <input bind:value={$roeScope.ollamaModel} placeholder="llama3.2" />
      </label>
    </section>

    <section class="panel">
      <div class="panel-title">5-Agent Hierarchy</div>
      <div class="agent-list">
        {#each agents as a}
          <div class="agent-item">
            <span class="agent-role">{a.role}</span>
            <span class="agent-stack">{a.stack}</span>
          </div>
        {/each}
      </div>
    </section>
  </aside>

  <main class="main">
    <nav class="tabs">
      <button class="nav-tab" class:active={$activeTab === 'terminal'} on:click={() => activeTab.set('terminal')}>
        Terminal
      </button>
      <button class="nav-tab" class:active={$activeTab === 'chat'} on:click={() => activeTab.set('chat')}>
        AI & Vector Memory
      </button>
      <button class="nav-tab" class:active={$activeTab === 'logs'} on:click={() => activeTab.set('logs')}>
        Audit Logs (Virtualized)
      </button>
    </nav>

    <div class="content">
      {#if $activeTab === 'terminal'}
        <Terminal />
      {:else if $activeTab === 'chat'}
        <Chat />
      {:else}
        <LogViewer />
      {/if}
    </div>
  </main>
</div>

<style>
  .workbench {
    display: grid;
    grid-template-columns: 280px 1fr;
    height: 100vh;
    background: var(--bg);
  }

  .sidebar {
    background: var(--bg-elevated);
    border-right: 1px solid var(--border);
    padding: 1rem;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 1rem;
  }

  .brand {
    display: flex;
    align-items: center;
    gap: 0.75rem;
    padding-bottom: 0.75rem;
    border-bottom: 1px solid var(--border);
  }

  .logo {
    width: 34px;
    height: 34px;
    border-radius: 8px;
    background: linear-gradient(135deg, rgba(34, 211, 238, 0.25), rgba(16, 185, 129, 0.25));
    border: 1px solid rgba(34, 211, 238, 0.5);
    display: flex;
    align-items: center;
    justify-content: center;
    font-family: var(--mono);
    font-weight: 800;
    color: var(--accent);
  }

  .brand-name {
    font-weight: 700;
    font-size: 0.98rem;
  }

  .brand-sub {
    font-size: 0.7rem;
    color: var(--text-muted);
  }

  .panel {
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 0.75rem;
  }

  .panel-title {
    display: flex;
    justify-content: space-between;
    align-items: center;
    font-size: 0.72rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-muted);
    margin-bottom: 0.6rem;
  }

  .mini-btn {
    background: transparent;
    border: 1px solid var(--border-strong);
    color: var(--text-muted);
    border-radius: 4px;
    padding: 0.1rem 0.4rem;
    cursor: pointer;
    font-size: 0.72rem;
  }

  .health-list {
    display: flex;
    flex-direction: column;
    gap: 0.42rem;
    font-size: 0.78rem;
  }

  .health-item {
    display: flex;
    align-items: center;
    gap: 0.5rem;
  }

  .dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--deny);
    box-shadow: 0 0 8px rgba(244, 63, 94, 0.4);
  }

  .dot.ok {
    background: var(--allow);
    box-shadow: 0 0 8px rgba(16, 185, 129, 0.45);
  }

  .hint {
    font-size: 0.72rem;
    color: var(--text-muted);
    line-height: 1.4;
  }

  .field {
    display: flex;
    flex-direction: column;
    gap: 0.25rem;
    margin-bottom: 0.6rem;
    font-size: 0.72rem;
    color: var(--text-muted);
  }

  .field input,
  .field select {
    background: var(--bg-input);
    border: 1px solid var(--border-strong);
    border-radius: 5px;
    padding: 0.35rem 0.5rem;
    font-family: var(--mono);
    font-size: 0.75rem;
    outline: none;
  }

  .field input:focus,
  .field select:focus {
    border-color: var(--accent);
  }

  .agent-list {
    display: flex;
    flex-direction: column;
    gap: 0.38rem;
  }

  .agent-item {
    display: flex;
    justify-content: space-between;
    font-size: 0.74rem;
  }

  .agent-role {
    color: var(--text);
  }

  .agent-stack {
    font-family: var(--mono);
    color: var(--text-muted);
    font-size: 0.66rem;
  }

  .main {
    display: flex;
    flex-direction: column;
    height: 100vh;
    padding: 1rem;
    gap: 0.75rem;
    overflow: hidden;
  }

  .tabs {
    display: flex;
    gap: 0.4rem;
    border-bottom: 1px solid var(--border);
    padding-bottom: 0.55rem;
  }

  .nav-tab {
    background: transparent;
    border: 1px solid transparent;
    color: var(--text-muted);
    padding: 0.42rem 0.9rem;
    border-radius: 6px;
    font-size: 0.84rem;
    font-weight: 500;
    cursor: pointer;
  }

  .nav-tab:hover {
    color: var(--text);
    background: var(--bg-elevated);
  }

  .nav-tab.active {
    background: var(--bg-card);
    border-color: var(--border-strong);
    color: var(--accent);
  }

  .content {
    flex: 1;
    min-height: 0;
  }
</style>
