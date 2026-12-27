<script>
  import { roeScope, memories } from '../stores/sentinel.js';
  import { runSentinelAsk, searchMemories, addMemory } from '../tauri/bridge.js';

  let mode = 'memory'; // 'memory' | 'ollama'
  let prompt = '';
  let loading = false;
  let errorMsg = '';
  let messages = [
    {
      id: 'ai-welcome',
      role: 'system',
      text: 'Switch between Vector Memory Recall (offline SQLite cosine search) and Ollama AI Planner (proposes ActionIntent JSON audited by The Conclave).'
    }
  ];

  $: scope = $roeScope;

  async function submit() {
    const q = prompt.trim();
    if (!q || loading) return;

    loading = true;
    errorMsg = '';
    messages = [...messages, { id: `u-${Date.now()}`, role: 'user', mode, text: q }];
    prompt = '';

    try {
      if (mode === 'memory') {
        const hits = await searchMemories(q, 6);
        memories.set(hits);
        messages = [
          ...messages,
          {
            id: `m-${Date.now()}`,
            role: 'memory',
            hits
          }
        ];
      } else {
        const result = await runSentinelAsk(q, scope);
        messages = [
          ...messages,
          {
            id: `o-${Date.now()}`,
            role: 'ollama',
            result
          }
        ];
      }
    } catch (err) {
      errorMsg = err?.message || String(err);
      messages = [...messages, { id: `e-${Date.now()}`, role: 'error', text: errorMsg }];
    } finally {
      loading = false;
    }
  }

  async function saveNote() {
    const q = prompt.trim();
    if (!q || loading) return;
    loading = true;
    try {
      const rec = await addMemory(q);
      messages = [
        ...messages,
        {
          id: `s-${Date.now()}`,
          role: 'system',
          text: `Saved memory ${rec.id}: "${rec.summary}"`
        }
      ];
      prompt = '';
    } catch (err) {
      messages = [...messages, { id: `e-${Date.now()}`, role: 'error', text: err?.message || String(err) }];
    } finally {
      loading = false;
    }
  }
</script>

<div class="chat-shell">
  <div class="chat-header">
    <div class="mode-switch">
      <button class="tab-btn" class:active={mode === 'memory'} on:click={() => (mode = 'memory')}>
        Semantic Memory (SQLite)
      </button>
      <button class="tab-btn" class:active={mode === 'ollama'} on:click={() => (mode = 'ollama')}>
        Ollama AI Planner ({scope.ollamaModel})
      </button>
    </div>
  </div>

  <div class="messages">
    {#each messages as msg (msg.id)}
      {#if msg.role === 'system'}
        <div class="msg msg-system">{msg.text}</div>
      {:else if msg.role === 'user'}
        <div class="msg msg-user">
          <span class="msg-tag">{msg.mode === 'memory' ? 'SEARCH' : 'OLLAMA'}</span>
          {msg.text}
        </div>
      {:else if msg.role === 'error'}
        <div class="msg msg-error">{msg.text}</div>
      {:else if msg.role === 'memory'}
        <div class="msg msg-assistant">
          <div class="subhead">Top {msg.hits.length} Vector Matches</div>
          {#if msg.hits.length === 0}
            <div class="empty">No matching memories stored yet.</div>
          {:else}
            {#each msg.hits as hit}
              <div class="hit-row">
                <span class="score">{hit.score.toFixed(3)}</span>
                <span class="hit-summary">{hit.record.summary}</span>
              </div>
            {/each}
          {/if}
        </div>
      {:else if msg.role === 'ollama'}
        {@const c = msg.result.conclave}
        <div class="msg msg-assistant">
          <div class="subhead">
            Ollama Proposal →
            <span class="badge {c.allowed ? 'badge-allow' : 'badge-deny'}">
              {c.allowed ? 'ALLOW' : 'DENY'}
            </span>
            <span class="badge {c.runtime === 'docker-kali-ebpf' ? 'badge-kali' : 'badge-seatbelt'}">
              {c.runtime}
            </span>
          </div>
          <pre class="json-box">{JSON.stringify(msg.result.proposed_intent, null, 2)}</pre>
          <div class="reason"><strong>{c.rule_id}:</strong> {c.reason}</div>
        </div>
      {/if}
    {/each}
  </div>

  <div class="composer">
    <input
      bind:value={prompt}
      on:keydown={(e) => e.key === 'Enter' && submit()}
      placeholder={mode === 'memory'
        ? 'Ask: ¿Qué IPs escaneamos en puerto 80?'
        : 'e.g. scan authorized host 203.0.113.10 for open services'}
    />
    {#if mode === 'memory'}
      <button class="btn" disabled={loading || !prompt.trim()} on:click={saveNote}>Save Note</button>
    {/if}
    <button class="btn btn-primary" disabled={loading || !prompt.trim()} on:click={submit}>
      {loading ? 'Working...' : mode === 'memory' ? 'Search' : 'Ask & Audit'}
    </button>
  </div>
</div>

<style>
  .chat-shell {
    display: flex;
    flex-direction: column;
    height: 100%;
    background: var(--bg-input);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
  }

  .chat-header {
    padding: 0.65rem 1rem;
    background: var(--bg-elevated);
    border-bottom: 1px solid var(--border);
  }

  .mode-switch {
    display: inline-flex;
    background: var(--bg-input);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 0.2rem;
    gap: 0.25rem;
  }

  .tab-btn {
    border: none;
    background: transparent;
    color: var(--text-muted);
    padding: 0.35rem 0.75rem;
    border-radius: 6px;
    font-size: 0.78rem;
    font-weight: 500;
    cursor: pointer;
  }

  .tab-btn.active {
    background: var(--bg-card);
    color: var(--accent);
  }

  .messages {
    flex: 1;
    overflow-y: auto;
    padding: 1rem;
    display: flex;
    flex-direction: column;
    gap: 0.75rem;
  }

  .msg {
    padding: 0.75rem;
    border-radius: 8px;
    font-size: 0.85rem;
    border: 1px solid var(--border);
  }

  .msg-system {
    color: var(--text-muted);
    background: transparent;
    border-style: dashed;
    font-size: 0.78rem;
  }

  .msg-user {
    background: #132033;
    align-self: flex-end;
    max-width: 80%;
  }

  .msg-tag {
    font-family: var(--mono);
    font-size: 0.65rem;
    color: var(--accent);
    margin-right: 0.45rem;
    font-weight: 700;
  }

  .msg-error {
    color: var(--deny);
    background: var(--deny-bg);
    border-color: rgba(244, 63, 94, 0.3);
  }

  .msg-assistant {
    background: var(--bg-card);
  }

  .subhead {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    font-size: 0.78rem;
    font-weight: 600;
    color: var(--text-muted);
    margin-bottom: 0.5rem;
  }

  .hit-row {
    display: flex;
    gap: 0.65rem;
    padding: 0.4rem 0;
    border-top: 1px solid var(--border);
    font-family: var(--mono);
    font-size: 0.78rem;
  }

  .score {
    color: var(--allow);
    min-width: 3.2rem;
    font-weight: 700;
  }

  .hit-summary {
    color: var(--text);
  }

  .json-box {
    margin: 0.4rem 0;
    padding: 0.65rem;
    background: #06090f;
    border-radius: 6px;
    border: 1px solid var(--border);
    color: #a5f3fc;
    font-size: 0.75rem;
    overflow-x: auto;
  }

  .reason {
    font-size: 0.8rem;
    color: var(--text-muted);
  }

  .empty {
    color: var(--text-muted);
    font-size: 0.8rem;
  }

  .composer {
    display: flex;
    gap: 0.6rem;
    padding: 0.75rem 1rem;
    background: var(--bg-elevated);
    border-top: 1px solid var(--border);
  }

  .composer input {
    flex: 1;
    background: var(--bg-input);
    border: 1px solid var(--border-strong);
    border-radius: 6px;
    padding: 0.5rem 0.75rem;
    font-size: 0.84rem;
    outline: none;
  }

  .composer input:focus {
    border-color: var(--accent);
  }
</style>
