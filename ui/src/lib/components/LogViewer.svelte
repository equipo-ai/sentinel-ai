<script>
  import { onMount } from 'svelte';
  import { auditLogs } from '../stores/sentinel.js';
  import { getAuditLogs } from '../tauri/bridge.js';

  const ROW_HEIGHT = 44;
  const OVERSCAN = 6;

  let filterVerdict = 'ALL'; // ALL | ALLOW | DENY
  let search = '';
  let scrollTop = 0;
  let viewportHeight = 480;
  let viewportEl;
  let loading = false;
  let errorMsg = '';

  $: filtered = $auditLogs.filter((entry) => {
    const allowed = Boolean(entry?.decision?.allowed);
    if (filterVerdict === 'ALLOW' && !allowed) return false;
    if (filterVerdict === 'DENY' && allowed) return false;
    if (search.trim()) {
      const q = search.toLowerCase();
      const hay = `${entry?.request?.intent?.command || ''} ${(entry?.request?.intent?.args || []).join(' ')} ${entry?.decision?.rule_id || ''} ${entry?.decision?.runtime || ''}`.toLowerCase();
      return hay.includes(q);
    }
    return true;
  });

  $: totalHeight = filtered.length * ROW_HEIGHT;
  $: startIndex = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN);
  $: visibleCount = Math.ceil(viewportHeight / ROW_HEIGHT) + OVERSCAN * 2;
  $: endIndex = Math.min(filtered.length, startIndex + visibleCount);
  $: visibleSlice = filtered.slice(startIndex, endIndex);
  $: offsetY = startIndex * ROW_HEIGHT;

  async function refresh() {
    loading = true;
    errorMsg = '';
    try {
      const entries = await getAuditLogs(2000);
      auditLogs.set(entries);
    } catch (err) {
      errorMsg = err?.message || String(err);
    } finally {
      loading = false;
    }
  }

  function handleScroll(e) {
    scrollTop = e.currentTarget.scrollTop;
  }

  onMount(() => {
    if (viewportEl) {
      viewportHeight = viewportEl.clientHeight || 480;
    }
    refresh();
  });
</script>

<div class="log-shell">
  <div class="toolbar">
    <div class="filters">
      <button class="pill" class:active={filterVerdict === 'ALL'} on:click={() => (filterVerdict = 'ALL')}>ALL</button>
      <button class="pill" class:active={filterVerdict === 'ALLOW'} on:click={() => (filterVerdict = 'ALLOW')}>ALLOW</button>
      <button class="pill" class:active={filterVerdict === 'DENY'} on:click={() => (filterVerdict = 'DENY')}>DENY</button>
    </div>
    <input class="search" bind:value={search} placeholder="Filter by rule, command, runtime..." />
    <span class="count">{filtered.length} entries</span>
    <button class="btn" disabled={loading} on:click={refresh}>
      {loading ? 'Loading...' : 'Refresh'}
    </button>
  </div>

  {#if errorMsg}
    <div class="err-banner">{errorMsg}</div>
  {/if}

  <div class="header-row">
    <span>VERDICT</span>
    <span>RUNTIME</span>
    <span>COMMAND</span>
    <span>RULE_ID</span>
    <span>TIME</span>
  </div>

  <div class="viewport" bind:this={viewportEl} on:scroll={handleScroll}>
    <div class="spacer" style="height: {totalHeight}px;">
      <div class="window" style="transform: translateY({offsetY}px);">
        {#each visibleSlice as entry, idx (entry.envelope_id + '-' + (startIndex + idx))}
          {@const d = entry.decision || {}}
          {@const intent = entry.request?.intent || {}}
          <div class="row" style="height: {ROW_HEIGHT}px;">
            <span>
              <span class="badge {d.allowed ? 'badge-allow' : 'badge-deny'}">
                {d.allowed ? 'ALLOW' : 'DENY'}
              </span>
            </span>
            <span class="mono muted">{d.runtime || d.target_os || '-'}</span>
            <span class="mono cmd">{intent.command || ''} {(intent.args || []).join(' ')}</span>
            <span class="mono rule">{d.rule_id || '-'}</span>
            <span class="mono muted ts">{(entry.timestamp || '').slice(11, 19)}</span>
          </div>
        {/each}
      </div>
    </div>
  </div>
</div>

<style>
  .log-shell {
    display: flex;
    flex-direction: column;
    height: 100%;
    background: var(--bg-input);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
  }

  .toolbar {
    display: flex;
    align-items: center;
    gap: 0.65rem;
    padding: 0.65rem 1rem;
    background: var(--bg-elevated);
    border-bottom: 1px solid var(--border);
  }

  .filters {
    display: inline-flex;
    gap: 0.3rem;
  }

  .pill {
    border: 1px solid var(--border-strong);
    background: var(--bg-input);
    color: var(--text-muted);
    font-family: var(--mono);
    font-size: 0.7rem;
    padding: 0.25rem 0.55rem;
    border-radius: 999px;
    cursor: pointer;
  }

  .pill.active {
    border-color: var(--accent);
    color: var(--accent);
    background: rgba(34, 211, 238, 0.12);
  }

  .search {
    flex: 1;
    background: var(--bg-input);
    border: 1px solid var(--border-strong);
    border-radius: 6px;
    padding: 0.35rem 0.65rem;
    font-size: 0.8rem;
    outline: none;
  }

  .count {
    font-family: var(--mono);
    font-size: 0.74rem;
    color: var(--text-muted);
  }

  .err-banner {
    padding: 0.5rem 1rem;
    background: var(--deny-bg);
    color: var(--deny);
    font-size: 0.78rem;
    border-bottom: 1px solid rgba(244, 63, 94, 0.3);
  }

  .header-row,
  .row {
    display: grid;
    grid-template-columns: 82px 150px 1.2fr 1.2fr 78px;
    align-items: center;
    gap: 0.75rem;
    padding: 0 1rem;
  }

  .header-row {
    height: 32px;
    background: var(--bg-card);
    border-bottom: 1px solid var(--border);
    font-family: var(--mono);
    font-size: 0.68rem;
    font-weight: 700;
    color: var(--text-muted);
    letter-spacing: 0.05em;
  }

  .viewport {
    flex: 1;
    overflow-y: auto;
    position: relative;
  }

  .spacer {
    position: relative;
    width: 100%;
  }

  .window {
    position: absolute;
    top: 0;
    left: 0;
    right: 0;
    will-change: transform;
  }

  .row {
    border-bottom: 1px solid var(--border);
    font-size: 0.76rem;
  }

  .row:hover {
    background: rgba(255, 255, 255, 0.025);
  }

  .mono {
    font-family: var(--mono);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .muted {
    color: var(--text-muted);
  }

  .cmd {
    color: #e2e8f0;
  }

  .rule {
    color: var(--accent);
  }

  .ts {
    text-align: right;
  }
</style>
