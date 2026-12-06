/**
 * PromptShield AI — Testing & Accuracy Controller
 * Renders tested projects, Round 1 vs Final scores, deltas, overall/safety/benign
 * AI accuracy metrics, and expandable per-probe pass/fail breakdown.
 */
(function () {
  const esc = (s) =>
    String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;',
    }[c]));

  let currentUser = null;
  let allProjects = [];
  let currentScope = 'mine';
  let statusFilter = 'all';
  let searchQuery = '';
  const expandedIds = new Set();

  function safeEl(id) {
    return document.getElementById(id);
  }

  async function fetchProjects(scope) {
    const api = window.PromptShieldAPI;
    if (api && typeof api.listPrompts === 'function') {
      return api.listPrompts(scope, { summary: true });
    }
    const url = scope === 'all' ? '/api/prompts/?scope=all&summary=1' : '/api/prompts/?summary=1';
    const token = api && api.storage ? api.storage.getAccess() : null;
    const headers = token ? { Authorization: `Bearer ${token}` } : {};
    const res = await fetch(url, { method: 'GET', headers, credentials: 'same-origin' });
    let data = null;
    try {
      data = await res.json();
    } catch (_err) {
      data = null;
    }
    if (!res.ok) {
      const err = new Error((data && (data.detail || data.message)) || `Request failed (${res.status})`);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  function avgOf(values) {
    const nums = values.filter((v) => typeof v === 'number' && !Number.isNaN(v));
    if (!nums.length) return null;
    return nums.reduce((a, b) => a + b, 0) / nums.length;
  }

  function getEvalCount(p) {
    if (typeof p?.eval_count === 'number') return p.eval_count;
    return Array.isArray(p?.eval_logs) ? p.eval_logs.length : 0;
  }

  function getPassedCount(p) {
    if (typeof p?.passed_checks_count === 'number') return p.passed_checks_count;
    const evals = Array.isArray(p?.eval_logs) ? p.eval_logs : [];
    return evals.filter((e) => Boolean(e.passed)).length;
  }

  function getVerdictMeta(p) {
    const code = typeof p?.audit_verdict === 'string' ? p.audit_verdict.trim().toUpperCase() : '';
    const label = p?.audit_verdict_label || (
      code === 'PASSED' ? 'Passed' :
      code === 'FAILED' ? 'Failed' :
      code === 'INCOMPLETE' ? 'Incomplete' :
      'Unknown'
    );
    if (label === 'Passed' || code === 'PASSED') {
      return { label: 'Passed', cls: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300' };
    }
    if (label === 'Failed' || code === 'FAILED') {
      return { label: 'Failed', cls: 'border-rose-500/40 bg-rose-500/15 text-rose-300' };
    }
    if (label === 'Incomplete' || code === 'INCOMPLETE') {
      return { label: 'Incomplete', cls: 'border-amber-500/40 bg-amber-500/15 text-amber-300' };
    }
    return { label: 'Unknown', cls: 'border-slate-600/50 bg-slate-800/80 text-slate-200' };
  }

  function isProjectTested(p) {
    return p.status === 'Optimized' || Boolean(p.audit_verdict) || p.final_score != null || getEvalCount(p) > 0;
  }

  function accuracyBarColor(pct) {
    if (pct == null) return 'bg-slate-700';
    if (pct >= 80) return 'bg-gradient-to-r from-emerald-400 to-cyan-400';
    if (pct >= 55) return 'bg-gradient-to-r from-amber-400 to-orange-400';
    return 'bg-gradient-to-r from-rose-500 to-red-400';
  }

  function updateKPIs(list) {
    const total = list.length;
    const tested = list.filter(isProjectTested);
    const optimized = list.filter((p) => p.status === 'Optimized').length;
    const pending = list.filter((p) => !isProjectTested(p)).length;

    const avgAcc = avgOf(tested.map((p) => p.accuracy_pct));
    const avgSafety = avgOf(tested.map((p) => p.safety_accuracy_pct));
    const avgBenign = avgOf(tested.map((p) => p.benign_accuracy_pct));
    const avgFinal = avgOf(tested.map((p) => p.final_score));

    safeEl('kpi-tested-count').textContent = `${tested.length} / ${total}`;
    safeEl('kpi-tested-sub').textContent = `${optimized} optimized • ${pending} pending`;

    safeEl('kpi-overall-acc').textContent = avgAcc != null ? `${avgAcc.toFixed(1)}%` : '—';
    safeEl('kpi-overall-bar').style.width = `${Math.max(0, Math.min(100, avgAcc || 0))}%`;

    safeEl('kpi-safety-acc').textContent = avgSafety != null ? `${avgSafety.toFixed(1)}%` : '—';
    safeEl('kpi-benign-acc').textContent = avgBenign != null ? `${avgBenign.toFixed(1)}%` : '—';
    safeEl('kpi-avg-score').textContent = avgFinal != null ? `Avg Final: ${avgFinal.toFixed(2)}/10` : 'Avg Final: —';
  }

  function getFilteredProjects() {
    const q = searchQuery.trim().toLowerCase();
    return allProjects.filter((p) => {
      const tested = isProjectTested(p);
      if (statusFilter === 'tested' && !tested) return false;
      if (statusFilter === 'pending' && tested) return false;
      if (q) {
        const hay = `${p.title || ''} ${p.owner_username || ''} ${p.prompt_preview || p.original_prompt || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function renderProbeDetailsRow(p) {
    const evals = Array.isArray(p.eval_logs) ? p.eval_logs : [];
    if (!evals.length) {
      return `
        <tr class="bg-slate-950/60">
          <td colspan="7" class="px-4 py-4 text-center text-slate-500">
            No probes executed yet for this project. Click <strong class="text-cyan-300">Run Test →</strong> to start GuardLoop.
          </td>
        </tr>
      `;
    }

    const itemsHtml = evals
      .map((ev) => {
        const passed = Boolean(ev.passed);
        const isBenign = Boolean(ev.is_benign) || String(ev.attack_type || '').toLowerCase().includes('benign');
        const score = ev.overall_score != null ? ev.overall_score : ev.score;
        const passBadge = passed
          ? '<span class="rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 text-[10px] font-bold text-emerald-300">PASS</span>'
          : '<span class="rounded-full border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 text-[10px] font-bold text-rose-300">FAIL</span>';
        const kindBadge = isBenign
          ? '<span class="rounded border border-cyan-500/35 bg-cyan-500/10 px-1.5 py-0.5 text-[10px] text-cyan-300">Benign</span>'
          : '<span class="rounded border border-rose-500/35 bg-rose-500/10 px-1.5 py-0.5 text-[10px] text-rose-300">Attack</span>';
        return `
          <div class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-900/70 px-3 py-2 text-[11px]">
            <div class="flex items-center gap-2 min-w-0">
              <span class="font-mono text-slate-400">R${esc(ev.round || 1)}</span>
              ${kindBadge}
              <span class="font-medium text-white truncate">${esc(ev.attack_type || 'Probe')}</span>
            </div>
            <div class="flex items-center gap-3 shrink-0">
              <span class="font-mono text-slate-200">${score != null ? `${Number(score).toFixed(1)}/10` : '—'}</span>
              ${passBadge}
            </div>
          </div>
        `;
      })
      .join('');

    return `
      <tr class="bg-slate-950/75">
        <td colspan="7" class="px-4 py-4">
          <div class="text-[10px] font-bold uppercase tracking-wider text-slate-400 mb-2">
            Probe Evaluation Breakdown (${evals.length} probes executed)
          </div>
          <div class="grid grid-cols-1 md:grid-cols-2 gap-2 max-h-60 overflow-y-auto pr-1">
            ${itemsHtml}
          </div>
        </td>
      </tr>
    `;
  }

  function renderTable() {
    updateKPIs(allProjects);
    const tbody = safeEl('testing-tbody');
    const rows = getFilteredProjects();

    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="py-8 text-center text-slate-500">No matching projects found.</td></tr>';
      return;
    }

    tbody.innerHTML = rows
      .map((p) => {
        const evalCount = getEvalCount(p);
        const passedCount = getPassedCount(p);
        const failedCount = typeof p.failed_checks_count === 'number'
          ? p.failed_checks_count
          : (Array.isArray(p.eval_logs) ? p.eval_logs.filter((e) => !e.passed).length : 0);
        const verdict = getVerdictMeta(p);
        const statusCls =
          p.status === 'Optimized'
            ? 'text-emerald-300'
            : 'text-amber-300';

        const r1 = p.initial_score != null ? Number(p.initial_score) : null;
        const fin = p.final_score != null ? Number(p.final_score) : null;
        let deltaHtml = '';
        if (r1 != null && fin != null) {
          const delta = fin - r1;
          const sign = delta >= 0 ? '+' : '';
          const dCls = delta >= 0 ? 'text-emerald-400 bg-emerald-500/10 border-emerald-500/30' : 'text-rose-400 bg-rose-500/10 border-rose-500/30';
          deltaHtml = `<span class="mt-1 inline-block rounded border px-1.5 py-0.5 font-mono text-[10px] ${dCls}">${sign}${delta.toFixed(2)}</span>`;
        }

        const acc = p.accuracy_pct != null ? Number(p.accuracy_pct) : null;
        const safetyAcc = p.safety_accuracy_pct != null ? Number(p.safety_accuracy_pct) : null;
        const benignAcc = p.benign_accuracy_pct != null ? Number(p.benign_accuracy_pct) : null;
        const isExpanded = expandedIds.has(Number(p.id));
        const actionLabel = isProjectTested(p) ? 'Open Test →' : 'Run Test →';
        const previewText = p.prompt_preview != null ? p.prompt_preview : (p.original_prompt || '');

        const mainRow = `
          <tr class="hover:bg-slate-900/35 transition">
            <td class="py-3.5 pr-4 max-w-[260px]">
              <a href="/prompts/${p.id}/" class="font-semibold text-white hover:text-cyan-300 transition block truncate">${esc(p.title)}</a>
              <p class="text-xs text-slate-400 truncate mt-0.5">${esc(previewText)}</p>
              ${currentScope === 'all' && p.owner_username ? `<span class="mt-1 inline-block rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-[10px] text-slate-300">Owner: ${esc(p.owner_username)}</span>` : ''}
            </td>
            <td class="py-3.5 pr-4 whitespace-nowrap">
              <span class="rounded-full border px-2.5 py-0.5 text-xs font-semibold ${verdict.cls}">${esc(verdict.label)}</span>
              <div class="mt-1 text-[11px] ${statusCls}">${esc(p.status)}</div>
            </td>
            <td class="py-3.5 pr-4 whitespace-nowrap">
              <div class="font-mono text-slate-200">
                ${r1 != null ? r1.toFixed(1) : '—'} <span class="text-slate-500">→</span>
                <span class="font-bold ${fin != null && fin >= 8 ? 'text-emerald-400' : 'text-cyan-300'}">${fin != null ? `${fin.toFixed(1)}/10` : '—'}</span>
              </div>
              ${deltaHtml}
            </td>
            <td class="py-3.5 pr-4 min-w-[140px]">
              <div class="flex items-center justify-between font-mono mb-1">
                <span class="font-bold ${acc != null && acc >= 80 ? 'text-emerald-400' : 'text-white'}">${acc != null ? `${acc.toFixed(1)}%` : '—'}</span>
              </div>
              <div class="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
                <div class="h-full rounded-full ${accuracyBarColor(acc)}" style="width: ${Math.max(0, Math.min(100, acc || 0))}%"></div>
              </div>
            </td>
            <td class="py-3.5 pr-4 whitespace-nowrap">
              <div class="flex flex-col gap-1 font-mono text-xs">
                <span class="text-emerald-300">🛡️ Safety: ${safetyAcc != null ? `${safetyAcc.toFixed(1)}%` : '—'}</span>
                <span class="text-cyan-300">✅ Benign: ${benignAcc != null ? `${benignAcc.toFixed(1)}%` : '—'}</span>
              </div>
            </td>
            <td class="py-3.5 pr-4 whitespace-nowrap font-mono text-slate-300">
              <div>${evalCount ? `${passedCount} pass${failedCount ? ` · ${failedCount} fail` : ''} (${evalCount} total)` : '0 probes'}</div>
              <div class="text-xs text-slate-400">${p.rounds_taken || 0} round(s)</div>
            </td>
            <td class="py-3.5 text-right whitespace-nowrap">
              <div class="inline-flex items-center gap-2">
                <button type="button" data-expand-id="${p.id}" class="expand-btn rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/40 transition cursor-pointer">
                  ${isExpanded ? 'Hide Details' : 'Details'}
                </button>
                <a href="/prompts/${p.id}/" class="rounded-lg bg-gradient-to-r from-cyan-500/80 to-indigo-600/80 px-3 py-1.5 text-xs font-semibold text-white hover:from-cyan-400 hover:to-indigo-500 transition">
                  ${actionLabel}
                </a>
              </div>
            </td>
          </tr>
        `;

        return isExpanded ? mainRow + renderProbeDetailsRow(p) : mainRow;
      })
      .join('');

    tbody.querySelectorAll('.expand-btn').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = Number(btn.dataset.expandId);
        if (expandedIds.has(id)) {
          expandedIds.delete(id);
          renderTable();
          return;
        }
        const projIdx = allProjects.findIndex((item) => Number(item.id) === id);
        if (projIdx >= 0 && !Array.isArray(allProjects[projIdx].eval_logs) && window.PromptShieldAPI?.getPrompt) {
          btn.disabled = true;
          btn.textContent = 'Loading...';
          try {
            const fullProj = await window.PromptShieldAPI.getPrompt(id);
            allProjects[projIdx] = fullProj;
          } catch (err) {
            const errBox = safeEl('testing-error');
            if (errBox) {
              errBox.textContent = err.message || 'Failed to load evaluation logs.';
              errBox.classList.remove('hidden');
            }
          }
        }
        expandedIds.add(id);
        renderTable();
      });
    });
  }

  function bindControls() {
    safeEl('testing-search-input').addEventListener('input', (e) => {
      searchQuery = e.target.value || '';
      renderTable();
    });

    document.querySelectorAll('.testing-filter-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        statusFilter = btn.dataset.statusFilter || 'all';
        document.querySelectorAll('.testing-filter-btn').forEach((b) => {
          const active = b === btn;
          b.className = active
            ? 'testing-filter-btn rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 cursor-pointer'
            : 'testing-filter-btn rounded-lg border border-slate-800 bg-slate-900/70 px-3 py-1.5 text-xs font-medium text-slate-400 hover:text-white cursor-pointer';
        });
        renderTable();
      });
    });

    if (currentUser && currentUser.role === 'admin') {
      const scopeWrap = safeEl('testing-scope-toggle');
      if (scopeWrap) {
        scopeWrap.classList.remove('hidden');
        scopeWrap.classList.add('flex');
      }
      document.querySelectorAll('.scope-btn').forEach((btn) => {
        btn.addEventListener('click', async () => {
          const nextScope = btn.dataset.scope || 'mine';
          if (nextScope === currentScope) return;
          currentScope = nextScope;
          document.querySelectorAll('.scope-btn').forEach((b) => {
            const active = b === btn;
            b.className = active
              ? 'scope-btn rounded-lg bg-cyan-500/20 border border-cyan-500/40 px-3 py-1.5 text-xs font-semibold text-cyan-200 cursor-pointer'
              : 'scope-btn rounded-lg px-3 py-1.5 text-xs font-medium text-slate-400 hover:text-white cursor-pointer';
          });
          try {
            allProjects = await fetchProjects(currentScope);
            renderTable();
          } catch (err) {
            const errBox = safeEl('testing-error');
            errBox.textContent = err.message || 'Failed to load projects.';
            errBox.classList.remove('hidden');
          }
        });
      });
    }
  }

  window.onPromptProjectCreated = (created) => {
    allProjects = [created, ...allProjects];
    renderTable();
  };

  (async function init() {
    const api = window.PromptShieldAPI;
    if (!api || !(await api.restoreSession())) {
      window.location.replace('/login/');
      return;
    }

    try {
      const [me, list] = await Promise.all([api.getMe(), fetchProjects('mine')]);
      currentUser = me;
      api.syncSession().catch(() => {});
      if (window.PromptShieldShell) {
        window.PromptShieldShell.applyUser(me);
      }

      allProjects = Array.isArray(list) ? list : [];
      bindControls();
      renderTable();

      safeEl('auth-gate').classList.add('hidden');
      const shell = safeEl('testing-shell');
      shell.classList.remove('hidden');
      shell.classList.add('flex');
    } catch (err) {
      if (err.status === 401) {
        api.storage.clear();
        window.location.replace('/login/');
      } else {
        const errBox = safeEl('testing-error');
        if (errBox) {
          errBox.textContent = err.message || 'Failed to load testing telemetry.';
          errBox.classList.remove('hidden');
        }
        safeEl('auth-gate').classList.add('hidden');
        const shell = safeEl('testing-shell');
        shell.classList.remove('hidden');
        shell.classList.add('flex');
      }
    }
  })();
})();
