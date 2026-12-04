/**
 * PromptShield AI — Admin Users Management (CRUD) Controller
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

  let currentAdmin = null;
  let allUsers = [];
  let statusFilter = 'all';
  let searchQuery = '';

  function safeEl(id) {
    return document.getElementById(id);
  }

  async function authFetchJson(url, options) {
    const api = window.PromptShieldAPI;
    const token = api && api.storage ? api.storage.getAccess() : null;
    const csrfToken = api && typeof api.getCsrfToken === 'function' ? api.getCsrfToken() : '';
    const headers = Object.assign(
      { 'Content-Type': 'application/json' },
      csrfToken ? { 'X-CSRFToken': csrfToken } : {},
      token ? { Authorization: `Bearer ${token}` } : {},
      (options && options.headers) || {}
    );
    const res = await fetch(url, Object.assign({ credentials: 'same-origin' }, options || {}, { headers }));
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

  const usersApi = {
    list() {
      const api = window.PromptShieldAPI;
      if (api && typeof api.adminListUsers === 'function') return api.adminListUsers();
      return authFetchJson('/api/auth/admin/users/', { method: 'GET' });
    },
    create(payload) {
      const api = window.PromptShieldAPI;
      if (api && typeof api.adminCreateUser === 'function') return api.adminCreateUser(payload);
      return authFetchJson('/api/auth/admin/users/', { method: 'POST', body: JSON.stringify(payload) });
    },
    update(id, payload) {
      const api = window.PromptShieldAPI;
      if (api && typeof api.adminUpdateUser === 'function') return api.adminUpdateUser(id, payload);
      return authFetchJson(`/api/auth/admin/users/${id}/`, { method: 'PATCH', body: JSON.stringify(payload) });
    },
    remove(id) {
      const api = window.PromptShieldAPI;
      if (api && typeof api.adminDeleteUser === 'function') return api.adminDeleteUser(id);
      return authFetchJson(`/api/auth/admin/users/${id}/`, { method: 'DELETE' });
    },
  };

  function showFeedback(message, isError) {
    const box = safeEl('users-feedback');
    if (!box) return;
    box.textContent = message;
    box.className = isError
      ? 'rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300'
      : 'rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-300';
  }

  function formatDate(isoStr) {
    if (!isoStr) return '—';
    try {
      return new Date(isoStr).toLocaleDateString();
    } catch (_err) {
      return '—';
    }
  }

  function updateKPIs() {
    const usersOnly = allUsers.filter((u) => u.role !== 'admin');
    const total = usersOnly.length;
    const activeCount = usersOnly.filter((u) => u.is_active !== false).length;
    const inactiveCount = total - activeCount;
    const onlineCount = usersOnly.filter((u) => Boolean(u.is_online)).length;

    safeEl('kpi-total-users').textContent = total;
    safeEl('kpi-active-users').textContent = activeCount;
    safeEl('kpi-inactive-users').textContent = inactiveCount;
    const onlineEl = safeEl('kpi-online-users');
    if (onlineEl) onlineEl.textContent = onlineCount;
  }

  function getFilteredUsers() {
    const q = searchQuery.trim().toLowerCase();
    return allUsers.filter((u) => {
      if (u.role === 'admin') return false;
      const isActive = u.is_active !== false;
      if (statusFilter === 'active' && !isActive) return false;
      if (statusFilter === 'inactive' && isActive) return false;
      if (q) {
        const hay = `${u.username || ''} ${u.email || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function renderTable() {
    updateKPIs();
    const tbody = safeEl('crud-users-tbody');
    const rows = getFilteredUsers();
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="py-6 text-center text-slate-500">No matching users found.</td></tr>';
      return;
    }

    tbody.innerHTML = rows
      .map((u) => {
        const isSelf = currentAdmin && Number(u.id) === Number(currentAdmin.id);
        const isActive = u.is_active !== false;
        const isOnline = isSelf ? navigator.onLine !== false : Boolean(u.is_online);
        const ledCls = isOnline ? 'ps-status-light-on' : 'ps-status-light-off';
        const presenceTitle = isOnline ? 'Online' : 'Offline';
        const avatarInner = u.profile_image
          ? `<img src="${esc(u.profile_image)}" alt="${esc(u.username)}" class="h-8 w-8 rounded-lg object-cover border border-cyan-500/35 shrink-0" />`
          : `<span class="flex h-8 w-8 items-center justify-center rounded-lg bg-gradient-to-br from-cyan-500/80 to-indigo-600/80 text-xs font-bold text-white shrink-0">${esc((u.username || 'U').charAt(0).toUpperCase())}</span>`;
        const avatar = `<span class="relative inline-flex shrink-0">${avatarInner}<span title="${presenceTitle}" aria-label="${presenceTitle}" class="${ledCls} absolute -bottom-0.5 -right-0.5 h-2.5 w-2.5 rounded-full ring-2 ring-[#0b101e]"></span></span>`;
        const presenceSub = isOnline
          ? '<span class="inline-flex items-center gap-1 text-[10px] font-medium text-emerald-400">Online</span>'
          : '<span class="inline-flex items-center gap-1 text-[10px] font-medium text-slate-500">Offline</span>';

        const roleCls = u.role === 'admin'
          ? 'bg-amber-500/15 text-amber-300 border-amber-500/30'
          : 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30';

        const statusBtn = isSelf
          ? `<span class="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/35 bg-emerald-500/15 px-2.5 py-1 text-[10px] font-semibold text-emerald-300"><span class="h-1.5 w-1.5 rounded-full bg-emerald-400"></span>Active (You)</span>`
          : `<button type="button" data-toggle-id="${u.id}" class="toggle-status-btn inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[10px] font-semibold transition cursor-pointer ${
              isActive
                ? 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300 hover:bg-emerald-500/25'
                : 'border-rose-500/35 bg-rose-500/15 text-rose-300 hover:bg-rose-500/25'
            }"><span class="h-1.5 w-1.5 rounded-full ${isActive ? 'bg-emerald-400' : 'bg-rose-400'}"></span>${isActive ? 'Active' : 'Inactive'}</button>`;

        const delBtn = isSelf
          ? ''
          : `<button type="button" data-del-id="${u.id}" class="delete-user-btn rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1 text-[11px] text-slate-400 hover:border-rose-500/50 hover:bg-rose-500/10 hover:text-rose-300 transition cursor-pointer">Delete</button>`;

        return `
          <tr>
            <td class="py-3 pr-4">
              <div class="flex items-center gap-2.5">
                ${avatar}
                <div class="leading-tight">
                  <span class="block font-semibold text-white">${esc(u.username)}${isSelf ? ' <span class="text-[10px] text-cyan-400">(You)</span>' : ''}</span>
                  ${presenceSub}
                </div>
              </div>
            </td>
            <td class="py-3 pr-4 text-slate-300">${esc(u.email)}</td>
            <td class="py-3 pr-4"><span class="rounded border px-2 py-0.5 text-[10px] font-bold uppercase ${roleCls}">${esc(u.role)}</span></td>
            <td class="py-3 pr-4">${statusBtn}</td>
            <td class="py-3 pr-4 font-mono text-slate-200">${u.project_count || 0}</td>
            <td class="py-3 pr-4 text-slate-400">${formatDate(u.created_at)}</td>
            <td class="py-3 pr-4 text-slate-400">${formatDate(u.last_login)}</td>
            <td class="py-3 text-right">
              <div class="inline-flex items-center gap-2">
                <button type="button" data-edit-id="${u.id}" class="edit-user-btn rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-cyan-200 hover:border-cyan-500/50 hover:bg-cyan-500/10 transition cursor-pointer">Edit</button>
                ${delBtn}
              </div>
            </td>
          </tr>
        `;
      })
      .join('');

    tbody.querySelectorAll('.toggle-status-btn').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = Number(btn.dataset.toggleId);
        const user = allUsers.find((u) => Number(u.id) === id);
        if (!user) return;
        const nextActive = !(user.is_active !== false);
        btn.disabled = true;
        try {
          const updated = await usersApi.update(id, { is_active: nextActive });
          allUsers = allUsers.map((u) => (Number(u.id) === id ? updated : u));
          renderTable();
          showFeedback(`User "${updated.username}" marked ${updated.is_active ? 'Active' : 'Inactive'} in database.`, false);
        } catch (err) {
          btn.disabled = false;
          showFeedback(err.message || 'Failed to update status.', true);
        }
      });
    });

    tbody.querySelectorAll('.edit-user-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const id = Number(btn.dataset.editId);
        const user = allUsers.find((u) => Number(u.id) === id);
        if (user) openUserModal(user);
      });
    });

    tbody.querySelectorAll('.delete-user-btn').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = Number(btn.dataset.delId);
        const user = allUsers.find((u) => Number(u.id) === id);
        if (!user) return;
        if (!window.confirm(`Delete user "${user.username}" and all their projects permanently?`)) return;
        btn.disabled = true;
        try {
          await usersApi.remove(id);
          allUsers = allUsers.filter((u) => Number(u.id) !== id);
          renderTable();
          showFeedback(`User "${user.username}" deleted from database.`, false);
        } catch (err) {
          btn.disabled = false;
          showFeedback(err.message || 'Failed to delete user.', true);
        }
      });
    });
  }

  function openUserModal(user) {
    const modal = safeEl('user-crud-modal');
    const errBox = safeEl('user-modal-error');
    const isEdit = Boolean(user && user.id);

    errBox.classList.add('hidden');
    safeEl('crud-user-id').value = isEdit ? String(user.id) : '';
    safeEl('user-modal-title').textContent = isEdit ? `Edit User: ${user.username}` : 'Add New User';
    safeEl('crud-username').value = isEdit ? user.username : '';
    safeEl('crud-email').value = isEdit ? user.email : '';
    safeEl('crud-role').value = isEdit ? user.role : 'user';
    safeEl('crud-is-active').checked = isEdit ? user.is_active !== false : true;
    safeEl('crud-password').value = '';
    safeEl('crud-password').required = !isEdit;
    safeEl('crud-password-hint').textContent = isEdit ? '(leave blank to keep unchanged)' : '(required, min 8 chars)';

    modal.classList.remove('hidden');
    modal.classList.add('flex');
    safeEl('crud-username').focus();
  }

  function closeUserModal() {
    const modal = safeEl('user-crud-modal');
    modal.classList.add('hidden');
    modal.classList.remove('flex');
  }

  function initControls() {
    safeEl('open-add-user-btn').addEventListener('click', () => openUserModal(null));
    safeEl('close-user-modal-btn').addEventListener('click', closeUserModal);
    safeEl('cancel-user-modal-btn').addEventListener('click', closeUserModal);
    safeEl('user-crud-modal').addEventListener('click', (e) => {
      if (e.target === safeEl('user-crud-modal')) closeUserModal();
    });

    safeEl('users-search-input').addEventListener('input', (e) => {
      searchQuery = e.target.value || '';
      renderTable();
    });

    document.querySelectorAll('.status-filter-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        statusFilter = btn.dataset.statusFilter || 'all';
        document.querySelectorAll('.status-filter-btn').forEach((b) => {
          const active = b === btn;
          b.className = active
            ? 'status-filter-btn rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 cursor-pointer'
            : 'status-filter-btn rounded-lg border border-slate-800 bg-slate-900/70 px-3 py-1.5 text-xs font-medium text-slate-400 hover:text-white cursor-pointer';
        });
        renderTable();
      });
    });

    safeEl('user-crud-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errBox = safeEl('user-modal-error');
      const saveBtn = safeEl('save-user-btn');
      const idRaw = safeEl('crud-user-id').value;
      const isEdit = Boolean(idRaw);

      errBox.classList.add('hidden');
      saveBtn.disabled = true;
      saveBtn.textContent = isEdit ? 'Saving...' : 'Creating...';

      const payload = {
        username: safeEl('crud-username').value.trim(),
        email: safeEl('crud-email').value.trim(),
        role: safeEl('crud-role').value,
        is_active: safeEl('crud-is-active').checked,
      };
      const pwd = safeEl('crud-password').value;
      if (pwd || !isEdit) {
        payload.password = pwd;
      }

      try {
        if (isEdit) {
          const updated = await usersApi.update(Number(idRaw), payload);
          allUsers = allUsers.map((u) => (Number(u.id) === Number(idRaw) ? updated : u));
          if (currentAdmin && Number(updated.id) === Number(currentAdmin.id) && window.PromptShieldShell) {
            currentAdmin = updated;
            window.PromptShieldShell.applyUser(updated);
          }
          showFeedback(`User "${updated.username}" updated in database.`, false);
        } else {
          const created = await usersApi.create(payload);
          allUsers = [created, ...allUsers];
          showFeedback(`User "${created.username}" created in database.`, false);
        }
        closeUserModal();
        renderTable();
      } catch (err) {
        errBox.textContent = err.message || 'Operation failed.';
        errBox.classList.remove('hidden');
      } finally {
        saveBtn.disabled = false;
        saveBtn.textContent = 'Save User';
      }
    });
  }

  (async function init() {
    const api = window.PromptShieldAPI;
    const ok = await api.restoreSession();
    if (!ok) {
      window.location.replace('/login/');
      return;
    }

    try {
      const me = await api.getMe();
      currentAdmin = me;
      api.syncSession().catch(() => {});
      if (window.PromptShieldShell) {
        window.PromptShieldShell.applyUser(me);
      }

      if (me.role !== 'admin') {
        safeEl('auth-gate').classList.add('hidden');
        const deniedEl = safeEl('access-denied');
        deniedEl.classList.remove('hidden');
        deniedEl.classList.add('flex');
        return;
      }

      allUsers = (await usersApi.list()).filter((u) => u.role !== 'admin');
      initControls();
      renderTable();

      safeEl('auth-gate').classList.add('hidden');
      const shell = safeEl('admin-users-shell');
      shell.classList.remove('hidden');
      shell.classList.add('flex');

      // Re-render online/offline LED immediately if browser connection toggles
      window.addEventListener('online', renderTable);
      window.addEventListener('offline', renderTable);

      // Refresh multi-user online/offline presence every 20 seconds
      window.setInterval(async () => {
        if (document.hidden || navigator.onLine === false) return;
        try {
          allUsers = (await usersApi.list()).filter((u) => u.role !== 'admin');
          renderTable();
        } catch (_e) {
          // Keep current view if offline or transient error
        }
      }, 20000);
    } catch (err) {
      if (err.status === 401) {
        api.storage.clear();
        window.location.replace('/login/');
      } else {
        safeEl('auth-gate').classList.add('hidden');
        safeEl('denied-msg').textContent = err.message || 'Access denied.';
        const deniedEl = safeEl('access-denied');
        deniedEl.classList.remove('hidden');
        deniedEl.classList.add('flex');
      }
    }
  })();
})();
