/**
 * PromptShield AI — User / Admin Profile & Security Settings Controller
 */
(function () {
  function safeEl(id) {
    return document.getElementById(id);
  }

  async function authFetchJson(url, options) {
    const api = window.PromptShieldAPI;
    const token = api && api.storage ? api.storage.getAccess() : null;
    const csrfToken = api && typeof api.getCsrfToken === 'function' ? api.getCsrfToken() : '';
    const isFormData = typeof FormData !== 'undefined' && options && options.body instanceof FormData;
    const headers = Object.assign(
      isFormData ? {} : { 'Content-Type': 'application/json' },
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

  const profileApi = {
    get() {
      const api = window.PromptShieldAPI;
      if (api && typeof api.getProfile === 'function') return api.getProfile();
      if (api && typeof api.getMe === 'function') return api.getMe();
      return authFetchJson('/api/auth/profile/', { method: 'GET' });
    },
    update(payload) {
      const api = window.PromptShieldAPI;
      if (api && typeof api.updateProfile === 'function') return api.updateProfile(payload);
      return authFetchJson('/api/auth/profile/', { method: 'PATCH', body: JSON.stringify(payload) });
    },
    uploadAvatar(file) {
      const api = window.PromptShieldAPI;
      if (api && typeof api.uploadAvatar === 'function') return api.uploadAvatar(file);
      const form = new FormData();
      form.append('avatar', file);
      return authFetchJson('/api/auth/profile/avatar/', { method: 'POST', body: form });
    },
    removeAvatar() {
      const api = window.PromptShieldAPI;
      if (api && typeof api.removeAvatar === 'function') return api.removeAvatar();
      return authFetchJson('/api/auth/profile/avatar/', { method: 'DELETE' });
    },
    changePassword(payload) {
      const api = window.PromptShieldAPI;
      if (api && typeof api.changePassword === 'function') return api.changePassword(payload);
      return authFetchJson('/api/auth/change-password/', { method: 'POST', body: JSON.stringify(payload) });
    },
  };

  function showBanner(boxId, message, isError) {
    const box = safeEl(boxId);
    if (!box) return;
    box.textContent = message;
    box.className = isError
      ? 'rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300'
      : 'rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-300';
  }

  function formatDate(iso) {
    if (!iso) return '—';
    try {
      return new Date(iso).toLocaleDateString();
    } catch (_err) {
      return '—';
    }
  }

  function renderProfile(user) {
    if (!user) return;
    const isAdmin = user.role === 'admin';
    const isActive = user.is_active !== false;

    const imgEl = safeEl('profile-avatar-img');
    const letterEl = safeEl('profile-avatar-letter');
    letterEl.textContent = (user.username || 'U').charAt(0).toUpperCase();
    if (user.profile_image) {
      imgEl.src = user.profile_image;
      imgEl.classList.remove('hidden');
      letterEl.classList.remove('flex');
      letterEl.classList.add('hidden');
    } else {
      imgEl.removeAttribute('src');
      imgEl.classList.add('hidden');
      letterEl.classList.remove('hidden');
      letterEl.classList.add('flex');
    }

    safeEl('remove-avatar-btn').disabled = !user.profile_image;
    safeEl('profile-summary-name').textContent = user.username || '—';
    safeEl('profile-summary-email').textContent = user.email || '—';

    const roleEl = safeEl('profile-summary-role');
    roleEl.textContent = (user.role || 'user').toUpperCase();
    roleEl.className = isAdmin
      ? 'rounded border border-amber-500/35 bg-amber-500/15 px-2 py-0.5 text-[10px] font-bold uppercase text-amber-300'
      : 'rounded border border-cyan-500/35 bg-cyan-500/15 px-2 py-0.5 text-[10px] font-bold uppercase text-cyan-300';

    const statusEl = safeEl('profile-summary-status');
    statusEl.textContent = isActive ? 'Active' : 'Inactive';
    statusEl.className = isActive
      ? 'rounded-full border border-emerald-500/35 bg-emerald-500/15 px-2.5 py-0.5 text-[10px] font-semibold text-emerald-300'
      : 'rounded-full border border-rose-500/35 bg-rose-500/15 px-2.5 py-0.5 text-[10px] font-semibold text-rose-300';

    safeEl('profile-joined').textContent = formatDate(user.created_at);
    safeEl('profile-last-login').textContent = formatDate(user.last_login);
    safeEl('profile-username').value = user.username || '';
    safeEl('profile-email').value = user.email || '';

    if (window.PromptShieldShell) {
      window.PromptShieldShell.applyUser(user);
    }
  }

  function bindHandlers() {
    const fileInput = safeEl('avatar-file-input');
    const uploadBtn = safeEl('upload-avatar-btn');
    const removeBtn = safeEl('remove-avatar-btn');

    fileInput.addEventListener('change', () => {
      const file = fileInput.files && fileInput.files[0];
      if (!file) return;
      if (file.size > 3 * 1024 * 1024) {
        showBanner('avatar-feedback', 'Image size exceeds 3 MB limit.', true);
        fileInput.value = '';
        return;
      }
      const reader = new FileReader();
      reader.onload = (ev) => {
        const imgEl = safeEl('profile-avatar-img');
        const letterEl = safeEl('profile-avatar-letter');
        imgEl.src = ev.target.result;
        imgEl.classList.remove('hidden');
        letterEl.classList.remove('flex');
        letterEl.classList.add('hidden');
      };
      reader.readAsDataURL(file);
    });

    uploadBtn.addEventListener('click', async () => {
      const file = fileInput.files && fileInput.files[0];
      if (!file) {
        showBanner('avatar-feedback', 'Please select an image file first.', true);
        return;
      }
      uploadBtn.disabled = true;
      uploadBtn.textContent = 'Uploading...';
      try {
        const updated = await profileApi.uploadAvatar(file);
        fileInput.value = '';
        renderProfile(updated);
        showBanner('avatar-feedback', 'Profile photo updated successfully.', false);
      } catch (err) {
        showBanner('avatar-feedback', err.message || 'Failed to upload profile photo.', true);
      } finally {
        uploadBtn.disabled = false;
        uploadBtn.textContent = 'Upload Photo';
      }
    });

    removeBtn.addEventListener('click', async () => {
      removeBtn.disabled = true;
      try {
        const updated = await profileApi.removeAvatar();
        fileInput.value = '';
        renderProfile(updated);
        showBanner('avatar-feedback', 'Profile photo removed.', false);
      } catch (err) {
        removeBtn.disabled = false;
        showBanner('avatar-feedback', err.message || 'Failed to remove photo.', true);
      }
    });

    safeEl('profile-info-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const saveBtn = safeEl('save-info-btn');
      saveBtn.disabled = true;
      saveBtn.textContent = 'Saving...';
      try {
        const updated = await profileApi.update({
          username: safeEl('profile-username').value.trim(),
          email: safeEl('profile-email').value.trim(),
        });
        renderProfile(updated);
        showBanner('info-feedback', 'Account profile updated in database.', false);
      } catch (err) {
        showBanner('info-feedback', err.message || 'Failed to update profile.', true);
      } finally {
        saveBtn.disabled = false;
        saveBtn.textContent = 'Save Profile Changes';
      }
    });

    safeEl('change-password-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const cur = safeEl('current-password').value;
      const nw = safeEl('new-password').value;
      const conf = safeEl('confirm-password').value;
      if (nw !== conf) {
        showBanner('pwd-feedback', 'New password and confirm password do not match.', true);
        return;
      }
      const btn = safeEl('save-pwd-btn');
      btn.disabled = true;
      btn.textContent = 'Updating...';
      try {
        await profileApi.changePassword({
          current_password: cur,
          new_password: nw,
          confirm_password: conf,
        });
        safeEl('change-password-form').reset();
        showBanner('pwd-feedback', 'Password updated securely in database.', false);
      } catch (err) {
        showBanner('pwd-feedback', err.message || 'Failed to update password.', true);
      } finally {
        btn.disabled = false;
        btn.textContent = 'Update Password';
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
      const me = await profileApi.get();
      api.syncSession().catch(() => {});
      bindHandlers();
      renderProfile(me);

      safeEl('auth-gate').classList.add('hidden');
      const shell = safeEl('profile-shell');
      shell.classList.remove('hidden');
      shell.classList.add('flex');

      function focusPasswordSectionIfHashed() {
        if (window.location.hash !== '#change-password') return;
        const pwdSection = safeEl('change-password');
        const curInput = safeEl('current-password');
        if (pwdSection) {
          pwdSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }
        if (curInput) {
          window.setTimeout(() => curInput.focus(), 250);
        }
      }

      focusPasswordSectionIfHashed();
      window.addEventListener('hashchange', focusPasswordSectionIfHashed);
    } catch (_err) {
      api.storage.clear();
      window.location.replace('/login/');
    }
  })();
})();
