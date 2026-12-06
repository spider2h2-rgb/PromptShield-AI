/**
 * PromptShield AI — JWT API Client (In-Memory Access Token + HttpOnly Refresh Cookie)
 *
 * Security model:
 * - Access token & user object are held strictly in JavaScript memory (no localStorage).
 * - Refresh token is stored in an HttpOnly, SameSite=Lax cookie managed by Django.
 * - Page reloads restore the in-memory access token via CSRF-protected POST /api/auth/token/refresh/.
 */

const LEGACY_TOKEN_KEYS = ['ps_access_token', 'ps_refresh_token', 'ps_user'];
try {
  LEGACY_TOKEN_KEYS.forEach((k) => localStorage.removeItem(k));
} catch (_err) {
  // Ignore storage restrictions
}

const API_BASE = '/api/auth';

let _accessToken = null;
let _currentUser = null;
let _restorePromise = null;

function getCookie(name) {
  if (typeof document === 'undefined' || !document.cookie) return '';
  const prefix = `${name}=`;
  const parts = document.cookie.split(';');
  for (let i = 0; i < parts.length; i += 1) {
    const cookie = parts[i].trim();
    if (cookie.startsWith(prefix)) {
      return decodeURIComponent(cookie.slice(prefix.length));
    }
  }
  return '';
}

function getCsrfToken() {
  return getCookie('csrftoken');
}

const authStorage = {
  getAccess() {
    return _accessToken;
  },
  getRefresh() {
    // Refresh token lives solely in an HttpOnly cookie inaccessible to JS
    return null;
  },
  getUser() {
    return _currentUser;
  },
  setTokens({ access, user }) {
    if (access) _accessToken = access;
    if (user) _currentUser = user;
  },
  clear() {
    _accessToken = null;
    _currentUser = null;
  },
};

let isRefreshing = false;
let refreshWaiters = [];

function notifyWaiters(error, newAccessToken = null) {
  refreshWaiters.forEach(({ resolve, reject }) => {
    if (error) reject(error);
    else resolve(newAccessToken);
  });
  refreshWaiters = [];
}

async function refreshAccessToken() {
  const csrfToken = getCsrfToken();
  const response = await fetch(`${API_BASE}/token/refresh/`, {
    method: 'POST',
    credentials: 'same-origin',
    headers: {
      'Content-Type': 'application/json',
      ...(csrfToken ? { 'X-CSRFToken': csrfToken } : {}),
    },
    body: JSON.stringify({}),
  });

  if (!response.ok) {
    authStorage.clear();
    throw new Error('Refresh token expired or invalid');
  }

  const data = await response.json();
  authStorage.setTokens({ access: data.access });
  return data.access;
}

async function restoreSession() {
  if (_accessToken) return true;
  if (_restorePromise) return _restorePromise;

  _restorePromise = (async () => {
    try {
      const sessionRes = await fetch(`${API_BASE}/session/`, {
        method: 'GET',
        credentials: 'same-origin',
        headers: { Accept: 'application/json' },
      });
      if (!sessionRes.ok) {
        authStorage.clear();
        return false;
      }
      const sessionData = await sessionRes.json();
      if (!sessionData || !sessionData.authenticated) {
        authStorage.clear();
        return false;
      }
      await refreshAccessToken();
      return Boolean(_accessToken);
    } catch (_err) {
      authStorage.clear();
      return false;
    } finally {
      _restorePromise = null;
    }
  })();

  return _restorePromise;
}

/**
 * Core HTTP request helper with JWT request/response interception.
 */
async function apiRequest(url, options = {}, { auth = true, _retry = false } = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const isSafeMethod = method === 'GET' || method === 'HEAD' || method === 'OPTIONS';
  const isFormData = typeof FormData !== 'undefined' && options.body instanceof FormData;
  const csrfToken = !isSafeMethod ? getCsrfToken() : '';

  if (auth && !_accessToken && !_retry) {
    await restoreSession();
  }

  if (auth && !_accessToken) {
    authStorage.clear();
    const path = window.location.pathname;
    if (!path.startsWith('/login') && !path.startsWith('/register') && path !== '/') {
      window.location.replace('/login/');
    }
    const authErr = new Error('Authentication required');
    authErr.status = 401;
    throw authErr;
  }

  const headers = {
    ...(isFormData ? {} : { 'Content-Type': 'application/json' }),
    ...(csrfToken ? { 'X-CSRFToken': csrfToken } : {}),
    ...(options.headers || {}),
  };

  if (auth && _accessToken) {
    headers['Authorization'] = `Bearer ${_accessToken}`;
  }

  const response = await fetch(url, {
    ...options,
    credentials: 'same-origin',
    headers,
  });

  // Handle expired access token (401) by refreshing once via HttpOnly cookie
  if (response.status === 401 && auth && !_retry) {
    if (isRefreshing) {
      return new Promise((resolve, reject) => {
        refreshWaiters.push({ resolve, reject });
      }).then((newAccess) => {
        headers['Authorization'] = `Bearer ${newAccess}`;
        return apiRequest(url, { ...options, headers }, { auth, _retry: true });
      });
    }

    isRefreshing = true;
    try {
      const newAccess = await refreshAccessToken();
      notifyWaiters(null, newAccess);
      headers['Authorization'] = `Bearer ${newAccess}`;
      return await apiRequest(url, { ...options, headers }, { auth, _retry: true });
    } catch (refreshError) {
      notifyWaiters(refreshError, null);
      authStorage.clear();
      const path = window.location.pathname;
      if (!path.startsWith('/login') && !path.startsWith('/register') && path !== '/') {
        window.location.replace('/login/');
      }
      throw refreshError;
    } finally {
      isRefreshing = false;
    }
  }

  let data = null;
  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    data = await response.json();
  }

  if (!response.ok) {
    const err = new Error(extractErrorMessage(data) || `Request failed (${response.status})`);
    err.status = response.status;
    err.data = data;
    throw err;
  }

  return data;
}

function extractErrorMessage(data) {
  if (!data) return null;
  if (typeof data === 'string') return data;
  if (data.detail) return data.detail;
  if (data.message) return data.message;

  const messages = [];
  for (const [field, value] of Object.entries(data)) {
    if (Array.isArray(value)) {
      messages.push(`${field}: ${value.join(' ')}`);
    } else if (typeof value === 'string') {
      messages.push(`${field}: ${value}`);
    }
  }
  return messages.length ? messages.join(' | ') : null;
}

const api = {
  storage: authStorage,
  getCsrfToken,
  restoreSession,

  async register({ username, email, password }) {
    const data = await apiRequest(
      `${API_BASE}/register/`,
      {
        method: 'POST',
        body: JSON.stringify({ username, email, password }),
      },
      { auth: false }
    );
    authStorage.setTokens(data);
    return data;
  },

  async login({ username, password }) {
    const data = await apiRequest(
      `${API_BASE}/login/`,
      {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      },
      { auth: false }
    );
    authStorage.setTokens(data);
    return data;
  },

  async getMe() {
    const user = await apiRequest(`${API_BASE}/me/`, { method: 'GET' }, { auth: true });
    authStorage.setTokens({ user });
    return user;
  },

  async syncSession() {
    return apiRequest(`${API_BASE}/session-sync/`, { method: 'POST', body: JSON.stringify({}) }, { auth: true });
  },

  async pingPresence(status = 'online') {
    return apiRequest(
      `${API_BASE}/presence/`,
      {
        method: 'POST',
        body: JSON.stringify({ status }),
      },
      { auth: true }
    );
  },

  async logout() {
    try {
      await apiRequest(
        `${API_BASE}/logout/`,
        {
          method: 'POST',
          body: JSON.stringify({}),
        },
        { auth: true }
      );
    } finally {
      authStorage.clear();
    }
  },

  // -------------------------------------------------------------------------
  // PromptProject & GuardLoop Red-Teaming APIs (/api/prompts/*)
  // -------------------------------------------------------------------------

  async listPrompts(scope, options = {}) {
    const params = new URLSearchParams();
    if (scope === 'all') params.set('scope', 'all');
    if (options && options.summary) params.set('summary', '1');
    const qs = params.toString();
    const url = qs ? `/api/prompts/?${qs}` : '/api/prompts/';
    return apiRequest(url, { method: 'GET' }, { auth: true });
  },

  async listUpdatedPrompts() {
    return apiRequest('/api/prompts/updated-prompts/', { method: 'GET' }, { auth: true });
  },

  async createPrompt({ title, original_prompt }) {
    return apiRequest(
      '/api/prompts/',
      {
        method: 'POST',
        body: JSON.stringify({ title, original_prompt }),
      },
      { auth: true }
    );
  },

  async getPrompt(id) {
    return apiRequest(`/api/prompts/${id}/`, { method: 'GET' }, { auth: true });
  },

  async deletePrompt(id) {
    return apiRequest(`/api/prompts/${id}/`, { method: 'DELETE' }, { auth: true });
  },

  async optimizePrompt(id, maxRounds = 3) {
    return apiRequest(
      `/api/prompts/${id}/optimize/`,
      {
        method: 'POST',
        body: JSON.stringify({ max_rounds: maxRounds }),
      },
      { auth: true }
    );
  },

  async optimizePromptStream(id, maxRounds = 3, onEvent = () => {}) {
    async function openStream(retry = false) {
      if (!_accessToken && !retry) {
        await restoreSession();
      }
      if (!_accessToken) {
        authStorage.clear();
        window.location.replace('/login/');
        throw new Error('Authentication required');
      }
      const csrfToken = getCsrfToken();
      const res = await fetch(`/api/prompts/${id}/optimize/stream/`, {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json',
          ...(csrfToken ? { 'X-CSRFToken': csrfToken } : {}),
          ...(_accessToken ? { Authorization: `Bearer ${_accessToken}` } : {}),
        },
        body: JSON.stringify({ max_rounds: maxRounds }),
      });

      if (res.status === 401 && !retry) {
        await refreshAccessToken();
        return openStream(true);
      }

      if (!res.ok) {
        let data = null;
        try {
          data = await res.json();
        } catch {}
        throw new Error(extractErrorMessage(data) || `Stream failed (${res.status})`);
      }

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      let finalProject = null;

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const parts = buffer.split('\n\n');
        buffer = parts.pop() || '';

        for (const chunk of parts) {
          const line = chunk.trim();
          if (!line.startsWith('data:')) continue;
          const jsonStr = line.slice(5).trim();
          if (!jsonStr) continue;
          const evt = JSON.parse(jsonStr);
          onEvent(evt);
          if (evt.event === 'error') {
            throw new Error(evt.detail || 'GuardLoop streaming failed.');
          }
          if (evt.event === 'complete') {
            finalProject = evt.project;
          }
        }
      }

      return finalProject;
    }

    return openStream(false);
  },

  async runPlayground(id, testPrompt) {
    return apiRequest(
      `/api/prompts/${id}/playground/`,
      {
        method: 'POST',
        body: JSON.stringify({ test_prompt: testPrompt }),
      },
      { auth: true }
    );
  },

  async getAdminOverview() {
    return apiRequest('/api/prompts/admin/overview/', { method: 'GET' }, { auth: true });
  },

  // -------------------------------------------------------------------------
  // Profile & Security Settings APIs (/api/auth/profile*, /change-password/)
  // -------------------------------------------------------------------------

  async getProfile() {
    const user = await apiRequest(`${API_BASE}/profile/`, { method: 'GET' }, { auth: true });
    authStorage.setTokens({ user });
    return user;
  },

  async updateProfile({ username, email }) {
    const user = await apiRequest(
      `${API_BASE}/profile/`,
      {
        method: 'PATCH',
        body: JSON.stringify({ username, email }),
      },
      { auth: true }
    );
    authStorage.setTokens({ user });
    return user;
  },

  async uploadAvatar(file) {
    const form = new FormData();
    form.append('avatar', file);
    const user = await apiRequest(
      `${API_BASE}/profile/avatar/`,
      {
        method: 'POST',
        body: form,
      },
      { auth: true }
    );
    authStorage.setTokens({ user });
    return user;
  },

  async removeAvatar() {
    const user = await apiRequest(
      `${API_BASE}/profile/avatar/`,
      { method: 'DELETE' },
      { auth: true }
    );
    authStorage.setTokens({ user });
    return user;
  },

  async changePassword({ current_password, new_password, confirm_password }) {
    return apiRequest(
      `${API_BASE}/change-password/`,
      {
        method: 'POST',
        body: JSON.stringify({ current_password, new_password, confirm_password }),
      },
      { auth: true }
    );
  },

  // -------------------------------------------------------------------------
  // Admin Users CRUD APIs (/api/auth/admin/users/*)
  // -------------------------------------------------------------------------

  async adminListUsers() {
    return apiRequest(`${API_BASE}/admin/users/`, { method: 'GET' }, { auth: true });
  },

  async adminCreateUser({ username, email, password, role, is_active }) {
    return apiRequest(
      `${API_BASE}/admin/users/`,
      {
        method: 'POST',
        body: JSON.stringify({ username, email, password, role, is_active }),
      },
      { auth: true }
    );
  },

  async adminUpdateUser(id, payload) {
    return apiRequest(
      `${API_BASE}/admin/users/${id}/`,
      {
        method: 'PATCH',
        body: JSON.stringify(payload),
      },
      { auth: true }
    );
  },

  async adminDeleteUser(id) {
    return apiRequest(`${API_BASE}/admin/users/${id}/`, { method: 'DELETE' }, { auth: true });
  },
};

window.PromptShieldAPI = api;
