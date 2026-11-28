/**
 * PromptShield AI — JWT API Client (Fetch-based with Axios-style interceptors)
 *
 * Features:
 * - Automatically attaches `Authorization: Bearer <access_token>` to requests
 * - Automatically refreshes expired access tokens via POST /api/auth/token/refresh/
 * - Handles refresh token rotation (saves new refresh token if returned)
 * - Queues concurrent 401 requests during an active refresh
 * - Redirects to /login/ if session cannot be refreshed
 */

const TOKEN_KEYS = {
  ACCESS: 'ps_access_token',
  REFRESH: 'ps_refresh_token',
  USER: 'ps_user',
};

const API_BASE = '/api/auth';

const authStorage = {
  getAccess() {
    return localStorage.getItem(TOKEN_KEYS.ACCESS);
  },
  getRefresh() {
    return localStorage.getItem(TOKEN_KEYS.REFRESH);
  },
  getUser() {
    try {
      const raw = localStorage.getItem(TOKEN_KEYS.USER);
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  },
  setTokens({ access, refresh, user }) {
    if (access) localStorage.setItem(TOKEN_KEYS.ACCESS, access);
    if (refresh) localStorage.setItem(TOKEN_KEYS.REFRESH, refresh);
    if (user) localStorage.setItem(TOKEN_KEYS.USER, JSON.stringify(user));
  },
  clear() {
    localStorage.removeItem(TOKEN_KEYS.ACCESS);
    localStorage.removeItem(TOKEN_KEYS.REFRESH);
    localStorage.removeItem(TOKEN_KEYS.USER);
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
  const refresh = authStorage.getRefresh();
  if (!refresh) {
    throw new Error('No refresh token available');
  }

  const response = await fetch(`${API_BASE}/token/refresh/`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ refresh }),
  });

  if (!response.ok) {
    authStorage.clear();
    throw new Error('Refresh token expired or blacklisted');
  }

  const data = await response.json();
  authStorage.setTokens({
    access: data.access,
    refresh: data.refresh || refresh, // Handle rotated refresh token
  });
  return data.access;
}

/**
 * Core HTTP request helper with JWT request/response interception.
 */
async function apiRequest(url, options = {}, { auth = true, _retry = false } = {}) {
  const isFormData = typeof FormData !== 'undefined' && options.body instanceof FormData;
  const headers = {
    ...(isFormData ? {} : { 'Content-Type': 'application/json' }),
    ...(options.headers || {}),
  };

  if (auth) {
    const access = authStorage.getAccess();
    if (access) {
      headers['Authorization'] = `Bearer ${access}`;
    }
  }

  const response = await fetch(url, { ...options, headers });

  // Handle expired access token (401) by refreshing once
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
      if (!window.location.pathname.startsWith('/login')) {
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

  // Flatten DRF field validation errors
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
    const refresh = authStorage.getRefresh();
    try {
      if (refresh && authStorage.getAccess()) {
        await apiRequest(
          `${API_BASE}/logout/`,
          {
            method: 'POST',
            body: JSON.stringify({ refresh }),
          },
          { auth: true }
        );
      }
    } finally {
      authStorage.clear();
    }
  },

  // -------------------------------------------------------------------------
  // PromptProject & GuardLoop Red-Teaming APIs (/api/prompts/*)
  // -------------------------------------------------------------------------

  async listPrompts(scope) {
    const url = scope === 'all' ? '/api/prompts/?scope=all' : '/api/prompts/';
    return apiRequest(url, { method: 'GET' }, { auth: true });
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
      const access = authStorage.getAccess();
      const res = await fetch(`/api/prompts/${id}/optimize/stream/`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(access ? { Authorization: `Bearer ${access}` } : {}),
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
