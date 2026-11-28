/**
 * PromptShield AI — Unified Shell Controller
 * Handles responsive sidebar drawer, account dropdown, live JWT auth state sync,
 * and shared sidebar telemetry updates across all pages.
 */
(function () {
  function safeEl(id) {
    return document.getElementById(id);
  }

  function initSidebarDrawer() {
    const toggleBtn = safeEl('mobile-sidebar-toggle');
    const closeBtn = safeEl('sidebar-close-btn');
    const sidebar = safeEl('workspace-sidebar');
    const backdrop = safeEl('sidebar-backdrop');

    if (!sidebar) return;

    function openDrawer() {
      sidebar.classList.remove('-translate-x-full');
      if (backdrop) backdrop.classList.remove('hidden');
    }

    function closeDrawer() {
      sidebar.classList.add('-translate-x-full');
      if (backdrop) backdrop.classList.add('hidden');
    }

    if (toggleBtn) toggleBtn.addEventListener('click', openDrawer);
    if (closeBtn) closeBtn.addEventListener('click', closeDrawer);
    if (backdrop) backdrop.addEventListener('click', closeDrawer);
  }

  function initAccountDropdown() {
    const btn = safeEl('account-menu-btn');
    const menu = safeEl('account-menu-dropdown');
    if (!btn || !menu) return;

    btn.addEventListener('click', function (e) {
      e.stopPropagation();
      menu.classList.toggle('hidden');
    });

    document.addEventListener('click', function (e) {
      if (!menu.contains(e.target) && !btn.contains(e.target)) {
        menu.classList.add('hidden');
      }
    });
  }

  function applyUserToShell(user) {
    if (!user || !user.username) return;
    const isAdmin = user.role === 'admin' || user.is_staff === true;

    const guestWrap = safeEl('header-auth-guest');
    const userWrap = safeEl('header-auth-user');
    if (guestWrap) {
      guestWrap.classList.remove('flex');
      guestWrap.classList.add('hidden');
    }
    if (userWrap) {
      userWrap.classList.remove('hidden');
      userWrap.classList.add('flex');
    }

    const hName = safeEl('header-username');
    if (hName) hName.textContent = user.username;

    const hAvatar = safeEl('header-avatar-letter');
    if (hAvatar) hAvatar.textContent = user.username.charAt(0).toUpperCase();

    const hRole = safeEl('header-role-badge');
    if (hRole) {
      hRole.textContent = (user.role || (isAdmin ? 'admin' : 'user')).toUpperCase();
      if (isAdmin) {
        hRole.className = 'rounded px-1.5 py-0.5 text-[9px] font-bold uppercase bg-amber-500/15 text-amber-300 border border-amber-500/30';
      }
    }

    const sName = safeEl('nav-username');
    if (sName) sName.textContent = user.username;

    const sEmail = safeEl('nav-email');
    if (sEmail) sEmail.textContent = user.email || 'Active Operator';

    const sRole = safeEl('nav-role');
    if (sRole) {
      sRole.textContent = (user.role || (isAdmin ? 'admin' : 'user')).toUpperCase();
      if (isAdmin) {
        sRole.className = 'rounded px-1.5 py-0.5 text-[9px] font-bold uppercase bg-amber-500/15 text-amber-300 border border-amber-500/30';
      }
    }

    if (isAdmin) {
      const sAdmin = safeEl('sidebar-admin-link');
      const hAdmin = safeEl('header-admin-link');
      const aLink = safeEl('admin-link');
      if (sAdmin) { sAdmin.classList.remove('hidden'); sAdmin.classList.add('flex'); }
      if (hAdmin) { hAdmin.classList.remove('hidden'); hAdmin.classList.add('flex'); }
      if (aLink) aLink.classList.remove('hidden');
    }
  }

  async function syncAuthUI() {
    const api = window.PromptShieldAPI;
    if (!api || !api.storage) return;

    const hasToken = Boolean(api.storage.getAccess() || api.storage.getRefresh());
    if (!hasToken) return;

    try {
      const me = await api.getMe();
      applyUserToShell(me);
    } catch (_err) {
      // Token expired or invalid; leave current Django session state intact if any
    }
  }

  function initLogoutButtons() {
    const handlers = [safeEl('logout-btn'), safeEl('header-logout-btn')].filter(Boolean);
    handlers.forEach(function (btn) {
      btn.addEventListener('click', async function (e) {
        e.preventDefault();
        if (window.PromptShieldAPI) {
          try {
            await window.PromptShieldAPI.logout();
          } catch (_err) {
            window.PromptShieldAPI.storage.clear();
          }
        }
        window.location.replace('/login/');
      });
    });
  }

  window.PromptShieldShell = {
    applyUser: applyUserToShell,
    updateSidebarStats: function (stats) {
      if (!stats) return;
      const totalEl = safeEl('sidebar-attack-count');
      const injEl = safeEl('stat-inj');
      const polEl = safeEl('stat-pol');
      const benignEl = safeEl('stat-benign');
      if (totalEl && typeof stats.total === 'number') totalEl.textContent = stats.total;
      if (injEl && typeof stats.inj === 'number') injEl.textContent = stats.inj;
      if (polEl && typeof stats.pol === 'number') polEl.textContent = stats.pol;
      if (benignEl && typeof stats.benign === 'number') benignEl.textContent = stats.benign;
    },
  };

  document.addEventListener('DOMContentLoaded', function () {
    initSidebarDrawer();
    initAccountDropdown();
    initLogoutButtons();
    syncAuthUI();
  });
})();
