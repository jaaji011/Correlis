// ============================================================================
// api.js — Helper API avec refresh automatique du token
// ============================================================================
(function () {
    const API_BASE = '/api';
    const ACCESS_MAX_AGE  = 15 * 60;          // 15 min
    const REFRESH_MAX_AGE = 7 * 24 * 3600;    // 7 jours

    let refreshPromise = null;

    // ------------------------------------------------------------------
    // Gestion des tokens
    // ------------------------------------------------------------------
    function getAccessToken() {
        return localStorage.getItem('access_token');
    }
    function getRefreshToken() {
        return localStorage.getItem('refresh_token')
            || (document.cookie.match(/(?:^|;\s*)refresh_token=([^;]+)/) || [])[1]
            || null;
    }
    function setTokens(access, refresh, expiresIn) {
        if (access) {
            localStorage.setItem('access_token', access);
            document.cookie = `access_token=${access}; path=/; max-age=${expiresIn || ACCESS_MAX_AGE}; SameSite=Lax`;
        }
        if (refresh) {
            localStorage.setItem('refresh_token', refresh);
            document.cookie = `refresh_token=${refresh}; path=/; max-age=${REFRESH_MAX_AGE}; SameSite=Lax`;
        }
    }
    function clearTokens() {
        localStorage.removeItem('access_token');
        localStorage.removeItem('refresh_token');
        localStorage.removeItem('user');
        document.cookie = 'access_token=; path=/; max-age=0';
        document.cookie = 'refresh_token=; path=/; max-age=0';
    }

    // ------------------------------------------------------------------
    // Appel /refresh (mutualisé pour éviter les appels parallèles)
    // ------------------------------------------------------------------
    async function doRefresh() {
        if (refreshPromise) return refreshPromise;

        refreshPromise = (async () => {
            const refreshToken = getRefreshToken();
            if (!refreshToken) throw new Error('NO_REFRESH_TOKEN');

            const resp = await fetch(`${API_BASE}/auth/refresh`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ refresh_token: refreshToken })
            });

            if (!resp.ok) throw new Error('REFRESH_FAILED');

            const data = await resp.json();
            setTokens(data.access_token, data.refresh_token, data.expires_in);
            return data;
        })();

        try {
            return await refreshPromise;
        } finally {
            refreshPromise = null;
        }
    }

    // ------------------------------------------------------------------
    // Redirection login
    // ------------------------------------------------------------------
    function redirectToLogin() {
        if (!window.location.pathname.startsWith('/login')
            && !window.location.pathname.startsWith('/register')) {
            window.location.href = '/login';
        }
    }

    // ------------------------------------------------------------------
    // apiFetch : fetch + Authorization + retry sur 401
    // ------------------------------------------------------------------
    async function apiFetch(url, options = {}) {
        const opts = { credentials: 'same-origin', ...options };

        const token = getAccessToken();
        if (token) {
            opts.headers = { ...(opts.headers || {}), 'Authorization': `Bearer ${token}` };
        }

        let response = await fetch(url, opts);

        // Si 401 → tenter un refresh puis rejouer la requête
        if (response.status === 401) {
            try {
                await doRefresh();
            } catch (e) {
                clearTokens();
                redirectToLogin();
                throw new Error('Session expirée');
            }

            const newToken = getAccessToken();
            const retryOpts = { ...opts };
            if (newToken) {
                retryOpts.headers = { ...(opts.headers || {}), 'Authorization': `Bearer ${newToken}` };
            }
            response = await fetch(url, retryOpts);

            if (response.status === 401) {
                clearTokens();
                redirectToLogin();
                throw new Error('Session expirée');
            }
        }

        return response;
    }

    // ------------------------------------------------------------------
    // Refresh proactif (toutes les 10 min, sans bloquer l'UI)
    // ------------------------------------------------------------------
    setInterval(() => {
        if (getRefreshToken()) {
            doRefresh().catch(() => { /* silencieux */ });
        }
    }, 10 * 60 * 1000);

    
    window.apiFetch = apiFetch;
    window.apiUtils = { setTokens, clearTokens, getAccessToken, getRefreshToken, doRefresh };

    console.log('✅ api.js chargé');
})();