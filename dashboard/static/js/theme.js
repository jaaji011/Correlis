/* ============================================================================
   Gestion du thème Correlis
   3 états : 'light' | 'dark' | 'auto'
   Persistance : localStorage + cookie
   ============================================================================ */

console.log('%c THEME.JS ', 'background:#8b5cf6;color:white;font-weight:bold');

var THEME_STORAGE_KEY = 'correlis_theme';
var THEME_COOKIE_NAME = 'correlis_theme';
var THEME_CYCLE = ['light', 'dark', 'auto'];

function themeGetStored() {
    var ls = localStorage.getItem(THEME_STORAGE_KEY);
    if (THEME_CYCLE.indexOf(ls) !== -1) return ls;

    var m = document.cookie.match(new RegExp(THEME_COOKIE_NAME + '=([^;]+)'));
    if (m && THEME_CYCLE.indexOf(m[1]) !== -1) return m[1];

    return 'auto';
}

function themeGetEffective(preference) {
    if (preference === 'auto') {
        return window.matchMedia('(prefers-color-scheme: dark)').matches
            ? 'dark' : 'light';
    }
    return preference;
}

function themeSetCookie(name, value, days) {
    days = days || 365;
    var expires = new Date(Date.now() + days * 864e5).toUTCString();
    document.cookie = name + '=' + value + '; expires=' + expires + '; path=/; SameSite=Lax';
}

function themeApply(preference) {
    var effective = themeGetEffective(preference);

    document.documentElement.setAttribute('data-bs-theme', effective);
    if (document.body) {
        document.body.setAttribute('data-theme', effective);
    }
    themeUpdateIcon(preference);

    window.dispatchEvent(new CustomEvent('theme:changed', {
        detail: { preference: preference, effective: effective }
    }));
}

function themeUpdateIcon(preference) {
    var btn = document.getElementById('themeToggleBtn');
    if (!btn) return;

    var icons = { light: '☀️', dark: '🌙', auto: '🌓' };
    var titles = {
        light: 'Thème clair (cliquer pour sombre)',
        dark: 'Thème sombre (cliquer pour automatique)',
        auto: 'Automatique (cliquer pour clair)'
    };

    btn.textContent = icons[preference] || '🌓';
    btn.title = titles[preference] || 'Changer de thème';
}

function themeSet(preference) {
    if (THEME_CYCLE.indexOf(preference) === -1) preference = 'auto';
    localStorage.setItem(THEME_STORAGE_KEY, preference);
    themeSetCookie(THEME_COOKIE_NAME, preference);

    document.documentElement.classList.add('theme-transition');
    themeApply(preference);
    setTimeout(function () {
        document.documentElement.classList.remove('theme-transition');
    }, 300);
}

function themeToggle() {
    var current = themeGetStored();
    var idx = THEME_CYCLE.indexOf(current);
    var next = THEME_CYCLE[(idx + 1) % THEME_CYCLE.length];
    themeSet(next);
}

/* Écoute des changements système si pref = auto */
if (window.matchMedia) {
    var mq = window.matchMedia('(prefers-color-scheme: dark)');
    var handler = function () {
        if (themeGetStored() === 'auto') themeApply('auto');
    };
    if (mq.addEventListener) mq.addEventListener('change', handler);
    else if (mq.addListener) mq.addListener(handler);
}

/* Exports globaux */
window.themeUtils = {
    getPreference: themeGetStored,
    getEffective: function () { return themeGetEffective(themeGetStored()); },
    setTheme: themeSet,
    toggleTheme: themeToggle,
    applyTheme: themeApply
};

/* Init */
document.addEventListener('DOMContentLoaded', function () {
    themeApply(themeGetStored());

    var btn = document.getElementById('themeToggleBtn');
    if (btn) btn.addEventListener('click', themeToggle);

    console.log('✅ theme.js initialisé | préférence :', themeGetStored(),
                '| effectif :', themeGetEffective(themeGetStored()));
});

/* Application immédiate (body peut déjà exister) */
themeApply(themeGetStored());

/* Chargement du thème par défaut depuis l'API (si l'utilisateur n'a rien choisi) */
(function () {
    if (localStorage.getItem(THEME_STORAGE_KEY)) return;

    fetch('/api/settings/public')
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (prefs) {
            if (prefs && prefs.default_theme) {
                themeSet(prefs.default_theme);
                console.log('⚙️ Thème par défaut appliqué:', prefs.default_theme);
            }
        })
        .catch(function () { /* silencieux */ });
})();