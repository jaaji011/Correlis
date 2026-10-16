/**
 * Login - JavaScript
 * Gestion de la connexion, du changement de mot de passe et du MFA
 */

// ============================================================================
// Variables globales
// ============================================================================

let mfaToken = null;
let passwordToken = null;
let mfaSetupToken = null;

// ============================================================================
// Étape 1 : Login
// ============================================================================

document.getElementById('loginForm').addEventListener('submit', async (e) => {
    e.preventDefault();

    const btn = document.getElementById('loginBtn');
    const errorDiv = document.getElementById('loginError');

    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin me-2"></i> Connexion...';
    errorDiv.classList.add('d-none');

    try {
        const response = await fetch('/api/auth/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                username: document.getElementById('username').value,
                password: document.getElementById('password').value
            })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || 'Erreur de connexion');
        }

        // Cas 1 : Changement de mot de passe obligatoire
        if (data.password_change_required) {
            passwordToken = data.password_token;
            document.getElementById('loginStep').classList.add('d-none');
            document.getElementById('passwordChangeStep').classList.remove('d-none');
            document.getElementById('newPassword').focus();
            console.log('🔑 Changement de mot de passe requis');
            return;
        }

        // Cas 2 : Configuration MFA requise (première fois)
        if (data.mfa_setup_required) {
            mfaSetupToken = data.mfa_setup_token;
            document.getElementById('loginStep').classList.add('d-none');
            document.getElementById('mfaSetupStep').classList.remove('d-none');

            const setupResponse = await fetch('/api/auth/mfa/setup-init', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ mfa_setup_token: mfaSetupToken })
            });

            const setupData = await setupResponse.json();
            document.getElementById('mfaQrCode').src = setupData.qr_code;
            document.getElementById('mfaSecret').textContent = setupData.secret;
            document.getElementById('mfaSetupCode').focus();
            console.log('🛠️ Configuration MFA requise');
            return;
        }

        // Cas 3 : MFA requis
        if (data.mfa_required) {
            mfaToken = data.mfa_token;
            document.getElementById('loginStep').classList.add('d-none');
            document.getElementById('mfaStep').classList.remove('d-none');
            document.getElementById('mfaCode').focus();
            console.log('🔐 MFA requis');
            return;
        }

        // Cas 4 : Connexion directe
        storeTokensAndRedirect(data);

    } catch (error) {
        errorDiv.textContent = error.message;
        errorDiv.classList.remove('d-none');
    } finally {
        btn.disabled = false;
        btn.innerHTML = '<i class="fas fa-sign-in-alt me-2"></i> Se connecter';
    }
});

// ============================================================================
// Étape 2 : Validation MFA (compte déjà configuré)
// ============================================================================

document.getElementById('mfaForm').addEventListener('submit', async (e) => {
    e.preventDefault();

    const btn = document.getElementById('mfaBtn');
    const errorDiv = document.getElementById('mfaError');

    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin me-2"></i> Vérification...';
    errorDiv.classList.add('d-none');

    try {
        const response = await fetch('/api/auth/mfa/verify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                mfa_token: mfaToken,
                code: document.getElementById('mfaCode').value
            })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || 'Code incorrect');
        }

        storeTokensAndRedirect(data);

    } catch (error) {
        errorDiv.textContent = error.message;
        errorDiv.classList.remove('d-none');
        document.getElementById('mfaCode').value = '';
        document.getElementById('mfaCode').focus();
    } finally {
        btn.disabled = false;
        btn.innerHTML = '<i class="fas fa-check me-2"></i> Vérifier';
    }
});

// ============================================================================
// Étape 2bis : Configuration MFA (première fois)
// ============================================================================

document.getElementById('mfaSetupForm').addEventListener('submit', async (e) => {
    e.preventDefault();

    const btn = document.getElementById('mfaSetupBtn');
    const errorDiv = document.getElementById('mfaSetupError');
    const code = document.getElementById('mfaSetupCode').value.trim();

    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin me-2"></i> Vérification...';
    errorDiv.classList.add('d-none');

    try {
        const response = await fetch('/api/auth/mfa/setup-validate', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                mfa_setup_token: mfaSetupToken,
                code: code
            })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || 'Code incorrect');
        }

        storeTokensAndRedirect(data);

    } catch (error) {
        errorDiv.textContent = error.message;
        errorDiv.classList.remove('d-none');
        document.getElementById('mfaSetupCode').value = '';
        document.getElementById('mfaSetupCode').focus();
    } finally {
        btn.disabled = false;
        btn.innerHTML = '<i class="fas fa-check me-2"></i> Activer MFA';
    }
});

// ============================================================================
// Étape 3 : Changement de mot de passe obligatoire
// ============================================================================

document.getElementById('passwordChangeForm').addEventListener('submit', async (e) => {
    e.preventDefault();

    const btn = document.getElementById('passwordChangeBtn');
    const errorDiv = document.getElementById('passwordChangeError');
    const newPassword = document.getElementById('newPassword').value;
    const confirmPassword = document.getElementById('newPasswordConfirm').value;

    errorDiv.classList.add('d-none');

    if (newPassword !== confirmPassword) {
        errorDiv.textContent = 'Les mots de passe ne correspondent pas';
        errorDiv.classList.remove('d-none');
        return;
    }

    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin me-2"></i> Modification...';

    try {
        const response = await fetch('/api/auth/password/first-change', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                password_token: passwordToken,
                new_password: newPassword
            })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || 'Erreur lors du changement');
        }

        console.log('✅ Mot de passe changé');

        if (data.mfa_required) {
            mfaToken = data.mfa_token;
            document.getElementById('passwordChangeStep').classList.add('d-none');
            document.getElementById('mfaStep').classList.remove('d-none');
            document.getElementById('mfaCode').focus();
        } else if (data.mfa_setup_required) {
            mfaSetupToken = data.mfa_setup_token;
            document.getElementById('passwordChangeStep').classList.add('d-none');
            document.getElementById('mfaSetupStep').classList.remove('d-none');

            const setupResponse = await fetch('/api/auth/mfa/setup-init', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ mfa_setup_token: mfaSetupToken })
            });
            const setupData = await setupResponse.json();
            document.getElementById('mfaQrCode').src = setupData.qr_code;
            document.getElementById('mfaSecret').textContent = setupData.secret;
            document.getElementById('mfaSetupCode').focus();
        } else {
            storeTokensAndRedirect(data);
        }

    } catch (error) {
        errorDiv.textContent = error.message;
        errorDiv.classList.remove('d-none');
    } finally {
        btn.disabled = false;
        btn.innerHTML = '<i class="fas fa-key me-2"></i> Changer le mot de passe';
    }
});

// ============================================================================
// Bouton retour (MFA)
// ============================================================================

const backBtn = document.getElementById('backBtn');
if (backBtn) {
    backBtn.addEventListener('click', () => {
        document.getElementById('mfaStep').classList.add('d-none');
        document.getElementById('loginStep').classList.remove('d-none');
        document.getElementById('password').value = '';
        document.getElementById('mfaCode').value = '';
        mfaToken = null;
    });
}

// ============================================================================
// FONCTION : storeTokensAndRedirect
// ============================================================================

function storeTokensAndRedirect(data) {
    if (!data.access_token || !data.refresh_token) {
        console.error('❌ Tokens manquants dans la réponse:', data);
        throw new Error('Réponse invalide du serveur');
    }

    // Utilise le helper partagé (api.js) si présent
    if (window.apiUtils && window.apiUtils.setTokens) {
        window.apiUtils.setTokens(data.access_token, data.refresh_token, data.expires_in);
    } else {
        localStorage.setItem('access_token', data.access_token);
        localStorage.setItem('refresh_token', data.refresh_token);
        document.cookie = `access_token=${data.access_token}; path=/; max-age=${data.expires_in || 900}; SameSite=Lax`;
        document.cookie = `refresh_token=${data.refresh_token}; path=/; max-age=${7 * 24 * 3600}; SameSite=Lax`;
    }

    if (data.user) {
        localStorage.setItem('user', JSON.stringify(data.user));
    }

    console.log('✅ Connexion réussie, redirection vers le dashboard...');
    window.location.href = '/';
}