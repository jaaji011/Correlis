document.getElementById('registerForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = document.getElementById('registerBtn');
    const errorDiv = document.getElementById('registerError');
    const password = document.getElementById('password').value;
    const passwordConfirm = document.getElementById('passwordConfirm').value;
    errorDiv.classList.add('d-none');

    if (password !== passwordConfirm) {
        errorDiv.textContent = "Les mots de passe ne correspondent pas";
        errorDiv.classList.remove('d-none');
        return;
    }

    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Envoi en cours...';

    try {
        const response = await fetch('/api/auth/register-request', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                username: document.getElementById('username').value,
                email: document.getElementById('email').value,
                full_name: document.getElementById('fullName').value,
                password: password,
                justification: document.getElementById('justification').value
            })
        });

        const data = await response.json();
        if (!response.ok) throw new Error(data.detail || "Erreur lors de l'envoi");

        document.getElementById('registerStep').classList.add('d-none');
        document.getElementById('successStep').classList.remove('d-none');

    } catch (error) {
        errorDiv.textContent = error.message;
        errorDiv.classList.remove('d-none');
    } finally {
        btn.disabled = false;
        btn.innerHTML = '<i class="fas fa-paper-plane"></i> Envoyer la demande';
    }
});