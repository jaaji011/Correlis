async function loadPendingUsers() {
    try {
        const token = localStorage.getItem('access_token');
        const response = await fetch('/api/auth/pending-users', {
            headers: { 'Authorization': `Bearer ${token}` }
        });
        if (!response.ok) throw new Error('Erreur API');
        const data = await response.json();

        const tbody = document.getElementById('pending-body');
        document.getElementById('pending-count').textContent = data.total;

        if (data.total === 0) {
            tbody.innerHTML = `
                <tr>
                    <td colspan="5" class="text-center text-muted py-4">
                        <i class="fas fa-check-circle text-success me-2"></i>
                        Aucune demande en attente
                    </td>
                </tr>`;
            return;
        }

        tbody.innerHTML = data.users.map(user => `
            <tr>
                <td><strong>${user.username}</strong></td>
                <td>${user.email}</td>
                <td>${user.full_name}</td>
                <td><small>${new Date(user.created_at).toLocaleString('fr-FR')}</small></td>
                <td>
                    <button class="btn btn-sm btn-success" onclick="approveUser('${user.id}')">
                        <i class="fas fa-check"></i> Approuver
                    </button>
                    <button class="btn btn-sm btn-danger" onclick="rejectUser('${user.id}')">
                        <i class="fas fa-times"></i> Rejeter
                    </button>
                </td>
            </tr>
        `).join('');
    } catch (error) {
        console.error('Erreur:', error);
    }
}

async function approveUser(userId) {
    if (!confirm('Approuver cette demande ?')) return;
    const token = localStorage.getItem('access_token');
    const response = await fetch(`/api/auth/users/${userId}/approve`, {
        method: 'POST',
        headers: { 'Authorization': `Bearer ${token}` }
    });
    if (response.ok) {
        if (typeof showSuccess === 'function') showSuccess('Utilisateur approuvé');
        loadPendingUsers();
    } else {
        if (typeof showError === 'function') showError('Erreur lors de l\'approbation');
    }
}

async function rejectUser(userId) {
    if (!confirm('Rejeter cette demande ?')) return;
    const token = localStorage.getItem('access_token');
    const response = await fetch(`/api/auth/users/${userId}/reject`, {
        method: 'POST',
        headers: { 'Authorization': `Bearer ${token}` }
    });
    if (response.ok) {
        if (typeof showSuccess === 'function') showSuccess('Demande rejetée');
        loadPendingUsers();
    } else {
        if (typeof showError === 'function') showError('Erreur lors du rejet');
    }
}

document.addEventListener('DOMContentLoaded', function() {
    if (document.getElementById('pending-body')) {
        loadPendingUsers();
        setInterval(loadPendingUsers, 30000);
        document.getElementById('refreshPendingBtn').addEventListener('click', loadPendingUsers);
    }
});
