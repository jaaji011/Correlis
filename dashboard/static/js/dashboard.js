// ============================================================================
// Dashboard principal - JavaScript
// ============================================================================

// ============================================================================
// Dashboard principal - JavaScript
// ============================================================================

const API_BASE = '/api';

// 🔄 PAGE_SIZE lu depuis les settings publics (fallback : 10)
let PAGE_SIZE = 10;

let currentRisks = [];
let currentPage = 1;
let totalRisks = 0;

async function loadAppPreferences() {
    try {
        const r = await fetch(`${API_BASE}/settings/public`);
        if (!r.ok) return;
        const prefs = await r.json();
        if (prefs.page_size) PAGE_SIZE = parseInt(prefs.page_size, 10) || 10;

        if (prefs.default_theme && !localStorage.getItem('correlis_theme')) {
            localStorage.setItem('correlis_theme', prefs.default_theme);
        }
        console.log('⚙️ Préférences appliquées:', prefs);
    } catch (e) {
        console.warn('⚠️ Impossible de charger les préférences:', e);
    }
}

function getScoreColor(score) {
    if (score >= 80) return '#DC3545';
    if (score >= 60) return '#FD7E14';
    if (score >= 40) return '#FFC107';
    if (score >= 20) return '#28A745';
    return '#6C757D';
}

function formatDate(dateStr) {
    if (!dateStr) return 'N/A';
    try {
        return new Date(dateStr).toLocaleDateString('fr-FR', {
            day: '2-digit', month: '2-digit', year: 'numeric',
            hour: '2-digit', minute: '2-digit'
        });
    } catch { return dateStr; }
}

function showError(message) {
    const div = document.createElement('div');
    div.className = 'alert alert-danger alert-dismissible fade show position-fixed top-0 end-0 m-3';
    div.style.zIndex = '9999'; div.style.maxWidth = '400px';
    div.innerHTML = `<i class="fas fa-exclamation-circle me-2"></i>${message}
        <button type="button" class="btn-close" data-bs-dismiss="alert"></button>`;
    document.body.appendChild(div);
    setTimeout(() => div.remove(), 5000);
}

function showSuccess(message) {
    const div = document.createElement('div');
    div.className = 'alert alert-success alert-dismissible fade show position-fixed top-0 end-0 m-3';
    div.style.zIndex = '9999'; div.style.maxWidth = '400px';
    div.innerHTML = `<i class="fas fa-check-circle me-2"></i>${message}
        <button type="button" class="btn-close" data-bs-dismiss="alert"></button>`;
    document.body.appendChild(div);
    setTimeout(() => div.remove(), 3000);
}

async function updateNavbarProfile() {
    try {
        const response = await apiFetch(`${API_BASE}/profiles`);
        if (!response.ok) throw new Error('Erreur API');
        const data = await response.json();
        const active = data.profiles.find(p => p.id === data.active_profile_id);
        if (active) {
            const nameEl = document.getElementById('profile-name');
            if (nameEl) nameEl.textContent = active.name;
            const dateEl = document.getElementById('last-update');
            if (dateEl) dateEl.innerHTML =
                `<i class="fas fa-clock"></i> Mise à jour: ${new Date().toLocaleTimeString('fr-FR')}`;
        }
    } catch (error) { console.error('❌ Erreur mise à jour navbar:', error); }
}

async function loadDashboard() {
    if (!document.getElementById('total-risks')) return;
    try {
        await Promise.all([loadSummary(), loadRisks(currentPage), loadCharts(), loadActiveProfileInfo()]);
        updateLastUpdate();
    } catch (error) { console.error('Erreur de chargement:', error); }
}

async function loadSummary() {
    try {
        const response = await apiFetch(`${API_BASE}/risks/summary`);
        if (!response.ok) throw new Error('Erreur API');
        const data = await response.json();
        const el = (id) => document.getElementById(id);
        if (el('total-risks')) el('total-risks').textContent = data.total || 0;
        if (el('critical-risks')) el('critical-risks').textContent = data.critical_count || 0;
        if (el('high-risks')) el('high-risks').textContent = data.high_count || 0;
        if (el('total-cves')) el('total-cves').textContent = data.total_cves || 0;
        if (el('adjusted-risks')) el('adjusted-risks').textContent = data.adjusted_count || 0;
    } catch (error) { console.error('Erreur chargement summary:', error); }
}

async function loadRisks(page) {
    try {
        const level = document.getElementById('filter-level')?.value || '';
        const ip = document.getElementById('filter-ip')?.value || '';
        const service = document.getElementById('filter-service')?.value || '';
        const minScore = document.getElementById('filter-min-score')?.value || '';
        const maxScore = document.getElementById('filter-max-score')?.value || '';

        let url = `${API_BASE}/risks?limit=${PAGE_SIZE}&offset=${(page - 1) * PAGE_SIZE}`;
        if (level) url += `&risk_level=${level}`;
        if (ip) url += `&target_ip=${ip}`;
        if (service) url += `&service=${service}`;
        if (minScore) url += `&min_score=${minScore}`;
        if (maxScore) url += `&max_score=${maxScore}`;

        const response = await apiFetch(url);
        if (!response.ok) throw new Error('Erreur API');
        const data = await response.json();
        currentRisks = data.risks || [];
        totalRisks = data.total || 0;
        renderRisks(currentRisks);
        updatePagination(page);
        const countEl = document.getElementById('risk-count');
        if (countEl) countEl.textContent = totalRisks;
    } catch (error) { console.error('Erreur chargement risques:', error); }
}

function renderRisks(risks) {
    const container = document.getElementById('risks-body');
    if (!container) return;

    if (!risks || risks.length === 0) {
        container.innerHTML = `<div class="text-center text-muted py-5">
            <i class="fas fa-inbox fa-2x mb-2 d-block"></i>Aucun risque trouvé</div>`;
        return;
    }

    const levelColors = {
        'critique': 'critique', 'eleve': 'eleve', 'moyen': 'moyen',
        'faible': 'faible', 'tres_faible': 'faible'
    };

    container.innerHTML = risks.map(risk => {
        const effectiveLevel = risk.effective_level || risk.risk_level;
        const circleClass = levelColors[effectiveLevel] || 'faible';
        const auto = risk.risk_score ?? 0;
        const effective = risk.effective_score ?? auto;
        const si = risk.score_info || {};
        const adjusted = si.applied && effective !== auto;
        const cves = risk.unique_cves || [];

        // Titre = première CVE + service
        const mainCve = cves[0] || 'Aucune CVE';
        const title = `${mainCve} — ${risk.service || 'Service inconnu'}`;

        // Dernière alerte
        const alertCount = risk.total_alerts || 0;
        const target = `${risk.target_ip || 'N/A'}${risk.target_port ? ':' + risk.target_port : ''}`;

        return `
            <a href="/detail/${risk.id}" class="risk-item">
                <div class="risk-score-circle ${circleClass}">
                    ${Math.round(effective)}
                </div>
                <div class="risk-info">
                    <div class="risk-title">${title}</div>
                    <div class="risk-meta">
                        ${target} · ${alertCount} alerte(s) · il y a peu
                    </div>
                    <div class="risk-tags">
                        ${(risk.asset_name || '').trim() ? `<span class="risk-tag">${risk.asset_name}</span>` : ''}
                        ${cves.slice(0, 2).map(c => `<span class="risk-tag">${c}</span>`).join('')}
                        ${adjusted ? `<span class="risk-tag" style="color:var(--accent);">score ajusté</span>` : ''}
                    </div>
                </div>
                <span class="risk-level-badge ${levelColors[effectiveLevel] || 'faible'}">
                    ${(effectiveLevel || 'N/A').toUpperCase()}
                </span>
                <i class="fas fa-chevron-right text-muted ms-2"></i>
            </a>
        `;
    }).join('');
}

function updatePagination(page) {
    const totalPages = Math.ceil(totalRisks / PAGE_SIZE) || 1;
    currentPage = page;
    const pagination = document.getElementById('pagination-controls');
    if (!pagination) return;
    pagination.innerHTML = '';

    const prevLi = document.createElement('li');
    prevLi.className = `page-item ${page <= 1 ? 'disabled' : ''}`;
    prevLi.innerHTML = `<a class="page-link" href="#" data-page="${page - 1}">Précédent</a>`;
    pagination.appendChild(prevLi);

    const startPage = Math.max(1, page - 2);
    const endPage = Math.min(totalPages, page + 2);
    for (let i = startPage; i <= endPage; i++) {
        const li = document.createElement('li');
        li.className = `page-item ${i === page ? 'active' : ''}`;
        li.innerHTML = `<a class="page-link" href="#" data-page="${i}">${i}</a>`;
        pagination.appendChild(li);
    }

    const nextLi = document.createElement('li');
    nextLi.className = `page-item ${page >= totalPages ? 'disabled' : ''}`;
    nextLi.innerHTML = `<a class="page-link" href="#" data-page="${page + 1}">Suivant</a>`;
    pagination.appendChild(nextLi);

    const start = ((page - 1) * PAGE_SIZE) + 1;
    const end = Math.min(page * PAGE_SIZE, totalRisks);
    const infoEl = document.getElementById('pagination-info');
    if (infoEl) infoEl.textContent = `Affichage de ${start} à ${end} sur ${totalRisks}`;
}

let levelChartInstance = null;
let serviceChartInstance = null;

async function loadCharts() {
    try {
        const response = await apiFetch(`${API_BASE}/risks/summary`);
        if (!response.ok) throw new Error('Erreur API');
        const data = await response.json();

        const levels = ['critique', 'eleve', 'moyen', 'faible', 'tres_faible'];
        const labels = ['Critique 🔴', 'Élevé 🟠', 'Moyen 🟡', 'Faible 🟢', 'Très faible ⚪'];
        const colors = ['#DC3545', '#FD7E14', '#FFC107', '#28A745', '#6C757D'];
        const values = levels.map(l => data.by_level?.[l] || 0);

        const ctx = document.getElementById('levelChart');
        if (ctx) {
            if (levelChartInstance) levelChartInstance.destroy();
            levelChartInstance = new Chart(ctx.getContext('2d'), {
                type: 'bar',
                data: {
                    labels: labels,
                    datasets: [{ label: 'Nombre de risques', data: values,
                        backgroundColor: colors.map(c => c + '80'),
                        borderColor: colors, borderWidth: 2 }]
                },
                options: { responsive: true, maintainAspectRatio: false,
                    plugins: { legend: { display: false } },
                    scales: { y: { beginAtZero: true, ticks: { stepSize: 1 } } } }
            });
        }

        const services = data.by_service || {};
        const serviceLabels = Object.keys(services);
        const serviceValues = Object.values(services);
        const serviceColors = ['#FF6384', '#36A2EB', '#FFCE56', '#4BC0C0', '#9966FF', '#FF9F40'];
        const ctx2 = document.getElementById('serviceChart');
        if (ctx2) {
            if (serviceChartInstance) serviceChartInstance.destroy();
            serviceChartInstance = new Chart(ctx2.getContext('2d'), {
                type: 'doughnut',
                data: {
                    labels: serviceLabels,
                    datasets: [{ data: serviceValues,
                        backgroundColor: serviceColors.slice(0, Math.max(serviceLabels.length, 1)),
                        borderWidth: 2 }]
                },
                options: { responsive: true, maintainAspectRatio: false,
                    plugins: { legend: { position: 'bottom', labels: { font: { size: 10 } } } } }
            });
        }
    } catch (error) { console.error('Erreur chargement graphiques:', error); }
}

async function loadActiveProfileInfo() {
    if (!document.getElementById('dashboard-active-profile')) return;
    try {
        const response = await apiFetch(`${API_BASE}/profiles`);
        if (!response.ok) throw new Error('Erreur API');
        const data = await response.json();
        const active = data.profiles?.find(p => p.id === data.active_profile_id);
        const el = (id) => document.getElementById(id);
        if (active) {
            if (el('dashboard-active-profile')) el('dashboard-active-profile').textContent = active.name;
            if (el('dashboard-profile-usage')) el('dashboard-profile-usage').textContent = `Utilisé ${active.usage_count || 0} fois`;
            if (el('dashboard-profile-avg')) el('dashboard-profile-avg').textContent = `Score moyen: ${active.avg_score_generated || 0}`;
        }
    } catch (error) { console.error('Erreur chargement profil:', error); }
}

async function refreshData() {
    try {
        await apiFetch(`${API_BASE}/risks/refresh`, { method: 'POST' });
        if (document.getElementById('risks-body')) {
            await loadDashboard();
            showSuccess('Données actualisées');
        }
    } catch (error) { showError('Erreur de rafraîchissement'); }
}

function viewRisk(riskId) { if (riskId) window.location.href = `/detail/${riskId}`; }

async function toggleStatus(riskId) {
    const statuses = ['nouveau', 'en_cours', 'atténué', 'resolu', 'ignore'];
    const labels = ['Nouveau', 'En cours', 'Atténué', 'Résolu', 'Ignoré'];
    const risk = currentRisks.find(r => r.id === riskId);
    const currentStatus = risk?.status || 'nouveau';
    const nextIndex = (statuses.indexOf(currentStatus) + 1) % statuses.length;
    const nextStatus = statuses[nextIndex];
    try {
        const response = await apiFetch(`${API_BASE}/risks/${riskId}/status`, {
            method: 'PUT', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ status: nextStatus })
        });
        if (response.ok) { await loadRisks(currentPage); showSuccess(`Statut mis à jour: ${labels[nextIndex]}`); }
    } catch (error) { showError('Impossible de mettre à jour le statut'); }
}

async function exportCSV() {
    try {
        const response = await apiFetch(`${API_BASE}/risks/export/csv`);
        if (!response.ok) throw new Error('Erreur export');
        const blob = await response.blob();
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `correlis_risks_${new Date().toISOString().slice(0, 10)}.csv`;
        document.body.appendChild(a); a.click(); a.remove();
        window.URL.revokeObjectURL(url);
    } catch (error) { showError("Impossible d'exporter le CSV"); }
}

function updateLastUpdate() {
    const el = document.getElementById('last-update');
    if (el) el.innerHTML = `<i class="fas fa-clock"></i> Mise à jour: ${new Date().toLocaleTimeString('fr-FR')}`;
}

function setupEventListeners() {
    const refreshBtn = document.getElementById('refreshBtn');
    if (refreshBtn) refreshBtn.addEventListener('click', refreshData);
    const exportBtn = document.getElementById('exportBtn');
    if (exportBtn) exportBtn.addEventListener('click', exportCSV);
    ['filter-level', 'filter-ip', 'filter-service', 'filter-min-score', 'filter-max-score'].forEach(id => {
        const el = document.getElementById(id);
        if (el) {
            el.addEventListener('change', () => loadRisks(1));
            el.addEventListener('keyup', (e) => { if (e.key === 'Enter') loadRisks(1); });
        }
    });
    const pagination = document.getElementById('pagination-controls');
    if (pagination) {
        pagination.addEventListener('click', (e) => {
            const link = e.target.closest('a');
            if (!link) return;
            e.preventDefault();
            const page = parseInt(link.dataset.page);
            if (page && page !== currentPage) loadRisks(page);
        });
    }
}

window.loadDashboard = loadDashboard;
window.loadSummary = loadSummary;
window.loadRisks = loadRisks;
window.loadCharts = loadCharts;
window.loadActiveProfileInfo = loadActiveProfileInfo;
window.updateNavbarProfile = updateNavbarProfile;
window.refreshData = refreshData;
window.exportCSV = exportCSV;
window.viewRisk = viewRisk;
window.toggleStatus = toggleStatus;
window.setupEventListeners = setupEventListeners;

console.log("✅ dashboard.js chargé");

document.addEventListener('DOMContentLoaded', async function () {
    // Charge d'abord les préférences (PAGE_SIZE)
    await loadAppPreferences();

    updateNavbarProfile();

    if (document.getElementById('total-risks')) {
        loadDashboard();
        setInterval(loadDashboard, 30000);
        setupEventListeners();
    }
});