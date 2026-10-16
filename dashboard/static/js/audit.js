/**
 * Audit - JavaScript
 *
 * Dépend de :
 *   - api.js       (apiFetch)
 *   - dashboard.js (API_BASE, formatDate, showError, showSuccess, updateNavbarProfile)
 *
 * Fonctionnalités :
 *   - Chargement et affichage du journal de scoring
 *   - Recherche / filtres côté client (instantanés, sans appel serveur)
 *   - Modal feedbacks par ligne
 *   - Export CSV agrégé par cible
 */

console.log("%c AUDIT.JS v7 ", "background:#0066ff;color:white;font-weight:bold;font-size:14px");

// ============================================================================
// État global
// ============================================================================
window._auditState = window._auditState || {
    allEntries: [],
    filteredEntries: [],
};
window._auditFeedbacksCache = window._auditFeedbacksCache || {};


// ============================================================================
// Chargement de l'audit
// ============================================================================
async function loadAudit() {
    try {
        const response = await apiFetch(`${API_BASE}/audit?limit=500`);
        if (!response.ok) throw new Error(`Erreur API (${response.status})`);
        const data = await response.json();

        // Stockage global pour filtrage client
        window._auditState.allEntries = data.entries || [];
        window._auditState.filteredEntries = window._auditState.allEntries;

        // Alimenter le dropdown des profils
        populateProfileFilter(window._auditState.allEntries);

        // Premier rendu avec les filtres actuels
        applyAuditFilters();

        const countEl = document.getElementById('audit-count');
        if (countEl) countEl.textContent = data.total || 0;
    } catch (error) {
        console.error("❌ Erreur de chargement de l'audit:", error);
        const tbody = document.getElementById('audit-body');
        if (tbody) tbody.innerHTML =
            `<tr><td colspan="7" class="text-center text-danger py-4">
                <i class="fas fa-exclamation-circle me-2"></i>
                Erreur de chargement: ${error.message}
            </td></tr>`;
    }
}


// ============================================================================
// 🔍 Module de recherche / filtres
// ============================================================================
function populateProfileFilter(entries) {
    const select = document.getElementById('audit-filter-profile');
    if (!select) return;

    const profiles = [...new Set(
        entries.map(e => e.profile_name).filter(Boolean)
    )].sort();

    // Conserver la sélection en cours si possible
    const current = select.value;

    select.innerHTML = '<option value="">Tous les profils</option>' +
        profiles.map(p => `<option value="${p}">${p}</option>`).join('');

    if (current && profiles.includes(current)) {
        select.value = current;
    }
}

function applyAuditFilters() {
    const search  = (document.getElementById('audit-search')?.value || '').toLowerCase().trim();
    const level   = (document.getElementById('audit-filter-level')?.value || '').toLowerCase();
    const profile = (document.getElementById('audit-filter-profile')?.value || '').toLowerCase();
    const ip      = (document.getElementById('audit-filter-ip')?.value || '').toLowerCase().trim();
    const fb      = (document.getElementById('audit-filter-feedback')?.value || '');

    const all = window._auditState.allEntries || [];

    const filtered = all.filter(entry => {
        // 1. Niveau
        if (level) {
            const entryLevel = (entry.effective_level || entry.risk_level || '').toLowerCase();
            if (entryLevel !== level) return false;
        }

        // 2. Profil
        if (profile) {
            const p = (entry.profile_name || '').toLowerCase();
            if (p !== profile) return false;
        }

        // 3. IP
        if (ip) {
            const entryIp = (entry.target_ip || '').toLowerCase();
            if (!entryIp.includes(ip)) return false;
        }

        // 4. Feedback
        if (fb === 'with' && (entry.feedback_count || 0) === 0) return false;
        if (fb === 'without' && (entry.feedback_count || 0) > 0) return false;

        // 5. Recherche libre
        if (search) {
            const haystack = [
                entry.target_ip,
                entry.target_port,
                entry.profile_name,
                entry.justification,
                entry.risk_level,
                entry.effective_level,
                ...(entry.feedbacks || []).map(f => f.comment || ''),
                ...(entry.feedbacks || []).map(f => f.analyst_name || ''),
            ].filter(Boolean).join(' ').toLowerCase();

            if (!haystack.includes(search)) return false;
        }

        return true;
    });

    window._auditState.filteredEntries = filtered;

    // Compteur de résultats
    const counter = document.getElementById('audit-result-count');
    if (counter) {
        const total = all.length;
        const shown = filtered.length;
        const filtersActive = !!(search || level || profile || ip || fb);

        if (filtersActive) {
            counter.innerHTML = `<i class="fas fa-filter me-1"></i>
                <b>${shown}</b> résultat(s) sur ${total}`;
        } else {
            counter.textContent = `${total} entrée(s)`;
        }
    }

    renderAudit(filtered);
}

function clearAuditSearch() {
    ['audit-search', 'audit-filter-ip'].forEach(id => {
        const el = document.getElementById(id);
        if (el) el.value = '';
    });
    ['audit-filter-level', 'audit-filter-profile', 'audit-filter-feedback'].forEach(id => {
        const el = document.getElementById(id);
        if (el) el.value = '';
    });
    applyAuditFilters();
}

function setupAuditSearchListeners() {
    const search = document.getElementById('audit-search');
    if (search) {
        search.addEventListener('input', applyAuditFilters);
    }

    // Filtres : input pour réactivité maximale, change en backup
    ['audit-filter-level', 'audit-filter-profile', 'audit-filter-ip', 'audit-filter-feedback']
        .forEach(id => {
            const el = document.getElementById(id);
            if (!el) return;
            el.addEventListener('input', applyAuditFilters);
            el.addEventListener('change', applyAuditFilters);
        });

    const clearBtn = document.getElementById('audit-search-clear');
    if (clearBtn) clearBtn.addEventListener('click', clearAuditSearch);
}


// ============================================================================
// Rendu du tableau
// ============================================================================
function renderAudit(entries) {
    const tbody = document.getElementById('audit-body');
    if (!tbody) return;

    if (!entries || entries.length === 0) {
        tbody.innerHTML = `<tr><td colspan="7" class="text-center text-muted py-4">
            <i class="fas fa-inbox me-2"></i>Aucune entrée d'audit disponible</td></tr>`;
        return;
    }

    const levelColors = {
        'critique': 'danger', 'eleve': 'warning', 'moyen': 'info',
        'faible': 'success', 'tres_faible': 'secondary'
    };
    const typeLabels = {
        'valid': '✅ Valide', 'invalid': '❌ Invalide',
        'overestimated': '📈 Surestimé', 'underestimated': '📉 Sous-estimé'
    };

    tbody.innerHTML = entries.map((entry, idx) => {
        const timestamp = entry.timestamp
            ? new Date(entry.timestamp).toLocaleString('fr-FR') : 'N/A';
        const profileName = entry.profile_name || 'Par défaut';
        const autoScore = entry.final_score ?? 0;
        const effectiveScore = entry.effective_score ?? autoScore;
        const riskLevel = entry.risk_level || 'inconnu';
        const effectiveLevel = entry.effective_level || riskLevel;
        const targetIp = entry.target_ip || 'N/A';
        const targetPort = entry.target_port || '';
        const justification = entry.justification || 'Aucune justification';
        const color = levelColors[effectiveLevel] || 'secondary';
        const si = entry.score_info || {};
        const adjusted = si.applied && effectiveScore !== autoScore;

        const feedbacks = entry.feedbacks || [];
        const feedbackCount = entry.feedback_count ?? feedbacks.length;
        const riskId = entry.risk_id || entry.vulnerability_id || entry.alert_id || entry.target_ip || '';

        const entryKey = `fb-${idx}`;
        window._auditFeedbacksCache[entryKey] = {
            riskId, targetIp, targetPort, feedbacks
        };

        let feedbackHtml = '<span class="badge bg-secondary">0</span>';
        if (feedbackCount > 0) {
            const lastFeedback = feedbacks[0];
            const feedbackType = typeLabels[lastFeedback?.feedback_type] || lastFeedback?.feedback_type || 'N/A';
            feedbackHtml = `
                <span class="badge bg-info">${feedbackCount} 💬</span>
                <button type="button" class="btn btn-sm btn-outline-primary ms-1"
                        onclick="viewFeedbacks('${entryKey}')" title="Voir les feedbacks">
                    <i class="fas fa-eye"></i>
                </button>
                <br><small class="text-muted">${feedbackType}</small>
                ${lastFeedback?.comment ? `
                    <br><small class="text-muted">
                        "${lastFeedback.comment.substring(0, 50)}${lastFeedback.comment.length > 50 ? '…' : ''}"
                    </small>` : ''}`;
        }

        return `
            <tr>
                <td><small>${timestamp}</small></td>
                <td><span class="badge bg-info">${profileName}</span></td>
                <td><strong>${targetIp}${targetPort ? ':' + targetPort : ''}</strong></td>
                <td>
                    <span class="fw-bold" style="color: ${getAuditScoreColor(effectiveScore)}">
                        ${effectiveScore}
                    </span>
                    ${adjusted ? `
                        <br><small class="text-muted" title="Score auto">
                            auto: ${autoScore}${si.capped ? ' ⚠️' : ''}
                        </small>` : ''}
                </td>
                <td><span class="badge bg-${color}">${effectiveLevel.toUpperCase()}</span></td>
                <td>
                    <details>
                        <summary style="cursor: pointer; color: #0d6efd;">
                            <i class="fas fa-info-circle"></i> Voir la justification
                        </summary>
                        <div class="mt-1 p-2 bg-light rounded"
                             style="font-size: 0.85rem; max-width: 300px; word-wrap: break-word;">
                            ${justification}
                        </div>
                    </details>
                </td>
                <td>${feedbackHtml}</td>
            </tr>`;
    }).join('');
}

function getAuditScoreColor(score) {
    if (score >= 80) return '#DC3545';
    if (score >= 60) return '#FD7E14';
    if (score >= 40) return '#FFC107';
    if (score >= 20) return '#28A745';
    return '#6C757D';
}


// ============================================================================
// Modal feedbacks
// ============================================================================
function viewFeedbacks(entryKey) {
    const cache = window._auditFeedbacksCache || {};
    const payload = cache[entryKey];
    if (!payload) {
        console.error('❌ Aucune donnée feedback en cache pour la clé:', entryKey);
        if (window.showError) window.showError('Feedbacks introuvables');
        return;
    }
    renderFeedbackModal(payload);
}

function renderFeedbackModal(payload) {
    const modalBody = document.getElementById('feedback-modal-body');
    if (!modalBody) return;

    const { riskId, targetIp, targetPort, feedbacks } = payload;
    const typeLabels = {
        'valid': '✅ Valide', 'invalid': '❌ Invalide',
        'overestimated': '📈 Surestimé', 'underestimated': '📉 Sous-estimé'
    };
    const target = targetIp ? `${targetIp}${targetPort ? ':' + targetPort : ''}` : '(cible inconnue)';

    if (!feedbacks || feedbacks.length === 0) {
        modalBody.innerHTML = `<div class="text-center text-muted py-3">
            <i class="fas fa-inbox me-2"></i>Aucun feedback pour ce risque</div>`;
    } else {
        modalBody.innerHTML = `
            <div class="mb-3">
                <strong>Cible:</strong> <code>${target}</code>
                <span class="badge bg-secondary ms-2">${feedbacks.length} feedback(s)</span>
                <button type="button" class="btn btn-sm btn-outline-primary ms-2"
                        onclick="window.open('/detail/${riskId}')">
                    <i class="fas fa-external-link-alt"></i> Voir le détail
                </button>
            </div>
            ${feedbacks.map(f => `
                <div class="border-bottom py-2">
                    <div class="d-flex justify-content-between align-items-center">
                        <span class="badge bg-secondary">${typeLabels[f.feedback_type] || f.feedback_type}</span>
                        <small class="text-muted">${formatDate(f.timestamp)}</small>
                    </div>
                    ${f.comment ? `<p class="mb-0 small mt-1">${f.comment}</p>` : ''}
                    ${f.suggested_score != null ? `<small class="text-muted d-block">Score suggéré : <b>${f.suggested_score}</b></small>` : ''}
                    <small class="text-muted d-block">Par : ${f.analyst_name || 'Anonyme'}${f.analyst_role ? ' (' + f.analyst_role + ')' : ''}</small>
                </div>`).join('')}`;
    }

    const modalElement = document.getElementById('feedbackModal');
    if (!modalElement) return;
    modalElement.removeAttribute('aria-hidden');
    const modal = bootstrap.Modal.getOrCreateInstance(modalElement, { focus: false });
    const onHide = () => {
        if (document.activeElement && modalElement.contains(document.activeElement)) {
            document.activeElement.blur();
        }
    };
    modalElement.addEventListener('hide.bs.modal', onHide, { once: true });
    modal.show();
}


// ============================================================================
// Export CSV (agrégé par cible)
// ============================================================================
async function exportAuditCSV() {
    try {
        const response = await apiFetch(`${API_BASE}/audit?limit=500`);
        if (!response.ok) throw new Error('Erreur API');
        const data = await response.json();

        if (!data.entries || data.entries.length === 0) {
            if (window.showError) window.showError('Aucune donnée à exporter');
            return;
        }

        const grouped = new Map();
        data.entries.forEach(entry => {
            const ip = entry.target_ip || 'unknown';
            const port = entry.target_port ?? '';
            const key = `${ip}:${port}`;

            if (!grouped.has(key)) {
                grouped.set(key, {
                    target: key,
                    profile: entry.profile_name || 'Par défaut',
                    auto_score: entry.final_score || 0,
                    effective_score: entry.effective_score ?? entry.final_score ?? 0,
                    level: entry.effective_level || entry.risk_level || 'inconnu',
                    alert_count: 0,
                    feedback_count: 0,
                    justification: entry.justification || '',
                    last_timestamp: entry.timestamp,
                });
            }
            const g = grouped.get(key);
            g.alert_count += 1;
            g.feedback_count = Math.max(g.feedback_count, entry.feedback_count || 0);
            if (entry.timestamp && entry.timestamp > g.last_timestamp) {
                g.last_timestamp = entry.timestamp;
                g.justification = entry.justification || g.justification;
            }
        });

        let csv = 'Date,Profil,Cible,Alertes,Score auto,Score effectif,Niveau,Feedbacks,Justification\n';
        Array.from(grouped.values())
            .sort((a, b) => b.effective_score - a.effective_score)
            .forEach(g => {
                const date = g.last_timestamp
                    ? new Date(g.last_timestamp).toLocaleString('fr-FR')
                    : 'N/A';
                const justification = (g.justification || '').replace(/,/g, ';').replace(/\n/g, ' ');
                csv += `${date},${g.profile},${g.target},${g.alert_count},${g.auto_score},${g.effective_score},${g.level},${g.feedback_count},"${justification}"\n`;
            });

        const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
        const link = document.createElement('a');
        link.href = URL.createObjectURL(blob);
        link.download = `audit_agrege_${new Date().toISOString().slice(0, 10)}.csv`;
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);

        if (window.showSuccess) window.showSuccess('Audit exporté (agrégé par cible)');
    } catch (error) {
        console.error("❌ Erreur d'export:", error);
        if (window.showError) window.showError("Erreur lors de l'export");
    }
}


// ============================================================================
// Exports globaux
// ============================================================================
window.loadAudit = loadAudit;
window.exportAuditCSV = exportAuditCSV;
window.viewFeedbacks = viewFeedbacks;
window.applyAuditFilters = applyAuditFilters;
window.clearAuditSearch = clearAuditSearch;


// ============================================================================
// Initialisation
// ============================================================================
document.addEventListener('DOMContentLoaded', function () {
    console.log("✅ audit.js initialisé");
    if (typeof window.updateNavbarProfile === 'function') window.updateNavbarProfile();

    if (document.getElementById('audit-body')) {
        setupAuditSearchListeners();   // 🔍 Brancher les filtres AVANT le premier chargement
        loadAudit();
        setInterval(loadAudit, 30000);

        const exportBtn = document.getElementById('exportAuditBtn');
        if (exportBtn) exportBtn.addEventListener('click', exportAuditCSV);

        const refreshBtn = document.getElementById('refreshAuditBtn');
        if (refreshBtn) refreshBtn.addEventListener('click', loadAudit);
    }
});