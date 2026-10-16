/**
 * Détail d'un risque - JavaScript
 *
 * Dépend de : api.js (apiFetch), dashboard.js (getScoreColor, formatDate, showError, showSuccess)
 */

async function loadRiskDetail() {
    const riskId = window.location.pathname.split('/').pop();
    console.log("🔄 Chargement du risque:", riskId);

    try {
        const response = await apiFetch(`${API_BASE}/risks/${riskId}`);
        if (!response.ok) {
            if (response.status === 404) throw new Error('Risque non trouvé');
            throw new Error(`Erreur ${response.status}: ${response.statusText}`);
        }
        const risk = await response.json();
        console.log("📊 Risque chargé:", risk);
        renderRiskDetail(risk);
        await loadFeedback(riskId);
    } catch (error) {
        console.error('❌ Erreur:', error);
        const container = document.getElementById('detail-content');
        if (container) {
            container.innerHTML = `
                <div class="alert alert-danger">
                    <i class="fas fa-exclamation-circle me-2"></i>${error.message}<br>
                    <small class="text-muted">ID du risque: ${riskId}</small>
                </div>`;
        }
    }
}

function renderRiskDetail(risk) {
    const container = document.getElementById('detail-content');
    if (!container) return;

    const levelColors = {
        'critique': 'danger', 'eleve': 'warning', 'moyen': 'info',
        'faible': 'success', 'tres_faible': 'secondary'
    };
    const effectiveLevel = risk.effective_level || risk.risk_level;
    const color = levelColors[effectiveLevel] || 'secondary';

    const auto = risk.risk_score ?? 0;
    const effective = risk.effective_score ?? auto;
    const si = risk.score_info || {};

    const lastFb = risk.feedback || (risk.feedbacks && risk.feedbacks[0]) || null;
    const typeLabels = {
        'valid': '✅ Valide', 'invalid': '❌ Invalide',
        'overestimated': '📈 Surestimé', 'underestimated': '📉 Sous-estimé'
    };

    container.innerHTML = `
        <div class="row">
            <div class="col-md-8">
                <div class="card border-0 shadow-sm">
                    <div class="card-header bg-white">
                        <h3>
                            <span class="badge bg-${color}">${(effectiveLevel || 'N/A').toUpperCase()}</span>
                            ${risk.target_ip}:${risk.target_port || 'N/A'}
                        </h3>
                    </div>
                    <div class="card-body">
                        <div class="row mb-3">
                            <div class="col-md-6">
                                <strong>Score${si.applied ? ' effectif' : ''}:</strong>
                                <span class="fs-4 fw-bold" style="color: ${getScoreColor(effective)}">
                                    ${effective}
                                </span>
                                ${si.applied && effective !== auto ? `
                                    <div class="small text-muted mt-1">
                                        score auto : <b>${auto}</b>
                                    </div>
                                ` : ''}
                            </div>
                            <div class="col-md-6">
                                <strong>Profil utilisé:</strong> ${risk.profile_used || 'Par défaut'}
                            </div>
                        </div>

                        ${si.applied ? `
                            <div class="alert alert-info">
                                <div class="d-flex justify-content-between align-items-start">
                                    <div>
                                        <strong><i class="fas fa-user-edit me-1"></i> Score ajusté par les feedbacks</strong>
                                        <div class="small text-muted">
                                            ${si.suggestions.length} suggestion(s) pondérée(s)
                                            ${si.capped ? ' — <span class="text-warning">⚠️ plafond ±' + 20 + ' appliqué</span>' : ''}
                                        </div>
                                    </div>
                                    <div class="text-end">
                                        <div class="fs-4 fw-bold" style="color: ${getScoreColor(si.effective_score)}">
                                            ${si.effective_score}
                                        </div>
                                        <small class="text-muted">
                                            Δ ${si.delta > 0 ? '+' : ''}${si.delta}
                                        </small>
                                    </div>
                                </div>
                                <hr class="my-2">
                                <div class="small">
                                    <div class="text-muted mb-1">Détail des suggestions :</div>
                                    ${si.suggestions.map(s => `
                                        <div class="d-flex justify-content-between">
                                            <span>
                                                <i class="fas fa-user me-1"></i>${s.analyst_name}
                                                <span class="badge bg-secondary ms-1">${s.analyst_role}</span>
                                            </span>
                                            <span>
                                                <b>${s.suggested_score}</b>
                                                <span class="text-muted">(poids ${s.weight})</span>
                                            </span>
                                        </div>
                                    `).join('')}
                                </div>
                            </div>
                        ` : `
                            <div class="alert alert-secondary small">
                                <i class="fas fa-info-circle me-1"></i>
                                ${si.reason || `Moins de 2 feedbacks avec score suggéré — le score automatique n'est pas ajusté.`}
                            </div>
                        `}

                        ${lastFb ? `
                            <div class="alert alert-light border">
                                <strong><i class="fas fa-comment-dots me-1"></i> Dernier feedback :</strong>
                                <span class="badge bg-secondary">${typeLabels[lastFb.feedback_type] || lastFb.feedback_type}</span>
                                ${lastFb.comment ? `<div class="mt-1 small">${lastFb.comment}</div>` : ''}
                                ${lastFb.suggested_score != null ? `<div class="small">Score suggéré : <b>${lastFb.suggested_score}</b></div>` : ''}
                                <div class="small text-muted">Par ${lastFb.analyst_name || 'Anonyme'} — ${formatDate(lastFb.timestamp)}</div>
                            </div>
                        ` : ''}

                        ${risk.justification ? `
                            <div class="alert alert-secondary">
                                <strong>Justification:</strong><br>${risk.justification}
                            </div>` : ''}

                        <h5>Recommandation</h5>
                        <div class="alert alert-${color}">${risk.recommendation || 'Aucune recommandation'}</div>

                        <h5>Vulnérabilités associées</h5>
                        <ul class="list-group mb-3">
                            ${(risk.vulnerabilities || []).map(v => `
                                <li class="list-group-item">
                                    <strong>${v.cve || 'N/A'}</strong>
                                    <span class="badge bg-secondary">CVSS: ${v.cvss_score || 0}</span>
                                    <span class="badge ${v.exploit_available ? 'bg-danger' : 'bg-secondary'}">
                                        ${v.exploit_available ? 'Exploit disponible' : "Pas d'exploit connu"}
                                    </span>
                                    <p class="mt-1 text-muted small">${v.solution || ''}</p>
                                </li>`).join('')}
                            ${(risk.vulnerabilities || []).length === 0 ? '<li class="list-group-item text-muted">Aucune vulnérabilité associée</li>' : ''}
                        </ul>

                        <h5>Alertes associées</h5>
                        <div class="table-responsive">
                            <table class="table table-sm">
                                <thead><tr><th>Date</th><th>Source</th><th>Signature</th><th>Sévérité</th></tr></thead>
                                <tbody>
                                    ${(risk.alerts || []).map(a => `
                                        <tr>
                                            <td>${formatDate(a.timestamp)}</td>
                                            <td>${a.source_ip || 'N/A'}</td>
                                            <td>${a.signature || 'N/A'}</td>
                                            <td><span class="badge bg-${a.severity === 'high' ? 'danger' : a.severity === 'medium' ? 'warning' : 'secondary'}">${a.severity || 'N/A'}</span></td>
                                        </tr>`).join('')}
                                    ${(risk.alerts || []).length === 0 ? '<tr><td colspan="4" class="text-muted">Aucune alerte associée</td></tr>' : ''}
                                </tbody>
                            </table>
                        </div>
                    </div>
                </div>
            </div>

            <div class="col-md-4">
                <div class="card border-0 shadow-sm mb-3">
                    <div class="card-header bg-white"><i class="fas fa-comment me-2"></i>Feedback</div>
                    <div class="card-body">
                        <form id="feedbackForm">
                            <input type="hidden" id="feedback-risk-id" value="${risk.id || ''}">
                            <input type="hidden" id="feedback-original-score" value="${risk.risk_score || 0}">
                            <div class="mb-2">
                                <label class="form-label">Type de feedback</label>
                                <select class="form-select" id="feedback-type">
                                    <option value="valid">✅ Valide</option>
                                    <option value="invalid">❌ Invalide</option>
                                    <option value="overestimated">📈 Surestimé</option>
                                    <option value="underestimated">📉 Sous-estimé</option>
                                </select>
                            </div>
                            <div class="mb-2">
                                <label class="form-label">Score suggéré</label>
                                <input type="number" class="form-control" id="feedback-suggested-score"
                                       placeholder="Score suggéré (0-100)" min="0" max="100">
                            </div>
                            <div class="mb-2">
                                <label class="form-label">Commentaire</label>
                                <textarea class="form-control" id="feedback-comment" rows="3"
                                          placeholder="Votre analyse..."></textarea>
                            </div>
                            <button type="submit" class="btn btn-primary btn-sm w-100">
                                <i class="fas fa-paper-plane"></i> Envoyer le feedback
                            </button>
                        </form>
                    </div>
                </div>

                <div class="card border-0 shadow-sm">
                    <div class="card-header bg-white">
                        <i class="fas fa-list me-2"></i>Feedbacks reçus
                        <span class="badge bg-secondary ms-2" id="feedback-count">0</span>
                    </div>
                    <div class="card-body" id="feedback-list">
                        <div class="text-center text-muted py-2">
                            <i class="fas fa-spinner fa-spin me-2"></i>Chargement...
                        </div>
                    </div>
                </div>
            </div>
        </div>
    `;

    const form = document.getElementById('feedbackForm');
    if (form) form.addEventListener('submit', submitFeedback);
}

async function submitFeedback(e) {
    e.preventDefault();
    const riskId = document.getElementById('feedback-risk-id')?.value;
    const feedbackType = document.getElementById('feedback-type')?.value;
    const suggestedScore = document.getElementById('feedback-suggested-score')?.value;
    const comment = document.getElementById('feedback-comment')?.value;
    const originalScore = document.getElementById('feedback-original-score')?.value;

    if (!riskId) { if (window.showError) window.showError('ID du risque non trouvé'); return; }

    let analystId = 'anonymous', analystName = 'Anonyme';
    try {
        const stored = JSON.parse(localStorage.getItem('user') || '{}');
        if (stored.id) analystId = stored.id;
        if (stored.username) analystName = stored.username;
    } catch (_) {}

    const payload = {
        analyst_id: analystId, analyst_name: analystName,
        feedback_type: feedbackType || 'valid', comment: comment || '',
        original_score: parseFloat(originalScore) || 0,
        suggested_score: suggestedScore ? parseFloat(suggestedScore) : null
    };

    const submitBtn = e.target.querySelector('button[type="submit"]');
    const originalHtml = submitBtn ? submitBtn.innerHTML : null;
    if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.innerHTML = '<i class="fas fa-spinner fa-spin me-1"></i> Envoi...';
    }

    try {
        const response = await apiFetch(`${API_BASE}/risks/${riskId}/feedback`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        if (!response.ok) {
            const error = await response.json().catch(() => ({}));
            throw new Error(error.detail || "Erreur lors de l'envoi");
        }
        if (window.showSuccess) window.showSuccess('Feedback envoyé !');
        const commentEl = document.getElementById('feedback-comment');
        if (commentEl) commentEl.value = '';
        const scoreEl = document.getElementById('feedback-suggested-score');
        if (scoreEl) scoreEl.value = '';

        await Promise.all([loadRiskDetail(), loadFeedback(riskId)]);
    } catch (error) {
        console.error('❌ Erreur feedback:', error);
        if (window.showError) window.showError(error.message);
    } finally {
        if (submitBtn && originalHtml !== null) {
            submitBtn.disabled = false;
            submitBtn.innerHTML = originalHtml;
        }
    }
}

async function loadFeedback(riskId) {
    if (!riskId) return;
    const container = document.getElementById('feedback-list');
    const countEl = document.getElementById('feedback-count');
    try {
        const response = await apiFetch(`${API_BASE}/risks/${riskId}/feedback`);
        if (!response.ok) throw new Error('Erreur chargement feedbacks');
        const data = await response.json();
        const feedbacks = data.feedbacks || data.items || data || [];
        renderFeedback(feedbacks);
        if (countEl) countEl.textContent = data.total ?? feedbacks.length ?? 0;
    } catch (error) {
        console.error('❌ Erreur chargement feedbacks:', error);
        if (container) container.innerHTML =
            `<div class="text-center text-danger py-2 small">
                <i class="fas fa-exclamation-triangle me-1"></i>Impossible de charger les feedbacks
            </div>`;
        if (countEl) countEl.textContent = '0';
    }
}

function renderFeedback(feedbacks) {
    const container = document.getElementById('feedback-list');
    if (!container) return;
    if (!feedbacks || feedbacks.length === 0) {
        container.innerHTML = `<div class="text-center text-muted py-2">
            <i class="fas fa-inbox me-2"></i>Aucun feedback</div>`;
        return;
    }
    const typeLabels = {
        'valid': '✅ Valide', 'invalid': '❌ Invalide',
        'overestimated': '📈 Surestimé', 'underestimated': '📉 Sous-estimé'
    };
    container.innerHTML = feedbacks.map(f => `
        <div class="border-bottom py-2">
            <div class="d-flex justify-content-between align-items-center">
                <span class="badge bg-secondary">${typeLabels[f.feedback_type] || f.feedback_type}</span>
                <small class="text-muted">${formatDate(f.timestamp)}</small>
            </div>
            ${f.comment ? `<p class="mb-0 small">${f.comment}</p>` : ''}
            ${f.suggested_score != null ? `<small class="text-muted d-block">Score suggéré: ${f.suggested_score}</small>` : ''}
            <small class="text-muted d-block">Par: ${f.analyst_name || 'Anonyme'}</small>
        </div>`).join('');
}

window.loadRiskDetail = loadRiskDetail;
window.submitFeedback = submitFeedback;
window.loadFeedback = loadFeedback;
window.renderRiskDetail = renderRiskDetail;

document.addEventListener('DOMContentLoaded', function () {
    console.log("✅ detail.js initialisé");
    if (document.getElementById('detail-content')) loadRiskDetail();
});