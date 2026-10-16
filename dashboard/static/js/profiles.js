/**
 * Gestion des profils - JavaScript
 * Fichier dédié pour la page /profiles
 */

console.log("🔥 profiles.js CHARGÉ !");

// ============================================================================
// Chargement des profils
// ============================================================================

async function loadProfiles() {
    console.log("🔄 loadProfiles appelé");
    try {
        const response = await fetch(`${API_BASE}/profiles`);
        if (!response.ok) throw new Error('Erreur API');
        const data = await response.json();
        console.log("📊 Profils reçus:", data);
        
        renderProfiles(data.profiles, data.active_profile_id);
        const countEl = document.getElementById('profile-count');
        if (countEl) countEl.textContent = data.total || 0;
    } catch (error) {
        console.error('❌ Erreur:', error);
    }
}

function renderProfiles(profiles, activeId) {
    const tbody = document.getElementById('profiles-body');
    if (!tbody) return;
    
    if (!profiles || profiles.length === 0) {
        tbody.innerHTML = `<tr><td colspan="7" class="text-center text-muted">Aucun profil</td></tr>`;
        return;
    }
    
    const sorted = [...profiles].sort((a, b) => {
        if (a.is_system && !b.is_system) return -1;
        if (!a.is_system && b.is_system) return 1;
        return a.name.localeCompare(b.name);
    });
    
    tbody.innerHTML = sorted.map(profile => {
        const isActive = profile.id === activeId;
        const isSystem = profile.is_system;
        const weights = profile.weights || {};
        
        const weightsStr = Object.entries(weights)
            .map(([key, value]) => `${key.replace('_', ' ')}: ${Math.round(value * 100)}%`)
            .join(', ');
        
        return `
            <tr class="${isActive ? 'table-primary' : ''}">
                <td>
                    <strong>${profile.name}</strong>
                    ${isActive ? ' <span class="badge bg-success">ACTIF</span>' : ''}
                </td>
                <td>${profile.description || '-'}</td>
                <td>
                    <span class="badge ${isSystem ? 'bg-secondary' : 'bg-info'}">
                        ${isSystem ? 'Système' : 'Personnalisé'}
                    </span>
                    <br>
                    <small class="text-muted">${profile.sector || 'default'}</small>
                </td>
                <td><span title="${weightsStr}">${weightsStr}</span></td>
                <td>${profile.usage_count || 0}</td>
                <td>${profile.avg_score_generated || 0}</td>
                <td>
                    <div class="btn-group btn-group-sm">
                        ${!isActive ? `
                            <button class="btn btn-outline-success" onclick="activateProfile('${profile.id}')">
                                <i class="fas fa-check"></i>
                            </button>
                        ` : `
                            <button class="btn btn-outline-secondary" disabled>
                                <i class="fas fa-check"></i>
                            </button>
                        `}
                        ${!isSystem ? `
                            <button class="btn btn-outline-danger" onclick="deleteProfile('${profile.id}')">
                                <i class="fas fa-trash"></i>
                            </button>
                        ` : `
                            <button class="btn btn-outline-secondary" disabled>
                                <i class="fas fa-trash"></i>
                            </button>
                        `}
                        <button class="btn btn-outline-info" onclick="compareProfile('${profile.id}')">
                            <i class="fas fa-balance-scale"></i>
                        </button>
                    </div>
                </td>
            </tr>
        `;
    }).join('');
}

// ============================================================================
// Profil actif
// ============================================================================

async function loadActiveProfile() {
    console.log("🔄 loadActiveProfile appelé");
    try {
        const response = await fetch(`${API_BASE}/profiles`);
        if (!response.ok) throw new Error('Erreur API');
        const data = await response.json();
        console.log("📊 loadActiveProfile - data reçue:", data);
        
        const activeId = data.active_profile_id;
        const active = data.profiles.find(p => p.id === activeId);
        console.log("📊 loadActiveProfile - profil actif trouvé:", active);
        
        if (active) {
            // 🔧 Mise à jour des éléments de la page profiles
            const nameEl = document.getElementById('active-profile-name-display');
            const descEl = document.getElementById('active-profile-description');
            const typeEl = document.getElementById('active-profile-type');
            const usageEl = document.getElementById('active-profile-usage');
            const avgEl = document.getElementById('active-profile-avg');
            const statusEl = document.getElementById('active-profile-status');
            
            console.log("🔍 Éléments DOM trouvés:", {
                nameEl: !!nameEl,
                descEl: !!descEl,
                typeEl: !!typeEl,
                usageEl: !!usageEl,
                avgEl: !!avgEl,
                statusEl: !!statusEl
            });
            
            if (nameEl) nameEl.textContent = active.name;
            if (descEl) descEl.textContent = active.description || 'Aucune description';
            if (typeEl) typeEl.textContent = active.is_system ? 'Système' : 'Personnalisé';
            if (usageEl) usageEl.textContent = active.usage_count || 0;
            if (avgEl) avgEl.textContent = active.avg_score_generated || 0;
            if (statusEl) statusEl.textContent = 'ACTIF';
            
            // 🔧 Mettre à jour la navbar via la fonction globale
            if (typeof updateNavbarProfile === 'function') {
                updateNavbarProfile();
            }
            
            console.log("✅ Profil actif mis à jour:", active.name);
        } else {
            console.warn("⚠️ Aucun profil actif trouvé");
        }
    } catch (error) {
        console.error('❌ Erreur loadActiveProfile:', error);
    }
}

// ============================================================================
// Actions
// ============================================================================

async function activateProfile(profileId) {
    if (!confirm('Voulez-vous activer ce profil ?')) return;
    
    try {
        const response = await fetch(`${API_BASE}/profiles/${profileId}/activate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' }
        });
        
        if (!response.ok) {
            const error = await response.json();
            throw new Error(error.detail || 'Erreur');
        }
        
        if (typeof window.showSuccess === 'function') {
            window.showSuccess('Profil activé');
        }
        await loadProfiles();
        await loadActiveProfile();
    } catch (error) {
        if (typeof window.showError === 'function') {
            window.showError(error.message);
        }
    }
}

async function deleteProfile(profileId) {
    if (!confirm('Supprimer ce profil ?')) return;
    
    try {
        const response = await fetch(`${API_BASE}/profiles/${profileId}`, {
            method: 'DELETE'
        });
        
        if (!response.ok) {
            const error = await response.json();
            throw new Error(error.detail || 'Erreur');
        }
        
        if (typeof window.showSuccess === 'function') {
            window.showSuccess('Profil supprimé');
        }
        await loadProfiles();
        await loadActiveProfile();
    } catch (error) {
        if (typeof window.showError === 'function') {
            window.showError(error.message);
        }
    }
}

async function compareProfile(profileId) {
    try {
        const response = await fetch(`${API_BASE}/profiles`);
        const data = await response.json();
        const others = data.profiles.filter(p => p.id !== profileId);
        
        if (others.length === 0) {
            if (typeof window.showError === 'function') {
                window.showError('Aucun autre profil');
            }
            return;
        }
        
        const modalContent = document.getElementById('compare-content');
        if (modalContent) {
            modalContent.innerHTML = `
                <div class="text-center py-3">
                    <p>Comparer avec <strong>${data.profiles.find(p => p.id === profileId)?.name}</strong></p>
                    <div class="d-flex justify-content-center gap-3 flex-wrap">
                        ${others.map(p => `
                            <button class="btn btn-outline-primary" onclick="doCompare('${profileId}', '${p.id}')">
                                ${p.name}
                            </button>
                        `).join('')}
                    </div>
                    <div id="compare-result" class="mt-3"></div>
                </div>
            `;
        }
        
        const modal = new bootstrap.Modal(document.getElementById('compareModal'));
        modal.show();
    } catch (error) {
        if (typeof window.showError === 'function') {
            window.showError('Erreur comparaison');
        }
    }
}

async function doCompare(profile1Id, profile2Id) {
    const resultDiv = document.getElementById('compare-result');
    if (resultDiv) {
        resultDiv.innerHTML = `<div class="text-center text-muted"><i class="fas fa-spinner fa-spin"></i> Comparaison...</div>`;
    }
    
    try {
        const response = await fetch(`${API_BASE}/profiles/compare/${profile1Id}/${profile2Id}`);
        const data = await response.json();
        
        if (resultDiv) {
            resultDiv.innerHTML = `
                <div class="row mt-3">
                    <div class="col-md-6">
                        <div class="card">
                            <div class="card-header bg-primary text-white">${data.profile1.name}</div>
                            <div class="card-body">
                                <p>Score moyen: <strong>${data.profile1.avg_score}</strong></p>
                                <p>Risques critiques: <strong>${data.profile1.critical_count}</strong></p>
                            </div>
                        </div>
                    </div>
                    <div class="col-md-6">
                        <div class="card">
                            <div class="card-header bg-secondary text-white">${data.profile2.name}</div>
                            <div class="card-body">
                                <p>Score moyen: <strong>${data.profile2.avg_score}</strong></p>
                                <p>Risques critiques: <strong>${data.profile2.critical_count}</strong></p>
                            </div>
                        </div>
                    </div>
                    <div class="col-12 mt-3">
                        <div class="alert alert-info">
                            Différence: ${data.comparison.score_difference > 0 ? '+' : ''}${data.comparison.score_difference} points
                        </div>
                    </div>
                </div>
            `;
        }
    } catch (error) {
        if (resultDiv) {
            resultDiv.innerHTML = `<div class="alert alert-danger">${error.message}</div>`;
        }
    }
}

// ============================================================================
// Création d'un profil
// ============================================================================

function setupProfileEvents() {
    console.log("🔧 setupProfileEvents appelé");
    
    const weightFields = ['weight-cvss', 'weight-exploit', 'weight-alert', 
                          'weight-criticality', 'weight-age', 'weight-match'];
    
    weightFields.forEach(id => {
        const el = document.getElementById(id);
        if (el) {
            el.addEventListener('input', updateWeightTotal);
        }
    });
    
    const createBtn = document.getElementById('createProfileBtn');
    if (createBtn) {
        createBtn.addEventListener('click', createProfile);
        console.log("✅ Bouton créer configuré");
    }
    
    const refreshBtn = document.getElementById('refreshProfilesBtn');
    if (refreshBtn) {
        refreshBtn.addEventListener('click', async () => {
            await loadProfiles();
            await loadActiveProfile();
        });
    }
}

function updateWeightTotal() {
    const ids = ['weight-cvss', 'weight-exploit', 'weight-alert', 
                 'weight-criticality', 'weight-age', 'weight-match'];
    
    let total = 0;
    ids.forEach(id => {
        const el = document.getElementById(id);
        if (el) {
            total += parseInt(el.value) || 0;
        }
    });
    
    const totalEl = document.getElementById('weight-total');
    if (totalEl) totalEl.textContent = total;
    
    const validEl = document.getElementById('weight-valid');
    if (validEl) {
        validEl.textContent = total === 100 ? '✅ Valide' : '❌ Doit être 100%';
        validEl.className = `badge ${total === 100 ? 'bg-success' : 'bg-danger'} ms-2`;
    }
}

async function createProfile() {
    console.log("🔄 createProfile appelé");
    
    const nameEl = document.getElementById('profile-name-input');
    if (!nameEl) {
        console.error("❌ profile-name-input non trouvé");
        return;
    }
    
    const name = nameEl.value.trim();
    if (!name) {
        if (typeof window.showError === 'function') {
            window.showError('Le nom est requis');
        }
        return;
    }
    
    const descEl = document.getElementById('profile-description-input');
    const sectorEl = document.getElementById('profile-sector-input');
    
    const description = descEl ? descEl.value.trim() : '';
    const sector = sectorEl ? sectorEl.value : 'default';
    
    const weightIds = ['weight-cvss', 'weight-exploit', 'weight-alert', 
                      'weight-criticality', 'weight-age', 'weight-match'];
    
    const weights = {};
    weightIds.forEach(id => {
        const el = document.getElementById(id);
        const val = el ? (parseInt(el.value) || 0) : 0;
        weights[id.replace('weight-', '')] = val / 100;
    });
    
    const weightsMap = {
        'cvss': 'cvss_score',
        'exploit': 'exploit_score',
        'alert': 'alert_intensity',
        'criticality': 'asset_criticality',
        'age': 'age_score',
        'match': 'match_weight'
    };
    
    const finalWeights = {};
    Object.keys(weights).forEach(key => {
        const newKey = weightsMap[key] || key;
        finalWeights[newKey] = weights[key];
    });
    
    const total = Object.values(finalWeights).reduce((a, b) => a + b, 0);
    if (Math.abs(total - 1.0) > 0.001) {
        if (typeof window.showError === 'function') {
            window.showError('Les pondérations doivent totaliser 100%');
        }
        return;
    }
    
    try {
        const response = await fetch(`${API_BASE}/profiles`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                name: name,
                description: description,
                sector: sector,
                weights: finalWeights,
                created_by: 'admin'
            })
        });
        
        if (!response.ok) {
            const error = await response.json();
            throw new Error(error.detail || 'Erreur');
        }
        
        if (typeof window.showSuccess === 'function') {
            window.showSuccess(`Profil "${name}" créé`);
        }
        
        const modal = bootstrap.Modal.getInstance(document.getElementById('createProfileModal'));
        if (modal) modal.hide();
        
        await loadProfiles();
        await loadActiveProfile();
        
    } catch (error) {
        if (typeof window.showError === 'function') {
            window.showError(error.message);
        }
    }
}

// ============================================================================
// Initialisation
// ============================================================================

// Exporter les fonctions globalement
window.loadProfiles = loadProfiles;
window.loadActiveProfile = loadActiveProfile;
window.activateProfile = activateProfile;
window.deleteProfile = deleteProfile;
window.compareProfile = compareProfile;
window.doCompare = doCompare;
window.createProfile = createProfile;
window.setupProfileEvents = setupProfileEvents;
window.updateWeightTotal = updateWeightTotal;

document.addEventListener('DOMContentLoaded', function() {
    console.log("✅ profiles.js DOMContentLoaded - Initialisation");
    if (document.getElementById('profiles-body')) {
        loadProfiles();
        loadActiveProfile();
        setupProfileEvents();
    } else {
        console.log("ℹ️ Pas sur la page des profils");
    }
});
