/**
 * Statistiques - JavaScript
 * Fichier dédié pour la page /stats
 * 
 * ATTENTION: Ce fichier utilise API_BASE défini dans dashboard.js
 * Ne pas redéclarer API_BASE ici !
 */

console.log("🔥 stats.js CHARGÉ !");

// ============================================================================
// Chargement des statistiques
// ============================================================================

async function loadStats() {
    console.log("🔄 Chargement des statistiques...");
    try {
        const [statsRes, profilesRes] = await Promise.all([
            fetch(`${API_BASE}/stats`),
            fetch(`${API_BASE}/profiles`)
        ]);
        
        if (!statsRes.ok) throw new Error(`Erreur API stats: ${statsRes.status}`);
        if (!profilesRes.ok) throw new Error(`Erreur API profils: ${profilesRes.status}`);
        
        const statsData = await statsRes.json();
        const profilesData = await profilesRes.json();
        
        console.log("📊 Stats reçues:", statsData);
        console.log("📊 Profils reçus:", profilesData);
        
        renderStats(statsData, profilesData);
        renderProfileUsage(statsData, profilesData);
        renderCharts(statsData);
        
    } catch (error) {
        console.error('❌ Erreur de chargement des stats:', error);
        const tbody = document.getElementById('stats-body');
        if (tbody) {
            tbody.innerHTML = `
                <tr>
                    <td colspan="6" class="text-center text-danger py-4">
                        <i class="fas fa-exclamation-circle me-2"></i>
                        Erreur de chargement: ${error.message}
                    </td>
                </tr>
            `;
        }
    }
}

function renderStats(statsData, profilesData) {
    const scorer = statsData.scorer || {};
    
    const elements = {
        'stats-total-scorings': scorer.total_scorings || 0,
        'stats-avg-score': scorer.avg_score || 0,
        'stats-max-score': scorer.max_score || 0,
        'stats-min-score': scorer.min_score || 0
    };
    
    Object.entries(elements).forEach(([id, value]) => {
        const el = document.getElementById(id);
        if (el) {
            el.textContent = value;
            console.log(`✅ ${id} = ${value}`);
        } else {
            console.warn(`⚠️ Élément ${id} non trouvé`);
        }
    });
}

function renderProfileUsage(statsData, profilesData) {
    const tbody = document.getElementById('stats-body');
    if (!tbody) {
        console.error("❌ Element stats-body non trouvé");
        return;
    }
    
    const profileUsage = statsData.profile_usage || {};
    const profiles = profilesData.profiles || [];
    
    if (Object.keys(profileUsage).length === 0) {
        tbody.innerHTML = `
            <tr>
                <td colspan="6" class="text-center text-muted py-4">
                    <i class="fas fa-inbox me-2"></i>
                    Aucune donnée d'utilisation disponible
                </td>
            </tr>
        `;
        return;
    }
    
    const profileNames = {};
    profiles.forEach(p => {
        profileNames[p.id] = p.name;
    });
    
    const sorted = Object.entries(profileUsage)
        .sort((a, b) => b[1].usage_count - a[1].usage_count);
    
    tbody.innerHTML = sorted.map(([id, data]) => {
        const profile = profiles.find(p => p.id === id);
        const name = profile ? profile.name : id;
        const isSystem = profile ? profile.is_system : false;
        const usageCount = data.usage_count || 0;
        const avgScore = data.avg_score || 0;
        
        let trend = 'stable';
        let trendIcon = '➡️';
        let trendColor = 'text-secondary';
        
        if (avgScore > 70) {
            trend = 'haute';
            trendIcon = '⬆️';
            trendColor = 'text-danger';
        } else if (avgScore > 50) {
            trend = 'moyenne';
            trendIcon = '➡️';
            trendColor = 'text-warning';
        } else {
            trend = 'basse';
            trendIcon = '⬇️';
            trendColor = 'text-success';
        }
        
        return `
            <tr>
                <td>
                    <strong>${name}</strong>
                    ${isSystem ? ' <span class="badge bg-secondary">Système</span>' : ' <span class="badge bg-info">Personnalisé</span>'}
                </td>
                <td>${isSystem ? 'Système' : 'Personnalisé'}</td>
                <td>${usageCount}</td>
                <td>
                    <span class="fw-bold ${avgScore > 70 ? 'text-danger' : avgScore > 50 ? 'text-warning' : 'text-success'}">
                        ${typeof avgScore === 'number' ? avgScore.toFixed(1) : avgScore}
                    </span>
                </td>
                <td>
                    <span class="${trendColor}">
                        ${trendIcon} ${trend}
                    </span>
                </td>
                <td>
                    <button class="btn btn-sm btn-outline-primary" onclick="activateProfileFromStats('${id}')">
                        <i class="fas fa-check"></i> Activer
                    </button>
                </td>
            </tr>
        `;
    }).join('');
}

// ============================================================================
// Graphiques
// ============================================================================

let statsLevelChartInstance = null;
let statsProfileChartInstance = null;

function renderCharts(statsData) {
    const scorer = statsData.scorer || {};
    const byLevel = scorer.by_level || {};
    const profileUsage = statsData.profile_usage || {};
    
    console.log("📊 Données pour les graphiques:", { byLevel, profileUsage });
    
    // 1. Graphique des niveaux de risque
    const levels = ['critique', 'eleve', 'moyen', 'faible', 'tres_faible'];
    const labels = ['Critique 🔴', 'Élevé 🟠', 'Moyen 🟡', 'Faible 🟢', 'Très faible ⚪'];
    const colors = ['#DC3545', '#FD7E14', '#FFC107', '#28A745', '#6C757D'];
    const values = levels.map(l => byLevel[l] || 0);
    
    const ctx = document.getElementById('statsLevelChart');
    if (ctx) {
        if (statsLevelChartInstance) statsLevelChartInstance.destroy();
        
        statsLevelChartInstance = new Chart(ctx.getContext('2d'), {
            type: 'bar',
            data: {
                labels: labels,
                datasets: [{
                    label: 'Nombre de risques',
                    data: values,
                    backgroundColor: colors.map(c => c + '80'),
                    borderColor: colors,
                    borderWidth: 2
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false }
                },
                scales: {
                    y: {
                        beginAtZero: true,
                        ticks: { stepSize: 1 }
                    }
                }
            }
        });
        console.log("✅ Graphique des niveaux créé");
    } else {
        console.warn("⚠️ Élément statsLevelChart non trouvé");
    }
    
    // 2. Graphique d'utilisation des profils
    const profileNames = Object.keys(profileUsage);
    const usageValues = profileNames.map(p => profileUsage[p].usage_count || 0);
    const profileColors = ['#FF6384', '#36A2EB', '#FFCE56', '#4BC0C0', '#9966FF', '#FF9F40', '#C9CBCF'];
    
    const ctx2 = document.getElementById('statsProfileChart');
    if (ctx2) {
        if (statsProfileChartInstance) statsProfileChartInstance.destroy();
        
        statsProfileChartInstance = new Chart(ctx2.getContext('2d'), {
            type: 'doughnut',
            data: {
                labels: profileNames.length > 0 ? profileNames : ['Aucune donnée'],
                datasets: [{
                    data: usageValues.length > 0 ? usageValues : [1],
                    backgroundColor: profileColors.slice(0, Math.max(profileNames.length, 1)),
                    borderWidth: 2
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: 'bottom',
                        labels: { font: { size: 10 } }
                    }
                }
            }
        });
        console.log("✅ Graphique des profils créé");
    } else {
        console.warn("⚠️ Élément statsProfileChart non trouvé");
    }
}

// ============================================================================
// Actions
// ============================================================================

async function activateProfileFromStats(profileId) {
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
        
        // 🔧 FORCER le refresh du cache des risques
        await fetch(`${API_BASE}/risks/refresh`, { method: 'POST' });
        
        // 🔧 RECHARGER UNIQUEMENT les statistiques
        await loadStats();
        
        // 🔧 METTRE À JOUR LA NAVBAR
        if (typeof updateNavbarProfile === 'function') {
            await updateNavbarProfile();
        }
        
    } catch (error) {
        if (typeof window.showError === 'function') {
            window.showError(error.message);
        }
    }
}

// ============================================================================
// Initialisation
// ============================================================================

// 🔧 EXPORTER LES FONCTIONS GLOBALEMENT
window.loadStats = loadStats;
window.activateProfileFromStats = activateProfileFromStats;

console.log("✅ stats.js chargé et fonctions exportées");

// 🔧 AUTO-INITIALISATION
document.addEventListener('DOMContentLoaded', function() {
    console.log("📄 stats.js - DOMContentLoaded");
    
    // 🔧 Mettre à jour la navbar
    if (typeof updateNavbarProfile === 'function') {
        updateNavbarProfile();
    }
    
    // 🔧 Charger les statistiques
    if (document.getElementById('stats-body')) {
        console.log("🔄 Chargement automatique des stats");
        loadStats();
        setInterval(loadStats, 60000);
        
        // 🔧 Bouton de rafraîchissement
        const refreshBtn = document.getElementById('refreshStatsBtn');
        if (refreshBtn) {
            refreshBtn.addEventListener('click', loadStats);
        }
    }
});
