/**
 * Page admin — Paramètres système
 */

console.log('%c ADMIN_SETTINGS.JS ', 'background:#6366f1;color:white;font-weight:bold');

// État global
const SettingsState = {
    schema: [],           // [{key, category, label, type, min, max, choices, ...}]
    current: {},          // {key: valeur actuelle}
    modified: {},         // {key: nouvelle valeur} (à sauvegarder)
    activeCategory: 'security',
};

// ============================================================================
// Chargement
// ============================================================================
async function loadSettings() {
    try {
        const [schemaRes, valuesRes] = await Promise.all([
            apiFetch(`${API_BASE}/settings/schema`),
            apiFetch(`${API_BASE}/settings`),
        ]);
        if (!schemaRes.ok || !valuesRes.ok) throw new Error('Erreur API');

        const schemaData = await schemaRes.json();
        const valuesData = await valuesRes.json();

        SettingsState.schema = schemaData.schema || [];
        SettingsState.current = {};
        for (const s of valuesData.settings || []) {
            SettingsState.current[s.key] = s.value;
        }
        SettingsState.modified = {};

        renderCategory(SettingsState.activeCategory);
        updateStatus();
    } catch (error) {
        console.error('❌ Erreur chargement settings:', error);
        document.getElementById('settings-content').innerHTML =
            `<div class="alert alert-danger">
                <i class="fas fa-exclamation-circle me-2"></i>
                Erreur de chargement : ${error.message}
            </div>`;
    }
}

// ============================================================================
// Rendu d'une catégorie
// ============================================================================
function renderCategory(category) {
    SettingsState.activeCategory = category;

    const container = document.getElementById('settings-content');
    const entries = SettingsState.schema.filter(s => s.category === category);

    if (entries.length === 0) {
        container.innerHTML = `<div class="text-center text-muted py-4">
            Aucun paramètre dans cette catégorie.</div>`;
        return;
    }

    let html = '<div class="row g-3">';
    for (const s of entries) {
        html += renderField(s);
    }
    html += '</div>';
    container.innerHTML = html;

    // Attacher les listeners
    container.querySelectorAll('input, select').forEach(el => {
        el.addEventListener('input', onFieldChange);
        el.addEventListener('change', onFieldChange);
    });
}

function renderField(s) {
    const currentValue = (s.key in SettingsState.modified)
        ? SettingsState.modified[s.key]
        : SettingsState.current[s.key];

    let inputHtml = '';

    if (s.value_type === 'bool') {
        inputHtml = `
            <div class="form-check form-switch">
                <input class="form-check-input" type="checkbox"
                       id="set-${s.key}" data-key="${s.key}"
                       ${currentValue ? 'checked' : ''}>
                <label class="form-check-label" for="set-${s.key}">
                    ${currentValue ? 'Activé' : 'Désactivé'}
                </label>
            </div>`;
    } else if (s.choices) {
        inputHtml = `
            <select class="form-select form-select-sm" id="set-${s.key}" data-key="${s.key}">
                ${s.choices.map(c => `
                    <option value="${c}" ${c === currentValue ? 'selected' : ''}>${c}</option>
                `).join('')}
            </select>`;
    } else if (s.value_type === 'int' || s.value_type === 'float') {
        const step = s.value_type === 'float' ? '0.01' : '1';
        const min = s.min != null ? `min="${s.min}"` : '';
        const max = s.max != null ? `max="${s.max}"` : '';
        inputHtml = `
            <input type="number" class="form-control form-control-sm"
                   id="set-${s.key}" data-key="${s.key}"
                   value="${currentValue}" step="${step}" ${min} ${max}>`;
    } else {
        inputHtml = `
            <input type="text" class="form-control form-control-sm"
                   id="set-${s.key}" data-key="${s.key}"
                   value="${currentValue ?? ''}">`;
    }

    const modified = s.key in SettingsState.modified;

    return `
        <div class="col-md-6">
            <div class="card border h-100 ${modified ? 'border-primary' : ''}">
                <div class="card-body p-3">
                    <label class="form-label fw-semibold mb-1" for="set-${s.key}">
                        ${s.label}
                        ${modified ? '<span class="badge bg-primary ms-1">modifié</span>' : ''}
                    </label>
                    ${s.description ? `<div class="text-muted small mb-2">${s.description}</div>` : ''}
                    ${inputHtml}
                    <div class="small text-muted mt-1">
                        Type : <code>${s.value_type}</code>
                        ${s.min != null ? ` | min : ${s.min}` : ''}
                        ${s.max != null ? ` | max : ${s.max}` : ''}
                        | défaut : <code>${s.default}</code>
                    </div>
                </div>
            </div>
        </div>`;
}

// ============================================================================
// Changements
// ============================================================================
function onFieldChange(e) {
    const key = e.target.dataset.key;
    if (!key) return;

    const schemaEntry = SettingsState.schema.find(s => s.key === key);
    if (!schemaEntry) return;

    let value;
    if (schemaEntry.value_type === 'bool') {
        value = e.target.checked;
    } else if (schemaEntry.value_type === 'int') {
        value = parseInt(e.target.value, 10);
    } else if (schemaEntry.value_type === 'float') {
        value = parseFloat(e.target.value);
    } else {
        value = e.target.value;
    }

    // Comparer avec la valeur actuelle
    const originalValue = SettingsState.current[key];
    if (value === originalValue || (Number.isNaN(value) && originalValue == null)) {
        delete SettingsState.modified[key];
    } else {
        SettingsState.modified[key] = value;
    }

    // Re-render pour afficher les badges
    renderCategory(SettingsState.activeCategory);
    updateStatus();
}

function updateStatus() {
    const count = Object.keys(SettingsState.modified).length;
    const statusEl = document.getElementById('settings-status');
    const saveBtn = document.getElementById('settings-save');

    if (count === 0) {
        statusEl.textContent = 'Aucune modification en attente';
        saveBtn.disabled = true;
    } else {
        statusEl.innerHTML = `<i class="fas fa-pen me-1"></i>
            <strong>${count}</strong> modification(s) en attente`;
        saveBtn.disabled = false;
    }
}

// ============================================================================
// Sauvegarde
// ============================================================================
async function saveSettings() {
    if (Object.keys(SettingsState.modified).length === 0) return;

    const btn = document.getElementById('settings-save');
    const originalHtml = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Enregistrement...';

    try {
        const response = await apiFetch(`${API_BASE}/settings`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ updates: SettingsState.modified }),
        });

        const data = await response.json();
        if (!response.ok) throw new Error(data.detail || 'Erreur');

        if (data.errors && data.errors.length > 0) {
            console.warn('Certains paramètres ont échoué :', data.errors);
            if (window.showError) {
                window.showError(`${data.changed} enregistré(s), ${data.errors.length} erreur(s)`);
            }
        } else if (window.showSuccess) {
            window.showSuccess(`${data.changed} paramètre(s) enregistré(s)`);
        }

        // Recharge pour valider
        await loadSettings();
    } catch (error) {
        console.error('❌ Erreur sauvegarde:', error);
        if (window.showError) window.showError('Erreur : ' + error.message);
    } finally {
        btn.disabled = false;
        btn.innerHTML = originalHtml;
    }
}

// ============================================================================
// Initialisation
// ============================================================================
document.addEventListener('DOMContentLoaded', function () {
    if (!document.getElementById('settingsTabs')) return;

    // Clic sur un onglet
    document.querySelectorAll('#settingsTabs .nav-link').forEach(tab => {
        tab.addEventListener('click', function (e) {
            e.preventDefault();
            document.querySelectorAll('#settingsTabs .nav-link')
                .forEach(t => t.classList.remove('active'));
            this.classList.add('active');
            renderCategory(this.dataset.category);
        });
    });

    // Bouton recharger
    const resetBtn = document.getElementById('settings-reset');
    if (resetBtn) resetBtn.addEventListener('click', loadSettings);

    // Bouton sauvegarder
    const saveBtn = document.getElementById('settings-save');
    if (saveBtn) saveBtn.addEventListener('click', saveSettings);

    // Charger
    loadSettings();
});