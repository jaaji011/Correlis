"""
Service de gestion des paramètres système.

Responsabilités :
  - Charger / sauvegarder les paramètres en DB
  - Cacher les lectures (invalidation à l'écriture)
  - Fournir un schéma des paramètres attendus
  - Fallback sur config.py / valeurs par défaut
"""

import json
import logging
from typing import Any, Dict, List, Optional, Callable

from sqlalchemy.orm import Session

from auth.database import get_db, get_db_context
from models.system_setting import SystemSetting

logger = logging.getLogger(__name__)


# ============================================================================
# SCHÉMA — source de vérité des paramètres modifiables
# ============================================================================
# Chaque entrée = 1 paramètre modifiable via l'UI admin.
# Le fallback est la valeur utilisée si rien en DB ni .env.
# ============================================================================

SETTINGS_SCHEMA: List[Dict[str, Any]] = [
    # ---------------- SECURITY ----------------
    {
        'key': 'security.access_token_minutes',
        'category': 'security',
        'label': 'Durée du token d\'accès (min)',
        'description': 'Durée de validité d\'un access token JWT.',
        'value_type': 'int', 'default': 15, 'min': 1, 'max': 1440,
    },
    {
        'key': 'security.refresh_token_days',
        'category': 'security',
        'label': 'Durée du refresh token (jours)',
        'description': 'Durée de validité du refresh token.',
        'value_type': 'int', 'default': 7, 'min': 1, 'max': 90,
    },
    {
        'key': 'security.password_min_length',
        'category': 'security',
        'label': 'Longueur minimale du mot de passe',
        'description': 'Nombre minimum de caractères.',
        'value_type': 'int', 'default': 12, 'min': 8, 'max': 64,
    },
    {
        'key': 'security.max_failed_attempts',
        'category': 'security',
        'label': 'Tentatives avant verrouillage',
        'description': 'Nombre d\'échecs avant verrouillage du compte.',
        'value_type': 'int', 'default': 5, 'min': 3, 'max': 20,
    },
    {
        'key': 'security.lockout_minutes',
        'category': 'security',
        'label': 'Durée de verrouillage (min)',
        'description': 'Durée du verrouillage après trop d\'échecs.',
        'value_type': 'int', 'default': 15, 'min': 1, 'max': 1440,
    },

    # ---------------- SCORING ----------------
    {
        'key': 'scoring.weights.cvss_score',
        'category': 'scoring',
        'label': 'Poids — CVSS',
        'description': 'Pondération de la composante CVSS.',
        'value_type': 'float', 'default': 0.20, 'min': 0.0, 'max': 1.0,
    },
    {
        'key': 'scoring.weights.exploit_score',
        'category': 'scoring',
        'label': 'Poids — Exploitabilité',
        'value_type': 'float', 'default': 0.15, 'min': 0.0, 'max': 1.0,
    },
    {
        'key': 'scoring.weights.alert_intensity',
        'category': 'scoring',
        'label': 'Poids — Intensité des alertes',
        'value_type': 'float', 'default': 0.20, 'min': 0.0, 'max': 1.0,
    },
    {
        'key': 'scoring.weights.asset_criticality',
        'category': 'scoring',
        'label': 'Poids — Criticité de l\'actif',
        'value_type': 'float', 'default': 0.15, 'min': 0.0, 'max': 1.0,
    },
    {
        'key': 'scoring.weights.age_score',
        'category': 'scoring',
        'label': 'Poids — Âge de la vulnérabilité',
        'value_type': 'float', 'default': 0.10, 'min': 0.0, 'max': 1.0,
    },
    {
        'key': 'scoring.weights.match_weight',
        'category': 'scoring',
        'label': 'Poids — Qualité de correspondance',
        'value_type': 'float', 'default': 0.10, 'min': 0.0, 'max': 1.0,
    },
    {
        'key': 'scoring.weights.business_impact',
        'category': 'scoring',
        'label': 'Poids — Impact métier',
        'value_type': 'float', 'default': 0.05, 'min': 0.0, 'max': 1.0,
    },
    {
        'key': 'scoring.weights.exposure_level',
        'category': 'scoring',
        'label': 'Poids — Exposition',
        'value_type': 'float', 'default': 0.05, 'min': 0.0, 'max': 1.0,
    },
    {
        'key': 'scoring.thresholds.critique',
        'category': 'scoring',
        'label': 'Seuil — Critique',
        'value_type': 'int', 'default': 80, 'min': 0, 'max': 100,
    },
    {
        'key': 'scoring.thresholds.eleve',
        'category': 'scoring',
        'label': 'Seuil — Élevé',
        'value_type': 'int', 'default': 60, 'min': 0, 'max': 100,
    },
    {
        'key': 'scoring.thresholds.moyen',
        'category': 'scoring',
        'label': 'Seuil — Moyen',
        'value_type': 'int', 'default': 40, 'min': 0, 'max': 100,
    },
    {
        'key': 'scoring.thresholds.faible',
        'category': 'scoring',
        'label': 'Seuil — Faible',
        'value_type': 'int', 'default': 20, 'min': 0, 'max': 100,
    },

    # ---------------- ENGINE ----------------
    {
        'key': 'engine.time_window_days',
        'category': 'engine',
        'label': 'Fenêtre temporelle de corrélation (jours)',
        'description': 'Écart maximum entre alerte et vuln pour matcher.',
        'value_type': 'int', 'default': 7, 'min': 1, 'max': 90,
    },
    {
        'key': 'engine.min_match_score',
        'category': 'engine',
        'label': 'Score de match minimum',
        'description': 'Score en dessous duquel une corrélation est ignorée.',
        'value_type': 'float', 'default': 0.0, 'min': 0.0, 'max': 1.0,
    },

    # ---------------- FEEDBACK ----------------
    {
        'key': 'feedback.min_count_for_adjust',
        'category': 'feedback',
        'label': 'Nombre minimum de feedbacks pour ajuster',
        'value_type': 'int', 'default': 2, 'min': 1, 'max': 10,
    },
    {
        'key': 'feedback.max_adjustment',
        'category': 'feedback',
        'label': 'Plafond d\'ajustement (±points)',
        'value_type': 'float', 'default': 20.0, 'min': 0.0, 'max': 100.0,
    },
    {
        'key': 'feedback.role_weights.admin',
        'category': 'feedback',
        'label': 'Poids — Admin',
        'value_type': 'float', 'default': 2.0, 'min': 0.1, 'max': 10.0,
    },
    {
        'key': 'feedback.role_weights.manager',
        'category': 'feedback',
        'label': 'Poids — Manager',
        'value_type': 'float', 'default': 1.5, 'min': 0.1, 'max': 10.0,
    },
    {
        'key': 'feedback.role_weights.analyste',
        'category': 'feedback',
        'label': 'Poids — Analyste',
        'value_type': 'float', 'default': 1.0, 'min': 0.1, 'max': 10.0,
    },

    # ---------------- DISPLAY ----------------
    {
        'key': 'display.page_size',
        'category': 'display',
        'label': 'Nombre de risques par page',
        'value_type': 'int', 'default': 10, 'min': 5, 'max': 100,
    },
    {
        'key': 'display.default_theme',
        'category': 'display',
        'label': 'Thème par défaut',
        'value_type': 'string', 'default': 'auto',
        'choices': ['light', 'dark', 'auto'],
    },
    {
        'key': 'display.default_language',
        'category': 'display',
        'label': 'Langue par défaut',
        'value_type': 'string', 'default': 'fr',
        'choices': ['fr', 'en'],
    },
]


# ============================================================================
# SERVICE
# ============================================================================

class SettingsService:
    """Service singleton de gestion des paramètres."""

    _cache: Dict[str, Any] = {}
    _cache_loaded: bool = False
    _listeners: list = []


    # Dans SettingsService
    _listeners: list = []

    @classmethod
    def register_listener(cls, callback):
        """Enregistre un callback appelé à chaque changement : callback(key, value)."""
        cls._listeners.append(callback)

    @classmethod
    def _notify_listeners(cls, key: str, value):
        for cb in cls._listeners:
            try:
                cb(key, value)
            except Exception as e:
                logger.warning(f"⚠️ Listener erreur sur {key}: {e}")





    # ------------------------------------------------------------------
    # Initialisation
    # ------------------------------------------------------------------
    @classmethod
    def init_defaults(cls, db: Session, created_by: str = 'system'):
        """
        Crée les paramètres manquants en DB à partir du schéma.
        Idempotent : n'écrase pas ceux déjà présents.
        """
        existing = {s.key for s in db.query(SystemSetting).all()}
        added = 0

        for entry in SETTINGS_SCHEMA:
            if entry['key'] in existing:
                continue
            setting = SystemSetting(
                key=entry['key'],
                value=json.dumps(entry['default']),
                value_type=entry['value_type'],
                category=entry['category'],
                label=entry['label'],
                description=entry.get('description'),
                default_value=json.dumps(entry['default']),
                updated_by=created_by,
            )
            db.add(setting)
            added += 1

        if added:
            db.commit()
            logger.info(f"✅ {added} paramètre(s) initialisé(s) en DB")

        cls._cache_loaded = False
        return added

    # ------------------------------------------------------------------
    # Lecture
    # ------------------------------------------------------------------
    @classmethod
    def _load_cache(cls, db: Session):
        if cls._cache_loaded:
            return
        try:
            rows = db.query(SystemSetting).all()
            cls._cache = {r.key: r.get_value() for r in rows}
            cls._cache_loaded = True
            logger.debug(f"🔄 Cache settings rechargé ({len(cls._cache)} entrées)")
        except Exception as e:
            logger.error(f"❌ Erreur chargement cache settings: {e}")

    @classmethod
    def get(cls, key: str, db: Optional[Session] = None) -> Any:
        """
        Récupère un paramètre.

        Ordre :
          1. Cache mémoire
          2. DB (via get_db_context si pas de session fournie)
          3. Fallback : valeur par défaut du schéma
        """
        if key in cls._cache:
            return cls._cache[key]

        # Fallback sur DB si session fournie
        if db:
            cls._load_cache(db)
            if key in cls._cache:
                return cls._cache[key]

        # Fallback sur défaut du schéma
        for entry in SETTINGS_SCHEMA:
            if entry['key'] == key:
                return entry['default']

        return None

    @classmethod
    def get_by_category(cls, category: str, db: Session) -> List[dict]:
        rows = db.query(SystemSetting).filter(SystemSetting.category == category).all()
        return [r.to_dict() for r in rows]

    @classmethod
    def get_all(cls, db: Session, category: Optional[str] = None) -> List[dict]:
        q = db.query(SystemSetting)
        if category:
            q = q.filter(SystemSetting.category == category)
        return [r.to_dict() for r in q.order_by(SystemSetting.category, SystemSetting.key).all()]

    @classmethod
    def get_schema(cls) -> List[dict]:
        """Retourne le schéma complet (pour construire l'UI admin)."""
        return [
            {
                'key': e['key'],
                'category': e['category'],
                'label': e['label'],
                'description': e.get('description'),
                'value_type': e['value_type'],
                'default': e['default'],
                'min': e.get('min'),
                'max': e.get('max'),
                'choices': e.get('choices'),
            }
            for e in SETTINGS_SCHEMA
        ]

    # ------------------------------------------------------------------
    # Écriture
    # ------------------------------------------------------------------
    @classmethod
    def set(cls, key: str, value: Any, updated_by: str, db: Session) -> dict:
        """Modifie un paramètre, avec validation."""
        # Chercher dans le schéma
        schema_entry = next((e for e in SETTINGS_SCHEMA if e['key'] == key), None)
        if not schema_entry:
            raise ValueError(f"Paramètre inconnu : {key}")

        # Validation type + bornes
        cls._validate(schema_entry, value)

        # Récupérer ou créer la ligne
        setting = db.query(SystemSetting).filter(SystemSetting.key == key).first()
        if not setting:
            setting = SystemSetting(
                key=key,
                value_type=schema_entry['value_type'],
                category=schema_entry['category'],
                label=schema_entry['label'],
                description=schema_entry.get('description'),
                default_value=json.dumps(schema_entry['default']),
            )
            db.add(setting)

        setting.set_value(value)
        setting.updated_by = updated_by
        db.commit()
        db.refresh(setting)

        cls._cache_loaded = False
        cls._cache[key] = setting.get_value()

        logger.info(f"⚙️ Paramètre {key} = {value} (par {updated_by})")

        cls._cache_loaded = False
        cls._cache[key] = setting.get_value()

        # 🔔 Notifier les modules métier (invalidation cache, etc.)
        cls._notify_listeners(key, setting.get_value())

        logger.info(f"⚙️ Paramètre {key} = {value} (par {updated_by})")
        return setting.to_dict()


    @classmethod
    def set_bulk(cls, updates: Dict[str, Any], updated_by: str, db: Session) -> dict:
        """Modifie plusieurs paramètres en une transaction."""
        changed = 0
        errors = []

        for key, value in updates.items():
            try:
                cls.set(key, value, updated_by, db)
                changed += 1
            except ValueError as e:
                errors.append({'key': key, 'error': str(e)})

        return {'changed': changed, 'errors': errors}

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------
    @staticmethod
    def _validate(schema_entry: dict, value: Any):
        t = schema_entry['value_type']

        if t == 'int':
            try:
                v = int(value)
            except (ValueError, TypeError):
                raise ValueError(f"Valeur doit être un entier : {value!r}")
        elif t == 'float':
            try:
                v = float(value)
            except (ValueError, TypeError):
                raise ValueError(f"Valeur doit être un nombre : {value!r}")
        elif t == 'bool':
            if not isinstance(value, (bool, int)) and str(value).lower() not in ('true', 'false', '0', '1'):
                raise ValueError(f"Valeur doit être un booléen : {value!r}")
            v = value
        elif t == 'string':
            v = str(value)
            choices = schema_entry.get('choices')
            if choices and v not in choices:
                raise ValueError(f"Valeur doit être parmi {choices}")
        else:
            v = value

        # Bornes numériques
        if t in ('int', 'float'):
            v = int(v) if t == 'int' else float(v)
            if 'min' in schema_entry and schema_entry['min'] is not None and v < schema_entry['min']:
                raise ValueError(f"Valeur {v} < minimum {schema_entry['min']}")
            if 'max' in schema_entry and schema_entry['max'] is not None and v > schema_entry['max']:
                raise ValueError(f"Valeur {v} > maximum {schema_entry['max']}")

    # ------------------------------------------------------------------
    # Invalidation
    # ------------------------------------------------------------------
    @classmethod
    def invalidate_cache(cls):
        cls._cache_loaded = False
        cls._cache.clear()
        logger.info("🔄 Cache settings invalidé")


# ============================================================================
# Helpers de haut niveau
# ============================================================================
def get_setting(key: str, default: Any = None) -> Any:
    """
    Accès direct. Utilise le cache puis la DB, sinon retourne le défaut.
    """
    if key in SettingsService._cache:
        return SettingsService._cache[key]

    try:
        from auth.database import get_db_context
        with get_db_context() as db:
            val = SettingsService.get(key, db)
            if val is not None:
                return val
    except Exception as e:
        logger.debug(f"get_setting({key}) fallback default: {e}")

    return default