# ============================================================================
# Fichier de Configuration
# ============================================================================

import os
import logging
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger(__name__)


# ============================================================================
# Mode de fonctionnement
# ============================================================================
# ⚠️ En développement, laisse à True pour utiliser les mocks.
#    En production, mets USE_MOCK_DATA=false dans le .env
USE_MOCK_DATA = os.getenv('USE_MOCK_DATA', 'true').lower() == 'true'


# ============================================================================
# Chemins des données mockées
# ============================================================================
MOCK_ALERTS_FILE = os.getenv('MOCK_ALERTS_FILE', 'data/mock_alerts.json')
MOCK_VULNS_FILE  = os.getenv('MOCK_VULNS_FILE',  'data/mock_vulnerabilities.json')
MOCK_ASSETS_FILE = os.getenv('MOCK_ASSETS_FILE', 'data/mock_assets.json')
MOCK_PROFILES_FILE = os.getenv('MOCK_PROFILES_FILE', 'data/profiles.json')


# ============================================================================
# Base de données PostgreSQL
# ============================================================================
DATABASE_URL = os.getenv(
    'DATABASE_URL',
    'postgresql://correlis@localhost:5432/correlis'
)


# ============================================================================
# Sécurité JWT
# ============================================================================
SECRET_KEY = os.getenv('SECRET_KEY', 'CHANGE_ME_IN_PRODUCTION_USE_RANDOM_64_CHARS')
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv('ACCESS_TOKEN_EXPIRE_MINUTES', '15'))
REFRESH_TOKEN_EXPIRE_DAYS   = int(os.getenv('REFRESH_TOKEN_EXPIRE_DAYS', '7'))
MFA_TOKEN_EXPIRE_MINUTES    = int(os.getenv('MFA_TOKEN_EXPIRE_MINUTES', '5'))


# ============================================================================
# Politique de mot de passe
# ============================================================================
PASSWORD_MIN_LENGTH       = 12
PASSWORD_REQUIRE_UPPERCASE = True
PASSWORD_REQUIRE_LOWERCASE = True
PASSWORD_REQUIRE_DIGIT     = True
PASSWORD_REQUIRE_SPECIAL   = True
PASSWORD_HISTORY_SIZE      = 5
PASSWORD_EXPIRE_DAYS       = 90


# ============================================================================
# Rate Limiting
# ============================================================================
LOGIN_RATE_LIMIT       = "5/minute"
API_RATE_LIMIT         = "100/minute"
MAX_FAILED_ATTEMPTS    = 5
LOCKOUT_DURATION_MINUTES = 15


# ============================================================================
# PT NAD - API REST
# ============================================================================
# ⚠️ Aucun identifiant par défaut : à renseigner dans le fichier .env.
#    Si l'URL est vide, l'application retombe sur les données MOCK.
NAD_API_URL    = os.getenv('NAD_API_URL', '')
NAD_USERNAME   = os.getenv('NAD_USERNAME', '')
NAD_PASSWORD   = os.getenv('NAD_PASSWORD', '')
NAD_VERIFY_SSL = os.getenv('NAD_VERIFY_SSL', 'false').lower() == 'true'


# ============================================================================
# MaxPatrol VM / MP10 - API REST OAuth 2.0
# ============================================================================
VM_API_URL       = os.getenv('VM_API_URL', '')
VM_USERNAME      = os.getenv('VM_USERNAME', '')
VM_PASSWORD      = os.getenv('VM_PASSWORD', '')
VM_CLIENT_SECRET = os.getenv('VM_CLIENT_SECRET', '')
VM_VERIFY_SSL = os.getenv('VM_VERIFY_SSL', 'false').lower() == 'true'


# ============================================================================
# CORS : origines autorisées (séparées par des virgules)
# ============================================================================
# Exemple : CORS_ORIGINS=https://correlis.exemple.com,http://localhost:8000
CORS_ORIGINS = [
    o.strip()
    for o in os.getenv('CORS_ORIGINS', 'http://localhost:8000,http://127.0.0.1:8000').split(',')
    if o.strip()
]


# ============================================================================
# Logging
# ============================================================================
LOG_LEVEL = os.getenv('LOG_LEVEL', 'INFO')


# ============================================================================
# Sanity check (non bloquant)
# ============================================================================
if not USE_MOCK_DATA:
    if not NAD_API_URL or not NAD_USERNAME or not NAD_PASSWORD:
        logger.warning(
            "⚠️ USE_MOCK_DATA=false mais credentials NAD incomplets. "
            "Vérifie NAD_API_URL / NAD_USERNAME / NAD_PASSWORD."
        )
    if not VM_API_URL or not VM_USERNAME or not VM_PASSWORD:
        logger.warning(
            "⚠️ USE_MOCK_DATA=false mais credentials VM incomplets. "
            "Vérifie VM_API_URL / VM_USERNAME / VM_PASSWORD."
        )
else:
    logger.info("ℹ️ Mode MOCK activé (USE_MOCK_DATA=true)")

if SECRET_KEY.startswith('CHANGE_ME'):
    logger.warning("⚠️ SECRET_KEY par défaut — à changer en production !")