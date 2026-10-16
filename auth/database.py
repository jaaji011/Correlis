"""
Connexion à la base de données PostgreSQL
"""

import logging
from contextlib import contextmanager

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session

from config import DATABASE_URL
from auth.models import Base

logger = logging.getLogger(__name__)


# ============================================================================
# Moteur SQLAlchemy
# ============================================================================

engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True,
    pool_size=10,
    max_overflow=20,
    echo=False,
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


# ============================================================================
# Initialisation des tables
# ============================================================================

def init_db():
    """Crée toutes les tables et initialise les paramètres système."""
    # 🔧 Import des modèles pour qu'ils soient enregistrés dans Base.metadata
    from auth.models import User, AuditLog                       # noqa: F401
    from models.system_setting import SystemSetting              # noqa: F401
    from models.user_preference import UserPreference            # noqa: F401

    Base.metadata.create_all(bind=engine)
    logger.info("✅ Base de données initialisée")

    # 🔧 Seed des paramètres système par défaut
    try:
        from auth.settings_service import SettingsService
        # On utilise directement SessionLocal pour éviter tout import circulaire
        db = SessionLocal()
        try:
            added = SettingsService.init_defaults(db, created_by='system')
            logger.info(f"✅ Paramètres système initialisés ({added} nouveaux)")
        finally:
            db.close()
    except Exception as e:
        logger.warning(f"⚠️ Init settings ignorée : {e}")


# ============================================================================
# Sessions
# ============================================================================

def get_db() -> Session:
    """Dépendance FastAPI pour obtenir une session DB."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@contextmanager
def get_db_context():
    """Context manager pour utiliser la DB hors FastAPI."""
    db = SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()