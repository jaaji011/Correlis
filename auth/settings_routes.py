"""
Routes API pour les paramètres système (admin uniquement).
"""

import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from auth.database import get_db
from auth.dependencies import require_admin
from auth.models import User
from auth.settings_service import SettingsService

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/settings", tags=["Paramètres"])


# ============================================================================
# Schémas Pydantic
# ============================================================================

class SettingUpdate(BaseModel):
    value: object  # type libre, validé côté service


class BulkUpdate(BaseModel):
    updates: dict  # { "clé": valeur, ... }


# ============================================================================
# Routes
# ============================================================================

@router.get("")
async def list_settings(
    category: Optional[str] = None,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Liste tous les paramètres (filtrable par catégorie)."""
    return {
        "total": len(SettingsService.get_all(db, category)),
        "settings": SettingsService.get_all(db, category),
    }


@router.get("/schema")
async def get_settings_schema(
    current_user: User = Depends(require_admin),
):
    """
    Retourne le schéma complet des paramètres (types, bornes, choix).
    Utilisé pour construire dynamiquement l'UI admin.
    """
    return {"schema": SettingsService.get_schema()}


@router.get("/categories")
async def get_categories(
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Liste les catégories disponibles avec leur nombre de paramètres."""
    settings = SettingsService.get_all(db)
    cats: dict = {}
    for s in settings:
        c = s['category']
        cats.setdefault(c, {'count': 0, 'label': c.capitalize()})
        cats[c]['count'] += 1
    return {"categories": [{"id": k, **v} for k, v in cats.items()]}


@router.get("/public")
async def get_public_settings(db: Session = Depends(get_db)):
    """
    Paramètres exposés sans authentification (thème, langue, page_size).
    N'expose JAMAIS les paramètres de sécurité/scoring.
    """
    PUBLIC_KEYS = [
        'display.page_size',
        'display.default_theme',
        'display.default_language',
    ]
    result = {}
    for key in PUBLIC_KEYS:
        short = key.replace('display.', '')
        result[short] = SettingsService.get(key, db)
    return result


@router.put("/{key:path}")
async def update_setting(
    key: str,
    data: SettingUpdate,
    request: Request,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Modifie un paramètre."""
    try:
        result = SettingsService.set(key, data.value, current_user.username, db)

        # Traçabilité
        from auth.audit import log_event
        ip = request.client.host if request.client else None
        log_event(
            db, "SETTING_CHANGED",
            user_id=current_user.id, username=current_user.username,
            ip_address=ip, resource=f"setting:{key}",
            details={'new_value': result['value']}
        )

        return {"status": "success", "setting": result}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.put("")
async def bulk_update(
    data: BulkUpdate,
    request: Request,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Modifie plusieurs paramètres en une fois."""
    result = SettingsService.set_bulk(data.updates, current_user.username, db)

    if result['changed'] > 0:
        from auth.audit import log_event
        ip = request.client.host if request.client else None
        log_event(
            db, "SETTINGS_BULK_CHANGED",
            user_id=current_user.id, username=current_user.username,
            ip_address=ip, details={'count': result['changed'], 'errors': result['errors']}
        )

    return {"status": "success", **result}

# ============================================================================
# Endpoint PUBLIC (sans auth) — paramètres non-sensibles
# ============================================================================

@router.get("/public")
async def get_public_settings(db: Session = Depends(get_db)):
    """
    Paramètres exposés sans authentification (thème, langue, page_size).
    N'expose JAMAIS les paramètres de sécurité/scoring.
    """
    PUBLIC_KEYS = [
        'display.page_size',
        'display.default_theme',
        'display.default_language',
    ]
    result = {}
    for key in PUBLIC_KEYS:
        result[key.replace('display.', '')] = SettingsService.get(key, db)
    return result