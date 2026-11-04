"""
Moteur de Corrélation des Risques - API REST + Dashboard
"""

import json
import logging
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional, List

from fastapi import FastAPI, Query, HTTPException, Request, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse, Response
from starlette.middleware.base import BaseHTTPMiddleware
from fastapi.staticfiles import StaticFiles

from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from config import USE_MOCK_DATA, CORS_ORIGINS
from providers import create_nad_provider, create_vm_provider, create_asset_provider
from engine.risk_engine import RiskEngine
from engine.profile_manager import ProfileManager

from auth.routes import router as auth_router
from auth.database import init_db
from auth.security import decode_token
from auth.dependencies import get_current_user
from auth.models import User

from dashboard.routes import router as dashboard_router

# ============================================================================
# Configuration des logs
# ============================================================================

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# ============================================================================
# Initialisation de la base de données
# ============================================================================

init_db()

# ============================================================================
# Initialisation de l'application FastAPI
# ============================================================================

app = FastAPI(
    title="Moteur de Corrélation des Risques",
    description="API pour la corrélation et la priorisation des risques cyber.",
    version="2.0.0"
)

app.mount("/images", StaticFiles(directory="dashboard/templates/images"), name="images")

# ============================================================================
# Initialisation des paramètres système
# ============================================================================

from auth.settings_service import SettingsService, get_setting
from auth.database import get_db_context

try:
    with get_db_context() as _db:
        SettingsService.init_defaults(_db, created_by='system')
        logger.info("✅ Paramètres système chargés")
except Exception as e:
    logger.error(f"❌ Erreur initialisation paramètres système : {e}")

# ============================================================================
# Rate limiting
# ============================================================================

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# ============================================================================
# MIDDLEWARE D'AUTHENTIFICATION
# ============================================================================

PUBLIC_ROUTES = [
    "/login",
    "/register",
    "/logout",
    "/api/auth/login",
    "/api/auth/mfa/verify",
    "/api/auth/refresh",
    "/api/auth/register-request",
    "/docs",
    "/openapi.json",
    "/api/auth/password/first-change",
    "/api/auth/mfa/setup-init",
    "/api/settings/public",
    "/api/auth/mfa/setup-validate",
    "/redoc",
]

PUBLIC_PREFIXES = [
    "/static/",
    "/images",
    "/favicon.ico",
]


class AuthRedirectMiddleware(BaseHTTPMiddleware):
    """Middleware qui redirige vers /login si l'utilisateur n'est pas authentifié"""

    async def dispatch(self, request: Request, call_next):
        path = request.url.path

        if path in PUBLIC_ROUTES:
            return await call_next(request)

        if any(path.startswith(prefix) for prefix in PUBLIC_PREFIXES):
            return await call_next(request)

        token = None
        auth_header = request.headers.get('Authorization', '')
        if auth_header.startswith('Bearer '):
            token = auth_header.replace('Bearer ', '')
        if not token:
            token = request.cookies.get('access_token')

        if not token:
            if path.startswith('/api/'):
                return JSONResponse(status_code=401, content={"detail": "Authentification requise"})
            logger.info(f"🔒 Accès refusé (pas de token): {path}")
            return RedirectResponse(url="/login", status_code=302)

        payload = decode_token(token)
        if not payload or payload.get('type') != 'access':
            if path.startswith('/api/'):
                return JSONResponse(status_code=401, content={"detail": "Token invalide ou expiré"})
            logger.info(f"🔒 Accès refusé (token invalide): {path}")
            return RedirectResponse(url="/login", status_code=302)

        request.state.token_payload = payload
        return await call_next(request)


app.add_middleware(AuthRedirectMiddleware)

# ============================================================================
# CORS
# ============================================================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ============================================================================
# Inclusion des routes
# ============================================================================

app.include_router(auth_router)
app.include_router(dashboard_router)

from auth.settings_routes import router as settings_router
app.include_router(settings_router)

# ============================================================================
# Initialisation du moteur
# ============================================================================

nad_provider = create_nad_provider()
vm_provider = create_vm_provider()
asset_provider = create_asset_provider()

profile_manager = ProfileManager('data/profiles.json')

engine = RiskEngine(nad_provider, vm_provider, asset_provider, profile_manager)

_cache = {'risks': None, 'last_update': None}

# ============================================================================
# 🔔 Listener : invalidation de cache sur changement de paramètres
# ============================================================================

def _on_setting_changed(key: str, value):
    if key.startswith(('scoring.', 'engine.', 'feedback.')):
        _cache['risks'] = None
        _cache['last_update'] = None
        logger.info(f"🔄 Cache risques invalidé (changement {key}={value})")

SettingsService.register_listener(_on_setting_changed)
logger.info("✅ Listener d'invalidation de cache enregistré")


def get_risks(force_refresh: bool = False, profile_id: Optional[str] = None) -> List[dict]:
    if _cache['risks'] is None or force_refresh:
        _cache['risks'] = engine.process(profile_id=profile_id)
        _cache['last_update'] = datetime.now()
        logger.info(f"✅ {len(_cache['risks'])} risques mis en cache")
    return _cache['risks']


# ============================================================================
# Persistance des feedbacks (fichier JSON)
# ============================================================================

FEEDBACK_FILE = Path("data/feedback.json")
FEEDBACK_FILE.parent.mkdir(parents=True, exist_ok=True)


def _load_feedbacks() -> list:
    if FEEDBACK_FILE.exists():
        try:
            with FEEDBACK_FILE.open("r", encoding="utf-8") as f:
                data = json.load(f)
                return data if isinstance(data, list) else []
        except Exception as e:
            logger.warning(f"⚠️ Impossible de lire {FEEDBACK_FILE}: {e}")
    return []


def _save_feedbacks() -> None:
    try:
        with FEEDBACK_FILE.open("w", encoding="utf-8") as f:
            json.dump(_feedback_store, f, ensure_ascii=False, indent=2)
    except Exception as e:
        logger.error(f"❌ Impossible d'écrire {FEEDBACK_FILE}: {e}")


_feedback_store: list = _load_feedbacks()
logger.info(f"📝 {len(_feedback_store)} feedback(s) chargé(s) depuis le disque")


def _get_feedbacks_for_risk(risk_id: str) -> list:
    items = [f for f in _feedback_store if f.get('risk_id') == risk_id]
    items.sort(key=lambda f: f.get('timestamp', ''), reverse=True)
    return items


def _get_latest_feedback(risk_id: str) -> Optional[dict]:
    items = _get_feedbacks_for_risk(risk_id)
    return items[0] if items else None


# ============================================================================
# Politique de score effectif (Option C) — DYNAMIQUE
# ============================================================================

def _get_max_adjustment() -> float:
    return float(get_setting('feedback.max_adjustment', 20.0))


def _get_min_feedbacks() -> int:
    return int(get_setting('feedback.min_count_for_adjust', 2))


def _get_role_weights() -> dict:
    return {
        'admin':    float(get_setting('feedback.role_weights.admin',    2.0)),
        'manager':  float(get_setting('feedback.role_weights.manager',  1.5)),
        'analyste': float(get_setting('feedback.role_weights.analyste', 1.0)),
    }


def _compute_effective_score(risk: dict, feedbacks: list) -> dict:
    """
    Calcule le score effectif d'un risque (politique C).

    Ne lève JAMAIS d'exception : en cas de problème, retourne un dict valide.
    """
    # 🔄 Lecture dynamique avec fallback défensif
    try:
        MAX_ADJUSTMENT = _get_max_adjustment()
        MIN_FEEDBACKS_FOR_ADJUST = _get_min_feedbacks()
        ROLE_WEIGHTS = _get_role_weights()
    except Exception as e:
        logger.error(f"❌ Lecture des paramètres feedback échouée, fallback : {e}")
        MAX_ADJUSTMENT = 20.0
        MIN_FEEDBACKS_FOR_ADJUST = 2
        ROLE_WEIGHTS = {"admin": 2.0, "manager": 1.5, "analyste": 1.0}

    try:
        auto = float(risk.get('risk_score', 0) or 0)
        auto_level = risk.get('risk_level')

        enriched = [f for f in (feedbacks or []) if f.get('suggested_score') is not None]

        base = {
            "applied": False,
            "effective_score": auto,
            "effective_level": auto_level,
            "auto_score": round(auto, 1),
            "auto_level": auto_level,
            "suggestions": [],
            "raw_effect": auto,
            "delta": 0.0,
            "capped": False,
            "reason": "",
        }

        if len(enriched) < MIN_FEEDBACKS_FOR_ADJUST:
            base["reason"] = f"Moins de {MIN_FEEDBACKS_FOR_ADJUST} feedbacks avec score suggéré"
            return base

        weighted_sum = auto * 1.0
        total_weight = 1.0
        suggestions = []

        for f in enriched:
            role = (f.get('analyst_role') or 'analyste').lower()
            w = ROLE_WEIGHTS.get(role, 1.0)
            try:
                s = float(f['suggested_score'])
            except (ValueError, TypeError):
                continue
            weighted_sum += s * w
            total_weight += w
            suggestions.append({
                'analyst_id': f.get('analyst_id'),
                'analyst_name': f.get('analyst_name', 'Anonyme'),
                'analyst_role': role,
                'suggested_score': s,
                'weight': w,
                'timestamp': f.get('timestamp'),
            })

        if total_weight == 0 or not suggestions:
            base["reason"] = "Aucune suggestion valide"
            return base

        raw_effective = weighted_sum / total_weight
        delta = raw_effective - auto

        capped = False
        if delta > MAX_ADJUSTMENT:
            effective = auto + MAX_ADJUSTMENT
            capped = True
        elif delta < -MAX_ADJUSTMENT:
            effective = auto - MAX_ADJUSTMENT
            capped = True
        else:
            effective = raw_effective

        try:
            from models.risk import RiskLevel
            effective_level = RiskLevel.from_score(effective).value
        except Exception:
            effective_level = auto_level

        return {
            "applied": True,
            "reason": f"{len(suggestions)} feedback(s) pondéré(s)",
            "effective_score": round(effective, 1),
            "effective_level": effective_level,
            "auto_score": round(auto, 1),
            "auto_level": auto_level,
            "suggestions": suggestions,
            "raw_effect": round(raw_effective, 1),
            "delta": round(delta, 1),
            "capped": capped,
        }

    except Exception as e:
        logger.exception(f"❌ _compute_effective_score a planté : {e}")
        auto = float(risk.get('risk_score', 0) or 0)
        return {
            "applied": False,
            "reason": f"Erreur interne: {e}",
            "effective_score": auto,
            "effective_level": risk.get('risk_level'),
            "auto_score": round(auto, 1),
            "auto_level": risk.get('risk_level'),
            "suggestions": [],
            "raw_effect": auto,
            "delta": 0.0,
            "capped": False,
        }


def _enrich_risk_with_feedback(risk: dict, include_all: bool = False) -> dict:
    """
    Enrichit un risque avec :
      - feedback, feedback_count
      - score_info : politique C
      - effective_score / effective_level : raccourcis
      - feedbacks (si include_all)
    """
    risk_id = risk.get('id')
    if not risk_id:
        return risk

    try:
        items = _get_feedbacks_for_risk(risk_id)
    except Exception as e:
        logger.warning(f"⚠️ Feedbacks illisibles pour {risk_id}: {e}")
        items = []

    enriched = {**risk}
    enriched['feedback'] = items[0] if items else None
    enriched['feedback_count'] = len(items)

    score_info = _compute_effective_score(risk, items)

    # 🔧 Défensif : score_info est TOUJOURS un dict
    if not isinstance(score_info, dict) or not score_info:
        auto = float(risk.get('risk_score', 0) or 0)
        score_info = {
            "applied": False,
            "effective_score": auto,
            "effective_level": risk.get('risk_level'),
            "auto_score": auto,
            "auto_level": risk.get('risk_level'),
            "suggestions": [],
            "raw_effect": auto,
            "delta": 0.0,
            "capped": False,
            "reason": "Calcul indisponible",
        }

    enriched['score_info'] = score_info
    enriched['effective_score'] = score_info.get('effective_score', risk.get('risk_score', 0))
    enriched['effective_level'] = score_info.get('effective_level', risk.get('risk_level'))

    if include_all:
        enriched['feedbacks'] = items
    return enriched


# ============================================================================
# Endpoints API - Risques
# ============================================================================

@app.get("/api/risks")
async def get_risks_endpoint(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    risk_level: Optional[str] = None,
    target_ip: Optional[str] = None,
    service: Optional[str] = None,
    min_score: Optional[float] = None,
    max_score: Optional[float] = None,
    profile_id: Optional[str] = None
):
    risks = get_risks(profile_id=profile_id)
    if risk_level:
        risks = [r for r in risks if r.get('risk_level') == risk_level]
    if target_ip:
        risks = [r for r in risks if r.get('target_ip') == target_ip]
    if service:
        risks = [r for r in risks if r.get('service', '').lower() == service.lower()]
    if min_score is not None:
        risks = [r for r in risks if r.get('risk_score', 0) >= min_score]
    if max_score is not None:
        risks = [r for r in risks if r.get('risk_score', 0) <= max_score]

    risks.sort(key=lambda x: x.get('risk_score', 0), reverse=True)
    total = len(risks)
    page = risks[offset:offset + limit]

    page = [_enrich_risk_with_feedback(r, include_all=False) for r in page]

    return {"total": total, "limit": limit, "offset": offset, "count": len(page), "risks": page}


@app.get("/api/risks/summary")
async def get_risks_summary():
    risks = get_risks()
    by_level = {}
    by_service = {}
    total_score = 0
    total_cves = set()
    total_alerts = 0
    adjusted_count = 0

    for risk in risks:
        enriched = _enrich_risk_with_feedback(risk, include_all=False)
        level = enriched.get('effective_level') or enriched.get('risk_level', 'inconnu')
        by_level[level] = by_level.get(level, 0) + 1
        service = enriched.get('service', 'inconnu')
        by_service[service] = by_service.get(service, 0) + 1
        total_score += enriched.get('effective_score', 0)
        total_alerts += enriched.get('total_alerts', 0)
        if enriched.get('score_info', {}).get('applied'):
            adjusted_count += 1
        for cve in enriched.get('unique_cves', []):
            total_cves.add(cve)

    return {
        "total": len(risks), "by_level": by_level, "by_service": by_service,
        "avg_score": round(total_score / len(risks), 1) if risks else 0,
        "max_score": max([r.get('effective_score', r.get('risk_score', 0)) for r in risks]) if risks else 0,
        "total_cves": len(total_cves), "total_alerts": total_alerts,
        "critical_count": by_level.get('critique', 0),
        "high_count": by_level.get('eleve', 0),
        "adjusted_count": adjusted_count,
        "last_update": _cache['last_update'].isoformat() if _cache['last_update'] else None,
        "active_profile": profile_manager.active_profile_id
    }


@app.get("/api/risks/by-level/{risk_level}")
async def get_risks_by_level(risk_level: str):
    valid_levels = ['critique', 'eleve', 'moyen', 'faible', 'tres_faible']
    if risk_level not in valid_levels:
        raise HTTPException(status_code=400, detail="Niveau invalide")
    risks = get_risks()
    filtered = [r for r in risks if r.get('risk_level') == risk_level]
    filtered = [_enrich_risk_with_feedback(r, include_all=False) for r in filtered]
    return {"level": risk_level, "total": len(filtered), "risks": filtered}


@app.get("/api/risks/{risk_id}")
async def get_risk_detail(risk_id: str):
    risks = get_risks()
    for risk in risks:
        if risk.get('id') == risk_id:
            return _enrich_risk_with_feedback(risk, include_all=True)
    raise HTTPException(status_code=404, detail=f"Risque '{risk_id}' non trouvé")


@app.put("/api/risks/{risk_id}/status")
async def update_risk_status(risk_id: str, update_data: dict):
    risks = get_risks()
    for risk in risks:
        if risk.get('id') == risk_id:
            risk['status'] = update_data.get('status', 'nouveau')
            risk['updated_at'] = datetime.now().isoformat()
            return {"status": "success", "message": "Statut mis à jour", "risk": risk}
    raise HTTPException(status_code=404, detail="Risk not found")


@app.post("/api/risks/refresh")
async def refresh_risks(profile_id: Optional[str] = None):
    _cache['risks'] = None
    _cache['last_update'] = None
    get_risks(force_refresh=True, profile_id=profile_id)
    return {
        "status": "success", "message": "Données rafraîchies",
        "last_update": _cache['last_update'].isoformat() if _cache['last_update'] else None
    }


@app.get("/api/risks/export/csv")
async def export_risks_csv():
    import csv
    from io import StringIO

    risks = get_risks()
    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(['IP', 'Port', 'Service', 'Score auto', 'Score effectif', 'Niveau',
                     'Ajusté', 'Alertes', 'CVEs', 'Recommandation'])
    for risk in risks:
        enriched = _enrich_risk_with_feedback(risk, include_all=False)
        si = enriched.get('score_info', {})
        writer.writerow([
            enriched.get('target_ip', ''), enriched.get('target_port', ''),
            enriched.get('service', ''),
            si.get('auto_score', enriched.get('risk_score', 0)),
            si.get('effective_score', enriched.get('risk_score', 0)),
            si.get('effective_level', enriched.get('risk_level', '')),
            'oui' if si.get('applied') else 'non',
            enriched.get('total_alerts', 0),
            ', '.join(enriched.get('unique_cves', [])),
            enriched.get('recommendation', '')[:100]
        ])
    return Response(
        content=output.getvalue(), media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="risks.csv"'}
    )


# ============================================================================
# Endpoints API - Feedbacks
# ============================================================================

@app.post("/api/risks/{risk_id}/feedback")
@limiter.limit("20/minute")
async def submit_feedback(
    request: Request,
    risk_id: str,
    feedback_data: dict,
    current_user: User = Depends(get_current_user),
):
    risks = get_risks()
    if not any(r.get('id') == risk_id for r in risks):
        raise HTTPException(status_code=404, detail=f"Risque {risk_id} non trouvé")

    feedback = {
        "id": str(uuid.uuid4()),
        "risk_id": risk_id,
        "analyst_id": current_user.id,
        "analyst_name": current_user.username,
        "analyst_role": getattr(current_user.role, "value", str(current_user.role)),
        "feedback_type": feedback_data.get('feedback_type', 'valid'),
        "comment": feedback_data.get('comment', ''),
        "timestamp": datetime.now().isoformat(),
        "original_score": feedback_data.get('original_score', 0),
        "suggested_score": feedback_data.get('suggested_score')
    }
    _feedback_store.append(feedback)
    _save_feedbacks()

    logger.info(f"📝 Feedback enregistré par {current_user.username} sur {risk_id}")

    return {
        "status": "success",
        "message": "Feedback enregistré",
        "feedback": feedback,
        "total_feedbacks": len(_feedback_store)
    }


@app.get("/api/risks/{risk_id}/feedback")
async def get_risk_feedback(risk_id: str):
    feedbacks = _get_feedbacks_for_risk(risk_id)
    return {"risk_id": risk_id, "total": len(feedbacks), "feedbacks": feedbacks}


@app.get("/api/feedback")
async def get_all_feedback(limit: int = Query(100, ge=1, le=500)):
    feedbacks = sorted(_feedback_store, key=lambda f: f.get('timestamp', ''), reverse=True)
    return {"total": len(feedbacks), "feedbacks": feedbacks[:limit]}


# ============================================================================
# Endpoints API - Profils
# ============================================================================

@app.get("/api/profiles")
async def get_profiles():
    profiles = profile_manager.get_all_profiles()
    return {
        "total": len(profiles),
        "active_profile_id": profile_manager.active_profile_id,
        "profiles": [p.to_dict() for p in profiles]
    }


@app.get("/api/profiles/{profile_id}")
async def get_profile(profile_id: str):
    profile = profile_manager.get_profile(profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail=f"Profil {profile_id} non trouvé")
    return profile.to_dict()


@app.post("/api/profiles")
async def create_profile(data: dict):
    try:
        name = data.get('name')
        description = data.get('description', '')
        weights = data.get('weights')
        sector = data.get('sector', 'default')
        created_by = data.get('created_by', 'admin')
        if not name:
            raise HTTPException(status_code=400, detail="Le nom est requis")
        if not weights:
            raise HTTPException(status_code=400, detail="Les pondérations sont requises")
        if abs(sum(weights.values()) - 1.0) > 0.001:
            raise HTTPException(status_code=400, detail="Les pondérations doivent totaliser 1.0")
        profile = profile_manager.create_profile(
            name=name, description=description, weights=weights,
            sector=sector, created_by=created_by
        )
        return {"status": "success", "message": f"Profil {name} créé", "profile": profile.to_dict()}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.put("/api/profiles/{profile_id}")
async def update_profile(profile_id: str, updates: dict):
    try:
        profile = profile_manager.update_profile(profile_id, updates)
        if not profile:
            raise HTTPException(status_code=404, detail=f"Profil {profile_id} non trouvé")
        return {"status": "success", "message": "Profil mis à jour", "profile": profile.to_dict()}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.delete("/api/profiles/{profile_id}")
async def delete_profile(profile_id: str):
    try:
        success = profile_manager.delete_profile(profile_id)
        if not success:
            raise HTTPException(status_code=404, detail=f"Profil {profile_id} non trouvé")
        return {"status": "success", "message": f"Profil {profile_id} supprimé"}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/profiles/{profile_id}/activate")
async def activate_profile(profile_id: str):
    success = profile_manager.set_active_profile(profile_id)
    if not success:
        raise HTTPException(status_code=404, detail=f"Profil {profile_id} non trouvé")
    engine.set_active_profile(profile_id)
    _cache['risks'] = None
    _cache['last_update'] = None
    return {
        "status": "success", "message": f"Profil {profile_id} activé",
        "active_profile": profile_manager.get_active_profile().to_dict()
    }


@app.get("/api/profiles/compare/{profile1_id}/{profile2_id}")
async def compare_profiles(profile1_id: str, profile2_id: str):
    profile1 = profile_manager.get_profile(profile1_id)
    profile2 = profile_manager.get_profile(profile2_id)
    if not profile1:
        raise HTTPException(status_code=404, detail=f"Profil {profile1_id} non trouvé")
    if not profile2:
        raise HTTPException(status_code=404, detail=f"Profil {profile2_id} non trouvé")
    risks1 = get_risks(force_refresh=True, profile_id=profile1_id)
    risks2 = get_risks(force_refresh=True, profile_id=profile2_id)
    avg1 = sum(r.get('risk_score', 0) for r in risks1) / len(risks1) if risks1 else 0
    avg2 = sum(r.get('risk_score', 0) for r in risks2) / len(risks2) if risks2 else 0
    critical1 = len([r for r in risks1 if r.get('risk_level') == 'critique'])
    critical2 = len([r for r in risks2 if r.get('risk_level') == 'critique'])
    return {
        "profile1": {"id": profile1.id, "name": profile1.name,
                     "avg_score": round(avg1, 1), "critical_count": critical1,
                     "total_risks": len(risks1), "weights": profile1.weights},
        "profile2": {"id": profile2.id, "name": profile2.name,
                     "avg_score": round(avg2, 1), "critical_count": critical2,
                     "total_risks": len(risks2), "weights": profile2.weights},
        "comparison": {"score_difference": round(avg1 - avg2, 1),
                       "critical_difference": critical1 - critical2}
    }


# ============================================================================
# Helper : retrouver les feedbacks d'une entrée d'audit
# ============================================================================

def _build_risk_id_by_target() -> dict:
    mapping = {}
    for r in get_risks():
        ip = r.get('target_ip')
        port = r.get('target_port')
        rid = r.get('id')
        if not ip or not rid:
            continue
        if port:
            mapping[f"{ip}:{port}"] = rid
        mapping.setdefault(ip, rid)
    return mapping


def _find_feedbacks_for_entry(entry: dict, target_map: dict) -> list:
    candidate_ids = set()

    for key in ('risk_id', 'aggregated_id', 'vulnerability_id', 'alert_id'):
        v = entry.get(key)
        if v:
            candidate_ids.add(v)

    ip = entry.get('target_ip')
    port = entry.get('target_port')
    if ip:
        if port and f"{ip}:{port}" in target_map:
            candidate_ids.add(target_map[f"{ip}:{port}"])
        if ip in target_map:
            candidate_ids.add(target_map[ip])

    found = [fb for fb in _feedback_store if fb.get('risk_id') in candidate_ids]
    found.sort(key=lambda f: f.get('timestamp', ''), reverse=True)
    return found


# ============================================================================
# Endpoints API - Audit
# ============================================================================

@app.get("/api/audit")
async def get_audit_log(limit: int = Query(500, ge=1, le=5000)):
    entries = engine.get_audit_log(limit)
    target_map = _build_risk_id_by_target()
    risks_by_id = {r.get('id'): r for r in get_risks()}

    for entry in entries:
        feedbacks = _find_feedbacks_for_entry(entry, target_map)
        entry['feedbacks'] = feedbacks
        entry['feedback_count'] = len(feedbacks)

        # Enrichir avec score_info si on retrouve le risque correspondant
        candidates = [entry.get('risk_id'), entry.get('aggregated_id')]
        ip = entry.get('target_ip')
        port = entry.get('target_port')
        if ip and port:
            candidates.append(target_map.get(f"{ip}:{port}"))
        elif ip:
            candidates.append(target_map.get(ip))

        found = False
        for cid in candidates:
            if cid and cid in risks_by_id:
                si = _compute_effective_score(risks_by_id[cid], feedbacks)
                entry['effective_score'] = si.get('effective_score', entry.get('final_score', 0))
                entry['effective_level'] = si.get('effective_level', entry.get('risk_level'))
                entry['score_info'] = si
                found = True
                break

        if not found:
            entry['effective_score'] = entry.get('final_score', 0)
            entry['effective_level'] = entry.get('risk_level')
            entry['score_info'] = {}

    return {"total": len(entries), "entries": entries}


@app.get("/api/audit/{risk_id}")
async def get_audit_by_risk(risk_id: str):
    entries = engine.scorer.get_audit_by_risk(risk_id)
    target_map = _build_risk_id_by_target()

    for entry in entries:
        feedbacks = _find_feedbacks_for_entry(entry, target_map)
        entry['feedbacks'] = feedbacks
        entry['feedback_count'] = len(feedbacks)

    return {"risk_id": risk_id, "total": len(entries), "entries": entries}


# ============================================================================
# Endpoints API - Stats
# ============================================================================

@app.get("/api/stats")
async def get_stats():
    scorer_stats = engine.get_scorer_stats()
    profile_stats = {
        'total_profiles': len(profile_manager.get_all_profiles()),
        'active_profile': profile_manager.active_profile_id,
        'system_profiles': len(profile_manager.get_system_profiles()),
        'custom_profiles': len(profile_manager.get_custom_profiles())
    }
    profile_usage = {}
    for p in profile_manager.get_all_profiles():
        profile_usage[p.id] = {
            'name': p.name, 'usage_count': p.usage_count,
            'avg_score': round(p.avg_score_generated, 2)
        }
    return {"scorer": scorer_stats, "profiles": profile_stats,
            "profile_usage": profile_usage}


@app.get("/api/stats/feedback-drift")
async def get_feedback_drift():
    """
    Analyse les dérives : pour chaque risque ajusté par les feedbacks,
    renvoie l'écart entre score auto et score effectif.
    """
    risks = get_risks()
    drift_items = []
    total_delta = 0.0
    adjusted = 0
    capped = 0

    by_direction = {'baisse': 0, 'hausse': 0}
    by_level_change = {}

    for risk in risks:
        enriched = _enrich_risk_with_feedback(risk, include_all=False)
        si = enriched.get('score_info', {})
        if not si.get('applied'):
            continue

        adjusted += 1
        delta = si.get('delta', 0.0)
        total_delta += delta
        if si.get('capped'):
            capped += 1

        if delta < 0:
            by_direction['baisse'] += 1
        elif delta > 0:
            by_direction['hausse'] += 1

        auto_level = si.get('auto_level')
        eff_level = si.get('effective_level')
        if auto_level != eff_level:
            key = f"{auto_level} → {eff_level}"
            by_level_change[key] = by_level_change.get(key, 0) + 1

        drift_items.append({
            'risk_id': enriched.get('id'),
            'target': f"{enriched.get('target_ip', '?')}:{enriched.get('target_port', '?')}",
            'auto_score': si.get('auto_score'),
            'effective_score': si.get('effective_score'),
            'delta': delta,
            'auto_level': auto_level,
            'effective_level': eff_level,
            'capped': si.get('capped', False),
            'nb_suggestions': len(si.get('suggestions', [])),
        })

    drift_items.sort(key=lambda x: abs(x['delta']), reverse=True)

    return {
        "total_risks": len(risks),
        "adjusted_risks": adjusted,
        "capped_risks": capped,
        "avg_delta": round(total_delta / adjusted, 2) if adjusted else 0.0,
        "by_direction": by_direction,
        "by_level_change": by_level_change,
        "top_drifts": drift_items[:20],
        "all_drifts": drift_items,
    }


@app.get("/api/health")
async def health_check():
    return {
        "status": "healthy",
        "mode": "mock" if USE_MOCK_DATA else "real",
        "version": "2.0.0",
        "active_profile": profile_manager.active_profile_id,
        "feedback_count": len(_feedback_store),
        "timestamp": datetime.now().isoformat()
    }


# ============================================================================
# Point d'entrée
# ============================================================================

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=8000, reload=True, log_level="info")