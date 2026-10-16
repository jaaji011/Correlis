"""
Routes pour le dashboard (pages HTML)
"""

from fastapi import APIRouter, Request, HTTPException
from fastapi.templating import Jinja2Templates
from fastapi.responses import RedirectResponse, FileResponse
from pathlib import Path

TEMPLATES_DIR = Path(__file__).parent / "templates"
STATIC_DIR = Path(__file__).parent / "static"

router = APIRouter(include_in_schema=False)
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


# ============================================================================
# PAGES PUBLIQUES
# ============================================================================

@router.get("/login")
async def login_page(request: Request):
    return templates.TemplateResponse("login.html", {"request": request})


@router.get("/register")
async def register_page(request: Request):
    """Page de demande d'accès"""
    return templates.TemplateResponse("register.html", {"request": request})


@router.get("/logout")
async def logout_page(request: Request):
    response = RedirectResponse(url="/login", status_code=302)
    response.delete_cookie('access_token')
    response.delete_cookie('refresh_token')
    return response


# ============================================================================
# PAGES PROTÉGÉES
# ============================================================================

@router.get("/")
async def dashboard_index(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})


@router.get("/profiles")
async def dashboard_profiles(request: Request):
    return templates.TemplateResponse("profiles.html", {"request": request})


@router.get("/audit")
async def dashboard_audit(request: Request):
    return templates.TemplateResponse("audit.html", {"request": request})


@router.get("/stats")
async def dashboard_stats(request: Request):
    return templates.TemplateResponse("stats.html", {"request": request})


@router.get("/admin/pending-users")
async def pending_users_page(request: Request):
    """Page admin de gestion des demandes d'accès"""
    return templates.TemplateResponse("pending_users.html", {"request": request})


@router.get("/detail/{risk_id}")
async def dashboard_detail(request: Request, risk_id: str):
    return templates.TemplateResponse("detail.html", {"request": request, "risk_id": risk_id})


@router.get("/static/{path:path}")
async def serve_static(path: str):
    file_path = STATIC_DIR / path
    if not file_path.exists():
        raise HTTPException(status_code=404, detail="Fichier non trouvé")
    return FileResponse(file_path)

@router.get("/admin/settings")
async def admin_settings_page(request: Request):
    """Page admin de configuration des paramètres système."""
    return templates.TemplateResponse("admin_settings.html", {"request": request})


@router.get("/")
async def dashboard_index(request: Request):
    return templates.TemplateResponse("index.html", {"request": request, "active_page": "dashboard"})

@router.get("/audit")
async def dashboard_audit(request: Request):
    return templates.TemplateResponse("audit.html", {"request": request, "active_page": "audit"})
# ... idem pour les autres