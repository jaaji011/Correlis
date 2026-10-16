"""
Dépendances FastAPI pour l'authentification et l'autorisation
"""

from fastapi import Depends, HTTPException, status, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from typing import Optional

from auth.database import get_db
from auth.models import User, UserRole, UserStatus
from auth.security import decode_token
from auth.audit import log_event

# auto_error=False → on gère nous-mêmes l'absence de header
# (sinon HTTPBearer renvoie 403 automatiquement au lieu de notre 401 propre)
security = HTTPBearer(auto_error=False)


# ============================================================================
# EXTRACTION DU TOKEN (header OU cookie)
# ============================================================================

def _extract_token(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials],
) -> Optional[str]:
    """
    Cherche le token JWT dans cet ordre :
      1. Header Authorization: Bearer <token>  (le plus standard)
      2. Cookie 'access_token'                 (fallback pour le dashboard HTML)
      3. Header brut 'Authorization'           (sécurité supplémentaire)
    Retourne None si rien n'est trouvé.
    """
    # 1. Via HTTPBearer (déjà parsé par FastAPI)
    if credentials and credentials.credentials:
        return credentials.credentials

    # 2. Cookie
    cookie_token = request.cookies.get("access_token")
    if cookie_token:
        return cookie_token

    # 3. Fallback header brut (au cas où HTTPBearer n'aurait pas parsé)
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header.replace("Bearer ", "", 1).strip()

    return None


# ============================================================================
# DÉPENDANCE PRINCIPALE : utilisateur connecté obligatoire
# ============================================================================

def get_current_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    db: Session = Depends(get_db),
) -> User:
    """Récupère l'utilisateur courant à partir du token JWT (header ou cookie)."""

    token = _extract_token(request, credentials)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token d'authentification requis",
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = decode_token(token)
    if not payload or payload.get("type") != "access":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token invalide ou expiré",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = db.query(User).filter(User.id == payload.get("sub")).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Utilisateur non trouvé",
        )

    if user.status != UserStatus.ACTIVE:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Compte inactif ou verrouillé",
        )

    return user


# ============================================================================
# DÉPENDANCE OPTIONNELLE : utilisateur si connecté, sinon None
# ============================================================================

def get_optional_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    db: Session = Depends(get_db),
) -> Optional[User]:
    """Récupère l'utilisateur courant ou None (routes publiques)."""

    token = _extract_token(request, credentials)
    if not token:
        return None

    payload = decode_token(token)
    if not payload or payload.get("type") != "access":
        return None

    return db.query(User).filter(User.id == payload.get("sub")).first()


# ============================================================================
# RBAC : restrictions par rôle
# ============================================================================

def require_role(*allowed_roles: UserRole):
    """
    Restreint l'accès à certains rôles.

    Usage:
        @app.get("/admin")
        def admin_route(user: User = Depends(require_role(UserRole.ADMIN))):
            ...
    """
    def role_checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Accès refusé. Rôles requis: {[r.value for r in allowed_roles]}",
            )
        return current_user
    return role_checker


def require_admin(current_user: User = Depends(get_current_user)) -> User:
    """Dépendance rapide pour admin uniquement."""
    if current_user.role != UserRole.ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Accès réservé aux administrateurs",
        )
    return current_user


def require_manager_or_admin(current_user: User = Depends(get_current_user)) -> User:
    """Dépendance pour manager ou admin."""
    if current_user.role not in [UserRole.MANAGER, UserRole.ADMIN]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Accès réservé aux managers et administrateurs",
        )
    return current_user


def require_analyst_or_higher(current_user: User = Depends(get_current_user)) -> User:
    """Dépendance pour analyste, manager ou admin (tout utilisateur actif)."""
    # Tout utilisateur authentifié et actif est accepté (déjà validé par get_current_user)
    return current_user