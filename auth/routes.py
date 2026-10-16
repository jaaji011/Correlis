"""
Routes d'authentification
"""

from fastapi import APIRouter, Depends, HTTPException, status, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session
from pydantic import BaseModel, EmailStr, Field
from typing import Optional
from datetime import datetime
import json
from slowapi import Limiter
from slowapi.util import get_remote_address

from auth.database import get_db
from auth.models import User, UserRole, UserStatus
from auth.service import AuthService
from auth.security import generate_mfa_qr_code, hash_password, validate_password_strength
from auth.dependencies import get_current_user, require_admin
from auth.audit import log_event

router = APIRouter(prefix="/api/auth", tags=["Authentification"])
limiter = Limiter(key_func=get_remote_address)


# ============================================================================
# SCHÉMAS PYDANTIC
# ============================================================================

class LoginRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    password: str = Field(..., min_length=1)

class MFAVerifyRequest(BaseModel):
    mfa_token: str
    code: str = Field(..., min_length=6, max_length=6)

class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str
    expires_in: int

class RefreshRequest(BaseModel):
    refresh_token: str

class PasswordChangeRequest(BaseModel):
    old_password: str
    new_password: str = Field(..., min_length=12)

class CreateUserRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    email: EmailStr
    full_name: str = Field(..., min_length=2, max_length=255)
    password: str = Field(..., min_length=12)
    role: str = Field(default="analyste")

class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    email: EmailStr
    full_name: str = Field(..., min_length=2, max_length=255)
    password: str = Field(..., min_length=12)
    justification: str = Field(..., min_length=10, max_length=500)


# ============================================================================
# ROUTES PUBLIQUES
# ============================================================================

@router.post("/login")
@limiter.limit("5/minute")   # ⬅️ CORRIGÉ (avant : "1/heures")
async def login(
    request: Request,
    data: LoginRequest,
    db: Session = Depends(get_db)
):
    ip = request.client.host if request.client else None
    ua = request.headers.get('user-agent')

    success, user, next_token, next_step, error = AuthService.authenticate(
        db, data.username, data.password, ip, ua
    )

    if not success:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=error)

    if next_step == "password_change":
        return {
            "password_change_required": True,
            "password_token": next_token,
            "message": "Vous devez changer votre mot de passe"
        }

    if next_step == "mfa_setup":
        return {
            "mfa_setup_required": True,
            "mfa_setup_token": next_token,
            "message": "Vous devez configurer l'authentification à deux facteurs"
        }

    if next_step == "mfa_verify":
        return {
            "mfa_required": True,
            "mfa_token": next_token,
            "message": "Code d'authentification requis"
        }

    tokens = AuthService.generate_tokens(user)
    return {
        "mfa_required": False,
        "password_change_required": False,
        "mfa_setup_required": False,
        **tokens,
        "user": user.to_dict()
    }


@router.post("/mfa/verify")
@limiter.limit("5/minute")   # ⬅️ un peu plus permissif (avant : 2/minute)
async def verify_mfa(
    request: Request,
    data: MFAVerifyRequest,
    db: Session = Depends(get_db)
):
    ip = request.client.host if request.client else None
    ua = request.headers.get('user-agent')

    success, user, error = AuthService.verify_mfa(db, data.mfa_token, data.code, ip, ua)

    if not success:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=error)

    tokens = AuthService.generate_tokens(user)
    return {**tokens, "user": user.to_dict()}


@router.post("/refresh")
@limiter.limit("30/minute")
async def refresh_token(request: Request, data: RefreshRequest, db: Session = Depends(get_db)):
    """Renouvelle l'access token à partir du refresh token"""
    success, tokens, error = AuthService.refresh_access_token(db, data.refresh_token)
    if not success:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=error)
    return tokens


# ============================================================================
# DEMANDE D'ACCÈS (public)
# ============================================================================

@router.post("/register-request")
@limiter.limit("3/hour")
async def register_request(
    request: Request,
    data: RegisterRequest,
    db: Session = Depends(get_db)
):
    ip = request.client.host if request.client else None

    if AuthService.get_user_by_username(db, data.username):
        raise HTTPException(status_code=400, detail="Ce nom d'utilisateur existe déjà")

    if AuthService.get_user_by_email(db, data.email):
        raise HTTPException(status_code=400, detail="Cet email est déjà utilisé")

    is_valid, error = validate_password_strength(data.password)
    if not is_valid:
        raise HTTPException(status_code=400, detail=error)

    user = User(
        username=data.username,
        email=data.email,
        full_name=data.full_name,
        password_hash=hash_password(data.password),
        role=UserRole.ANALYSTE,
        status=UserStatus.PENDING,
        last_password_change=datetime.utcnow()
    )
    user.password_history = json.dumps([user.password_hash])

    db.add(user)
    db.commit()
    db.refresh(user)

    log_event(
        db, "REGISTER_REQUEST",
        user_id=user.id, username=data.username,
        ip_address=ip, resource=f"user:{user.id}",
        details={'justification': data.justification}
    )

    return {
        "status": "success",
        "message": "Votre demande a été enregistrée. Un administrateur va l'examiner.",
        "user_id": user.id
    }


# ============================================================================
# ROUTES PROTÉGÉES
# ============================================================================

@router.get("/me")
async def get_me(current_user: User = Depends(get_current_user)):
    return current_user.to_dict()


@router.post("/logout")
async def logout(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    ip = request.client.host if request.client else None
    log_event(db, "LOGOUT", user_id=current_user.id, username=current_user.username, ip_address=ip)
    return {"message": "Déconnexion réussie"}


@router.post("/password/change")
async def change_password(
    request: Request,
    data: PasswordChangeRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    ip = request.client.host if request.client else None
    success, error = AuthService.change_password(
        db, current_user.id, data.old_password, data.new_password, ip
    )
    if not success:
        raise HTTPException(status_code=400, detail=error)
    return {"message": "Mot de passe modifié avec succès"}


# ============================================================================
# ROUTES MFA
# ============================================================================

@router.post("/mfa/setup")
async def setup_mfa(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    success, secret, error = AuthService.setup_mfa(db, current_user.id)
    if not success:
        raise HTTPException(status_code=400, detail=error)
    qr_code = generate_mfa_qr_code(current_user.username, secret)
    return {
        "secret": secret,
        "qr_code": qr_code,
        "message": "Scannez le QR code avec Google Authenticator"
    }


@router.post("/mfa/enable")
async def enable_mfa(
    code: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    success, error = AuthService.enable_mfa(db, current_user.id, code)
    if not success:
        raise HTTPException(status_code=400, detail=error)
    return {"message": "MFA activé avec succès"}


@router.post("/mfa/disable")
async def disable_mfa(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    AuthService.disable_mfa(db, current_user.id)
    return {"message": "MFA désactivé"}


# ============================================================================
# ROUTES ADMIN - GESTION DES UTILISATEURS
# ============================================================================

@router.get("/users")
async def list_users(
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    users = AuthService.get_all_users(db)
    return {"total": len(users), "users": [u.to_dict() for u in users]}


@router.post("/users")
async def create_user(
    request: Request,
    data: CreateUserRequest,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    ip = request.client.host if request.client else None
    try:
        role = UserRole(data.role)
    except ValueError:
        raise HTTPException(status_code=400, detail="Rôle invalide")

    success, user, error = AuthService.create_user(
        db, data.username, data.email, data.full_name,
        data.password, role, created_by=current_user.id, ip_address=ip
    )
    if not success:
        raise HTTPException(status_code=400, detail=error)
    return {"message": "Utilisateur créé", "user": user.to_dict()}


@router.put("/users/{user_id}")
async def update_user(
    user_id: str,
    request: Request,
    updates: dict,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    ip = request.client.host if request.client else None
    success, user, error = AuthService.update_user(db, user_id, updates, current_user.id, ip)
    if not success:
        raise HTTPException(status_code=400, detail=error)
    return {"message": "Utilisateur mis à jour", "user": user.to_dict()}


@router.delete("/users/{user_id}")
async def delete_user(
    user_id: str,
    request: Request,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    ip = request.client.host if request.client else None
    if user_id == current_user.id:
        raise HTTPException(status_code=400, detail="Impossible de supprimer son propre compte")
    success = AuthService.delete_user(db, user_id, current_user.id, ip)
    if not success:
        raise HTTPException(status_code=404, detail="Utilisateur non trouvé")
    return {"message": "Utilisateur désactivé"}


@router.put("/users/{user_id}/unlock")
async def unlock_user(
    user_id: str,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    user = AuthService.get_user_by_id(db, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="Utilisateur non trouvé")
    user.status = UserStatus.ACTIVE
    user.failed_login_attempts = 0
    user.locked_until = None
    db.commit()
    log_event(db, "ACCOUNT_UNLOCKED", user_id=user.id, username=user.username)
    return {"message": "Compte déverrouillé"}


# ============================================================================
# ROUTES ADMIN - GESTION DES DEMANDES D'ACCÈS
# ============================================================================

@router.get("/pending-users")
async def get_pending_users(
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    users = db.query(User).filter(User.status == UserStatus.PENDING).all()
    return {"total": len(users), "users": [u.to_dict() for u in users]}


@router.post("/users/{user_id}/approve")
async def approve_user(
    user_id: str,
    request: Request,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="Utilisateur non trouvé")
    if user.status != UserStatus.PENDING:
        raise HTTPException(status_code=400, detail="Cet utilisateur n'est pas en attente")

    user.status = UserStatus.ACTIVE
    user.must_change_password = True
    user.must_setup_mfa = True
    db.commit()

    ip = request.client.host if request.client else None
    log_event(db, "USER_APPROVED", user_id=user.id, username=user.username,
              ip_address=ip, resource=f"user:{user.id}")

    return {"status": "success", "message": f"Utilisateur {user.username} approuvé"}


@router.post("/users/{user_id}/reject")
async def reject_user(
    user_id: str,
    request: Request,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="Utilisateur non trouvé")
    if user.status != UserStatus.PENDING:
        raise HTTPException(status_code=400, detail="Cet utilisateur n'est pas en attente")

    user.status = UserStatus.DISABLED
    db.commit()

    ip = request.client.host if request.client else None
    log_event(db, "USER_REJECTED", user_id=user.id, username=user.username,
              ip_address=ip, resource=f"user:{user.id}")

    return {"status": "success", "message": f"Utilisateur {user.username} rejeté"}


# ============================================================================
# ROUTES ADMIN - AUDIT
# ============================================================================

@router.get("/audit")
async def get_audit_logs(
    limit: int = 100,
    event_type: Optional[str] = None,
    username: Optional[str] = None,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    from auth.models import AuditLog
    query = db.query(AuditLog).order_by(AuditLog.timestamp.desc())
    if event_type:
        query = query.filter(AuditLog.event_type == event_type)
    if username:
        query = query.filter(AuditLog.username == username)
    logs = query.limit(limit).all()
    return {"total": len(logs), "logs": [log.to_dict() for log in logs]}


class FirstPasswordChangeRequest(BaseModel):
    password_token: str
    new_password: str = Field(..., min_length=12)


@router.post("/password/first-change")
@limiter.limit("5/minute")
async def first_password_change(
    request: Request,
    data: FirstPasswordChangeRequest,
    db: Session = Depends(get_db)
):
    """
    Changement de mot de passe forcé à la première connexion.
    Utilise le token temporaire reçu après login.
    """
    from auth.security import decode_token, hash_password, validate_password_strength
    import json

    payload = decode_token(data.password_token)
    if not payload or payload.get('type') != 'mfa':
        raise HTTPException(status_code=401, detail="Token invalide ou expiré")

    user = db.query(User).filter(User.id == payload.get('sub')).first()
    if not user:
        raise HTTPException(status_code=404, detail="Utilisateur non trouvé")

    is_valid, error = validate_password_strength(data.new_password)
    if not is_valid:
        raise HTTPException(status_code=400, detail=error)

    history = json.loads(user.password_history or '[]')
    new_hash = hash_password(data.new_password)

    if new_hash in history:
        raise HTTPException(status_code=400, detail="Ce mot de passe a déjà été utilisé récemment")

    user.password_hash = new_hash
    user.last_password_change = datetime.utcnow()
    user.must_change_password = False

    history.append(new_hash)
    if len(history) > 5:
        history = history[-5:]
    user.password_history = json.dumps(history)

    db.commit()

    ip = request.client.host if request.client else None
    log_event(db, "PASSWORD_FIRST_CHANGE", user_id=user.id, username=user.username, ip_address=ip)

    tokens = AuthService.generate_tokens(user)
    return {
        "status": "success",
        "message": "Mot de passe modifié avec succès",
        **tokens,
        "user": user.to_dict()
    }


class MFASetupInitRequest(BaseModel):
    mfa_setup_token: str


class MFASetupValidateRequest(BaseModel):
    mfa_setup_token: str
    code: str = Field(..., min_length=6, max_length=6)


@router.post("/mfa/setup-init")
async def mfa_setup_init(
    request: Request,
    data: MFASetupInitRequest,
    db: Session = Depends(get_db)
):
    from auth.security import decode_token, generate_mfa_secret, generate_mfa_qr_code

    payload = decode_token(data.mfa_setup_token)
    if not payload or payload.get('type') != 'mfa':
        raise HTTPException(status_code=401, detail="Token invalide ou expiré")

    user = db.query(User).filter(User.id == payload.get('sub')).first()
    if not user:
        raise HTTPException(status_code=404, detail="Utilisateur non trouvé")

    if not user.must_setup_mfa:
        raise HTTPException(status_code=400, detail="Configuration MFA non requise")

    secret = generate_mfa_secret()
    user.mfa_secret = secret
    db.commit()

    qr_code = generate_mfa_qr_code(user.username, secret)

    log_event(db, "MFA_SETUP_INIT", user_id=user.id, username=user.username)

    return {
        "secret": secret,
        "qr_code": qr_code,
        "message": "Scannez le QR code avec Google Authenticator"
    }


@router.post("/mfa/setup-validate")
@limiter.limit("5/minute")
async def mfa_setup_validate(
    request: Request,
    data: MFASetupValidateRequest,
    db: Session = Depends(get_db)
):
    from auth.security import decode_token, verify_totp_code

    payload = decode_token(data.mfa_setup_token)
    if not payload or payload.get('type') != 'mfa':
        raise HTTPException(status_code=401, detail="Token invalide ou expiré")

    user = db.query(User).filter(User.id == payload.get('sub')).first()
    if not user:
        raise HTTPException(status_code=404, detail="Utilisateur non trouvé")

    if not user.mfa_secret:
        raise HTTPException(status_code=400, detail="Configuration MFA non initialisée")

    if not verify_totp_code(user.mfa_secret, data.code):
        log_event(db, "MFA_SETUP_FAILED", user_id=user.id, username=user.username,
                  success=False, error_message="Code TOTP incorrect")
        raise HTTPException(status_code=400, detail="Code incorrect. Vérifiez votre application")

    user.mfa_enabled = True
    user.must_setup_mfa = False
    user.last_login = datetime.utcnow()
    db.commit()

    log_event(db, "MFA_SETUP_SUCCESS", user_id=user.id, username=user.username)

    tokens = AuthService.generate_tokens(user)
    return {
        "status": "success",
        "message": "MFA activé avec succès",
        **tokens,
        "user": user.to_dict()
    }