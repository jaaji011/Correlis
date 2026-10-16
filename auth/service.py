"""
Service d'authentification
Gestion complète : login, MFA, changement de mot de passe, tokens
"""

import json
import logging
from datetime import datetime, timedelta
from typing import Optional, Dict, Any, Tuple
from sqlalchemy.orm import Session

from auth.models import User, UserRole, UserStatus
from auth.security import (
    hash_password, verify_password, validate_password_strength,
    create_access_token, create_refresh_token, create_mfa_token,
    decode_token, generate_mfa_secret, verify_totp_code
)
from auth.audit import log_event
from config import (
    MAX_FAILED_ATTEMPTS,
    LOCKOUT_DURATION_MINUTES,
    PASSWORD_HISTORY_SIZE,
    ACCESS_TOKEN_EXPIRE_MINUTES,
)

logger = logging.getLogger(__name__)


class AuthService:
    """Service d'authentification"""

    # ========================================================================
    # GESTION DES UTILISATEURS
    # ========================================================================

    @staticmethod
    def get_user_by_username(db: Session, username: str) -> Optional[User]:
        return db.query(User).filter(User.username == username).first()

    @staticmethod
    def get_user_by_email(db: Session, email: str) -> Optional[User]:
        return db.query(User).filter(User.email == email).first()

    @staticmethod
    def get_user_by_id(db: Session, user_id: str) -> Optional[User]:
        return db.query(User).filter(User.id == user_id).first()

    @staticmethod
    def get_all_users(db: Session):
        return db.query(User).order_by(User.created_at.desc()).all()

    @staticmethod
    def create_user(
        db: Session,
        username: str,
        email: str,
        full_name: str,
        password: str,
        role: UserRole = UserRole.ANALYSTE,
        created_by: Optional[str] = None,
        ip_address: Optional[str] = None,
        must_change_password: bool = True,
        must_setup_mfa: bool = True
    ) -> Tuple[bool, Optional[User], Optional[str]]:
        if AuthService.get_user_by_username(db, username):
            return False, None, "Ce nom d'utilisateur existe déjà"

        if AuthService.get_user_by_email(db, email):
            return False, None, "Cet email est déjà utilisé"

        is_valid, error = validate_password_strength(password)
        if not is_valid:
            return False, None, error

        user = User(
            username=username,
            email=email,
            full_name=full_name,
            password_hash=hash_password(password),
            role=role,
            status=UserStatus.ACTIVE,
            created_by=created_by,
            last_password_change=datetime.utcnow(),
            must_change_password=must_change_password
        )
        user.password_history = json.dumps([user.password_hash])

        db.add(user)
        db.commit()
        db.refresh(user)

        log_event(
            db, "USER_CREATED", user_id=user.id, username=username,
            ip_address=ip_address, resource=f"user:{user.id}",
            details={
                'role': role.value,
                'created_by': created_by,
                'must_change_password': must_change_password
            }
        )

        logger.info(f"✅ Utilisateur créé: {username} ({role.value})")
        return True, user, None

    @staticmethod
    def update_user(
        db: Session,
        user_id: str,
        updates: Dict[str, Any],
        updated_by: str,
        ip_address: Optional[str] = None
    ) -> Tuple[bool, Optional[User], Optional[str]]:
        user = AuthService.get_user_by_id(db, user_id)
        if not user:
            return False, None, "Utilisateur non trouvé"

        if 'email' in updates and updates['email'] != user.email:
            if AuthService.get_user_by_email(db, updates['email']):
                return False, None, "Cet email est déjà utilisé"
            user.email = updates['email']

        if 'full_name' in updates:
            user.full_name = updates['full_name']

        if 'role' in updates:
            new_role = UserRole(updates['role']) if isinstance(updates['role'], str) else updates['role']
            user.role = new_role
            log_event(
                db, "ROLE_CHANGED", user_id=user.id, username=user.username,
                ip_address=ip_address, details={'new_role': new_role.value}
            )

        if 'status' in updates:
            user.status = UserStatus(updates['status']) if isinstance(updates['status'], str) else updates['status']

        user.updated_at = datetime.utcnow()
        db.commit()
        db.refresh(user)

        log_event(
            db, "USER_UPDATED", user_id=user.id, username=user.username,
            ip_address=ip_address, details=updates
        )

        return True, user, None

    @staticmethod
    def delete_user(db: Session, user_id: str, deleted_by: str, ip_address: Optional[str] = None) -> bool:
        user = AuthService.get_user_by_id(db, user_id)
        if not user:
            return False

        user.status = UserStatus.DISABLED
        db.commit()

        log_event(
            db, "USER_DELETED", user_id=user.id, username=user.username,
            ip_address=ip_address, details={'deleted_by': deleted_by}
        )

        return True

    @staticmethod
    def approve_user(db: Session, user_id: str, approved_by: str,
                     ip_address: Optional[str] = None) -> Tuple[bool, Optional[User], Optional[str]]:
        user = AuthService.get_user_by_id(db, user_id)
        if not user:
            return False, None, "Utilisateur non trouvé"

        if user.status != UserStatus.PENDING:
            return False, None, "Cet utilisateur n'est pas en attente"

        user.status = UserStatus.ACTIVE
        user.must_change_password = True

        db.commit()
        db.refresh(user)

        log_event(
            db, "USER_APPROVED", user_id=user.id, username=user.username,
            ip_address=ip_address, details={'approved_by': approved_by}
        )

        logger.info(f"✅ Utilisateur approuvé: {user.username} (changement de mot de passe requis)")
        return True, user, None

    @staticmethod
    def reject_user(db: Session, user_id: str, rejected_by: str,
                    ip_address: Optional[str] = None) -> Tuple[bool, Optional[User], Optional[str]]:
        user = AuthService.get_user_by_id(db, user_id)
        if not user:
            return False, None, "Utilisateur non trouvé"

        if user.status != UserStatus.PENDING:
            return False, None, "Cet utilisateur n'est pas en attente"

        user.status = UserStatus.DISABLED
        db.commit()

        log_event(
            db, "USER_REJECTED", user_id=user.id, username=user.username,
            ip_address=ip_address, details={'rejected_by': rejected_by}
        )

        return True, user, None

    # ========================================================================
    # AUTHENTIFICATION (ÉTAPE 1)
    # ========================================================================

    @staticmethod
    def authenticate(
        db: Session,
        username: str,
        password: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None
    ) -> Tuple[bool, Optional[User], Optional[str], Optional[str], Optional[str]]:
        user = AuthService.get_user_by_username(db, username)

        if not user:
            log_event(
                db, "LOGIN_FAILED", username=username,
                ip_address=ip_address, user_agent=user_agent,
                success=False, error_message="Utilisateur inconnu"
            )
            return False, None, None, None, "Nom d'utilisateur ou mot de passe incorrect"

        if user.status == UserStatus.DISABLED:
            log_event(
                db, "LOGIN_FAILED", user_id=user.id, username=username,
                ip_address=ip_address, success=False,
                error_message="Compte désactivé"
            )
            return False, None, None, None, "Compte désactivé. Contactez un administrateur"

        if user.status == UserStatus.PENDING:
            log_event(
                db, "LOGIN_FAILED", user_id=user.id, username=username,
                ip_address=ip_address, success=False,
                error_message="Compte en attente d'approbation"
            )
            return False, None, None, None, "Votre compte est en attente d'approbation par un administrateur"

        if user.status == UserStatus.LOCKED:
            if user.locked_until and user.locked_until > datetime.utcnow():
                remaining = (user.locked_until - datetime.utcnow()).seconds // 60
                return False, None, None, None, f"Compte verrouillé. Réessayez dans {remaining} minute(s)"
            else:
                user.status = UserStatus.ACTIVE
                user.failed_login_attempts = 0
                user.locked_until = None
                db.commit()

                # 🔄 Lecture dynamique des paramètres de sécurité
            from auth.settings_service import get_setting
            max_attempts = int(get_setting('security.max_failed_attempts', MAX_FAILED_ATTEMPTS))
            lockout_min  = int(get_setting('security.lockout_minutes',    LOCKOUT_DURATION_MINUTES))

            if not verify_password(password, user.password_hash):
                user.failed_login_attempts += 1

                if user.failed_login_attempts >= max_attempts:
                    user.status = UserStatus.LOCKED
                    user.locked_until = datetime.utcnow() + timedelta(minutes=lockout_min)

                    log_event(
                        db, "ACCOUNT_LOCKED", user_id=user.id, username=username,
                        ip_address=ip_address, success=False,
                        error_message=f"Verrouillage après {max_attempts} tentatives"
                    )
                    db.commit()
                    return False, None, None, None, f"Compte verrouillé pour {lockout_min} minutes"

                db.commit()
                log_event(
                    db, "LOGIN_FAILED", user_id=user.id, username=username,
                    ip_address=ip_address, user_agent=user_agent,
                    success=False,
                    error_message=f"Mot de passe incorrect (tentative {user.failed_login_attempts}/{max_attempts})"
                )
                return False, None, None, None, "Nom d'utilisateur ou mot de passe incorrect"
            
            db.commit()
            log_event(
                db, "LOGIN_FAILED", user_id=user.id, username=username,
                ip_address=ip_address, user_agent=user_agent,
                success=False,
                error_message=f"Mot de passe incorrect (tentative {user.failed_login_attempts}/{MAX_FAILED_ATTEMPTS})"
            )
            return False, None, None, None, "Nom d'utilisateur ou mot de passe incorrect"

        user.failed_login_attempts = 0
        db.commit()

        # ================================================================
        # ÉTAPE SUIVANTE : CHANGEMENT DE MOT DE PASSE ?
        # ================================================================
        if user.must_change_password:
            password_token = create_mfa_token(user.id, user.username)
            log_event(
                db, "PASSWORD_CHANGE_REQUIRED", user_id=user.id, username=username,
                ip_address=ip_address, user_agent=user_agent
            )
            logger.info(f"🔑 Changement de mot de passe requis pour {username}")
            return True, user, password_token, "password_change", None

        if user.must_setup_mfa:
            setup_token = create_mfa_token(user.id, user.username)
            log_event(db, "MFA_SETUP_REQUIRED", user_id=user.id, username=username,
                      ip_address=ip_address, user_agent=user_agent)
            return True, user, setup_token, "mfa_setup", None

        if user.mfa_enabled:
            mfa_token = create_mfa_token(user.id, user.username)
            log_event(db, "LOGIN_MFA_REQUIRED", user_id=user.id, username=username,
                      ip_address=ip_address, user_agent=user_agent)
            return True, user, mfa_token, "mfa_verify", None

        user.failed_login_attempts = 0
        user.last_login = datetime.utcnow()
        db.commit()

        log_event(db, "LOGIN_SUCCESS", user_id=user.id, username=username,
                  ip_address=ip_address, user_agent=user_agent)
        return True, user, None, None, None

    # ========================================================================
    # CHANGEMENT DE MOT DE PASSE (PREMIÈRE CONNEXION)
    # ========================================================================

    @staticmethod
    def change_password_first_login(
        db: Session,
        password_token: str,
        new_password: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None
    ) -> Tuple[bool, Optional[User], Optional[str], Optional[str]]:
        payload = decode_token(password_token)
        if not payload or payload.get('type') != 'mfa':
            return False, None, None, "Token invalide ou expiré"

        user = AuthService.get_user_by_id(db, payload.get('sub'))
        if not user:
            return False, None, None, "Utilisateur non trouvé"

        if not user.must_change_password:
            return False, None, None, "Aucun changement de mot de passe requis"

        is_valid, error = validate_password_strength(new_password)
        if not is_valid:
            return False, None, None, error

        history = json.loads(user.password_history or '[]')
        new_hash = hash_password(new_password)

        if new_hash in history:
            return False, None, None, "Ce mot de passe a déjà été utilisé récemment"

        user.password_hash = new_hash
        user.last_password_change = datetime.utcnow()
        user.must_change_password = False

        history.append(new_hash)
        if len(history) > PASSWORD_HISTORY_SIZE:
            history = history[-PASSWORD_HISTORY_SIZE:]
        user.password_history = json.dumps(history)

        db.commit()
        db.refresh(user)

        log_event(
            db, "PASSWORD_FIRST_CHANGE", user_id=user.id, username=user.username,
            ip_address=ip_address, user_agent=user_agent
        )
        logger.info(f"✅ Mot de passe changé (1ère connexion): {user.username}")

        if not user.mfa_enabled:
            if not user.mfa_secret:
                user.mfa_secret = generate_mfa_secret()
                db.commit()
            mfa_token = create_mfa_token(user.id, user.username)
            return True, user, mfa_token, None
        else:
            mfa_token = create_mfa_token(user.id, user.username)
            return True, user, mfa_token, None

    # ========================================================================
    # MFA - CONFIGURATION INITIALE
    # ========================================================================

    @staticmethod
    def setup_mfa_first_time(
        db: Session,
        mfa_token: str,
        code: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None
    ) -> Tuple[bool, Optional[User], Optional[str]]:
        payload = decode_token(mfa_token)
        if not payload or payload.get('type') != 'mfa':
            return False, None, "Token invalide ou expiré"

        user = AuthService.get_user_by_id(db, payload.get('sub'))
        if not user:
            return False, None, "Utilisateur non trouvé"

        if not user.mfa_secret:
            return False, None, "Secret MFA non configuré"

        if user.mfa_enabled:
            return False, None, "MFA déjà activé"

        if not verify_totp_code(user.mfa_secret, code):
            log_event(
                db, "MFA_SETUP_FAILED", user_id=user.id, username=user.username,
                ip_address=ip_address, success=False,
                error_message="Code TOTP incorrect"
            )
            return False, None, "Code incorrect. Vérifiez votre application"

        user.mfa_enabled = True
        user.failed_login_attempts = 0
        user.last_login = datetime.utcnow()
        db.commit()
        db.refresh(user)

        log_event(
            db, "MFA_SETUP_SUCCESS", user_id=user.id, username=user.username,
            ip_address=ip_address, user_agent=user_agent
        )
        logger.info(f"✅ MFA configuré avec succès: {user.username}")

        return True, user, None

    # ========================================================================
    # MFA - VÉRIFICATION CLASSIQUE
    # ========================================================================

    @staticmethod
    def verify_mfa(
        db: Session,
        mfa_token: str,
        code: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None
    ) -> Tuple[bool, Optional[User], Optional[str]]:
        payload = decode_token(mfa_token)
        if not payload or payload.get('type') != 'mfa':
            return False, None, "Token MFA invalide ou expiré"

        user = AuthService.get_user_by_id(db, payload.get('sub'))
        if not user or not user.mfa_enabled:
            return False, None, "Configuration MFA invalide"

        if not verify_totp_code(user.mfa_secret, code):
            log_event(
                db, "MFA_FAILED", user_id=user.id, username=user.username,
                ip_address=ip_address, success=False,
                error_message="Code TOTP incorrect"
            )
            return False, None, "Code d'authentification incorrect"

        user.failed_login_attempts = 0
        user.last_login = datetime.utcnow()
        db.commit()

        log_event(
            db, "MFA_SUCCESS", user_id=user.id, username=user.username,
            ip_address=ip_address, user_agent=user_agent
        )

        return True, user, None

    # ========================================================================
    # MFA - GESTION (activer / désactiver)
    # ========================================================================

    @staticmethod
    def setup_mfa(db: Session, user_id: str) -> Tuple[bool, Optional[str], Optional[str]]:
        user = AuthService.get_user_by_id(db, user_id)
        if not user:
            return False, None, "Utilisateur non trouvé"

        if user.mfa_enabled:
            return False, None, "MFA déjà activé"

        secret = generate_mfa_secret()
        user.mfa_secret = secret
        db.commit()

        return True, secret, None

    @staticmethod
    def enable_mfa(db: Session, user_id: str, code: str) -> Tuple[bool, Optional[str]]:
        user = AuthService.get_user_by_id(db, user_id)
        if not user or not user.mfa_secret:
            return False, "Configuration MFA non initialisée"

        if not verify_totp_code(user.mfa_secret, code):
            return False, "Code incorrect. Vérifiez votre application"

        user.mfa_enabled = True
        db.commit()

        log_event(db, "MFA_ENABLED", user_id=user.id, username=user.username)
        return True, None

    @staticmethod
    def disable_mfa(db: Session, user_id: str) -> bool:
        user = AuthService.get_user_by_id(db, user_id)
        if not user:
            return False

        user.mfa_enabled = False
        user.mfa_secret = None
        db.commit()

        log_event(db, "MFA_DISABLED", user_id=user.id, username=user.username)
        return True

    # ========================================================================
    # GESTION DES MOTS DE PASSE (utilisateur déjà connecté)
    # ========================================================================

    @staticmethod
    def change_password(
        db: Session,
        user_id: str,
        old_password: str,
        new_password: str,
        ip_address: Optional[str] = None
    ) -> Tuple[bool, Optional[str]]:
        user = AuthService.get_user_by_id(db, user_id)
        if not user:
            return False, "Utilisateur non trouvé"

        if not verify_password(old_password, user.password_hash):
            return False, "Ancien mot de passe incorrect"

        is_valid, error = validate_password_strength(new_password)
        if not is_valid:
            return False, error

        history = json.loads(user.password_history or '[]')
        new_hash = hash_password(new_password)

        if new_hash in history:
            return False, "Ce mot de passe a déjà été utilisé récemment"

        user.password_hash = new_hash
        user.last_password_change = datetime.utcnow()

        history.append(new_hash)
        if len(history) > PASSWORD_HISTORY_SIZE:
            history = history[-PASSWORD_HISTORY_SIZE:]
        user.password_history = json.dumps(history)

        db.commit()

        log_event(
            db, "PASSWORD_CHANGE", user_id=user.id, username=user.username,
            ip_address=ip_address
        )

        return True, None

    # ========================================================================
    # TOKENS
    # ========================================================================

    @staticmethod
    def generate_tokens(user: User) -> Dict[str, str]:
        from auth.settings_service import get_setting
        minutes = int(get_setting('security.access_token_minutes', ACCESS_TOKEN_EXPIRE_MINUTES))

        return {
            'access_token': create_access_token(user.id, user.username, user.role.value),
            'refresh_token': create_refresh_token(user.id, user.username),
            'token_type': 'bearer',
            'expires_in': minutes * 60,
        }

    @staticmethod
    def refresh_access_token(db: Session, refresh_token: str) -> Tuple[bool, Optional[Dict], Optional[str]]:
        """Renouvelle l'access token à partir du refresh token"""
        payload = decode_token(refresh_token)
        if not payload or payload.get('type') != 'refresh':
            return False, None, "Refresh token invalide ou expiré"

        user = AuthService.get_user_by_id(db, payload.get('sub'))
        if not user or user.status != UserStatus.ACTIVE:
            return False, None, "Utilisateur invalide ou inactif"

        tokens = AuthService.generate_tokens(user)

        log_event(db, "TOKEN_REFRESH", user_id=user.id, username=user.username)

        return True, tokens, None