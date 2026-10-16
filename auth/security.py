"""
Utilitaires de sécurité : bcrypt, JWT, TOTP
"""

from datetime import datetime, timedelta
from typing import Optional, Dict, Any
from jose import JWTError, jwt
import bcrypt
import pyotp
import qrcode
import io
import base64
import re
import logging

from config import (
    SECRET_KEY, ALGORITHM,
    ACCESS_TOKEN_EXPIRE_MINUTES,
    REFRESH_TOKEN_EXPIRE_DAYS,
    MFA_TOKEN_EXPIRE_MINUTES,
    PASSWORD_MIN_LENGTH,
    PASSWORD_REQUIRE_UPPERCASE,
    PASSWORD_REQUIRE_LOWERCASE,
    PASSWORD_REQUIRE_DIGIT,
    PASSWORD_REQUIRE_SPECIAL
)

logger = logging.getLogger(__name__)


# ============================================================================
# MOTS DE PASSE (bcrypt direct)
# ============================================================================

def hash_password(password: str) -> str:
    password_bytes = password.encode('utf-8')[:72]
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(password_bytes, salt)
    return hashed.decode('utf-8')


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        password_bytes = plain_password.encode('utf-8')[:72]
        hashed_bytes = hashed_password.encode('utf-8')
        return bcrypt.checkpw(password_bytes, hashed_bytes)
    except Exception as e:
        logger.warning(f"⚠️ Erreur vérification mot de passe: {e}")
        return False





# ============================================================================
# JWT TOKENS
# ============================================================================

def create_access_token(user_id: str, username: str, role: str) -> str:
    from auth.settings_service import get_setting
    minutes = int(get_setting('security.access_token_minutes', ACCESS_TOKEN_EXPIRE_MINUTES))

    expire = datetime.utcnow() + timedelta(minutes=minutes)
    payload = {
        'sub': user_id,
        'username': username,
        'role': role,
        'type': 'access',
        'exp': expire,
        'iat': datetime.utcnow(),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def create_refresh_token(user_id: str, username: str) -> str:
    from auth.settings_service import get_setting
    days = int(get_setting('security.refresh_token_days', REFRESH_TOKEN_EXPIRE_DAYS))

    expire = datetime.utcnow() + timedelta(days=days)
    payload = {
        'sub': user_id,
        'username': username,
        'type': 'refresh',
        'exp': expire,
        'iat': datetime.utcnow(),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def validate_password_strength(password: str) -> tuple:
    from auth.settings_service import get_setting
    min_len = int(get_setting('security.password_min_length', PASSWORD_MIN_LENGTH))

    if len(password) < min_len:
        return False, f"Le mot de passe doit contenir au moins {min_len} caractères"

    if PASSWORD_REQUIRE_UPPERCASE and not re.search(r'[A-Z]', password):
        return False, "Le mot de passe doit contenir au moins une majuscule"

    if PASSWORD_REQUIRE_LOWERCASE and not re.search(r'[a-z]', password):
        return False, "Le mot de passe doit contenir au moins une minuscule"

    if PASSWORD_REQUIRE_DIGIT and not re.search(r'\d', password):
        return False, "Le mot de passe doit contenir au moins un chiffre"

    if PASSWORD_REQUIRE_SPECIAL and not re.search(r'[!@#$%^&*(),.?":{}|<>_\-+=;\[\]]', password):
        return False, "Le mot de passe doit contenir au moins un caractère spécial"

    weak_patterns = ['password', '123456', 'qwerty', 'admin', 'azerty']
    if any(pattern in password.lower() for pattern in weak_patterns):
        return False, "Le mot de passe contient un motif trop faible"

    return True, None


def create_mfa_token(user_id: str, username: str) -> str:
    expire = datetime.utcnow() + timedelta(minutes=MFA_TOKEN_EXPIRE_MINUTES)
    payload = {
        'sub': user_id,
        'username': username,
        'type': 'mfa',
        'exp': expire,
        'iat': datetime.utcnow()
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def decode_token(token: str) -> Optional[Dict[str, Any]]:
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except JWTError as e:
        logger.warning(f"⚠️ Token invalide: {e}")
        return None


# ============================================================================
# TOTP (MFA)
# ============================================================================

def generate_mfa_secret() -> str:
    return pyotp.random_base32()


def generate_mfa_qr_code(username: str, secret: str, issuer: str = "Correlis") -> str:
    totp = pyotp.TOTP(secret)
    provisioning_uri = totp.provisioning_uri(name=username, issuer_name=issuer)

    qr = qrcode.QRCode(version=1, box_size=10, border=4)
    qr.add_data(provisioning_uri)
    qr.make(fit=True)

    img = qr.make_image(fill_color="black", back_color="white")
    buffered = io.BytesIO()
    img.save(buffered, format="PNG")
    img_base64 = base64.b64encode(buffered.getvalue()).decode()

    return f"data:image/png;base64,{img_base64}"


def verify_totp_code(secret: str, code: str) -> bool:
    try:
        totp = pyotp.TOTP(secret)
        return totp.verify(code, valid_window=1)
    except Exception as e:
        logger.warning(f"⚠️ Erreur vérification TOTP: {e}")
        return False