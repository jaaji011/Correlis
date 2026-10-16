"""
Modèles de données pour l'authentification
"""

from sqlalchemy import Column, String, Boolean, Integer, DateTime, Enum, ForeignKey, Text
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import relationship
from datetime import datetime
import uuid
import enum

Base = declarative_base()


class UserRole(enum.Enum):
    ANALYSTE = "analyste"
    MANAGER = "manager"
    ADMIN = "admin"


class UserStatus(enum.Enum):
    ACTIVE = "active"
    LOCKED = "locked"
    DISABLED = "disabled"
    PENDING = "pending"


class User(Base):
    """Modèle utilisateur"""
    __tablename__ = 'users'
    
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    username = Column(String(50), unique=True, nullable=False, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    full_name = Column(String(255), nullable=False)
    
    # Authentification
    password_hash = Column(String(255), nullable=False)
    mfa_secret = Column(String(255), nullable=True)
    mfa_enabled = Column(Boolean, default=False)
    
    # Autorisation
    role = Column(Enum(UserRole), default=UserRole.ANALYSTE, nullable=False)
    
    # Sécurité
    status = Column(Enum(UserStatus), default=UserStatus.PENDING, nullable=False)
    failed_login_attempts = Column(Integer, default=0)
    locked_until = Column(DateTime, nullable=True)
    last_login = Column(DateTime, nullable=True)
    last_password_change = Column(DateTime, default=datetime.utcnow)
    password_history = Column(Text, default='[]')  # JSON des anciens hashs

    must_change_password = Column(Boolean, default=False, nullable=False)
    must_setup_mfa = Column(Boolean, default=False, nullable=False)


    
    # Métadonnées
    created_at = Column(DateTime, default=datetime.utcnow)
    created_by = Column(String(36), ForeignKey('users.id'), nullable=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relations
    audit_logs = relationship("AuditLog", back_populates="user", foreign_keys="AuditLog.user_id")
    
    def to_dict(self) -> dict:
        return {
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'full_name': self.full_name,
            'role': self.role.value,
            'status': self.status.value,
            'mfa_enabled': self.mfa_enabled,
            'must_change_password': self.must_change_password,  
            'last_login': self.last_login.isoformat() if self.last_login else None,
            'last_password_change': self.last_password_change.isoformat() if self.last_password_change else None,
            'created_at': self.created_at.isoformat(),
            'created_by': self.created_by,
            'must_setup_mfa': self.must_setup_mfa
        }


class AuditLog(Base):
    """Journal d'audit"""
    __tablename__ = 'audit_logs'
    
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String(36), ForeignKey('users.id'), nullable=True, index=True)
    username = Column(String(50), nullable=True)  # Pour les tentatives échouées sans user
    
    # Événement
    event_type = Column(String(50), nullable=False, index=True)
    # Types: LOGIN_SUCCESS, LOGIN_FAILED, LOGOUT, MFA_SUCCESS, MFA_FAILED,
    #        PASSWORD_CHANGE, USER_CREATED, USER_UPDATED, USER_DELETED,
    #        ROLE_CHANGED, ACCOUNT_LOCKED, TOKEN_REFRESH, ACCESS_DENIED
    
    # Contexte
    ip_address = Column(String(45), nullable=True)
    user_agent = Column(String(500), nullable=True)
    resource = Column(String(255), nullable=True)
    details = Column(Text, nullable=True)  # JSON
    
    # Résultat
    success = Column(Boolean, default=True)
    error_message = Column(String(500), nullable=True)
    
    # Timestamp
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    
    # Relations
    user = relationship("User", back_populates="audit_logs", foreign_keys=[user_id])
    
    def to_dict(self) -> dict:
        return {
            'id': self.id,
            'user_id': self.user_id,
            'username': self.username,
            'event_type': self.event_type,
            'ip_address': self.ip_address,
            'user_agent': self.user_agent,
            'resource': self.resource,
            'success': self.success,
            'error_message': self.error_message,
            'timestamp': self.timestamp.isoformat()
        }
