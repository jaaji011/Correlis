"""
Modèle pour les préférences par utilisateur (thème, langue, etc.).
"""

from datetime import datetime
from sqlalchemy import Column, String, Text, DateTime, PrimaryKeyConstraint
from sqlalchemy.sql import func

from auth.database import Base


class UserPreference(Base):
    __tablename__ = "user_preferences"

    user_id    = Column(String(64), nullable=False, index=True)
    key        = Column(String(64), nullable=False)
    value      = Column(Text, nullable=True)
    updated_at = Column(DateTime, server_default=func.now(), onupdate=func.now())

    __table_args__ = (
        PrimaryKeyConstraint('user_id', 'key', name='pk_user_preferences'),
    )

    def to_dict(self):
        return {
            'user_id': self.user_id,
            'key': self.key,
            'value': self.value,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
        }