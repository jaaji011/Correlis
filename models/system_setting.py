"""
Modèle SQLAlchemy pour les paramètres système modifiables par l'admin.
"""

from datetime import datetime
from typing import Any, Optional
import json

from sqlalchemy import Column, String, Text, DateTime, Boolean, Integer, Float, JSON
from sqlalchemy.sql import func

from auth.database import Base


class SystemSetting(Base):
    """
    Paramètre système modifiable via l'UI admin.

    Priorité de lecture : DB > .env > valeur par défaut du schéma.
    """
    __tablename__ = "system_settings"

    key          = Column(String(128), primary_key=True, index=True)
    value        = Column(Text, nullable=False)          # JSON-encodé
    value_type   = Column(String(16), nullable=False)    # int/float/bool/string/json
    category     = Column(String(32), nullable=False, index=True)
    label        = Column(String(128), nullable=False)
    description  = Column(Text, nullable=True)
    default_value = Column(Text, nullable=True)          # JSON-encodé

    updated_at   = Column(DateTime, server_default=func.now(), onupdate=func.now())
    updated_by   = Column(String(64), nullable=True)

    def get_value(self) -> Any:
        """Désérialise la valeur selon son type."""
        if self.value is None:
            return None
        try:
            if self.value_type == 'int':
                return int(self.value)
            if self.value_type == 'float':
                return float(self.value)
            if self.value_type == 'bool':
                return str(self.value).lower() in ('true', '1', 'yes', 'on')
            if self.value_type == 'json':
                return json.loads(self.value)
            return self.value
        except (ValueError, TypeError, json.JSONDecodeError):
            return self.value

    def set_value(self, raw: Any):
        """Sérialise une valeur brute en string JSON-compatible."""
        if self.value_type == 'json':
            self.value = json.dumps(raw, ensure_ascii=False)
        elif self.value_type == 'bool':
            self.value = 'true' if raw else 'false'
        else:
            self.value = str(raw)

    def to_dict(self) -> dict:
        return {
            'key': self.key,
            'value': self.get_value(),
            'value_type': self.value_type,
            'category': self.category,
            'label': self.label,
            'description': self.description,
            'default_value': self._deserialize(self.default_value),
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
            'updated_by': self.updated_by,
        }

    @staticmethod
    def _deserialize(raw: Optional[str]) -> Any:
        if raw is None:
            return None
        try:
            return json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            return raw