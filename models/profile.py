"""
Modèle de profil de risque pour le scoring dynamique
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, Optional, List
from enum import Enum
import json
import uuid


class ProfileType(Enum):
    """Types de profils"""
    SYSTEM = "system"        # Profil système (non modifiable)
    CUSTOM = "custom"        # Profil personnalisé


class IndustrySector(Enum):
    """Secteurs d'activité prédéfinis"""
    DEFAULT = "default"
    FINANCE = "finance"
    INDUSTRY = "industry"
    ADMINISTRATION = "administration"
    HEALTHCARE = "healthcare"
    EDUCATION = "education"
    RETAIL = "retail"
    TECHNOLOGY = "technology"


@dataclass
class RiskProfile:
    """
    Profil de risque définissant les pondérations pour le scoring
    
    Un profil permet d'adapter le calcul du score de risque
    au contexte métier de l'organisation.
    """
    
    # Identifiants
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    description: str = ""
    
    # Type et secteur
    profile_type: ProfileType = ProfileType.SYSTEM
    sector: IndustrySector = IndustrySector.DEFAULT
    
    # Pondérations (doivent totaliser 1.0)
    weights: Dict[str, float] = field(default_factory=lambda: {
        'cvss_score': 0.20,
        'exploit_score': 0.15,
        'alert_intensity': 0.20,
        'asset_criticality': 0.15,
        'age_score': 0.10,
        'match_weight': 0.10,
        'business_impact': 0.05,
        'exposure_level': 0.05
    })
    
    # Métadonnées
    is_active: bool = True
    is_system: bool = True
    created_at: datetime = field(default_factory=datetime.now)
    updated_at: datetime = field(default_factory=datetime.now)
    created_by: Optional[str] = None
    
    # Statistiques d'utilisation
    usage_count: int = 0
    avg_score_generated: float = 0.0
    
    def validate(self) -> bool:
        """
        Valide que les pondérations totalisent 1.0
        """
        total = sum(self.weights.values())
        return abs(total - 1.0) < 0.001
    
    def normalize_weights(self) -> Dict[str, float]:
        """
        Normalise les pondérations pour qu'elles totalisent 1.0
        """
        total = sum(self.weights.values())
        if total == 0:
            return {k: 1.0 / len(self.weights) for k in self.weights}
        return {k: v / total for k, v in self.weights.items()}
    
    def get_weight(self, component: str, default: float = 0.0) -> float:
        """
        Récupère la pondération d'un composant
        """
        return self.weights.get(component, default)
    
    def get_weight_summary(self) -> str:
        """
        Retourne un résumé lisible des pondérations
        """
        return ", ".join([
            f"{k.replace('_', ' ')}: {round(v * 100)}%"
            for k, v in self.weights.items()
        ])
    
    def increment_usage(self, score: float):
        """
        Incrémente le compteur d'utilisation et met à jour le score moyen
        """
        self.usage_count += 1
        total = self.avg_score_generated * (self.usage_count - 1) + score
        self.avg_score_generated = total / self.usage_count
        self.updated_at = datetime.now()
    
    def clone(self, new_name: str = None) -> 'RiskProfile':
        """
        Crée une copie du profil avec un nouveau nom
        """
        return RiskProfile(
            name=new_name or f"{self.name} (copie)",
            description=self.description,
            profile_type=ProfileType.CUSTOM,
            sector=self.sector,
            weights=self.weights.copy(),
            is_active=False,
            is_system=False,
            created_by=self.created_by
        )
    
    def to_dict(self) -> dict:
        """
        Convertit le profil en dictionnaire
        """
        return {
            'id': self.id,
            'name': self.name,
            'description': self.description,
            'profile_type': self.profile_type.value,
            'sector': self.sector.value,
            'weights': self.weights,
            'is_active': self.is_active,
            'is_system': self.is_system,
            'created_at': self.created_at.isoformat(),
            'updated_at': self.updated_at.isoformat(),
            'created_by': self.created_by,
            'usage_count': self.usage_count,
            'avg_score_generated': round(self.avg_score_generated, 2)
        }
    
    @classmethod
    def from_dict(cls, data: dict) -> 'RiskProfile':
        """
        Crée un profil à partir d'un dictionnaire
        """
        return cls(
            id=data.get('id', str(uuid.uuid4())),
            name=data.get('name', ''),
            description=data.get('description', ''),
            profile_type=ProfileType(data.get('profile_type', 'system')),
            sector=IndustrySector(data.get('sector', 'default')),
            weights=data.get('weights', {}),
            is_active=data.get('is_active', True),
            is_system=data.get('is_system', True),
            created_at=datetime.fromisoformat(data['created_at']) if data.get('created_at') else datetime.now(),
            updated_at=datetime.fromisoformat(data['updated_at']) if data.get('updated_at') else datetime.now(),
            created_by=data.get('created_by'),
            usage_count=data.get('usage_count', 0),
            avg_score_generated=data.get('avg_score_generated', 0.0)
        )
    
    def to_json(self) -> str:
        """
        Convertit le profil en JSON
        """
        return json.dumps(self.to_dict(), indent=2)


@dataclass
class ProfileFeedback:
    """
    Feedback d'un analyste sur un scoring
    """
    risk_id: str
    profile_id: str
    analyst_id: str
    feedback_type: str  # 'valid', 'invalid', 'overestimated', 'underestimated'
    comment: Optional[str] = None
    timestamp: datetime = field(default_factory=datetime.now)
    original_score: float = 0.0
    suggested_score: Optional[float] = None
    
    def to_dict(self) -> dict:
        return {
            'risk_id': self.risk_id,
            'profile_id': self.profile_id,
            'analyst_id': self.analyst_id,
            'feedback_type': self.feedback_type,
            'comment': self.comment,
            'timestamp': self.timestamp.isoformat(),
            'original_score': self.original_score,
            'suggested_score': self.suggested_score
        }


@dataclass
class ScoringAudit:
    """
    Journal de décision pour un scoring
    """
    risk_id: str
    profile_id: str
    profile_name: str
    timestamp: datetime = field(default_factory=datetime.now)
    
    # Données brutes
    raw_components: Dict[str, float] = field(default_factory=dict)
    
    # Pondérations appliquées
    weights_applied: Dict[str, float] = field(default_factory=dict)
    
    # Résultats intermédiaires
    weighted_components: Dict[str, float] = field(default_factory=dict)
    
    # Résultat final
    final_score: float = 0.0
    risk_level: str = ""
    
    # Justification
    justification: str = ""
    
    # Feedback (ajouté après)
    feedback: Optional[ProfileFeedback] = None
    
    def to_dict(self) -> dict:
        return {
            'risk_id': self.risk_id,
            'profile_id': self.profile_id,
            'profile_name': self.profile_name,
            'timestamp': self.timestamp.isoformat(),
            'raw_components': self.raw_components,
            'weights_applied': self.weights_applied,
            'weighted_components': self.weighted_components,
            'final_score': self.final_score,
            'risk_level': self.risk_level,
            'justification': self.justification,
            'feedback': self.feedback.to_dict() if self.feedback else None
        }