from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Optional, Dict, Any
from enum import Enum
import uuid

class RiskLevel(Enum):
    """Niveaux de risque possibles"""
    CRITIQUE = "critique"
    ELEVE = "eleve"
    MOYEN = "moyen"
    FAIBLE = "faible"
    TRES_FAIBLE = "tres_faible"
    
    @classmethod
    def from_score(cls, score: float):
        """Détermine le niveau à partir du score (0-100)"""
        if score >= 80:
            return cls.CRITIQUE
        elif score >= 60:
            return cls.ELEVE
        elif score >= 40:
            return cls.MOYEN
        elif score >= 20:
            return cls.FAIBLE
        else:
            return cls.TRES_FAIBLE
    
    @classmethod
    def get_color(cls, level) -> str:
        colors = {
            cls.CRITIQUE: "#DC3545",
            cls.ELEVE: "#FD7E14",
            cls.MOYEN: "#FFC107",
            cls.FAIBLE: "#28A745",
            cls.TRES_FAIBLE: "#6C757D"
        }
        return colors.get(level, "#6C757D")
    
    @classmethod
    def get_icon(cls, level) -> str:
        icons = {
            cls.CRITIQUE: "🔴",
            cls.ELEVE: "🟠",
            cls.MOYEN: "🟡",
            cls.FAIBLE: "🟢",
            cls.TRES_FAIBLE: "⚪"
        }
        return icons.get(level, "⚪")

@dataclass
class RiskAlert:
    """Alerte associée à un risque"""
    alert_id: str
    timestamp: datetime
    source_ip: str
    signature: str
    severity: str
    target_port: Optional[int] = None

@dataclass
class RiskVulnerability:
    """Vulnérabilité associée à un risque"""
    cve: str
    cvss_score: float
    exploit_available: bool
    service: str
    solution: str

@dataclass
class RiskComponent:
    """Composants du score de risque"""
    cvss_score: float
    exploit_score: float
    alert_intensity: float
    asset_criticality: float
    age_score: float
    match_weight: float
    
    def to_dict(self) -> dict:
        return {
            'cvss_score': round(self.cvss_score, 1),
            'exploit_score': round(self.exploit_score, 1),
            'alert_intensity': round(self.alert_intensity, 1),
            'asset_criticality': round(self.asset_criticality, 1),
            'age_score': round(self.age_score, 1),
            'match_weight': round(self.match_weight, 1)
        }

@dataclass
class Risk:
    """
    Modèle principal représentant un risque consolidé et priorisé
    
    C'est le résultat final du moteur de corrélation.
    """
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    target_ip: str = ""
    target_port: Optional[int] = None
    service: str = ""
    asset_name: str = ""
    alerts: List[RiskAlert] = field(default_factory=list)
    vulnerabilities: List[RiskVulnerability] = field(default_factory=list)
    risk_score: float = 0.0
    risk_level: RiskLevel = RiskLevel.TRES_FAIBLE
    components: Optional[RiskComponent] = None
    total_alerts: int = 0
    unique_cves: List[str] = field(default_factory=list)
    unique_signatures: List[str] = field(default_factory=list)
    alert_types: Dict[str, int] = field(default_factory=dict)
    first_alert: Optional[datetime] = None
    last_alert: Optional[datetime] = None
    created_at: datetime = field(default_factory=datetime.now)
    updated_at: datetime = field(default_factory=datetime.now)
    recommendation: str = ""
    action_deadline: str = ""
    
    def get_risk_color(self) -> str:
        return RiskLevel.get_color(self.risk_level)
    
    def get_risk_icon(self) -> str:
        return RiskLevel.get_icon(self.risk_level)
    
    def to_dict(self) -> dict:
        return {
            'id': self.id,
            'target_ip': self.target_ip,
            'target_port': self.target_port,
            'service': self.service,
            'asset_name': self.asset_name,
            'alerts': [{'alert_id': a.alert_id, 'timestamp': a.timestamp.isoformat(), 
                       'source_ip': a.source_ip, 'signature': a.signature, 
                       'severity': a.severity} for a in self.alerts],
            'vulnerabilities': [{'cve': v.cve, 'cvss_score': v.cvss_score,
                                'exploit_available': v.exploit_available,
                                'service': v.service, 'solution': v.solution} 
                               for v in self.vulnerabilities],
            'risk_score': self.risk_score,
            'risk_level': self.risk_level.value,
            'risk_color': self.get_risk_color(),
            'risk_icon': self.get_risk_icon(),
            'components': self.components.to_dict() if self.components else None,
            'total_alerts': self.total_alerts,
            'unique_cves': self.unique_cves,
            'unique_signatures': self.unique_signatures,
            'alert_types': self.alert_types,
            'first_alert': self.first_alert.isoformat() if self.first_alert else None,
            'last_alert': self.last_alert.isoformat() if self.last_alert else None,
            'created_at': self.created_at.isoformat(),
            'updated_at': self.updated_at.isoformat(),
            'recommendation': self.recommendation,
            'action_deadline': self.action_deadline
        }


# ============================================================================
# Extension pour les profils
# ============================================================================

@dataclass
class RiskScoringContext:
    """
    Contexte de scoring incluant le profil utilisé
    """
    risk_id: str
    profile_id: str
    profile_name: str
    raw_components: Dict[str, float]
    weights_applied: Dict[str, float]
    weighted_components: Dict[str, float]
    final_score: float
    risk_level: str
    justification: str
    timestamp: datetime = field(default_factory=datetime.now)
    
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
            'justification': self.justification
        }



# ============================================================================
# Feedback utilisateur
# ============================================================================


@dataclass
class RiskFeedback:
    """
    Feedback d'un analyste sur un risque
    """
    risk_id: str
    analyst_id: str
    analyst_name: str
    feedback_type: str  # 'valid', 'invalid', 'overestimated', 'underestimated'
    comment: Optional[str] = None
    timestamp: datetime = field(default_factory=datetime.now)
    original_score: float = 0.0
    suggested_score: Optional[float] = None
    
    def to_dict(self) -> dict:
        return {
            'risk_id': self.risk_id,
            'analyst_id': self.analyst_id,
            'analyst_name': self.analyst_name,
            'feedback_type': self.feedback_type,
            'comment': self.comment,
            'timestamp': self.timestamp.isoformat(),
            'original_score': self.original_score,
            'suggested_score': self.suggested_score
        }
    
    @classmethod
    def from_dict(cls, data: dict):
        return cls(
            risk_id=data['risk_id'],
            analyst_id=data['analyst_id'],
            analyst_name=data['analyst_name'],
            feedback_type=data['feedback_type'],
            comment=data.get('comment'),
            timestamp=datetime.fromisoformat(data['timestamp']) if data.get('timestamp') else datetime.now(),
            original_score=data.get('original_score', 0.0),
            suggested_score=data.get('suggested_score')
        )
