"""
Schémas Pydantic pour la validation des données de l'API
"""

from pydantic import BaseModel, Field, validator
from typing import Optional, List, Dict, Any
from datetime import datetime
from enum import Enum

# ============================================================================
# Énumérations
# ============================================================================

class RiskLevelEnum(str, Enum):
    """Niveaux de risque"""
    CRITIQUE = "critique"
    ELEVE = "eleve"
    MOYEN = "moyen"
    FAIBLE = "faible"
    TRES_FAIBLE = "tres_faible"


class RiskStatusEnum(str, Enum):
    """Statuts de traitement des risques"""
    NOUVEAU = "nouveau"
    EN_COURS = "en_cours"
    ATTENUE = "atténué"
    RESOLU = "resolu"
    IGNORE = "ignore"


class MatchTypeEnum(str, Enum):
    """Types de correspondance"""
    SIGNATURE = "signature"
    IP_PORT = "ip_port"
    IP_ONLY = "ip_only"
    IP_SERVICE = "ip_service"


class SeverityEnum(str, Enum):
    """Niveaux de sévérité des alertes"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# ============================================================================
# Schémas pour les alertes
# ============================================================================

class AlertSchema(BaseModel):
    """Schéma d'une alerte NAD"""
    id: str
    timestamp: datetime
    source_ip: str
    target_ip: str
    target_port: Optional[int] = None
    protocol: str
    alert_type: str
    signature: str
    severity: SeverityEnum
    description: Optional[str] = None
    
    class Config:
        json_schema_extra = {
            "example": {
                "id": "NAD-001",
                "timestamp": "2025-06-21T08:15:00Z",
                "source_ip": "192.168.57.20",
                "target_ip": "192.168.57.10",
                "target_port": 445,
                "protocol": "TCP",
                "alert_type": "exploit_attempt",
                "signature": "ET EXPLOIT SMB EternalBlue",
                "severity": "high",
                "description": "Tentative d'exploitation de la faille EternalBlue"
            }
        }


class AlertsResponse(BaseModel):
    """Réponse pour la liste des alertes"""
    total: int
    alerts: List[AlertSchema]


# ============================================================================
# Schémas pour les vulnérabilités
# ============================================================================

class VulnerabilitySchema(BaseModel):
    """Schéma d'une vulnérabilité"""
    id: str
    cve: str
    asset_ip: str
    asset_name: str
    port: Optional[int] = None
    protocol: str
    service: str
    cvss_score: float = Field(..., ge=0, le=10)
    cvss_vector: str
    exploit_available: bool = False
    exploit_public: bool = False
    exploit_known: bool = False
    impact: str
    solution: str
    discovered_date: datetime
    last_scanned: datetime
    
    class Config:
        json_schema_extra = {
            "example": {
                "id": "VULN-001",
                "cve": "CVE-2017-0144",
                "asset_ip": "192.168.57.10",
                "asset_name": "serveur-windows-vulnerable",
                "port": 445,
                "protocol": "TCP",
                "service": "SMB",
                "cvss_score": 8.1,
                "cvss_vector": "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "exploit_available": True,
                "exploit_public": True,
                "exploit_known": True,
                "impact": "Remote Code Execution",
                "solution": "Appliquer le patch MS17-010",
                "discovered_date": "2025-06-15",
                "last_scanned": "2025-06-21T08:00:00Z"
            }
        }


class VulnerabilitiesResponse(BaseModel):
    """Réponse pour la liste des vulnérabilités"""
    total: int
    vulnerabilities: List[VulnerabilitySchema]


# ============================================================================
# Schémas pour les composants du score
# ============================================================================

class RiskComponentSchema(BaseModel):
    """Composants du score de risque"""
    cvss_score: float = Field(..., description="Score CVSS normalisé (0-100)")
    exploit_score: float = Field(..., description="Score d'exploitabilité (0-100)")
    alert_intensity: float = Field(..., description="Intensité des alertes (0-100)")
    asset_criticality: float = Field(..., description="Criticité de l'actif (0-100)")
    age_score: float = Field(..., description="Âge de la vulnérabilité (0-100)")
    match_weight: float = Field(..., description="Score de correspondance (0-100)")


# ============================================================================
# Schémas pour les risques
# ============================================================================

class RiskAlertAssociationSchema(BaseModel):
    """Alerte associée à un risque"""
    alert_id: str
    timestamp: datetime
    source_ip: str
    signature: str
    severity: str
    target_port: Optional[int] = None


class RiskVulnerabilityAssociationSchema(BaseModel):
    """Vulnérabilité associée à un risque"""
    cve: str
    cvss_score: float
    exploit_available: bool
    service: str
    solution: str


class RiskSchema(BaseModel):
    """Schéma complet d'un risque consolidé"""
    id: str
    target_ip: str
    target_port: Optional[int] = None
    service: str
    asset_name: str
    risk_score: float = Field(..., ge=0, le=100)
    risk_level: RiskLevelEnum
    components: Optional[RiskComponentSchema] = None
    total_alerts: int
    unique_cves: List[str]
    unique_signatures: List[str]
    alert_types: Dict[str, int]
    alerts: List[RiskAlertAssociationSchema]
    vulnerabilities: List[RiskVulnerabilityAssociationSchema]
    first_alert: Optional[datetime] = None
    last_alert: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime
    recommendation: str
    action_deadline: str
    status: Optional[RiskStatusEnum] = None
    
    class Config:
        json_schema_extra = {
            "example": {
                "id": "RISK-001",
                "target_ip": "192.168.57.10",
                "target_port": 445,
                "service": "SMB",
                "asset_name": "serveur-windows-prod",
                "risk_score": 78.5,
                "risk_level": "eleve",
                "components": {
                    "cvss_score": 81,
                    "exploit_score": 90,
                    "alert_intensity": 75,
                    "asset_criticality": 80,
                    "age_score": 60,
                    "match_weight": 100
                },
                "total_alerts": 2,
                "unique_cves": ["CVE-2017-0144"],
                "unique_signatures": ["ET EXPLOIT SMB EternalBlue"],
                "alert_types": {"signature": 2},
                "alerts": [
                    {
                        "alert_id": "NAD-001",
                        "timestamp": "2025-06-21T08:15:00Z",
                        "source_ip": "192.168.57.20",
                        "signature": "ET EXPLOIT SMB EternalBlue",
                        "severity": "high",
                        "target_port": 445
                    }
                ],
                "vulnerabilities": [
                    {
                        "cve": "CVE-2017-0144",
                        "cvss_score": 8.1,
                        "exploit_available": True,
                        "service": "SMB",
                        "solution": "Appliquer le patch MS17-010"
                    }
                ],
                "first_alert": "2025-06-21T08:15:00Z",
                "last_alert": "2025-06-21T08:45:00Z",
                "created_at": "2025-06-21T10:00:00Z",
                "updated_at": "2025-06-21T10:00:00Z",
                "recommendation": "🟠 ÉLEVÉ : Planifier la correction dans la semaine",
                "action_deadline": "1 semaine",
                "status": "nouveau"
            }
        }


class RisksResponse(BaseModel):
    """Réponse pour la liste des risques"""
    total: int
    limit: int
    offset: int
    count: int
    risks: List[RiskSchema]


class RiskSummaryResponse(BaseModel):
    """Réponse pour le résumé des risques"""
    total: int
    by_level: Dict[str, int]
    by_service: Dict[str, int]
    avg_score: float
    max_score: float
    total_cves: int
    total_alerts: int
    critical_count: int
    high_count: int
    last_update: Optional[str] = None


class RefreshResponse(BaseModel):
    """Réponse pour le rafraîchissement"""
    status: str
    message: str
    last_update: Optional[str] = None


# ============================================================================
# Schémas pour les actifs
# ============================================================================

class AssetSchema(BaseModel):
    """Schéma d'un actif"""
    ip: str
    name: str
    type: str
    criticality: int = Field(..., ge=0, le=100)
    owner: str
    description: Optional[str] = None
    department: Optional[str] = None
    tags: List[str] = []
    
    class Config:
        json_schema_extra = {
            "example": {
                "ip": "192.168.57.10",
                "name": "serveur-windows-prod",
                "type": "serveur_production",
                "criticality": 80,
                "owner": "Team Infra",
                "description": "Serveur Windows avec services SMB",
                "department": "Finance",
                "tags": ["windows", "smb", "critique"]
            }
        }


class AssetsResponse(BaseModel):
    """Réponse pour la liste des actifs"""
    total: int
    assets: List[AssetSchema]


# ============================================================================
# Schéma pour la mise à jour du statut
# ============================================================================

class RiskStatusUpdateSchema(BaseModel):
    """
    Schéma pour la mise à jour du statut d'un risque
    
    Utilisé par l'endpoint PUT /api/risks/{risk_id}/status
    """
    status: RiskStatusEnum = Field(..., description="Nouveau statut du risque")
    comment: Optional[str] = Field(None, description="Commentaire optionnel", max_length=500)
    
    class Config:
        json_schema_extra = {
            "example": {
                "status": "en_cours",
                "comment": "Patch en cours de validation par l'équipe infra"
            }
        }


# ============================================================================
# Schémas pour la santé du service
# ============================================================================

class HealthResponse(BaseModel):
    """Réponse pour le check de santé"""
    status: str
    mode: str
    timestamp: str


# ============================================================================
# Schémas pour les erreurs
# ============================================================================

class ErrorResponse(BaseModel):
    """Réponse en cas d'erreur"""
    error: bool = True
    status_code: int
    detail: str
