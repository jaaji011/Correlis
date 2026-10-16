"""
Scorer : Calcule le score de risque avec profils dynamiques
"""

import logging
import uuid
from datetime import datetime
from typing import Dict, Any, Optional, List, Tuple

from models.vulnerability import Vulnerability
from models.alert import Alert
from models.profile import RiskProfile
from models.risk import RiskLevel

logger = logging.getLogger(__name__)


class Scorer:
    """Calcule le score de risque pour chaque corrélation."""

    COMPONENTS = [
        'cvss_score', 'exploit_score', 'alert_intensity',
        'asset_criticality', 'age_score', 'match_weight',
        'business_impact', 'exposure_level',
    ]

    DEFAULT_WEIGHTS = {
        'cvss_score': 0.20,
        'exploit_score': 0.15,
        'alert_intensity': 0.20,
        'asset_criticality': 0.15,
        'age_score': 0.10,
        'match_weight': 0.10,
        'business_impact': 0.05,
        'exposure_level': 0.05,
    }

    def __init__(self, asset_criticality: Dict[str, int]):
        self.asset_criticality = asset_criticality or {}
        self.audit_log: List[Dict[str, Any]] = []

        self.business_impact = self._load_business_impact()
        self.exposure_level = self._load_exposure_level()

    def _load_business_impact(self) -> Dict[str, int]:
        return {
            '192.168.57.10': 80,
            '192.168.57.11': 90,
            '192.168.57.12': 95,
            '192.168.57.13': 70,
            '192.168.57.14': 85,
        }

    def _load_exposure_level(self) -> Dict[str, int]:
        return {
            '192.168.57.10': 40,
            '192.168.57.11': 40,
            '192.168.57.12': 100,
            '192.168.57.13': 70,
            '192.168.57.14': 30,
        }

    def _calculate_business_impact(self, ip: str) -> float:
        return float(self.business_impact.get(ip, 50))

    def _calculate_exposure_level(self, ip: str) -> float:
        return float(self.exposure_level.get(ip, 40))

    # ========================================================================
    # Calcul principal
    # ========================================================================
    def calculate_risk_score(
        self,
        alert: Alert,
        vuln: Vulnerability,
        alert_count_24h: int,
        match_score: float,
        profile: Optional[RiskProfile] = None,
    ) -> Dict[str, Any]:
        raw_components = self._calculate_raw_components(alert, vuln, alert_count_24h, match_score)
        raw_components['business_impact'] = self._calculate_business_impact(vuln.asset_ip)
        raw_components['exposure_level'] = self._calculate_exposure_level(vuln.asset_ip)

        weights = self._get_profile_weights(profile)
        weighted_score, weighted_components = self._apply_weights(raw_components, weights)

        risk_level = self._get_risk_level(weighted_score)
        justification = self._generate_justification(
            alert, vuln, raw_components, weights, weighted_score, risk_level, profile
        )

        audit_entry = self._log_audit(
            alert, vuln, raw_components, weights, weighted_components,
            weighted_score, risk_level, justification, profile,
        )

        return {
            'risk_score': round(weighted_score, 1),
            'risk_level': risk_level,
            'components': {
                'cvss_score': round(raw_components['cvss_score'], 1),
                'exploit_score': round(raw_components['exploit_score'], 1),
                'alert_intensity': round(raw_components['alert_intensity'], 1),
                'asset_criticality': raw_components['asset_criticality'],
                'age_score': round(raw_components['age_score'], 1),
                'match_weight': round(raw_components['match_weight'], 1),
                'business_impact': round(raw_components['business_impact'], 1),
                'exposure_level': round(raw_components['exposure_level'], 1),
            },
            'weights_applied': {k: round(v, 2) for k, v in weights.items()},
            'weighted_components': {k: round(v, 1) for k, v in weighted_components.items()},
            'recommendation': self._get_recommendation(risk_level, vuln),
            'justification': justification,
            'profile_used': profile.name if profile else 'Par défaut',
            'profile_id': profile.id if profile else 'profile_default',
            'audit_id': audit_entry.get('id'),
        }

    # ========================================================================
    # Composantes
    # ========================================================================
    def _calculate_raw_components(
        self,
        alert: Alert,
        vuln: Vulnerability,
        alert_count_24h: int,
        match_score: float,
    ) -> Dict[str, float]:
        # CVSS : 0-10 → 0-100
        cvss_score = (float(vuln.cvss_score or 0) / 10.0) * 100.0

        exploit_score = self._calculate_exploit_score(vuln)
        alert_intensity = min((alert_count_24h / 100.0) * 100.0, 100.0)
        asset_criticality = float(self.asset_criticality.get(vuln.asset_ip, 50))
        age_score = self._calculate_age_score(vuln)
        match_weight = max(0.0, min(match_score, 1.0)) * 100.0

        return {
            'cvss_score': cvss_score,
            'exploit_score': exploit_score,
            'alert_intensity': alert_intensity,
            'asset_criticality': asset_criticality,
            'age_score': age_score,
            'match_weight': match_weight,
        }

    def _get_profile_weights(self, profile: Optional[RiskProfile]) -> Dict[str, float]:
        """Poids dynamiques depuis SettingsService (fallback : défauts)."""
        from auth.settings_service import get_setting

        dynamic_defaults = {
            'cvss_score':        float(get_setting('scoring.weights.cvss_score', 0.20)),
            'exploit_score':     float(get_setting('scoring.weights.exploit_score', 0.15)),
            'alert_intensity':   float(get_setting('scoring.weights.alert_intensity', 0.20)),
            'asset_criticality': float(get_setting('scoring.weights.asset_criticality', 0.15)),
            'age_score':         float(get_setting('scoring.weights.age_score', 0.10)),
            'match_weight':      float(get_setting('scoring.weights.match_weight', 0.10)),
            'business_impact':   float(get_setting('scoring.weights.business_impact', 0.05)),
            'exposure_level':    float(get_setting('scoring.weights.exposure_level', 0.05)),
        }

        if profile is None:
            weights = dynamic_defaults
        else:
            weights = dynamic_defaults.copy()
            weights.update(profile.weights or {})

        total = sum(weights.values())
        if total > 0:
            weights = {k: v / total for k, v in weights.items()}
        return weights


    def _get_risk_level(self, score: float) -> str:
        """Seuils dynamiques depuis SettingsService."""
        from auth.settings_service import get_setting

        t_critique = int(get_setting('scoring.thresholds.critique', 80))
        t_eleve    = int(get_setting('scoring.thresholds.eleve',    60))
        t_moyen    = int(get_setting('scoring.thresholds.moyen',    40))
        t_faible   = int(get_setting('scoring.thresholds.faible',   20))

        if score >= t_critique:
            return 'critique'
        elif score >= t_eleve:
            return 'eleve'
        elif score >= t_moyen:
            return 'moyen'
        elif score >= t_faible:
            return 'faible'
        return 'tres_faible'

    def _apply_weights(
        self,
        raw_components: Dict[str, float],
        weights: Dict[str, float],
    ) -> Tuple[float, Dict[str, float]]:
        weighted_components: Dict[str, float] = {}
        total_score = 0.0
        for component, value in raw_components.items():
            weight = weights.get(component, 0.0)
            weighted_value = value * weight
            weighted_components[component] = weighted_value
            total_score += weighted_value
        return total_score, weighted_components

    def _calculate_exploit_score(self, vuln: Vulnerability) -> float:
        score = 0.0
        if getattr(vuln, 'exploit_available', False):
            score += 40
        if getattr(vuln, 'exploit_public', False):
            score += 30
        if getattr(vuln, 'exploit_known', False):
            score += 20
        if (vuln.exploit_available and vuln.exploit_public and vuln.exploit_known):
            score += 10
        return min(score, 100.0)

    def _calculate_age_score(self, vuln: Vulnerability) -> float:
        # Tolère discovered_date = None
        discovered = getattr(vuln, 'discovered_date', None)
        if not isinstance(discovered, datetime):
            return 0.0
        age_days = max(0, (datetime.now() - discovered).days)
        return min((age_days / 365.0) * 100.0, 100.0)

    def _get_risk_level(self, score: float) -> str:
        if score >= 80:
            return 'critique'
        elif score >= 60:
            return 'eleve'
        elif score >= 40:
            return 'moyen'
        elif score >= 20:
            return 'faible'
        return 'tres_faible'

    # ========================================================================
    # Justification
    # ========================================================================
    def _generate_justification(
        self,
        alert: Alert,
        vuln: Vulnerability,
        raw_components: Dict[str, float],
        weights: Dict[str, float],
        final_score: float,
        risk_level: str,
        profile: Optional[RiskProfile],
    ) -> str:
        parts: List[str] = []
        profile_name = profile.name if profile else "Par défaut"

        if raw_components:
            max_component = max(raw_components.items(), key=lambda x: x[1])
            max_weighted = max(
                [(k, v * weights.get(k, 0)) for k, v in raw_components.items()],
                key=lambda x: x[1],
            )
            parts.append(f"Score calculé avec le profil '{profile_name}'")
            parts.append(f"Score final: {final_score:.1f}/100 ({risk_level.upper()})")
            parts.append(f"Composante la plus élevée: {max_component[0]} ({max_component[1]:.1f})")
            parts.append(f"Composante la plus influente: {max_weighted[0]} ({max_weighted[1]:.1f})")
        else:
            parts.append(f"Score calculé avec le profil '{profile_name}'")

        if getattr(vuln, 'exploit_available', False) and getattr(vuln, 'exploit_public', False):
            parts.append("Exploit disponible et public - risque élevé")
        if raw_components.get('alert_intensity', 0) > 50:
            parts.append(f"Fort volume d'alertes sur cette cible ({raw_components['alert_intensity']:.0f}%)")
        if raw_components.get('asset_criticality', 0) > 70:
            parts.append(f"Actif critique (criticité: {raw_components['asset_criticality']:.0f}%)")
        if raw_components.get('age_score', 0) > 50:
            parts.append("Vulnérabilité ancienne (âge > 6 mois)")
        if raw_components.get('business_impact', 0) > 70:
            parts.append(f"Impact métier élevé ({raw_components['business_impact']:.0f}%)")
        if raw_components.get('exposure_level', 0) > 70:
            parts.append(f"Actif exposé ({raw_components['exposure_level']:.0f}%)")

        return " | ".join(parts)

    # ========================================================================
    # Audit
    # ========================================================================
    def _log_audit(
        self,
        alert: Alert,
        vuln: Vulnerability,
        raw_components: Dict[str, float],
        weights: Dict[str, float],
        weighted_components: Dict[str, float],
        final_score: float,
        risk_level: str,
        justification: str,
        profile: Optional[RiskProfile],
    ) -> Dict[str, Any]:
        entry = {
            'id': str(uuid.uuid4()),
            'timestamp': datetime.now().isoformat(),
            'alert_id': getattr(alert, 'id', None),
            'vulnerability_id': getattr(vuln, 'id', None),
            'target_ip': vuln.asset_ip,
            'target_port': vuln.port,
            'profile_id': profile.id if profile else 'profile_default',
            'profile_name': profile.name if profile else 'Par défaut',
            'raw_components': {k: round(v, 1) for k, v in raw_components.items()},
            'weights_applied': {k: round(v, 2) for k, v in weights.items()},
            'weighted_components': {k: round(v, 1) for k, v in weighted_components.items()},
            'final_score': round(final_score, 1),
            'risk_level': risk_level,
            'justification': justification,
            'feedback': None,
        }
        self.audit_log.append(entry)
        if len(self.audit_log) > 1000:
            self.audit_log = self.audit_log[-1000:]
        return entry

    def _get_recommendation(self, risk_level: str, vuln: Vulnerability) -> str:
        solution = getattr(vuln, 'solution', '') or ''
        recommendations = {
            'critique': f"🔴 CRITIQUE : Appliquer le correctif immédiatement (48h) : {solution}".strip(),
            'eleve': f"🟠 ÉLEVÉ : Planifier la correction dans la semaine : {solution}".strip(),
            'moyen': f"🟡 MOYEN : Planifier la correction dans le mois : {solution}".strip(),
            'faible': f"🟢 FAIBLE : Corriger lors de la prochaine maintenance : {solution}".strip(),
            'tres_faible': "⚪ TRÈS FAIBLE : Surveillance passive",
        }
        return recommendations.get(risk_level, "Aucune action recommandée")

    # ========================================================================
    # API publique
    # ========================================================================
    def get_audit_log(self, limit: int = 100) -> List[Dict[str, Any]]:
        return self.audit_log[-limit:]

    def get_audit_by_risk(self, risk_id: str) -> List[Dict[str, Any]]:
        return [
            a for a in self.audit_log
            if a.get('alert_id') == risk_id or a.get('vulnerability_id') == risk_id
        ]

    def clear_audit_log(self):
        self.audit_log = []

    def get_stats(self) -> Dict[str, Any]:
        if not self.audit_log:
            return {
                'total_scorings': 0, 'avg_score': 0, 'max_score': 0,
                'min_score': 0, 'by_level': {}, 'profile_usage': {},
            }

        scores = [a['final_score'] for a in self.audit_log]
        by_level: Dict[str, int] = {}
        profile_usage: Dict[str, int] = {}

        for audit in self.audit_log:
            level = audit.get('risk_level', 'inconnu')
            by_level[level] = by_level.get(level, 0) + 1
            pname = audit.get('profile_name', 'Par défaut')
            profile_usage[pname] = profile_usage.get(pname, 0) + 1

        return {
            'total_scorings': len(self.audit_log),
            'avg_score': round(sum(scores) / len(scores), 1),
            'max_score': max(scores),
            'min_score': min(scores),
            'by_level': by_level,
            'profile_usage': profile_usage,
        }