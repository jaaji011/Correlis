"""
Risk Engine : Orchestrateur du processus de corrélation

Architecture :
  Providers (mock ou réels) → format BRUT (PT NAD / MaxPatrol VM)
  RiskEngine → appelle Correlator.correlate_from_raw()
  Correlator → normalise → corrèle → renvoie des objets Alert/Vulnerability
  Scorer → score
  Aggregator → consolide par cible
"""

import logging
from typing import List, Dict, Any, Optional
from collections import defaultdict

from providers.base_provider import DataProvider
from engine.correlator import Correlator
from engine.scorer import Scorer
from engine.aggregator import Aggregator
from engine.profile_manager import ProfileManager

logger = logging.getLogger(__name__)


class RiskEngine:
    """
    Moteur principal qui orchestre tout le processus :

    1. Extraction brute des données (via les providers)
    2. Normalisation + Corrélation (via Correlator)
    3. Scoring contextualisé (via Scorer + ProfileManager)
    4. Agrégation par cible (via Aggregator)
    5. Retour des risques consolidés
    """

    def __init__(
        self,
        nad_provider: DataProvider,
        vm_provider: DataProvider,
        asset_provider: DataProvider,
        profile_manager: Optional[ProfileManager] = None,
    ):
        self.nad_provider = nad_provider
        self.vm_provider = vm_provider
        self.asset_provider = asset_provider

        self.profile_manager = profile_manager or ProfileManager()

        # Récupération de la criticité des actifs
        assets = asset_provider.get_assets() or []
        self.asset_criticality: Dict[str, int] = {
            a.get('ip'): a.get('criticality', 50)
            for a in assets
            if a.get('ip')
        }

        # Composants
        self.correlator = Correlator()
        self.scorer = Scorer(self.asset_criticality)
        self.aggregator = Aggregator()

        self.active_profile = self.profile_manager.get_active_profile()

        logger.info(
            f"✅ RiskEngine initialisé | profil actif: "
            f"{self.active_profile.name if self.active_profile else 'Aucun'} | "
            f"{len(self.asset_criticality)} actifs"
        )

    # ========================================================================
    # CYCLE COMPLET
    # ========================================================================
    def process(self, profile_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """
        Exécute le cycle complet : extraction → corrélation → scoring → agrégation.

        Args:
            profile_id: profil à utiliser (None → profil actif)

        Returns:
            Liste de risques consolidés et priorisés
        """
        # 1. Sélection du profil
        profile = None
        if profile_id:
            profile = self.profile_manager.get_profile(profile_id)
            if not profile:
                logger.warning(f"⚠️ Profil {profile_id} non trouvé → profil actif")
                profile = self.active_profile
        else:
            profile = self.active_profile

        if not profile:
            logger.warning("⚠️ Aucun profil actif → pondérations par défaut")

        # 2. Extraction BRUTE (formats natifs PT NAD / MaxPatrol VM)
        raw_alerts = self.nad_provider.get_alerts() or []
        raw_vulns = self.vm_provider.get_vulnerabilities() or []

        logger.info(
            f"📥 Données brutes : {len(raw_alerts)} alertes NAD, "
            f"{len(raw_vulns)} vulnérabilités VM"
        )

        if not raw_alerts or not raw_vulns:
            logger.warning("⚠️ Données vides → aucun risque à calculer")
            return []

        # 3. Corrélation (avec normalisation intégrée)
        correlations = self.correlator.correlate_from_raw(raw_alerts, raw_vulns)

        if not correlations:
            logger.info("ℹ️ Aucune corrélation trouvée")
            return []

        # 4. Comptage des alertes par cible (pour l'intensité)
        alert_counts = self._count_alerts_by_target(correlations)

        # 5. Scoring de chaque corrélation
        scored_risks: List[Dict[str, Any]] = []
        for corr in correlations:
            alert = corr['alert']
            vuln = corr['vulnerability']
            match_score = corr['match_score']

            key = f"{alert.target_ip}:{alert.target_port}"
            alert_count = alert_counts.get(key, 0)

            risk_data = self.scorer.calculate_risk_score(
                alert, vuln, alert_count, match_score, profile
            )

            # Traçabilité de l'usage du profil
            if profile:
                self.profile_manager.record_usage(profile.id, risk_data['risk_score'])

            # Métadonnées utiles pour l'agrégation
            risk_data.update({
                'alert_id': alert.id,
                'vulnerability_id': vuln.id,
                'target_ip': vuln.asset_ip,
                'target_port': vuln.port,
                'service': vuln.service,
                'asset_name': getattr(vuln, 'asset_name', ''),
                'cve': vuln.cve,
                'signature': alert.signature,
                'source_ip': getattr(alert, 'source_ip', None),
                'severity': getattr(alert, 'severity', None),
                'timestamp': alert.timestamp.isoformat() if alert.timestamp else None,
                'match_type': corr['match_type'],
            })

            scored_risks.append(risk_data)

        # 6. Agrégation par cible
        aggregated_risks = self.aggregator.aggregate(scored_risks)

        logger.info(f"✅ {len(aggregated_risks)} risques consolidés générés")
        return aggregated_risks

    # ========================================================================
    # Helpers
    # ========================================================================
    @staticmethod
    def _count_alerts_by_target(correlations: List[Dict[str, Any]]) -> Dict[str, int]:
        """
        Compte les alertes par cible (IP:Port).
        Basé sur les corrélations (donc sur les alertes déjà normalisées).
        """
        counts: Dict[str, int] = defaultdict(int)
        for corr in correlations:
            alert = corr['alert']
            key = f"{alert.target_ip}:{alert.target_port}"
            counts[key] += 1
        return dict(counts)

    # ========================================================================
    # API publique
    # ========================================================================
    def set_active_profile(self, profile_id: str) -> bool:
        success = self.profile_manager.set_active_profile(profile_id)
        if success:
            self.active_profile = self.profile_manager.get_active_profile()
            logger.info(
                f"✅ Profil actif changé: "
                f"{self.active_profile.name if self.active_profile else '?'}"
            )
        return success

    def get_audit_log(self, limit: int = 100) -> List[Dict[str, Any]]:
        return self.scorer.get_audit_log(limit)

    def get_scorer_stats(self) -> Dict[str, Any]:
        return self.scorer.get_stats()

    def get_profile_stats(self, profile_id: str) -> Dict[str, Any]:
        return self.profile_manager.get_profile_scores(profile_id)