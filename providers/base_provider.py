"""
Interface abstraite pour tous les providers de données.

Règle d'or : un provider ne normalise PAS ses données.
Il expose le format BRUT de sa source (PT NAD, MaxPatrol VM, etc.).
La normalisation est la responsabilité du Correlator.
"""

from abc import ABC, abstractmethod
from typing import List, Dict, Any


class DataProvider(ABC):
    """Interface abstraite pour tous les providers."""

    @abstractmethod
    def get_alerts(self, **kwargs) -> List[Dict[str, Any]]:
        """
        Récupère la liste des alertes au FORMAT BRUT de la source.

        Exemples de formats attendus :
          - PT NAD   : { "flow_id", "src": {...}, "dst": {...}, "alert": {...} }
          - Générique: { "id", "target_ip", "target_port", "signature", ... }
        """
        pass

    @abstractmethod
    def get_vulnerabilities(self, **kwargs) -> List[Dict[str, Any]]:
        """
        Récupère la liste des vulnérabilités au FORMAT BRUT de la source.

        Exemples de formats attendus :
          - MaxPatrol VM (API)  : { "Host", "Host.@Vulners.CVEs", ... }
          - MaxPatrol VM (export): { "asset_ip", "cve", "cvss_score", ... }
        """
        pass

    @abstractmethod
    def get_assets(self, **kwargs) -> List[Dict[str, Any]]:
        """
        Récupère la liste des actifs (au moins : ip + criticality).
        """
        pass