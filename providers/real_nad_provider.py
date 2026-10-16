"""
Provider réel pour PT NAD - API REST v2

⚠️ Ce provider renvoie le format BRUT de l'API PT NAD.
    La normalisation est faite par le Correlator (normalize_alert).

    Le Correlator accepte :
      - format syslog PT NAD   : { src, dst, alert }
      - format API événements  : { source_ip, target_ip, ... } (plat)
"""

import logging
from typing import List, Dict, Any, Optional

import requests
import urllib3

from .base_provider import DataProvider

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logger = logging.getLogger(__name__)


class RealNADProvider(DataProvider):
    """Provider PT NAD (API REST v2)."""

    def __init__(
        self,
        base_url: str,
        username: str,
        password: str,
        verify_ssl: bool = False,
    ):
        self.base_url = base_url.rstrip('/')
        self.username = username
        self.password = password
        self.verify_ssl = verify_ssl

        self.session = requests.Session()
        self.session.verify = verify_ssl

        self.session_id: Optional[str] = None
        self.csrf_token: Optional[str] = None

        self._authenticate()

    # ========================================================================
    # Auth
    # ========================================================================
    def _authenticate(self):
        logger.info(f"🔐 Auth PT NAD: {self.base_url}")
        try:
            response = self.session.post(
                f"{self.base_url}/api/v2/auth/login",
                json={"username": self.username, "password": self.password},
                timeout=30,
            )
            if response.status_code != 200:
                raise Exception(
                    f"Auth échouée ({response.status_code}): {response.text[:200]}"
                )

            self.csrf_token = response.cookies.get('csrftoken')
            self.session_id = response.cookies.get('sessionid')

            if not self.session_id:
                raise Exception("Pas de sessionid reçu")

            logger.info("✅ Auth PT NAD réussie")
        except requests.exceptions.ConnectionError:
            logger.error(f"❌ Connexion impossible à {self.base_url}")
            raise
        except Exception as e:
            logger.error(f"❌ Erreur d'auth: {e}")
            raise

    def _request(
        self,
        method: str,
        endpoint: str,
        params: Optional[Dict] = None,
        data: Optional[Dict] = None,
    ) -> Dict:
        url = f"{self.base_url}{endpoint}"
        try:
            response = self.session.request(
                method=method, url=url, params=params, json=data, timeout=30
            )
            if response.status_code == 200:
                try:
                    return response.json()
                except ValueError:
                    return {}
            if response.status_code == 401:
                logger.warning("⚠️ Session expirée, reconnexion...")
                self._authenticate()
                return self._request(method, endpoint, params, data)
            logger.debug(f"⚠️ HTTP {response.status_code} sur {endpoint}")
            return {}
        except requests.exceptions.Timeout:
            logger.error(f"⏱️ Timeout sur {url}")
            return {}
        except Exception as e:
            logger.debug(f"⚠️ Erreur: {e}")
            return {}

    # ========================================================================
    # API publique — renvoie du BRUT
    # ========================================================================
    def get_alerts(
        self,
        limit: int = 1000,
        from_timestamp: Optional[str] = None,
        to_timestamp: Optional[str] = None,
        severity: Optional[str] = None,
        target_ip: Optional[str] = None,
        alert_type: Optional[str] = None,
        **kwargs,
    ) -> List[Dict[str, Any]]:
        """
        Récupère les alertes/événements BRUTS depuis PT NAD.
        Pas de normalisation ici → c'est le Correlator qui traduit.
        """
        params: Dict[str, Any] = {'limit': limit}
        if from_timestamp:
            params['from'] = from_timestamp
        if to_timestamp:
            params['to'] = to_timestamp
        if severity:
            params['severity'] = severity
        if target_ip:
            params['target_ip'] = target_ip
        if alert_type:
            params['type'] = alert_type

        endpoints = [
            '/api/v2/events',
            '/api/v2/alerts',
            '/api/v1/events',
            '/api/v1/alerts',
        ]

        data: Dict = {}
        for endpoint in endpoints:
            data = self._request('GET', endpoint, params=params)
            if data and (data.get('events') or data.get('alerts')):
                logger.info(f"✅ Données récupérées sur {endpoint}")
                break

        raw = data.get('events') or data.get('alerts') or []
        logger.info(f"✅ {len(raw)} alertes brutes reçues de PT NAD")
        return raw

    def get_vulnerabilities(self, **kwargs) -> List[Dict[str, Any]]:
        return []

    def get_assets(self, **kwargs) -> List[Dict[str, Any]]:
        return []

    def test_connection(self) -> bool:
        try:
            response = self.session.get(
                f"{self.base_url}/api/v2/auth/current", timeout=10
            )
            ok = response.status_code == 200
            logger.info(
                f"{'✅' if ok else '⚠️'} Test PT NAD: HTTP {response.status_code}"
            )
            return ok
        except Exception as e:
            logger.error(f"❌ Test échoué: {e}")
            return False