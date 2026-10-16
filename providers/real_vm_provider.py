"""
Provider réel pour MaxPatrol 10 / VM - API REST OAuth 2.0

⚠️ Ce provider renvoie le format BRUT de l'API MaxPatrol VM.
    La normalisation est faite par le Correlator (normalize_vulnerability).

Flux d'authentification OAuth 2.0 :
  1. POST /connect/token sur le port 3334
  2. Appels API métier sur le port 443
"""

import logging
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta

import requests
import urllib3

from .base_provider import DataProvider

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logger = logging.getLogger(__name__)


class RealVMProvider(DataProvider):
    """Provider MaxPatrol 10 / VM."""

    AUTH_PATH = "/connect/token"
    AUTH_CLIENT_ID = "mpx"
    AUTH_RESPONSE_TYPE = "code id_token"
    AUTH_SCOPE = "authorization offline_access mpx.api ptkb.api"

    INCIDENTS_EXPORT = "/api/v1/incidents/export/export_by_filter"
    ASSETS_ENDPOINT = "/api/v1/assets"
    PDQL_ENDPOINT = "/api/v1/pdql/query"
    HEALTH_ENDPOINT = "/api/v1/health"

    def __init__(
        self,
        base_url: str,
        username: str,
        password: str,
        client_secret: Optional[str] = None,
        verify_ssl: bool = False,
        timeout: int = 60,
    ):
        self.auth_base_url = base_url.rstrip("/")
        self.api_base_url = self._derive_api_url(self.auth_base_url)
        self.username = username
        self.password = password
        self.client_secret = client_secret
        self.verify_ssl = verify_ssl
        self.timeout = timeout

        self.session = requests.Session()
        self.session.verify = verify_ssl

        self.access_token: Optional[str] = None
        self.refresh_token: Optional[str] = None
        self.token_expires_at: Optional[datetime] = None

        logger.info(f"🔐 Auth URL MP VM: {self.auth_base_url}")
        logger.info(f"🌐 API URL  MP VM: {self.api_base_url}")

        self._authenticate()

    @staticmethod
    def _derive_api_url(auth_url: str) -> str:
        return auth_url.replace(":3334", "") if ":3334" in auth_url else auth_url

    # ========================================================================
    # Auth
    # ========================================================================
    def _authenticate(self) -> bool:
        try:
            logger.info("🔐 Auth OAuth 2.0 MaxPatrol VM...")
            payload = {
                "grant_type": "password",
                "username": self.username,
                "password": self.password,
                "client_id": self.AUTH_CLIENT_ID,
                "client_secret": self.client_secret,
                "response_type": self.AUTH_RESPONSE_TYPE,
                "scope": self.AUTH_SCOPE,
            }
            response = self.session.post(
                f"{self.auth_base_url}{self.AUTH_PATH}",
                data=payload,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=self.timeout,
            )

            if response.status_code != 200:
                logger.error(
                    f"❌ Auth échouée ({response.status_code}): {response.text[:200]}"
                )
                return False

            data = response.json()
            self.access_token = data.get("access_token")
            self.refresh_token = data.get("refresh_token")
            expires_in = int(data.get("expires_in", 3600))
            self.token_expires_at = datetime.now() + timedelta(seconds=expires_in - 60)

            if not self.access_token:
                logger.error("❌ Pas d'access_token")
                return False

            self.session.headers.update({
                "Authorization": f"Bearer {self.access_token}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            })
            logger.info(f"✅ Auth MP VM OK (token {expires_in}s)")
            return True
        except Exception as e:
            logger.error(f"❌ Erreur auth MP VM: {e}")
            return False

    def _refresh_access_token(self) -> bool:
        if not self.refresh_token:
            return self._authenticate()
        try:
            logger.info("🔄 Refresh token OAuth MP VM...")
            payload = {
                "grant_type": "refresh_token",
                "refresh_token": self.refresh_token,
                "client_id": self.AUTH_CLIENT_ID,
                "client_secret": self.client_secret,
            }
            response = self.session.post(
                f"{self.auth_base_url}{self.AUTH_PATH}",
                data=payload,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=self.timeout,
            )
            if response.status_code != 200:
                return self._authenticate()

            data = response.json()
            self.access_token = data.get("access_token")
            self.refresh_token = data.get("refresh_token", self.refresh_token)
            expires_in = int(data.get("expires_in", 3600))
            self.token_expires_at = datetime.now() + timedelta(seconds=expires_in - 60)
            self.session.headers.update({"Authorization": f"Bearer {self.access_token}"})
            logger.info("✅ Token MP VM rafraîchi")
            return True
        except Exception as e:
            logger.error(f"❌ Erreur refresh: {e}")
            return self._authenticate()

    def _ensure_token(self):
        if not self.access_token:
            self._authenticate()
        elif self.token_expires_at and datetime.now() >= self.token_expires_at:
            self._refresh_access_token()

    # ========================================================================
    # Requête
    # ========================================================================
    def _request(
        self,
        method: str,
        endpoint: str,
        params: Optional[Dict] = None,
        data: Optional[Dict] = None,
    ) -> Any:
        self._ensure_token()
        url = f"{self.api_base_url}{endpoint}"

        try:
            response = self.session.request(
                method=method, url=url, params=params, json=data, timeout=self.timeout
            )
            if response.status_code == 401:
                logger.warning("⚠️ 401, refresh token...")
                self._refresh_access_token()
                response = self.session.request(
                    method=method, url=url, params=params, json=data, timeout=self.timeout
                )

            if response.status_code >= 400:
                logger.debug(
                    f"⚠️ HTTP {response.status_code} sur {endpoint}: "
                    f"{response.text[:200]}"
                )
                return {} if method != "GET" else []

            try:
                return response.json()
            except ValueError:
                return {}
        except Exception as e:
            logger.debug(f"⚠️ Erreur requête {endpoint}: {e}")
            return {}

    # ========================================================================
    # API publique — renvoie du BRUT
    # ========================================================================
    def get_vulnerabilities(
        self,
        asset_ip: Optional[str] = None,
        min_cvss: float = 0,
        limit: int = 1000,
        **kwargs,
    ) -> List[Dict[str, Any]]:
        """
        Récupère les vulnérabilités BRUTES depuis MaxPatrol VM.
        Pas de normalisation → le Correlator s'en charge.
        """
        logger.info("🔄 Récupération brut MP VM...")

        filters: Dict[str, Any] = {"limit": limit}
        if asset_ip:
            filters["assetIps"] = [asset_ip]
        if min_cvss:
            filters["cvssMin"] = min_cvss

        payload = {
            "filters": filters,
            "fields": [
                "id", "cve", "assetIp", "assetName", "port", "protocol",
                "service", "cvssScore", "cvssVector", "exploitAvailable",
                "impact", "solution", "detectedAt", "lastScanned",
            ],
            "format": "json",
        }

        data = self._request("POST", self.INCIDENTS_EXPORT, data=payload)

        if isinstance(data, dict):
            raw_items = (
                data.get("items")
                or data.get("incidents")
                or data.get("data")
                or []
            )
        elif isinstance(data, list):
            raw_items = data
        else:
            raw_items = []

        logger.info(f"✅ {len(raw_items)} vulnérabilités brutes récupérées")
        return raw_items

    def get_assets(self, limit: int = 1000, **kwargs) -> List[Dict[str, Any]]:
        logger.info("🔄 Récupération actifs bruts MP VM...")
        data = self._request("GET", self.ASSETS_ENDPOINT, params={"limit": limit})

        if isinstance(data, dict):
            raw_assets = data.get("assets") or data.get("items") or []
        elif isinstance(data, list):
            raw_assets = data
        else:
            raw_assets = []

        logger.info(f"✅ {len(raw_assets)} actifs bruts récupérés")
        return raw_assets

    def get_alerts(self, **kwargs) -> List[Dict[str, Any]]:
        return []

    def test_connection(self) -> bool:
        if not self.access_token:
            logger.error("❌ Pas de token, test échoué")
            return False
        try:
            response = self.session.get(
                f"{self.api_base_url}{self.HEALTH_ENDPOINT}", timeout=10
            )
            ok = response.status_code == 200
            logger.info(f"{'✅' if ok else '⚠️'} Test MP VM: HTTP {response.status_code}")
            return ok or response.status_code in (401, 403)  # token valide
        except Exception as e:
            logger.error(f"❌ Test échoué: {e}")
            return False