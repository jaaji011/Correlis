"""
Providers Factory
"""

import logging
from typing import Optional

from config import (
    USE_MOCK_DATA,
    NAD_API_URL, NAD_USERNAME, NAD_PASSWORD, NAD_VERIFY_SSL,
    VM_API_URL, VM_USERNAME, VM_PASSWORD, VM_CLIENT_SECRET, VM_VERIFY_SSL,
    MOCK_ALERTS_FILE, MOCK_VULNS_FILE, MOCK_ASSETS_FILE,
)
from providers.base_provider import DataProvider
from providers.mock_nad_provider import MockNADProvider
from providers.mock_vm_provider import MockVMProvider
from providers.mock_asset_provider import MockAssetProvider

try:
    from providers.real_nad_provider import RealNADProvider
except ImportError:
    RealNADProvider = None

try:
    from providers.real_vm_provider import RealVMProvider
except ImportError:
    RealVMProvider = None

logger = logging.getLogger(__name__)


# ============================================================================
# NAD
# ============================================================================
def create_nad_provider() -> DataProvider:
    """
    Crée le provider NAD.

    Bascule sur le mock si :
      - USE_MOCK_DATA est True
      - ou le provider réel n'est pas importable
      - ou l'URL n'est pas configurée
    """
    if USE_MOCK_DATA or RealNADProvider is None or not NAD_API_URL:
        logger.info("🔧 NAD provider : MOCK")
        return MockNADProvider(MOCK_ALERTS_FILE)

    logger.info(f"🔗 NAD provider : RÉEL ({NAD_API_URL})")
    return RealNADProvider(
        base_url=NAD_API_URL,
        username=NAD_USERNAME,
        password=NAD_PASSWORD,
        verify_ssl=NAD_VERIFY_SSL,
    )


# ============================================================================
# VM
# ============================================================================
def create_vm_provider() -> DataProvider:
    """
    Crée le provider VM (MaxPatrol VM / MP10).

    Bascule sur le mock dans les mêmes conditions que NAD.
    """
    if USE_MOCK_DATA or RealVMProvider is None or not VM_API_URL:
        logger.info("🔧 VM provider : MOCK")
        return MockVMProvider(MOCK_VULNS_FILE)

    logger.info(f"🔗 VM provider : RÉEL ({VM_API_URL})")

    try:
        return RealVMProvider(
            base_url=VM_API_URL,
            username=VM_USERNAME,
            password=VM_PASSWORD,
            client_secret=VM_CLIENT_SECRET,
            verify_ssl=VM_VERIFY_SSL,
        )
    except TypeError:
        # Compat : ancienne signature sans client_secret
        logger.warning(
            "⚠️ RealVMProvider n'accepte pas client_secret → signature legacy"
        )
        return RealVMProvider(
            base_url=VM_API_URL,
            username=VM_USERNAME,
            password=VM_PASSWORD,
            verify_ssl=VM_VERIFY_SSL,
        )


# ============================================================================
# Assets
# ============================================================================
def create_asset_provider() -> DataProvider:
    """
    Crée le provider d'actifs.

    Toujours mocké pour l'instant (les actifs sont statiques dans le labo).
    """
    logger.info("🔧 Assets provider : MOCK")
    return MockAssetProvider(MOCK_ASSETS_FILE)