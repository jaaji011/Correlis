import json
from typing import List, Dict, Any, Optional
from .base_provider import DataProvider

class MockAssetProvider(DataProvider):
    """Simule les données des actifs"""
    
    def __init__(self, data_file: str = "data/mock_assets.json"):
        self.data_file = data_file
        self.assets = self._load_data()
    
    def _load_data(self) -> List[Dict[str, Any]]:
        try:
            with open(self.data_file, 'r') as f:
                data = json.load(f)
                return data.get('assets', [])
        except (FileNotFoundError, json.JSONDecodeError):
            return [
                {
                    "ip": "192.168.57.10",
                    "name": "serveur-windows-prod",
                    "type": "serveur_production",
                    "criticality": 80,
                    "owner": "Team Infra",
                    "description": "Serveur Windows avec services SMB",
                    "tags": ["windows", "smb", "critique"]
                }
            ]
    
    def get_assets(self, **kwargs) -> List[Dict[str, Any]]:
        return self.assets
    
    def get_asset_by_ip(self, ip: str) -> Optional[Dict[str, Any]]:
        for asset in self.assets:
            if asset['ip'] == ip:
                return asset
        return None
    
    def get_asset_criticality(self, ip: str) -> int:
        asset = self.get_asset_by_ip(ip)
        return asset.get('criticality', 50) if asset else 50
    
    def get_alerts(self, **kwargs) -> List[Dict[str, Any]]:
        return []
    
    def get_vulnerabilities(self, **kwargs) -> List[Dict[str, Any]]:
        return []
