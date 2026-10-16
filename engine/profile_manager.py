"""
Gestionnaire de profils de risque
"""

import json
import logging
from typing import List, Dict, Optional, Any
from pathlib import Path
from datetime import datetime

from models.profile import RiskProfile, ProfileType, IndustrySector, ScoringAudit

logger = logging.getLogger(__name__)


class ProfileManager:
    """
    Gestionnaire des profils de risque
    
    Responsabilités :
    - Charger/sauvegarder les profils
    - Créer, mettre à jour, supprimer des profils
    - Valider les pondérations
    - Fournir le profil actif
    """
    
    def __init__(self, storage_file: str = "data/profiles.json"):
        """
        Initialise le gestionnaire de profils
        
        Args:
            storage_file: Chemin vers le fichier de stockage
        """
        self.storage_file = Path(storage_file)
        self.profiles: Dict[str, RiskProfile] = {}
        self.active_profile_id: Optional[str] = None
        
        # Charger les profils
        self._load_profiles()
        
        # Si aucun profil actif, définir le défaut
        if not self.active_profile_id:
            self._set_default_active()
    
    def _load_profiles(self):
        """
        Charge les profils depuis le fichier de stockage
        """
        if not self.storage_file.exists():
            logger.warning(f"Fichier de profils non trouvé: {self.storage_file}")
            self._create_default_profiles()
            return
        
        try:
            with open(self.storage_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            for profile_data in data.get('profiles', []):
                profile = RiskProfile.from_dict(profile_data)
                self.profiles[profile.id] = profile
                
                if profile_data.get('is_active', False):
                    self.active_profile_id = profile.id
            
            logger.info(f"✅ {len(self.profiles)} profils chargés")
            self._ensure_default_profiles()
            
        except Exception as e:
            logger.error(f"Erreur lors du chargement des profils: {e}")
            self._create_default_profiles()
    
    def _create_default_profiles(self) -> List[RiskProfile]:
        """
        Crée les profils par défaut avec les nouvelles composantes
        """
        profiles = self._get_default_profiles()
        
        for profile in profiles:
            self.profiles[profile.id] = profile
        
        self.active_profile_id = "profile_default"
        self._save_profiles()
        logger.info(f"✅ {len(profiles)} profils par défaut créés")
        
        return profiles
    
    def _get_default_profiles(self) -> List[RiskProfile]:
        """
        Retourne les profils par défaut avec les nouvelles pondérations
        """
        now = datetime.now()
        
        # Profil par défaut
        default = RiskProfile(
            id="profile_default",
            name="Par défaut",
            description="Profil standard avec pondérations équilibrées",
            profile_type=ProfileType.SYSTEM,
            sector=IndustrySector.DEFAULT,
            weights={
                'cvss_score': 0.20,
                'exploit_score': 0.15,
                'alert_intensity': 0.20,
                'asset_criticality': 0.15,
                'age_score': 0.10,
                'match_weight': 0.10,
                'business_impact': 0.05,
                'exposure_level': 0.05
            },
            is_active=True,
            is_system=True,
            created_at=now,
            updated_at=now
        )
        
        # Profil Finance - accent sur l'impact métier
        finance = RiskProfile(
            id="profile_finance",
            name="Finance",
            description="Profil pour le secteur financier - accent sur l'impact métier et la criticité",
            profile_type=ProfileType.SYSTEM,
            sector=IndustrySector.FINANCE,
            weights={
                'cvss_score': 0.18,
                'exploit_score': 0.15,
                'alert_intensity': 0.15,
                'asset_criticality': 0.20,
                'age_score': 0.08,
                'match_weight': 0.05,
                'business_impact': 0.12,
                'exposure_level': 0.07
            },
            is_active=False,
            is_system=True,
            created_at=now,
            updated_at=now
        )
        
        # Profil Industrie - accent sur l'exposition et les alertes
        industry = RiskProfile(
            id="profile_industry",
            name="Industrie",
            description="Profil pour le secteur industriel - accent sur l'exposition et les alertes",
            profile_type=ProfileType.SYSTEM,
            sector=IndustrySector.INDUSTRY,
            weights={
                'cvss_score': 0.18,
                'exploit_score': 0.18,
                'alert_intensity': 0.22,
                'asset_criticality': 0.10,
                'age_score': 0.08,
                'match_weight': 0.05,
                'business_impact': 0.07,
                'exposure_level': 0.12
            },
            is_active=False,
            is_system=True,
            created_at=now,
            updated_at=now
        )
        
        # Profil Administration - accent sur l'âge
        admin = RiskProfile(
            id="profile_administration",
            name="Administration",
            description="Profil pour l'administration publique - accent sur l'âge des vulnérabilités",
            profile_type=ProfileType.SYSTEM,
            sector=IndustrySector.ADMINISTRATION,
            weights={
                'cvss_score': 0.18,
                'exploit_score': 0.13,
                'alert_intensity': 0.13,
                'asset_criticality': 0.18,
                'age_score': 0.22,
                'match_weight': 0.05,
                'business_impact': 0.06,
                'exposure_level': 0.05
            },
            is_active=False,
            is_system=True,
            created_at=now,
            updated_at=now
        )
        
        return [default, finance, industry, admin]
    
    def _ensure_default_profiles(self):
        """
        Vérifie que les profils par défaut existent
        """
        default_ids = ['profile_default', 'profile_finance', 'profile_industry', 'profile_administration']
        existing_ids = set(self.profiles.keys())
        
        for profile_id in default_ids:
            if profile_id not in existing_ids:
                logger.info(f"Profil manquant: {profile_id}, création...")
                for default in self._get_default_profiles():
                    if default.id == profile_id and default.id not in self.profiles:
                        self.profiles[default.id] = default
        
        self._save_profiles()
    
    def _set_default_active(self):
        """
        Définit le profil par défaut comme actif
        """
        if "profile_default" in self.profiles:
            self.active_profile_id = "profile_default"
            self.profiles["profile_default"].is_active = True
            self._save_profiles()
            logger.info(f"✅ Profil actif: {self.active_profile_id}")
    
    def _save_profiles(self):
        """
        Sauvegarde les profils dans le fichier de stockage
        """
        try:
            self.storage_file.parent.mkdir(parents=True, exist_ok=True)
            
            data = {
                'profiles': [p.to_dict() for p in self.profiles.values()],
                'active_profile_id': self.active_profile_id,
                'last_updated': datetime.now().isoformat()
            }
            
            with open(self.storage_file, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            
            logger.info(f"✅ {len(self.profiles)} profils sauvegardés")
            
        except Exception as e:
            logger.error(f"Erreur lors de la sauvegarde des profils: {e}")
    
    def get_profile(self, profile_id: str) -> Optional[RiskProfile]:
        return self.profiles.get(profile_id)
    
    def get_active_profile(self) -> Optional[RiskProfile]:
        if self.active_profile_id:
            return self.profiles.get(self.active_profile_id)
        return None
    
    def get_all_profiles(self) -> List[RiskProfile]:
        return list(self.profiles.values())
    
    def get_system_profiles(self) -> List[RiskProfile]:
        return [p for p in self.profiles.values() if p.is_system]
    
    def get_custom_profiles(self) -> List[RiskProfile]:
        return [p for p in self.profiles.values() if not p.is_system]
    
    def create_profile(self, name: str, description: str, weights: Dict[str, float],
                       sector: str = "default", created_by: str = None) -> RiskProfile:
        if abs(sum(weights.values()) - 1.0) > 0.001:
            raise ValueError(f"Les pondérations doivent totaliser 1.0 (actuel: {sum(weights.values())})")
        
        profile = RiskProfile(
            name=name,
            description=description,
            profile_type=ProfileType.CUSTOM,
            sector=IndustrySector(sector),
            weights=weights,
            is_active=False,
            is_system=False,
            created_by=created_by
        )
        
        self.profiles[profile.id] = profile
        self._save_profiles()
        
        logger.info(f"✅ Profil créé: {profile.id} - {profile.name}")
        return profile
    
    def update_profile(self, profile_id: str, updates: Dict[str, Any]) -> Optional[RiskProfile]:
        profile = self.profiles.get(profile_id)
        if not profile:
            logger.warning(f"Profil non trouvé: {profile_id}")
            return None
        
        if profile.is_system and 'weights' in updates:
            raise ValueError("Les profils système ne peuvent pas être modifiés")
        
        if 'name' in updates:
            profile.name = updates['name']
        if 'description' in updates:
            profile.description = updates['description']
        if 'weights' in updates:
            if abs(sum(updates['weights'].values()) - 1.0) > 0.001:
                raise ValueError(f"Les pondérations doivent totaliser 1.0")
            profile.weights = updates['weights']
        if 'is_active' in updates:
            profile.is_active = updates['is_active']
        
        profile.updated_at = datetime.now()
        self._save_profiles()
        
        logger.info(f"✅ Profil mis à jour: {profile_id}")
        return profile
    
    def delete_profile(self, profile_id: str) -> bool:
        profile = self.profiles.get(profile_id)
        if not profile:
            return False
        
        if profile.is_system:
            raise ValueError("Les profils système ne peuvent pas être supprimés")
        
        if profile_id == self.active_profile_id:
            raise ValueError("Impossible de supprimer le profil actif")
        
        del self.profiles[profile_id]
        self._save_profiles()
        
        logger.info(f"✅ Profil supprimé: {profile_id}")
        return True
    
    def set_active_profile(self, profile_id: str) -> bool:
        if profile_id not in self.profiles:
            logger.warning(f"Profil non trouvé: {profile_id}")
            return False
        
        if self.active_profile_id:
            old_profile = self.profiles.get(self.active_profile_id)
            if old_profile:
                old_profile.is_active = False
        
        self.profiles[profile_id].is_active = True
        self.active_profile_id = profile_id
        self._save_profiles()
        
        logger.info(f"✅ Profil actif: {profile_id}")
        return True
    
    def get_profile_scores(self, profile_id: str) -> Dict[str, float]:
        return {
            'usage_count': self.profiles.get(profile_id, RiskProfile()).usage_count,
            'avg_score': self.profiles.get(profile_id, RiskProfile()).avg_score_generated
        }
    
    def record_usage(self, profile_id: str, score: float):
        profile = self.profiles.get(profile_id)
        if profile:
            profile.usage_count += 1
            total = profile.avg_score_generated * (profile.usage_count - 1) + score
            profile.avg_score_generated = total / profile.usage_count
            self._save_profiles()
    
    def get_available_sectors(self) -> List[str]:
        return [s.value for s in IndustrySector]
