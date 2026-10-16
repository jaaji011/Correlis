"""
Test du système de profils dynamiques
"""

from engine.profile_manager import ProfileManager
from engine.risk_engine import RiskEngine
from providers import create_nad_provider, create_vm_provider, create_asset_provider

def test_profiles():
    """Teste le système de profils"""
    
    print("=" * 60)
    print("TEST SYSTÈME DE PROFILS DYNAMIQUES")
    print("=" * 60)
    
    # 1. Initialisation
    pm = ProfileManager()
    print("\n📋 Profils disponibles:")
    for p in pm.get_all_profiles():
        active = "✅ ACTIF" if p.is_active else ""
        print(f"  - {p.name} ({p.id}) {active}")
    
    # 2. Profil actif
    active = pm.get_active_profile()
    print(f"\n📌 Profil actif: {active.name if active else 'Aucun'}")
    print(f"   Pondérations: {active.weights if active else 'N/A'}")
    
    # 3. Création d'un moteur
    print("\n🚀 Initialisation du RiskEngine...")
    engine = RiskEngine(
        create_nad_provider(),
        create_vm_provider(),
        create_asset_provider(),
        pm
    )
    
    # 4. Traitement avec le profil actif
    print("\n🔄 Traitement des risques...")
    risks = engine.process()
    print(f"✅ {len(risks)} risques générés")
    
    # 5. Afficher les premiers risques
    if risks:
        print("\n📊 Top 3 des risques:")
        for i, risk in enumerate(risks[:3]):
            print(f"\n  {i+1}. {risk['target_ip']}:{risk['target_port']}")
            print(f"     Score: {risk['risk_score']} ({risk['risk_level']})")
            print(f"     Profil utilisé: {risk.get('profile_used', 'N/A')}")
            if risk.get('justification'):
                print(f"     Justification: {risk['justification'][:100]}...")
    
    # 6. Changement de profil
    print("\n🔄 Changement vers le profil 'Finance'...")
    finance_profile = pm.get_profile('profile_finance')
    if finance_profile:
        pm.set_active_profile('profile_finance')
        engine.set_active_profile('profile_finance')
        print(f"✅ Profil actif: {pm.get_active_profile().name}")
        
        # Recalculer avec le nouveau profil
        print("\n🔄 Recalcul avec le profil Finance...")
        risks_finance = engine.process()
        if risks_finance:
            print(f"✅ {len(risks_finance)} risques générés")
            print(f"   Score du premier risque: {risks_finance[0]['risk_score']}")
            print(f"   Profil utilisé: {risks_finance[0].get('profile_used', 'N/A')}")
    
    # 7. Statistiques
    print("\n📊 Statistiques du scorer:")
    stats = engine.get_scorer_stats()
    print(f"  Total des scorings: {stats.get('total_scorings', 0)}")
    print(f"  Score moyen: {stats.get('avg_score', 0)}")
    print(f"  Répartition par niveau: {stats.get('by_level', {})}")
    print(f"  Utilisation des profils: {stats.get('profile_usage', {})}")
    
    # 8. Audit log
    print("\n📝 Journal d'audit (3 derniers):")
    for entry in engine.get_audit_log(3):
        print(f"  - {entry.get('profile_name')}: {entry.get('final_score')} ({entry.get('risk_level')})")
        print(f"    Justification: {entry.get('justification', '')[:800]}...")
    
    print("\n" + "=" * 60)
    print("✅ TEST TERMINÉ")
    print("=" * 60)

if __name__ == "__main__":
    test_profiles()
