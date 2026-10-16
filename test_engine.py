from providers import create_nad_provider, create_vm_provider, create_asset_provider
from engine.risk_engine import RiskEngine

# Création des providers
nad_provider = create_nad_provider()
vm_provider = create_vm_provider()
asset_provider = create_asset_provider()

# Création du moteur
engine = RiskEngine(nad_provider, vm_provider, asset_provider)

# Exécution
risks = engine.process()

print(f"Nombre de risques consolidés : {len(risks)}")
print()

for risk in risks[:3]:  # Afficher les 3 premiers
    print(f"--- RISK ---")
    print(f"Cible : {risk['target_ip']}:{risk['target_port']}")
    print(f"Service : {risk['service']}")
    print(f"Score : {risk['risk_score']} ({risk['risk_level']})")
    print(f"Alertes : {risk['total_alerts']}")
    print(f"CVEs : {risk['unique_cves']}")
    print(f"Recommandation : {risk['recommendation']}")
    print()

