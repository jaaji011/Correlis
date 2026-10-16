"""
Aggregator : regroupe les corrélations par cible (IP:Port)
"""

from typing import List, Dict, Any, Optional
from collections import defaultdict
from datetime import datetime


class Aggregator:
    """
    Agrège les corrélations individuelles en risques consolidés.

    Ex : 5 corrélations sur 192.168.57.13:443 → 1 risque consolidé
    """

    LEVEL_ORDER = ['tres_faible', 'faible', 'moyen', 'eleve', 'critique']

    def aggregate(self, risks: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not risks:
            return []

        grouped = self._group_by_target(risks)

        aggregated = [
            self._aggregate_group(items)
            for items in grouped.values()
        ]

        return sorted(
            aggregated,
            key=lambda x: x.get('risk_score', 0),
            reverse=True,
        )

    # ========================================================================
    # Groupement
    # ========================================================================
    @staticmethod
    def _group_by_target(risks: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
        grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for r in risks:
            ip = r.get('target_ip', 'unknown')
            port = r.get('target_port', 0)
            grouped[f"{ip}:{port}"].append(r)
        return dict(grouped)

    # ========================================================================
    # Agrégation d'un groupe
    # ========================================================================
    def _aggregate_group(self, group: List[Dict[str, Any]]) -> Dict[str, Any]:
        if not group:
            return {}

        first = group[0]
        target_ip = first.get('target_ip', 'unknown')
        target_port = first.get('target_port', 0)

        # 🔧 ID stable basé sur IP:Port
        stable_id = f"RISK-{target_ip.replace('.', '-')}-{target_port}"

        # --- Collecte des alertes ---
        all_alerts: List[Dict[str, Any]] = []
        all_signatures: set = set()
        all_cves: set = set()
        all_services: set = set()
        all_asset_names: set = set()

        # Poids du meilleur score pour choisir la "carte de référence"
        best_item = max(group, key=lambda x: x.get('risk_score', 0))

        for item in group:
            all_alerts.append({
                'alert_id': item.get('alert_id'),
                'timestamp': item.get('timestamp'),
                'signature': item.get('signature'),
                'source_ip': item.get('source_ip'),
                'severity': item.get('severity'),
            })
            if item.get('signature'):
                all_signatures.add(item['signature'])
            if item.get('cve'):
                all_cves.add(item['cve'])
            if item.get('service'):
                all_services.add(item['service'])
            if item.get('asset_name'):
                all_asset_names.add(item['asset_name'])

        # --- Score ---
        scores = [float(i.get('risk_score', 0)) for i in group if i.get('risk_score') is not None]
        avg_score = round(sum(scores) / len(scores), 1) if scores else 0.0
        max_score = round(max(scores), 1) if scores else 0.0

        # --- Niveau max ---
        levels = [i.get('risk_level', 'tres_faible') for i in group]
        max_level = max(
            levels,
            key=lambda x: self.LEVEL_ORDER.index(x) if x in self.LEVEL_ORDER else 0,
        ) if levels else 'tres_faible'

        # --- Timestamps ---
        timestamps: List[datetime] = []
        for item in group:
            ts = item.get('timestamp')
            if ts:
                try:
                    timestamps.append(datetime.fromisoformat(ts.replace('Z', '+00:00')))
                except (ValueError, TypeError):
                    pass

        first_alert = min(timestamps) if timestamps else None
        last_alert = max(timestamps) if timestamps else None

        # --- Composantes (du meilleur item pour rester cohérent) ---
        components = best_item.get('components') or first.get('components') or {}
        weights_applied = best_item.get('weights_applied') or {}
        weighted_components = best_item.get('weighted_components') or {}

        # --- Recommandation consolidée ---
        recommendation = self._generate_recommendation(max_level, list(all_cves))

        return {
            'id': stable_id,
            'aggregated_id': f"AGG-{target_ip}-{target_port}",
            'target_ip': target_ip,
            'target_port': target_port,
            'service': ', '.join(sorted(all_services)) or first.get('service', 'unknown'),
            'asset_name': ', '.join(sorted(all_asset_names)) or first.get('asset_name', 'unknown'),
            'risk_score': avg_score,
            'max_score': max_score,
            'risk_level': max_level,
            'total_alerts': len(all_alerts),
            'unique_cves': sorted(all_cves),
            'unique_signatures': sorted(all_signatures),
            'alerts': all_alerts,
            'first_alert': first_alert.isoformat() if first_alert else None,
            'last_alert': last_alert.isoformat() if last_alert else None,
            'recommendation': recommendation,
            'components': components,
            'weights_applied': weights_applied,
            'weighted_components': weighted_components,
            'profile_used': best_item.get('profile_used', 'Par défaut'),
            'profile_id': best_item.get('profile_id', 'profile_default'),
            'justification': best_item.get('justification', ''),
        }

    # ========================================================================
    # Recommandation
    # ========================================================================
    @staticmethod
    def _generate_recommendation(risk_level: str, cves: List[str]) -> str:
        cve_list = ', '.join(cves[:3]) if cves else '—'
        cve_count = len(cves)

        recommendations = {
            'critique': f"🔴 CRITIQUE : {cve_count} vulnérabilité(s) critique(s). Appliquer les correctifs dans les 48h : {cve_list}",
            'eleve': f"🟠 ÉLEVÉ : {cve_count} vulnérabilité(s) élevée(s). Planifier la correction dans la semaine : {cve_list}",
            'moyen': f"🟡 MOYEN : {cve_count} vulnérabilité(s). Planifier la correction dans le mois : {cve_list}",
            'faible': f"🟢 FAIBLE : {cve_count} vulnérabilité(s). Corriger lors de la prochaine maintenance.",
            'tres_faible': "⚪ TRÈS FAIBLE : Surveillance passive.",
        }
        return recommendations.get(risk_level, "Aucune action recommandée")