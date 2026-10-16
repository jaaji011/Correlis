"""
Script pour créer le premier administrateur
"""

import sys
import os

# Ajouter le dossier parent au path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from auth.database import init_db, get_db_context
from auth.service import AuthService
from auth.models import UserRole


def create_admin():
    print("=" * 60)
    print(" CRÉATION DU PREMIER ADMINISTRATEUR - CORRELIS")
    print("=" * 60)
    print()

    # Vérifier s'il y a déjà un admin
    with get_db_context() as db:
        users = AuthService.get_all_users(db)
        if users:
            print(f"⚠️  Il y a déjà {len(users)} utilisateur(s) en base :")
            for u in users:
                print(f"   - {u.username} ({u.role.value}, {u.status.value})")
            print()
            response = input("Voulez-vous quand même créer un nouvel admin ? (o/n) : ")
            if response.lower() != 'o':
                print("Annulé.")
                return

    # Saisie des informations
    print("Entrez les informations du nouvel administrateur :")
    print()

    username = input("  Nom d'utilisateur : ").strip()
    email = input("  Email : ").strip()
    full_name = input("  Nom complet : ").strip()
    password = input("  Mot de passe (min 12 car.) : ").strip()

    if not all([username, email, full_name, password]):
        print("\n❌ Tous les champs sont obligatoires")
        sys.exit(1)

    # Initialiser la base de données
    init_db()

    # Créer l'utilisateur
    with get_db_context() as db:
        success, user, error = AuthService.create_user(
            db=db,
            username=username,
            email=email,
            full_name=full_name,
            password=password,
            role=UserRole.ADMIN,
            created_by=None
        )

        if success:
            print()
            print("=" * 60)
            print("✅ ADMINISTRATEUR CRÉÉ AVEC SUCCÈS")
            print("=" * 60)
            print(f"   Nom d'utilisateur : {user.username}")
            print(f"   Email            : {user.email}")
            print(f"   Nom complet      : {user.full_name}")
            print(f"   Rôle             : {user.role.value}")
            print(f"   Statut           : {user.status.value}")
            print(f"   ID               : {user.id}")
            print()
            print("→ Connectez-vous sur http://localhost:8000/login")
        else:
            print(f"\n❌ Erreur : {error}")
            sys.exit(1)


if __name__ == "__main__":
    create_admin()