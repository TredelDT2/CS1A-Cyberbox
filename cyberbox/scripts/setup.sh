#!/usr/bin/env bash
# scripts/setup.sh — Installation complète de CyberBox en local
set -e

echo "🔷 CyberBox — Setup"
echo "────────────────────────────────────"

# 1. Venv
if [ ! -d ".venv" ]; then
  echo "→ Création du virtualenv..."
  python3 -m venv .venv
fi
source .venv/bin/activate

# 2. Dépendances
echo "→ Installation des dépendances..."
pip install --quiet --upgrade pip
pip install --quiet -r requirements.txt

# 3. .env
if [ ! -f ".env" ]; then
  cp .env.example .env
  SECRET=$(python3 -c "import secrets; print(secrets.token_hex(32))")
  sed -i "s/change-me-in-production-use-openssl-rand-hex-32/$SECRET/" .env
  echo "→ .env créé avec SECRET_KEY générée"
else
  echo "→ .env déjà présent, ignoré"
fi

# 4. DB
echo "→ Migrations Alembic..."
alembic revision --autogenerate -m "init" 2>/dev/null || true
alembic upgrade head

echo ""
echo "✅ Setup terminé !"
echo ""
echo "Lancer l'API :"
echo "  source .venv/bin/activate"
echo "  uvicorn app.main:app --reload"
echo ""
echo "Lancer le worker Celery (autre terminal) :"
echo "  celery -A app.tasks.celery_app worker --loglevel=info"
