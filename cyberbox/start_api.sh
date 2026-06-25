#!/usr/bin/env bash
# ╔══════════════════════════════════════════════╗
# ║  CyberBox — Démarrer l'API                   ║
# ║  bash start_api.sh                           ║
# ╚══════════════════════════════════════════════╝
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"

# Démarrer PostgreSQL
PG_VERSION=$(pg_lsclusters -h 2>/dev/null | awk 'NR==1{print $1}')
if [ -n "$PG_VERSION" ]; then
    sudo pg_ctlcluster "$PG_VERSION" main start 2>/dev/null || true
fi

# Démarrer Redis
sudo service redis-server start 2>/dev/null || true

# Activer le venv
if [ ! -d ".venv" ]; then
    echo "❌  Virtualenv introuvable — lance d'abord : sudo bash scripts/kali_setup.sh"
    exit 1
fi
source .venv/bin/activate

clear
echo ""
echo "  ╔══════════════════════════════════════════╗"
echo "  ║  🔷  CyberBox — API FastAPI               ║"
echo "  ╠══════════════════════════════════════════╣"
echo "  ║  App   →  http://localhost:8000           ║"
echo "  ║  Docs  →  http://localhost:8000/docs      ║"
echo "  ║                                           ║"
echo "  ║  Ctrl+C pour arrêter                      ║"
echo "  ╚══════════════════════════════════════════╝"
echo ""

uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
