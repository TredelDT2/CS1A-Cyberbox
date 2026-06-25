#!/usr/bin/env bash
# ╔══════════════════════════════════════════════╗
# ║  CyberBox — Démarrer le Worker               ║
# ║  bash start_worker.sh                        ║
# ╚══════════════════════════════════════════════╝
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"

if [ ! -d ".venv" ]; then
    echo "❌  Virtualenv introuvable — lance d'abord : sudo bash scripts/kali_setup.sh"
    exit 1
fi
source .venv/bin/activate

clear
echo ""
echo "  ╔══════════════════════════════════════════╗"
echo "  ║  🔷  CyberBox — Worker Celery             ║"
echo "  ╠══════════════════════════════════════════╣"
echo "  ║  Tâches  :  nmap  +  DNSDumpster          ║"
echo "  ║  Workers :  4 processus parallèles        ║"
echo "  ║                                           ║"
echo "  ║  Ctrl+C pour arrêter                      ║"
echo "  ╚══════════════════════════════════════════╝"
echo ""

celery -A app.tasks.celery_app worker --loglevel=info --concurrency=4
