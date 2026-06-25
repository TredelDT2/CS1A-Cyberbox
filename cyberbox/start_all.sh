#!/usr/bin/env bash
# CyberBox — Lancer tous les services
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"

# Demander le mot de passe sudo UNE SEULE FOIS au début
echo "🔷 CyberBox — Démarrage des services"
sudo -v
# Garder sudo actif en arrière-plan pendant le script
while true; do sudo -n true; sleep 50; kill -0 "$$" || exit; done 2>/dev/null &

# Services système
PG_VERSION=$(pg_lsclusters -h 2>/dev/null | awk 'NR==1{print $1}')
[ -n "$PG_VERSION" ] && sudo pg_ctlcluster "$PG_VERSION" main start 2>/dev/null || true
sudo service redis-server start 2>/dev/null || true

if ! command -v tmux &>/dev/null; then
    echo "  tmux non installé : sudo apt install tmux"
    echo "  Lance manuellement :"
    echo "    bash start_api.sh     (terminal 1)"
    echo "    bash start_worker.sh  (terminal 2)"
    echo "    spiderfoot -l 127.0.0.1:5001  (terminal 3)"
    exit 1
fi

tmux kill-session -t cyberbox 2>/dev/null || true
sleep 0.3

tmux new-session  -d -s cyberbox -n "API"        "bash $DIR/start_api.sh;    read"
tmux new-window      -t cyberbox -n "Worker"     "bash $DIR/start_worker.sh; read"
tmux new-window      -t cyberbox -n "SpiderFoot" "echo '🕷 SpiderFoot'; spiderfoot -l 127.0.0.1:5001; read"
tmux select-window   -t cyberbox:0

clear
echo ""
echo "  ╔══════════════════════════════════════════╗"
echo "  ║  🔷  CyberBox — Démarré                   ║"
echo "  ╠══════════════════════════════════════════╣"
echo "  ║  http://localhost:8000                    ║"
echo "  ║  SpiderFoot → http://127.0.0.1:5001       ║"
echo "  ╠══════════════════════════════════════════╣"
echo "  ║  Ctrl+B  0  → API                         ║"
echo "  ║  Ctrl+B  1  → Worker                      ║"
echo "  ║  Ctrl+B  2  → SpiderFoot                  ║"
echo "  ║  Ctrl+B  D  → Détacher                    ║"
echo "  ╚══════════════════════════════════════════╝"
echo ""

tmux attach -t cyberbox
