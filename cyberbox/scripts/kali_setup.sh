#!/usr/bin/env bash
# =============================================================================
#  scripts/kali_setup.sh — Installation CyberBox sur Kali Linux
#  Testé sur Kali 2024.x (rolling)
# =============================================================================
set -e

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

info()    { echo -e "${CYAN}[→]${NC} $1"; }
success() { echo -e "${GREEN}[✓]${NC} $1"; }
warn()    { echo -e "${YELLOW}[!]${NC} $1"; }
error()   { echo -e "${RED}[✗]${NC} $1"; exit 1; }
banner()  { echo -e "\n${BOLD}${CYAN}$1${NC}\n$(printf '─%.0s' {1..50})"; }

# ─── 0. Root check ────────────────────────────────────────────────────────────
if [ "$EUID" -ne 0 ]; then
  error "Lance ce script en root : sudo bash scripts/kali_setup.sh"
fi

REAL_USER="${SUDO_USER:-$USER}"
REAL_HOME=$(eval echo "~$REAL_USER")
PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

# Corriger sudo "unable to resolve host" si le hostname manque dans /etc/hosts
HOSTNAME=$(hostname)
if ! grep -q "$HOSTNAME" /etc/hosts 2>/dev/null; then
    echo "127.0.1.1  $HOSTNAME" >> /etc/hosts
    info "Hostname '$HOSTNAME' ajouté à /etc/hosts"
fi

banner "🔷 CyberBox — Setup Kali Linux"
info "Projet : $PROJECT_DIR"
info "Utilisateur : $REAL_USER"

# ─── 1. Paquets système ───────────────────────────────────────────────────────
banner "1/6 · Paquets système"

apt-get update -qq
apt-get install -y --no-install-recommends \
    python3 python3-pip python3-venv python3-dev \
    postgresql postgresql-contrib \
    redis-server \
    nmap \
    spiderfoot \
    libxml2-dev \
    libxslt1-dev \
    libpq-dev \
    gcc \
    curl \
    git \
    2>/dev/null

success "Paquets installés"
NMAP_PATH=$(which nmap)
success "nmap détecté : $NMAP_PATH"

# ─── 2. PostgreSQL ────────────────────────────────────────────────────────────
banner "2/6 · PostgreSQL"

# Sur Kali, `service postgresql start` démarre le service systemd SANS démarrer
# le cluster. Il faut utiliser pg_ctlcluster directement.
PG_VERSION=$(pg_lsclusters -h 2>/dev/null | awk 'NR==1{print $1}')

if [ -z "$PG_VERSION" ]; then
    warn "Aucun cluster PostgreSQL trouvé — initialisation en cours..."
    PG_VERSION=$(ls /usr/lib/postgresql/ 2>/dev/null | sort -V | tail -1)
    if [ -z "$PG_VERSION" ]; then
        error "PostgreSQL non installé — relance le script depuis l'étape 1"
    fi
    pg_createcluster "$PG_VERSION" main
    success "Cluster PostgreSQL $PG_VERSION créé"
fi

# Démarrer via pg_ctlcluster (fiable sur Kali, contrairement à service postgresql start)
info "Démarrage cluster PostgreSQL $PG_VERSION..."
pg_ctlcluster "$PG_VERSION" main start 2>/dev/null || true

# Attendre que le socket soit prêt (jusqu'à 20s)
info "Attente socket PostgreSQL..."
for i in $(seq 1 20); do
    if su -c "pg_isready -q" postgres 2>/dev/null; then
        success "PostgreSQL opérationnel (v$PG_VERSION)"
        break
    fi
    sleep 1
    if [ "$i" -eq 20 ]; then
        error "PostgreSQL n'a pas démarré — diagnostic :\n  pg_lsclusters\n  tail -50 /var/log/postgresql/postgresql-${PG_VERSION}-main.log"
    fi
done

# Corriger le mismatch de collation (fréquent sur Kali après update glibc)
# Sans ça, CREATE DATABASE échoue sur template1
info "Mise à jour des collations système..."
su -c "psql -c \"ALTER DATABASE postgres  REFRESH COLLATION VERSION;\" 2>/dev/null" postgres || true
su -c "psql -c \"ALTER DATABASE template1 REFRESH COLLATION VERSION;\" 2>/dev/null" postgres || true
su -c "psql -c \"ALTER DATABASE template0 ALLOW_CONNECTIONS true;\" 2>/dev/null" postgres || true
su -c "psql -c \"ALTER DATABASE template0 REFRESH COLLATION VERSION;\" 2>/dev/null" postgres || true
su -c "psql -c \"ALTER DATABASE template0 ALLOW_CONNECTIONS false;\" 2>/dev/null" postgres || true

# Créer user + DB (idempotent)
su -c "psql -tc \"SELECT 1 FROM pg_roles WHERE rolname='cyberbox'\" | grep -q 1 || \
       psql -c \"CREATE USER cyberbox WITH PASSWORD 'cyberbox_kali_2024';\"" postgres

su -c "psql -tc \"SELECT 1 FROM pg_database WHERE datname='cyberbox'\" | grep -q 1 || \
       psql -c \"CREATE DATABASE cyberbox OWNER cyberbox;\"" postgres

success "Base de données 'cyberbox' prête"

# ─── 3. Redis ─────────────────────────────────────────────────────────────────
banner "3/6 · Redis"

service redis-server start
redis-cli ping | grep -q PONG && success "Redis opérationnel" || warn "Redis : vérifier le service"

# ─── 4. Virtualenv Python ─────────────────────────────────────────────────────
banner "4/6 · Python virtualenv"

cd "$PROJECT_DIR"

# Vérifier la version Python
PY_VERSION=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
info "Python détecté : $PY_VERSION"

# Supprimer un venv existant incompatible (évite les erreurs de rebuild)
if [ -d ".venv" ]; then
    warn "Suppression de l'ancien .venv pour repartir propre..."
    rm -rf .venv
fi

sudo -u "$REAL_USER" python3 -m venv .venv
sudo -u "$REAL_USER" .venv/bin/pip install --quiet --upgrade pip wheel setuptools
sudo -u "$REAL_USER" .venv/bin/pip install -r requirements.txt

success "Virtualenv et dépendances installés (Python $PY_VERSION)"

# ─── 5. Configuration .env ───────────────────────────────────────────────────
banner "5/6 · Configuration"

if [ ! -f "$PROJECT_DIR/.env" ]; then
    cp "$PROJECT_DIR/.env.example" "$PROJECT_DIR/.env"
    chown "$REAL_USER:$REAL_USER" "$PROJECT_DIR/.env"

    SECRET=$(python3 -c "import secrets; print(secrets.token_hex(32))")

    sed -i "s|postgresql+asyncpg://cyberbox:password@localhost|postgresql+asyncpg://cyberbox:cyberbox_kali_2024@localhost|g" "$PROJECT_DIR/.env"
    sed -i "s|postgresql+psycopg2://cyberbox:password@localhost|postgresql+psycopg2://cyberbox:cyberbox_kali_2024@localhost|g" "$PROJECT_DIR/.env"
    sed -i "s|change-me-in-production-use-openssl-rand-hex-32|$SECRET|g" "$PROJECT_DIR/.env"

    success ".env créé avec credentials Kali"
else
    warn ".env déjà présent — non modifié"
fi

# ─── 6. Migrations Alembic ───────────────────────────────────────────────────
banner "6/6 · Migrations DB"

cd "$PROJECT_DIR"

sudo -u "$REAL_USER" bash -c "
  cd $PROJECT_DIR
  source .venv/bin/activate
  # Appliquer les migrations existantes
  alembic upgrade head 2>/dev/null || true
  # Ajouter les nouvelles valeurs d'enum si manquantes
  python3 -c "
from app.database import sync_engine
from sqlalchemy import text
with sync_engine.connect() as conn:
    for tool in ['shodan','theharvester','amass','spiderfoot','opencti']:
        try:
            conn.execute(text(f\"ALTER TYPE scantool ADD VALUE IF NOT EXISTS \'{tool}\'\"))
            conn.commit()
        except Exception:
            conn.rollback()
    # Créer table settings si manquante
    conn.execute(text(\"\"\"
        CREATE TABLE IF NOT EXISTS settings (
            key VARCHAR(128) PRIMARY KEY, value TEXT DEFAULT '',
            label VARCHAR(255), category VARCHAR(64) DEFAULT 'general',
            is_secret BOOLEAN DEFAULT FALSE,
            updated_at TIMESTAMP WITHOUT TIME ZONE DEFAULT now()
        )
    \"\"\"))
    conn.commit()
print('[✓] DB mise à jour')
" 2>/dev/null || true
"

success "Schema DB initialisé"

# ─── Autostart services ───────────────────────────────────────────────────────
banner "Services au démarrage"

systemctl enable postgresql 2>/dev/null && success "PostgreSQL → autostart activé" || warn "systemctl non dispo (VM ?)"
systemctl enable redis-server 2>/dev/null && success "Redis → autostart activé" || true

# ─── Scripts de lancement ─────────────────────────────────────────────────────
banner "Raccourcis de lancement"

cat > "$PROJECT_DIR/scripts/start_api.sh" << 'EOF'
#!/usr/bin/env bash
cd "$(dirname "$0")/.."
# S'assurer que PostgreSQL est démarré via pg_ctlcluster
PG_VERSION=$(pg_lsclusters -h 2>/dev/null | awk 'NR==1{print $1}')
if [ -n "$PG_VERSION" ]; then
    sudo pg_ctlcluster "$PG_VERSION" main start 2>/dev/null || true
fi
sudo service redis-server start 2>/dev/null || true
source .venv/bin/activate
echo "[CyberBox] API → http://localhost:8000  |  Docs → http://localhost:8000/docs"
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
EOF

cat > "$PROJECT_DIR/scripts/start_worker.sh" << 'EOF'
#!/usr/bin/env bash
cd "$(dirname "$0")/.."
source .venv/bin/activate
echo "[CyberBox] Worker Celery démarré"
celery -A app.tasks.celery_app worker --loglevel=info --concurrency=4
EOF

cat > "$PROJECT_DIR/scripts/start_all.sh" << 'EOF'
#!/usr/bin/env bash
cd "$(dirname "$0")/.."

# Démarrer les services système
PG_VERSION=$(pg_lsclusters -h 2>/dev/null | awk 'NR==1{print $1}')
if [ -n "$PG_VERSION" ]; then
    sudo pg_ctlcluster "$PG_VERSION" main start 2>/dev/null || true
fi
sudo service redis-server start 2>/dev/null || true

if ! command -v tmux &>/dev/null; then
  echo "[!] tmux non installé — installe avec : sudo apt install tmux"
  echo "    Lance manuellement :"
  echo "    Terminal 1 : bash scripts/start_api.sh"
  echo "    Terminal 2 : bash scripts/start_worker.sh"
  exit 1
fi

tmux new-session -d -s cyberbox -n api    "bash scripts/start_api.sh"
tmux new-window  -t cyberbox    -n worker "bash scripts/start_worker.sh"
tmux attach -t cyberbox
EOF

chmod +x "$PROJECT_DIR/scripts/start_api.sh"
chmod +x "$PROJECT_DIR/scripts/start_worker.sh"
chmod +x "$PROJECT_DIR/scripts/start_all.sh"
chown "$REAL_USER:$REAL_USER" "$PROJECT_DIR/scripts/start_api.sh" \
                               "$PROJECT_DIR/scripts/start_worker.sh" \
                               "$PROJECT_DIR/scripts/start_all.sh"

success "Scripts de lancement créés"

# ─── Résumé final ─────────────────────────────────────────────────────────────
echo ""
echo -e "${BOLD}${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${BOLD}${GREEN}  ✅  CyberBox installé avec succès sur Kali !${NC}"
echo -e "${BOLD}${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo ""
echo -e "  ${BOLD}Option A — Tout lancer d'un coup (tmux) :${NC}"
echo -e "  ${CYAN}bash scripts/start_all.sh${NC}"
echo ""
echo -e "  ${BOLD}Option B — Terminaux séparés :${NC}"
echo -e "  Terminal 1 : ${CYAN}bash scripts/start_api.sh${NC}"
echo -e "  Terminal 2 : ${CYAN}bash scripts/start_worker.sh${NC}"
echo ""
echo -e "  ${BOLD}URLs :${NC}"
echo -e "  App  → ${CYAN}http://localhost:8000${NC}"
echo -e "  Docs → ${CYAN}http://localhost:8000/docs${NC}"
echo ""
echo -e "  ${BOLD}Credentials DB :${NC}"
echo -e "  User: cyberbox  |  Pass: cyberbox_kali_2024  |  DB: cyberbox"
echo ""
