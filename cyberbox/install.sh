#!/usr/bin/env bash
# =============================================================================
#  install.sh — Installation complète CyberBox sur Kali Linux
#  Usage : sudo bash install.sh
#  Idempotent : peut être relancé sans risque
# =============================================================================
set -euo pipefail

# ── Couleurs ──────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GRN='\033[0;32m'; YLW='\033[1;33m'
CYN='\033[0;36m'; BLD='\033[1m';    NC='\033[0m'

step()    { echo -e "\n${BLD}${CYN}[$((++STEP))/8]${NC} ${BLD}$1${NC}"; echo -e "${CYN}$(printf '─%.0s' {1..55})${NC}"; }
ok()      { echo -e "  ${GRN}✓${NC}  $1"; }
warn()    { echo -e "  ${YLW}⚠${NC}  $1"; }
fail()    { echo -e "  ${RED}✗${NC}  $1"; exit 1; }
info()    { echo -e "  ${CYN}→${NC}  $1"; }
STEP=0

# ── Vérifications préliminaires ───────────────────────────────────────────────
[ "$EUID" -eq 0 ] || fail "Lance avec sudo : sudo bash install.sh"

REAL_USER="${SUDO_USER:-$USER}"
REAL_HOME=$(eval echo "~$REAL_USER")
DIR="$(cd "$(dirname "$0")" && pwd)"

# Corriger /etc/hosts si hostname manquant
HOST=$(hostname)
grep -q "$HOST" /etc/hosts 2>/dev/null || echo "127.0.1.1  $HOST" >> /etc/hosts

echo ""
echo -e "${BLD}${CYN}╔══════════════════════════════════════════════════════╗${NC}"
echo -e "${BLD}${CYN}║           🔷  CyberBox — Installation                ║${NC}"
echo -e "${BLD}${CYN}╚══════════════════════════════════════════════════════╝${NC}"
echo -e "  Répertoire : ${CYN}$DIR${NC}"
echo -e "  Utilisateur: ${CYN}$REAL_USER${NC}"
echo ""

# ─── ÉTAPE 1 : Paquets système ────────────────────────────────────────────────
step "Paquets système (apt)"

apt-get update -qq 2>/dev/null

# Paquets de base
info "Installation des paquets de base..."
apt-get install -y --no-install-recommends \
    python3 python3-pip python3-venv python3-dev \
    postgresql postgresql-contrib \
    redis-server \
    tmux curl git gcc \
    libxml2-dev libxslt1-dev libpq-dev \
    2>/dev/null
ok "Paquets de base installés"

# Outils cyber natifs Kali
info "Installation des outils cyber Kali..."
apt-get install -y --no-install-recommends \
    nmap \
    spiderfoot \
    theharvester \
    amass \
    2>/dev/null || warn "Certains outils cyber non disponibles (non bloquant)"

# Vérifier quels outils sont dispo
for tool in nmap spiderfoot theHarvester amass; do
    bin=$(which "${tool,,}" 2>/dev/null || which "$tool" 2>/dev/null || echo "")
    if [ -n "$bin" ]; then ok "$tool → $bin"
    else warn "$tool non trouvé (installe manuellement si besoin)"; fi
done

# ─── ÉTAPE 2 : PostgreSQL ─────────────────────────────────────────────────────
step "PostgreSQL"

PG_VER=$(pg_lsclusters -h 2>/dev/null | awk 'NR==1{print $1}' || echo "")

if [ -z "$PG_VER" ]; then
    warn "Aucun cluster — création en cours..."
    PG_VER=$(ls /usr/lib/postgresql/ 2>/dev/null | sort -V | tail -1)
    [ -n "$PG_VER" ] || fail "PostgreSQL non installé"
    pg_createcluster "$PG_VER" main
    ok "Cluster PostgreSQL $PG_VER créé"
fi

info "Démarrage cluster PostgreSQL $PG_VER..."
pg_ctlcluster "$PG_VER" main start 2>/dev/null || true

# Attendre le socket
for i in $(seq 1 20); do
    su -c "pg_isready -q" postgres 2>/dev/null && break
    sleep 1
    [ "$i" -eq 20 ] && fail "PostgreSQL n'a pas démarré"
done
ok "PostgreSQL opérationnel (v$PG_VER)"

# Corriger les collations
for db in postgres template1; do
    su -c "psql -c \"ALTER DATABASE $db REFRESH COLLATION VERSION;\" 2>/dev/null" postgres || true
done

# Créer user et DB
su -c "psql -tc \"SELECT 1 FROM pg_roles WHERE rolname='cyberbox'\" | grep -q 1 || \
       psql -c \"CREATE USER cyberbox WITH PASSWORD 'cyberbox_kali_2024';\"" postgres
su -c "psql -tc \"SELECT 1 FROM pg_database WHERE datname='cyberbox'\" | grep -q 1 || \
       psql -c \"CREATE DATABASE cyberbox OWNER cyberbox;\"" postgres
ok "Base de données 'cyberbox' prête"

# ─── ÉTAPE 3 : Redis ──────────────────────────────────────────────────────────
step "Redis"

service redis-server start 2>/dev/null || true
sleep 1
redis-cli ping 2>/dev/null | grep -q PONG && ok "Redis opérationnel" || warn "Redis : vérifier le service"

# ─── ÉTAPE 4 : Virtualenv Python ──────────────────────────────────────────────
step "Virtualenv Python + dépendances (requirements.txt)"

cd "$DIR"
PY_VER=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
info "Python $PY_VER détecté"

# Recréer le venv proprement si nécessaire
if [ -d ".venv" ]; then
    VENV_PY=$(.venv/bin/python3 --version 2>/dev/null | awk '{print $2}' | cut -d. -f1,2 || echo "")
    if [ "$VENV_PY" != "$PY_VER" ]; then
        warn "venv Python $VENV_PY ≠ système $PY_VER — recréation..."
        rm -rf .venv
    else
        info "venv existant compatible (Python $VENV_PY)"
    fi
fi

[ -d ".venv" ] || sudo -u "$REAL_USER" python3 -m venv .venv

info "Mise à jour pip/wheel..."
sudo -u "$REAL_USER" .venv/bin/pip install --quiet --upgrade pip wheel setuptools 2>/dev/null

info "Installation des dépendances (requirements.txt)..."
sudo -u "$REAL_USER" .venv/bin/pip install -r requirements.txt \
    --quiet --no-warn-script-location 2>/dev/null \
    || sudo -u "$REAL_USER" .venv/bin/pip install -r requirements.txt --no-warn-script-location

# Vérifier les imports critiques
for pkg in fastapi sqlalchemy celery pycti shodan reportlab openpyxl; do
    .venv/bin/python3 -c "import ${pkg//-/_}" 2>/dev/null \
        && ok "$pkg importable" \
        || warn "$pkg non importable"
done

# ─── ÉTAPE 5 : Configuration .env ────────────────────────────────────────────
step "Configuration .env"

if [ ! -f "$DIR/.env" ]; then
    [ -f "$DIR/.env.example" ] && cp "$DIR/.env.example" "$DIR/.env" \
        || cat > "$DIR/.env" << 'ENVEOF'
DATABASE_URL=postgresql+asyncpg://cyberbox:cyberbox_kali_2024@localhost/cyberbox
SYNC_DATABASE_URL=postgresql+psycopg2://cyberbox:cyberbox_kali_2024@localhost/cyberbox
REDIS_URL=redis://localhost:6379/0
SECRET_KEY=PLACEHOLDER
SPIDERFOOT_URL=http://127.0.0.1:5001
SPIDERFOOT_API_KEY=
OPENCTI_URL=
OPENCTI_TOKEN=
SHODAN_KEY=
VIRUSTOTAL_KEY=
ABUSEIPDB_KEY=
ENVEOF

    chown "$REAL_USER:$REAL_USER" "$DIR/.env"
    SECRET=$(python3 -c "import secrets; print(secrets.token_hex(32))")
    sed -i "s|PLACEHOLDER|$SECRET|g" "$DIR/.env"
    sed -i "s|cyberbox:password@|cyberbox:cyberbox_kali_2024@|g" "$DIR/.env"
    ok ".env créé"
else
    ok ".env déjà présent — non modifié"
fi

info "Chemin .env : $DIR/.env"

# ─── ÉTAPE 6 : Migrations DB ──────────────────────────────────────────────────
step "Migrations base de données"

cd "$DIR"

sudo -u "$REAL_USER" bash << MIGEOF
cd "$DIR"
source .venv/bin/activate

# Alembic migrations
echo "  → Alembic upgrade head..."
alembic upgrade head 2>/dev/null || alembic revision --autogenerate -m 'init' 2>/dev/null && alembic upgrade head 2>/dev/null || true

# Convertir les colonnes enum en VARCHAR + créer table settings
python3 - << 'PYEOF'
import sys
sys.path.insert(0, '.')
try:
    from app.database import sync_engine
    from sqlalchemy import text
    with sync_engine.connect() as conn:
        # Convertir colonnes enum → varchar (évite problèmes de casse SQLAlchemy)
        migrations = [
            "ALTER TABLE scans ALTER COLUMN tool   TYPE varchar(64) USING lower(tool::text)",
            "ALTER TABLE scans ALTER COLUMN status TYPE varchar(64) USING lower(status::text)",
            "ALTER TABLE alerts ALTER COLUMN severity       TYPE varchar(64) USING lower(severity::text)",
            "ALTER TABLE auto_mappings ALTER COLUMN severity TYPE varchar(64) USING lower(severity::text)",
            "ALTER TABLE open_ports ALTER COLUMN category   TYPE varchar(64) USING lower(category::text)",
            "ALTER TABLE dns_records ALTER COLUMN record_type TYPE varchar(16) USING lower(record_type::text)",
        ]
        for sql in migrations:
            try:
                conn.execute(text(sql))
                conn.commit()
            except Exception:
                conn.rollback()

        # Table settings
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS settings (
                key        VARCHAR(128) PRIMARY KEY,
                value      TEXT DEFAULT '',
                label      VARCHAR(255),
                category   VARCHAR(64) DEFAULT 'general',
                is_secret  BOOLEAN DEFAULT FALSE,
                updated_at TIMESTAMP WITHOUT TIME ZONE DEFAULT now()
            )
        """))
        conn.commit()
        print("  ✓  Schema DB finalisé")
except Exception as e:
    print(f"  ⚠  DB migration partielle : {e}")
PYEOF
MIGEOF

ok "Migrations appliquées"

# ─── ÉTAPE 7 : Scripts de lancement ──────────────────────────────────────────
step "Scripts de lancement"

# start_api.sh
cat > "$DIR/start_api.sh" << 'EOF'
#!/usr/bin/env bash
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"
PG_VER=$(pg_lsclusters -h 2>/dev/null | awk 'NR==1{print $1}')
[ -n "$PG_VER" ] && sudo pg_ctlcluster "$PG_VER" main start 2>/dev/null || true
sudo service redis-server start 2>/dev/null || true
source .venv/bin/activate
echo ""
echo "  ╔══════════════════════════════════════════╗"
echo "  ║  🔷  CyberBox — API FastAPI               ║"
echo "  ╠══════════════════════════════════════════╣"
echo "  ║  App   →  http://localhost:8000           ║"
echo "  ║  Docs  →  http://localhost:8000/docs      ║"
echo "  ║  Ctrl+C pour arrêter                      ║"
echo "  ╚══════════════════════════════════════════╝"
echo ""
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
EOF

# start_worker.sh
cat > "$DIR/start_worker.sh" << 'EOF'
#!/usr/bin/env bash
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"
source .venv/bin/activate
echo ""
echo "  ╔══════════════════════════════════════════╗"
echo "  ║  ⚙  CyberBox — Worker Celery             ║"
echo "  ╚══════════════════════════════════════════╝"
echo ""
celery -A app.tasks.celery_app worker --loglevel=info --concurrency=4
EOF

# start_all.sh
cat > "$DIR/start_all.sh" << 'EOF'
#!/usr/bin/env bash
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"

echo "🔷 CyberBox — Démarrage des services"
sudo -v

# Keepalive sudo (une seule demande de mot de passe)
while true; do sudo -n true; sleep 50; kill -0 "$$" 2>/dev/null || exit; done &

PG_VER=$(pg_lsclusters -h 2>/dev/null | awk 'NR==1{print $1}')
[ -n "$PG_VER" ] && sudo pg_ctlcluster "$PG_VER" main start 2>/dev/null || true
sudo service redis-server start 2>/dev/null || true

if ! command -v tmux &>/dev/null; then
    echo "  ⚠  tmux non installé : sudo apt install tmux"
    echo "  Lance manuellement :"
    echo "    bash start_api.sh     (terminal 1)"
    echo "    bash start_worker.sh  (terminal 2)"
    echo "    spiderfoot -l 127.0.0.1:5001  (terminal 3)"
    exit 1
fi

tmux kill-session -t cyberbox 2>/dev/null || true
sleep 0.2
tmux new-session  -d -s cyberbox -n "🌐 API"        "bash $DIR/start_api.sh;    read"
tmux new-window      -t cyberbox -n "⚙ Worker"      "bash $DIR/start_worker.sh; read"
tmux new-window      -t cyberbox -n "🕷 SpiderFoot" "echo ''; echo '  🕷  SpiderFoot'; spiderfoot -l 127.0.0.1:5001; read"
tmux select-window   -t cyberbox:0

clear
echo ""
echo "  ╔══════════════════════════════════════════╗"
echo "  ║  🔷  CyberBox — Tous services démarrés   ║"
echo "  ╠══════════════════════════════════════════╣"
echo "  ║  http://localhost:8000                   ║"
echo "  ║  SpiderFoot → http://127.0.0.1:5001      ║"
echo "  ╠══════════════════════════════════════════╣"
echo "  ║  Ctrl+B  0  → API                        ║"
echo "  ║  Ctrl+B  1  → Worker Celery               ║"
echo "  ║  Ctrl+B  2  → SpiderFoot                  ║"
echo "  ║  Ctrl+B  D  → Détacher (laisser actif)    ║"
echo "  ╚══════════════════════════════════════════╝"
echo ""
tmux attach -t cyberbox
EOF

chmod +x "$DIR/start_api.sh" "$DIR/start_worker.sh" "$DIR/start_all.sh"
chown "$REAL_USER:$REAL_USER" "$DIR/start_api.sh" "$DIR/start_worker.sh" "$DIR/start_all.sh"
ok "start_api.sh, start_worker.sh, start_all.sh créés"

# ─── ÉTAPE 8 : Services au démarrage ──────────────────────────────────────────
step "Autostart système"

systemctl enable postgresql 2>/dev/null && ok "PostgreSQL → autostart" || warn "systemctl non dispo"
systemctl enable redis-server 2>/dev/null && ok "Redis → autostart" || true

# ─── Résumé ───────────────────────────────────────────────────────────────────
echo ""
echo -e "${BLD}${GRN}╔══════════════════════════════════════════════════════╗${NC}"
echo -e "${BLD}${GRN}║       ✅  CyberBox installé avec succès !            ║${NC}"
echo -e "${BLD}${GRN}╚══════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "  ${BLD}Lancement (tout en une commande) :${NC}"
echo -e "  ${CYN}bash start_all.sh${NC}"
echo ""
echo -e "  ${BLD}Ou terminaux séparés :${NC}"
echo -e "  ${CYN}bash start_api.sh${NC}     ← Terminal 1"
echo -e "  ${CYN}bash start_worker.sh${NC}  ← Terminal 2"
echo -e "  ${CYN}spiderfoot -l 127.0.0.1:5001${NC}  ← Terminal 3"
echo ""
echo -e "  ${BLD}Application :${NC}"
echo -e "  ${CYN}http://localhost:8000${NC}"
echo ""
echo -e "  ${BLD}Configurer les API (OpenCTI, Shodan…) :${NC}"
echo -e "  ${CYN}nano $DIR/.env${NC}   ou via Paramètres & API dans l'interface"
echo ""
echo -e "  ${BLD}Credentials DB :${NC}"
echo -e "  User: cyberbox | Pass: cyberbox_kali_2024 | DB: cyberbox"
echo ""
