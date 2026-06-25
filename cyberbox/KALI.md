# CyberBox sur Kali Linux

## Installation en une commande

```bash
unzip cyberbox_kali.zip && cd cyberbox_final
sudo bash scripts/kali_setup.sh
```

## Ce que fait le script automatiquement

| Étape | Action |
|-------|--------|
| Paquets système | `python3`, `postgresql`, `redis`, `nmap`, `libpq-dev` |
| PostgreSQL | Démarre le service, crée user + DB `cyberbox` |
| Redis | Démarre le service broker Celery |
| Virtualenv | Crée `.venv/` et installe `requirements.txt` |
| `.env` | Copie `.env.example`, génère `SECRET_KEY`, adapte les URLs |
| Alembic | Génère + applique la migration initiale |
| Scripts | Crée `start_api.sh`, `start_worker.sh`, `start_all.sh` |

## Spécificités Kali

### nmap — permissions root
nmap a besoin de privileges root pour les scans SYN (`-sS`).  
Deux options :

```bash
# Option 1 — lancer l'API en root (simple, déconseillé en prod)
sudo bash scripts/start_api.sh

# Option 2 — setuid sur nmap (recommandé)
sudo chmod u+s $(which nmap)
```

### pip — pas de --break-system-packages
Le script utilise un **virtualenv** (`.venv/`) pour éviter les conflits avec les
paquets système Kali. Ne jamais faire `pip install` en dehors du venv.

### WeasyPrint (PDF)
WeasyPrint est complexe à compiler sur Kali. On l'installe via apt :

```bash
sudo apt install python3-weasyprint libpango-1.0-0 libpangoft2-1.0-0
```

Ou on utilise `reportlab` (déjà dans `requirements.txt`) comme alternative légère.

### PostgreSQL sur Kali
Sur Kali, PostgreSQL ne démarre pas automatiquement :

```bash
sudo service postgresql start      # démarrer
sudo service postgresql status     # vérifier
sudo systemctl enable postgresql   # activer au boot
```

### Redis sur Kali
```bash
sudo service redis-server start
sudo systemctl enable redis-server
```

## Lancement

### Option A — tmux (tout-en-un)
```bash
sudo apt install tmux   # si pas installé
bash scripts/start_all.sh
```
Crée une session tmux avec 2 fenêtres : `api` et `worker`.  
Quitter tmux : `Ctrl+B` puis `D` (detach). Réattacher : `tmux attach -t cyberbox`.

### Option B — terminaux séparés
```bash
# Terminal 1
bash scripts/start_api.sh

# Terminal 2
bash scripts/start_worker.sh
```

## Utilisation

### Swagger UI (recommandé pour tester)
http://localhost:8000/docs

### Exemple de scan nmap depuis Kali

```bash
# 1. Créer un projet
curl -s -X POST http://localhost:8000/api/projects \
  -H "Content-Type: application/json" \
  -d '{"name": "nako.fr", "domain": "nako.fr"}' | python3 -m json.tool

# 2. Lancer un scan nmap (remplacer PROJECT_ID)
curl -s -X POST http://localhost:8000/api/projects/PROJECT_ID/scans \
  -H "Content-Type: application/json" \
  -d '{"tool": "nmap", "target": "178.32.167.227", "flags": "-sV --open", "ports": "1-1000"}'

# 3. Résultats
curl -s http://localhost:8000/api/projects/PROJECT_ID/ports | python3 -m json.tool
curl -s http://localhost:8000/api/projects/PROJECT_ID/alerts | python3 -m json.tool

# 4. DNSDumpster
curl -s -X POST http://localhost:8000/api/projects/PROJECT_ID/scans \
  -H "Content-Type: application/json" \
  -d '{"tool": "dnsdumpster", "target": "nako.fr"}'
```

## Dépannage

| Problème | Solution |
|----------|----------|
| `nmap: Operation not permitted` | `sudo chmod u+s $(which nmap)` ou lancer en root |
| `psycopg2: could not connect` | `sudo service postgresql start` |
| `redis.exceptions.ConnectionError` | `sudo service redis-server start` |
| `alembic: target database is not up to date` | `alembic upgrade head` |
| `ModuleNotFoundError` | Vérifier que le venv est activé : `source .venv/bin/activate` |

## Credentials par défaut

```
DB Host : localhost:5432
DB Name : cyberbox
DB User : cyberbox
DB Pass : cyberbox_kali_2024
Redis   : redis://localhost:6379/0
API     : http://localhost:8000
```
