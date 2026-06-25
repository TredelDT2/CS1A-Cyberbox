# CyberBox

> Toolbox OSINT & Reconnaissance Automatisee — M1CSA · SUP DE VINCI · 2025-2026

Interface web centralisee pour piloter la phase de reconnaissance d'un pentest.
8 modules operationnels, resultats en temps reel, exports PDF/XLSX/CSV.

Deploye directement sur **Kali Linux** — sans Docker.

---

## Stack

| Couche          | Technologie                          |
|-----------------|--------------------------------------|
| API Backend     | FastAPI + Uvicorn (async)            |
| Frontend        | Jinja2 + HTMX                        |
| File de taches  | Celery + Redis                       |
| Base de donnees | PostgreSQL + SQLAlchemy 2.0 async    |
| Migrations      | Alembic                              |
| Exports         | ReportLab (PDF) · openpyxl (XLSX)   |
| Langage         | Python 3.13                          |

---

## Installation

```bash
git clone https://github.com/TredelDT2/CS1A-Cyberbox.git ~/Desktop/cyberbox_final
cd ~/Desktop/cyberbox_final
sudo bash install.sh
```

`install.sh` automatise en 8 etapes (apt, PostgreSQL, Redis, venv, pip, .env,
migrations Alembic, verification). Duree : **moins de 5 minutes** sur Kali Linux.

---

## Demarrage

```bash
bash start_all.sh
```

Lance les trois composants dans des fenetres tmux :

- API FastAPI → http://localhost:8000
- Worker Celery
- SpiderFoot → http://localhost:5001

Ou separement :

```bash
bash start_api.sh
bash start_worker.sh
```

---

## Modules

| Module       | Mode        | Source                         |
|--------------|-------------|--------------------------------|
| nmap         | CLI natif   | Subprocess Kali                |
| DNSDumpster  | Scraping    | dnsdumpster.com                |
| WHOIS        | CLI natif   | Subprocess Kali                |
| theHarvester | CLI natif   | 11 sources sans cle API        |
| Amass v5     | CLI natif   | Subprocess Kali (-oA)          |
| SpiderFoot   | API REST    | Instance locale port 5001      |
| Shodan       | API REST    | api.shodan.io (cle .env)       |
| OpenCTI      | GraphQL     | Instance configurable (.env)   |

---

## Configuration

```env
DATABASE_URL=postgresql+asyncpg://cyberbox:cyberbox@localhost:5432/cyberbox
DATABASE_SYNC_URL=postgresql+psycopg2://cyberbox:cyberbox@localhost:5432/cyberbox
REDIS_URL=redis://localhost:6379/0
SPIDERFOOT_URL=http://localhost:5001
SHODAN_API_KEY=
OPENCTI_URL=https://demo.opencti.io
OPENCTI_TOKEN=
THEHARVESTER_SOURCES=crtsh,hackertarget,rapiddns,dnsdumpster,certspotter,otx,urlscan,commoncrawl,duckduckgo,robtex,waybackarchive
AMASS_TIMEOUT=10
```

Parametrable aussi depuis l'interface : **Parametres & API**.

---

## Structure

```
cyberbox_final/
├── app/
│   ├── main.py                  # Routes FastAPI + middleware HTMX
│   ├── models.py                # SQLAlchemy (Project, Scan, AutoMapping...)
│   ├── database.py              # Engines async/sync
│   ├── tasks.py                 # Taches Celery
│   ├── settings_service.py      # Lecture/ecriture .env
│   └── tools/
│       ├── nmap_tool.py
│       ├── dnsdumpster.py
│       ├── whois_tool.py
│       ├── theharvester_tool.py
│       ├── amass_tool.py
│       ├── spiderfoot.py
│       ├── shodan_tool.py
│       ├── opencti.py
│       ├── severity_enricher.py
│       └── exporter.py
├── alembic/
├── docker/                      # Perspective — non utilise en production
├── install.sh
├── start_all.sh
├── start_api.sh
└── start_worker.sh
```

---

## API — exemples

```bash
# Creer un projet
curl -X POST http://localhost:8000/api/projects \
  -H "Content-Type: application/json" \
  -d '{"name": "Client X", "domain": "target.fr", "color": "#00d9a3"}'

# Lancer un scan
curl -X POST http://localhost:8000/api/projects/{pid}/scans \
  -H "Content-Type: application/json" \
  -d '{"tool": "nmap", "target": "target.fr", "flags": "-sV --open", "ports": "1-1000"}'

# Statut d'un scan
curl http://localhost:8000/api/scans/{scan_id}

# Export PDF
curl -o rapport.pdf "http://localhost:8000/api/export/{pid}?format=pdf"

# Re-analyser les severites
curl -X POST http://localhost:8000/api/projects/{pid}/enrich
```

Valeurs valides pour `tool` :
`nmap` · `dnsdumpster` · `whois` · `theharvester` · `amass` · `spiderfoot` · `shodan` · `opencti`

---

## Equipe

| Membre             | Role                        |
|--------------------|-----------------------------|
| Jonathan BERTHAULT | Architecte / Dev Back-End   |
| Louis SALAUN       | Analyste / Integration / QA |
| Victor WANG        | Interface & Reporting       |

Mastere Cybersecurite M1CSA — SUP DE VINCI — 2025-2026
