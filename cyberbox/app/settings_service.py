"""
settings_service.py — Lecture/écriture directe du fichier .env

Approche simple et fiable : pas de DB, pas de modèle ORM.
On lit et on écrit le fichier .env du projet.
"""

import os
import re
import logging
from pathlib import Path

log = logging.getLogger(__name__)

# Chemin du .env — remonter depuis app/ vers la racine du projet
# Chemin absolu vers .env — robuste même si lancé en sudo depuis un autre CWD
_THIS_FILE = Path(__file__).resolve()
ENV_PATH   = _THIS_FILE.parent.parent / ".env"
# Fallback : chercher .env dans les parents si introuvable
if not ENV_PATH.exists():
    for _p in _THIS_FILE.parents:
        _candidate = _p / ".env"
        if _candidate.exists():
            ENV_PATH = _candidate
            break

# Définition de toutes les clés gérées
SETTINGS_SCHEMA = [
    # (key, label, category, is_secret, default)
    ("SPIDERFOOT_URL",   "URL SpiderFoot",        "spiderfoot",  False, "http://127.0.0.1:5001"),
    ("SPIDERFOOT_API_KEY","API Key SpiderFoot",   "spiderfoot",  True,  ""),
    ("OPENCTI_URL",      "URL OpenCTI",           "opencti",     False, "https://demo.opencti.io"),
    ("OPENCTI_TOKEN",    "Token OpenCTI",         "opencti",     True,  ""),
    ("SHODAN_KEY",       "API Key Shodan",        "shodan",      True,  ""),
    ("VIRUSTOTAL_KEY",   "API Key VirusTotal",    "virustotal",  True,  ""),
    ("ABUSEIPDB_KEY",    "API Key AbuseIPDB",     "abuseipdb",   True,  ""),
]


def read_env() -> dict[str, str]:
    """Lit toutes les variables du fichier .env. Retourne un dict clé→valeur."""
    values = {}
    if not ENV_PATH.exists():
        log.warning(f".env introuvable : {ENV_PATH}")
        return values
    with open(ENV_PATH, "r") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                key, _, val = line.partition("=")
                values[key.strip()] = val.strip().strip('"').strip("'")
    return values


def write_env_key(key: str, value: str) -> None:
    """Met à jour ou ajoute une clé dans le fichier .env."""
    if not ENV_PATH.exists():
        ENV_PATH.write_text("")

    content = ENV_PATH.read_text()
    # Remplacer si la clé existe déjà
    pattern = re.compile(rf"^{re.escape(key)}\s*=.*$", re.MULTILINE)
    new_line = f"{key}={value}"
    if pattern.search(content):
        content = pattern.sub(new_line, content)
    else:
        content = content.rstrip("\n") + f"\n{new_line}\n"
    ENV_PATH.write_text(content)
    log.info(f"[env] {key} mis à jour")


def get_env_value(key: str) -> str:
    """Lit une valeur depuis .env."""
    return read_env().get(key, "")


def get_all_settings() -> dict:
    """
    Retourne toutes les settings groupées par catégorie,
    avec la valeur actuelle lue dans .env.
    """
    env = read_env()
    result = {}
    for key, label, category, is_secret, default in SETTINGS_SCHEMA:
        value = env.get(key, default)
        result.setdefault(category, []).append({
            "key":       key,
            "label":     label,
            "value":     value if not is_secret else "",
            "has_value": bool(value),
            "is_secret": is_secret,
            "category":  category,
        })
    return result
