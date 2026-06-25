"""tools/theharvester_tool.py"""
import subprocess, json, re, shutil, logging, tempfile, os
from datetime import datetime
from pathlib import Path
from sqlalchemy.orm import Session
from app.tools.severity_enricher import enrich_mapping
from app.models import Scan, ScanStatus, AutoMapping

log = logging.getLogger(__name__)

FALSE_POSITIVE_EMAILS = {
    "cmartorella@edge-security.com", "laramies@gmail.com",
    "christian@edge-security.com", "noone@example.com",
}

# PATH étendu pour trouver le binaire dans le Celery worker
EXTENDED_ENV = {
    **os.environ,
    "PATH": "/usr/bin:/usr/local/bin:/usr/sbin:/bin:/usr/games:" + os.environ.get("PATH","")
}


def _find_harvester():
    for p in ["/usr/bin/theHarvester","/usr/bin/theharvester","/usr/local/bin/theHarvester"]:
        if Path(p).exists(): return p
    found = shutil.which("theHarvester", path=EXTENDED_ENV["PATH"]) or \
            shutil.which("theharvester", path=EXTENDED_ENV["PATH"])
    return found


def check_theharvester_available():
    b = _find_harvester()
    if b: return {"available": True, "binary": b}
    return {"available": False, "help": "sudo apt install theharvester"}


def run_theharvester(scan: Scan, db: Session) -> None:
    scan.status     = ScanStatus.RUNNING
    scan.started_at = datetime.utcnow()
    db.commit()
    target = scan.target.strip()
    try:
        binary = _find_harvester()
        if not binary:
            raise FileNotFoundError("theHarvester introuvable — sudo apt install theharvester")

        from app.settings_service import get_env_value
        # Sources valides theHarvester 4.10.1 — sans clé API requise
        sources = get_env_value("THEHARVESTER_SOURCES") or             "crtsh,hackertarget,rapiddns,dnsdumpster,certspotter,otx,urlscan,commoncrawl,duckduckgo,robtex,waybackarchive"
        limit   = get_env_value("THEHARVESTER_LIMIT") or "300"

        with tempfile.NamedTemporaryFile(suffix="", delete=False, prefix="cb_h_") as tmp:
            outbase = tmp.name

        cmd = [binary, "-d", target, "-b", sources, "-l", limit, "-f", outbase]
        log.info(f"[theH] {' '.join(cmd)}")

        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=600, cwd="/tmp", env=EXTENDED_ENV)
        raw = proc.stdout + proc.stderr
        scan.raw_output = raw[:3000]
        log.info(f"[theH] rc={proc.returncode} stdout={len(proc.stdout)} stderr={len(proc.stderr)}")

        # rc=1 souvent = source invalide — afficher le début de la sortie
        if proc.returncode != 0:
            log.warning(f"[theH] rc={proc.returncode} — début sortie: {raw[:300]}")

        results = []
        for ext in [".json", ""]:
            p = outbase + ext
            if Path(p).exists() and Path(p).stat().st_size > 5:
                try:
                    with open(p) as f: data = json.load(f)
                    results = _parse_json(data, target)
                    log.info(f"[theH] JSON {p}: {len(results)} résultats")
                    break
                except Exception as e:
                    log.warning(f"[theH] JSON error {p}: {e}")

        if not results:
            results = _parse_text(raw, target)
            log.info(f"[theH] text fallback: {len(results)} résultats")

        for ext in [".json", ".xml", ""]:
            try: os.unlink(outbase + ext)
            except: pass

        _persist(results, scan, db)
        scan.status      = ScanStatus.DONE
        scan.finished_at = datetime.utcnow()
        log.info(f"[theH] ✓ {len(results)}")

    except subprocess.TimeoutExpired:
        scan.status = ScanStatus.FAILED
        scan.error_msg = "Timeout 10 min"
    except Exception as e:
        scan.status    = ScanStatus.FAILED
        scan.error_msg = str(e)
        log.error(f"[theH] {e}", exc_info=True)
    finally:
        db.commit()


def _parse_json(data, target):
    results, seen = [], set()
    for email in data.get("emails", []):
        e = str(email).strip().lower()
        if not e or e in FALSE_POSITIVE_EMAILS or e in seen: continue
        seen.add(e)
        results.append({"category":"Identité Numérique","severity":"info",
                         "key":f"email:{e}","label":f"Email: {e}"})
    for h in data.get("hosts", []) + data.get("ips", []):
        h = str(h).strip()
        if not h or h in seen: continue
        seen.add(h)
        parts = h.split(":")
        host = parts[0]; ip = parts[1] if len(parts)>1 else ""
        cat = "Exposition Internet"
        results.append({"category":cat,"severity":"info",
                         "key":f"host:{host}",
                         "label":f"Hôte: {host}" + (f" -> {ip}" if ip else "")})
    return results


def _parse_text(text, target):
    results, seen = [], set()
    domain = ".".join(target.rsplit(".")[-2:]) if "." in target else target
    for email in set(re.findall(r'[\w.\-+]+@[\w.\-]+\.\w+', text)):
        e = email.lower()
        if e in FALSE_POSITIVE_EMAILS or e in seen: continue
        seen.add(e)
        results.append({"category":"Identité Numérique","severity":"info",
                         "key":f"email:{e}","label":f"Email: {e}"})
    for sub in set(re.findall(rf'[\w\-]+(?:\.[\w\-]+)*\.{re.escape(domain)}', text)):
        if sub in seen or sub==target: continue
        seen.add(sub)
        results.append({"category":"Exposition Internet","severity":"info",
                         "key":f"host:{sub}","label":f"Sous-domaine: {sub}"})
    return results


def _persist(results, scan, db):
    seen = set()
    for r in results:
        k = r.get("key","")
        if not k or k in seen: continue
        seen.add(k)
        db.add(AutoMapping(scan_id=scan.id, project_id=scan.project_id,
                           source_type="theharvester", source_key=k,
                           category=r["category"], label=r["label"][:250],
                           severity=enrich_mapping(r.get("label",""), r.get("severity","info"))))
