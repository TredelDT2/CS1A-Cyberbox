"""
tools/amass_tool.py — Amass pour CyberBox

Format de sortie amass v4 (Kali) :
  Sortie stdout : résumé de session (pas de sous-domaines par ligne)
  Solution : utiliser -json pour avoir du NDJSON exploitable
             ou utiliser -oA pour avoir un fichier texte simple
"""
import subprocess, json, re, shutil, logging, os, tempfile
from datetime import datetime
from pathlib import Path
from sqlalchemy.orm import Session
from app.tools.severity_enricher import enrich_mapping
from app.models import Scan, ScanStatus, AutoMapping

log = logging.getLogger(__name__)

EXTENDED_ENV = {
    **os.environ,
    "PATH": "/usr/bin:/usr/local/bin:/usr/sbin:/bin:/root/go/bin:/home/kali/go/bin:"
             + os.environ.get("PATH", ""),
    "HOME": os.environ.get("HOME", "/root"),
}


def _find_amass():
    for p in ["/usr/bin/amass", "/usr/local/bin/amass",
              "/root/go/bin/amass", "/home/kali/go/bin/amass"]:
        if Path(p).exists():
            return p
    return shutil.which("amass", path=EXTENDED_ENV["PATH"])


def check_amass_available():
    b = _find_amass()
    if b:
        return {"available": True, "binary": b}
    return {"available": False, "help": "sudo apt install amass"}


def run_amass(scan: Scan, db: Session) -> None:
    scan.status     = ScanStatus.RUNNING
    scan.started_at = datetime.utcnow()
    db.commit()

    target = scan.target.strip()

    try:
        binary = _find_amass()
        if not binary:
            raise FileNotFoundError("Amass introuvable — sudo apt install amass")

        from app.settings_service import get_env_value
        timeout_min = int(get_env_value("AMASS_TIMEOUT") or "10")

        # Répertoire de travail temporaire pour amass
        workdir = tempfile.mkdtemp(prefix="cb_amass_")
        outfile = os.path.join(workdir, "out")

        # Amass v5 : -o pour fichier texte (1 FQDN par ligne)
        # -json supprimé en v5
        cmd = [binary, "enum", "-passive", "-d", target,
               "-oA", outfile,
               "-timeout", str(timeout_min)]

        log.info(f"[amass] {' '.join(cmd)}")

        proc = subprocess.run(
            cmd, capture_output=True, text=True,
            timeout=timeout_min * 60 + 120,
            cwd=workdir, env=EXTENDED_ENV,
        )

        raw = proc.stdout + proc.stderr
        scan.raw_output = raw[:3000]
        log.info(f"[amass] rc={proc.returncode} stdout={len(proc.stdout)} chars")

        results = []

        # Essai 1 : fichier texte -o (1 FQDN par ligne, amass v5)
        txt_path = outfile + ".txt"
        if Path(txt_path).exists() and Path(txt_path).stat().st_size > 5:
            with open(txt_path, encoding="utf-8", errors="ignore") as f:
                results = _parse_stdout(f.read(), target)
            log.info(f"[amass] fichier txt → {len(results)} résultats")

        # Essai 2 : stdout (amass v4 peut sortir les FQDN dans stdout)
        if not results and proc.stdout:
            results = _parse_stdout(proc.stdout, target)
            log.info(f"[amass] stdout → {len(results)} résultats")

        # Essai 3 : stderr (certaines versions logguent les FQDN en stderr)
        if not results and proc.stderr:
            results = _parse_stdout(proc.stderr, target)
            log.info(f"[amass] stderr → {len(results)} résultats")

        # Nettoyage
        try:
            import shutil as _sh
            _sh.rmtree(workdir, ignore_errors=True)
        except Exception:
            pass

        if results:
            _persist(results, scan, db)

        scan.status      = ScanStatus.DONE
        scan.finished_at = datetime.utcnow()
        log.info(f"[amass] ✓ {len(results)} résultats")

    except subprocess.TimeoutExpired:
        scan.status    = ScanStatus.FAILED
        scan.error_msg = f"Timeout ({timeout_min} min)"
    except Exception as e:
        scan.status    = ScanStatus.FAILED
        scan.error_msg = str(e)
        log.error(f"[amass] {e}", exc_info=True)
    finally:
        db.commit()


def _parse_json(json_path: str, target: str) -> list:
    """Parse le fichier NDJSON produit par amass -json."""
    results = []
    seen    = set()
    base    = _base_domain(target)

    with open(json_path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue

            # Format amass v3/v4 NDJSON
            name   = obj.get("name", "").strip().lower()
            domain = obj.get("domain", "").strip().lower()
            src    = obj.get("source", obj.get("sources", ["unknown"]))
            if isinstance(src, list):
                src = src[0] if src else "unknown"

            if not name or name in seen:
                continue
            if base and base not in name:
                continue
            seen.add(name)

            # Adresses IP associées
            addrs = obj.get("addresses", [])
            ip_str = ", ".join(
                a.get("ip", "") for a in addrs if a.get("ip")
            ) if addrs else ""

            label = f"Sous-domaine: {name}"
            if ip_str:
                label += f" → {ip_str}"

            results.append({
                "category": "DNS",
                "severity": "info",
                "key":   f"sub:{name}",
                "label": label,
            })

            # Ajouter les IPs séparément
            for addr in addrs:
                ip = addr.get("ip", "")
                if ip and f"ip:{ip}" not in seen:
                    seen.add(f"ip:{ip}")
                    asn  = addr.get("asn", "")
                    desc = addr.get("desc", "")
                    results.append({
                        "category": "Exposition Internet",
                        "severity": "info",
                        "key":   f"ip:{ip}:{name}",
                        "label": f"IP: {ip} ({name})" + (f" ASN{asn} {desc}" if asn else ""),
                    })

    return results


def _parse_stdout(text: str, target: str) -> list:
    """Parse la sortie texte d'amass — extrait les FQDN ligne par ligne."""
    results = []
    seen    = set()
    base    = _base_domain(target)

    if not base:
        return []

    pattern = re.compile(
        rf'([\w\-]+(?:\.[\w\-]+)*\.{re.escape(base)})',
        re.IGNORECASE
    )

    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        # Ignorer les lignes de log amass (contiennent [ ou →)
        if any(c in line for c in ["[", "]", "→", "Session", "FQDN", "Scope"]):
            continue

        for m in pattern.finditer(line):
            sub = m.group(1).lower()
            if sub in seen or sub == target:
                continue
            seen.add(sub)
            results.append({
                "category": "DNS",
                "severity": "info",
                "key":   f"sub:{sub}",
                "label": f"Sous-domaine: {sub}",
            })

    return results


def _base_domain(target: str) -> str:
    """Extrait le domaine racine (ex: nako.fr depuis sub.nako.fr)."""
    parts = target.rsplit(".", 2)
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return target


def _persist(results, scan, db):
    seen = set()
    for r in results:
        k = r.get("key", "")
        if not k or k in seen:
            continue
        seen.add(k)
        db.add(AutoMapping(
            scan_id     = scan.id,
            project_id  = scan.project_id,
            source_type = "amass",
            source_key  = k,
            category    = r["category"],
            label       = r["label"][:250],
            severity=enrich_mapping(r.get("label",""), r["severity"]),
        ))
