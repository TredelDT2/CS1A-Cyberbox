"""tools/whois_tool.py — WHOIS pour CyberBox"""
import subprocess, re, logging, shutil
from datetime import datetime
from sqlalchemy.orm import Session
from app.tools.severity_enricher import enrich_mapping
from app.models import Scan, ScanStatus, AutoMapping

log = logging.getLogger(__name__)


def check_whois_available():
    b = shutil.which("whois")
    if b: return {"available": True, "binary": b}
    return {"available": False, "help": "sudo apt install whois"}


def run_whois(scan: Scan, db: Session) -> None:
    scan.status     = ScanStatus.RUNNING
    scan.started_at = datetime.utcnow()
    db.commit()

    target = scan.target.strip()
    try:
        binary = shutil.which("whois")
        if not binary:
            raise FileNotFoundError("whois introuvable — sudo apt install whois")

        proc = subprocess.run(
            [binary, target], capture_output=True, text=True,
            timeout=30, env={"PATH": "/usr/bin:/usr/local/bin:/bin"}
        )
        raw = proc.stdout + proc.stderr
        scan.raw_output = raw[:3000]

        results = _parse(raw, target)
        _persist(results, scan, db)
        scan.status      = ScanStatus.DONE
        scan.finished_at = datetime.utcnow()
        log.info(f"[whois] ✓ {len(results)} champs")

    except subprocess.TimeoutExpired:
        scan.status    = ScanStatus.FAILED
        scan.error_msg = "Timeout 30s"
    except Exception as e:
        scan.status    = ScanStatus.FAILED
        scan.error_msg = str(e)
        log.error(f"[whois] {e}")
    finally:
        db.commit()


def _parse(text: str, target: str) -> list:
    results = []
    seen    = set()

    # Patterns WHOIS clés
    patterns = [
        ("Registrant",     r"(?:registrant|holder)[:\s]+(.+)",                      "Identité Numérique", "info"),
        ("Registrar",      r"registrar[:\s]+(.+)",                                  "Identité Numérique", "info"),
        ("Organisation",   r"(?:org|organization|organisation)[:\s]+(.+)",          "Identité Numérique", "info"),
        ("Nom",            r"(?:registrant name|name)[:\s]+(.+)",                    "Identité Numérique", "info"),
        ("Email",          r"(?:registrant email|admin email|email)[:\s]+([\w.@-]+@[\w.-]+\.\w+)", "Identité Numérique", "info"),
        ("Création",       r"(?:creation date|created)[:\s]+(.+)",                  "Identité Numérique", "info"),
        ("Expiration",     r"(?:expir(?:y|ation|es) date?|registry expiry date)[:\s]+(.+)", "Identité Numérique", "medium"),
        ("Dernière MAJ",   r"(?:updated date|last.?update)[:\s]+(.+)",              "Identité Numérique", "info"),
        ("Nameserver",     r"(?:name server|nserver)[:\s]+([\w.\-]+)",              "DNS",                "info"),
        ("Statut",         r"(?:domain status|eppstatus|status)[:\s]+(.+)",         "Identité Numérique", "info"),
        ("DNSSEC",         r"dnssec[:\s]+(.+)",                                      "DNS",                "info"),
        ("ASN",            r"(?:aut-num|origin)[:\s]+(AS\d+)",                       "Exposition Internet","info"),
        ("Pays",           r"(?:country)[:\s]+([A-Z]{2})",                           "Identité Numérique", "info"),
        ("Adresse",        r"(?:address)[:\s]+(.+)",                                 "Identité Numérique", "info"),
        ("Téléphone",      r"(?:phone)[:\s]+([\+\d\.\-\s]+)",                       "Identité Numérique", "info"),
    ]

    for label, pattern, category, severity in patterns:
        for m in re.finditer(pattern, text, re.IGNORECASE | re.MULTILINE):
            val = m.group(1).strip()
            if not val or len(val) < 2: continue
            key = f"{label}:{val[:60]}"
            if key in seen: continue
            seen.add(key)
            results.append({
                "category": category,
                "severity": severity,
                "key":      key,
                "label":    f"{label}: {val[:200]}",
            })

    # Si aucun résultat parsé, stocker le raw brut
    if not results and text.strip():
        results.append({
            "category": "Identité Numérique",
            "severity": "info",
            "key":      f"raw:{target}",
            "label":    f"WHOIS brut: {text[:200]}",
        })

    return results


def _persist(results, scan, db):
    seen = set()
    for r in results:
        k = r.get("key","")
        if not k or k in seen: continue
        seen.add(k)
        db.add(AutoMapping(
            scan_id     = scan.id,
            project_id  = scan.project_id,
            source_type = "whois",
            source_key  = k.split(":")[0],
            category    = r["category"],
            label       = r["label"][:250],
            severity=enrich_mapping(r.get("label",""), r["severity"]),
        ))
