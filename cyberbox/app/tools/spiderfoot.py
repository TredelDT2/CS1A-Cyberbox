"""
tools/spiderfoot.py — SpiderFoot 4.0 pour CyberBox

Format API /scaneventresults confirmé par analyse CSV :
  item[0] = Source (ex: "nako.fr", une URL…)
  item[1] = Data   (la valeur générée)
  item[2] = Type   (ex: "IP_ADDRESS", "INTERNET_NAME"…)
  item[3] = Module (ex: "sfp_spider"…)
"""
import re, time, logging, json, requests
from datetime import datetime
from sqlalchemy.orm import Session
from app.tools.severity_enricher import enrich_mapping
from app.models import Scan, ScanStatus, AutoMapping, Alert

log = logging.getLogger(__name__)

# ── Mapping type SF → (catégorie CyberBox, sévérité) ─────────────────────────
SF_TYPE_MAP = {
    # Identité numérique
    "EMAILADDR":                ("Identité Numérique",   "info"),
    "EMAILADDR_COMPROMISED":    ("Fuites & Credentials", "high"),
    "AFFILIATE_EMAILADDR":      ("Identité Numérique",   "info"),
    "HUMAN_NAME":               ("Identité Numérique",   "info"),
    "SOCIAL_MEDIA":             ("Identité Numérique",   "info"),
    "PHONE_NUMBER":             ("Identité Numérique",   "info"),
    "COMPANY_NAME":             ("Identité Numérique",   "info"),
    "USERNAME":                 ("Identité Numérique",   "info"),
    "ACCOUNT_EXTERNAL_OWNED":   ("Identité Numérique",   "info"),
    "WEB_ANALYTICS_ID":         ("Identité Numérique",   "info"),
    "DOMAIN_REGISTRAR":         ("Identité Numérique",   "info"),
    # DNS
    "DOMAIN_NAME":              ("DNS",                  "info"),
    "DOMAIN_NAME_PARENT":       ("DNS",                  "info"),
    "AFFILIATE_DOMAIN_NAME":    ("DNS",                  "info"),
    "DNS_TEXT":                 ("DNS",                  "info"),
    "DNS_MX":                   ("DNS",                  "info"),
    "INTERNET_NAME":            ("DNS",                  "info"),
    "INTERNET_NAME_UNRESOLVED": ("DNS",                  "info"),
    "AFFILIATE_INTERNET_NAME":  ("DNS",                  "info"),
    # Exposition Internet
    "IP_ADDRESS":               ("Exposition Internet",  "info"),
    "IPV6_ADDRESS":             ("Exposition Internet",  "info"),
    "AFFILIATE_IPADDR":         ("Exposition Internet",  "info"),
    "AFFILIATE_IPV6_ADDRESS":   ("Exposition Internet",  "info"),
    "NETBLOCK_OWNER":           ("Exposition Internet",  "info"),
    "TCP_PORT_OPEN":            ("Exposition Internet",  "low"),
    "TCP_PORT_OPEN_BANNER":     ("Exposition Internet",  "low"),
    "CO_HOSTED_SITE":           ("Exposition Internet",  "info"),
    "LINKED_URL_INTERNAL":      ("Exposition Internet",  "info"),
    "LINKED_URL_EXTERNAL":      ("Exposition Internet",  "info"),
    "WEBSERVER_TECHNOLOGY":     ("Exposition Internet",  "info"),
    "WEBSERVER_BANNER":         ("Exposition Internet",  "low"),
    # Fuites & Credentials
    "LEAKSITE_CONTENT":         ("Fuites & Credentials", "critical"),
    "LEAKSITE_URL":             ("Fuites & Credentials", "high"),
    "DARKWEB_MENTION":          ("Fuites & Credentials", "critical"),
    "PASSWORD_COMPROMISED":     ("Fuites & Credentials", "critical"),
    "HASH_COMPROMISED":         ("Fuites & Credentials", "high"),
    # Vulnérabilités
    "VULNERABILITY_CVE_CRITICAL":("Vulnérabilités",      "critical"),
    "VULNERABILITY_CVE_HIGH":   ("Vulnérabilités",       "high"),
    "VULNERABILITY_CVE_MEDIUM": ("Vulnérabilités",       "medium"),
    "VULNERABILITY_CVE_LOW":    ("Vulnérabilités",       "low"),
    "VULNERABILITY_GENERAL":    ("Vulnérabilités",       "medium"),
    "SOFTWARE_USED":            ("Vulnérabilités",       "info"),
    # Réputation
    "BLACKLISTED_IPADDR":       ("Réputation",           "high"),
    "MALICIOUS_IPADDR":         ("Réputation",           "critical"),
    "MALICIOUS_INTERNET_NAME":  ("Réputation",           "critical"),
    # Threat Intelligence
    "THREAT_ACTOR":             ("Threat Intelligence",  "high"),
    "MALWARE_NAME":             ("Threat Intelligence",  "high"),
    # SSL
    "SSL_CERTIFICATE_ISSUED":   ("SSL Tracker",          "info"),
    "SSL_CERTIFICATE_EXPIRY":   ("SSL Tracker",          "medium"),
    "SSL_CERTIFICATE_MISMATCH": ("SSL Tracker",          "high"),
}
DEFAULT = ("Empreinte OSINT", "info")

# Types trop verbeux / pas utiles pour la reco
SKIP_TYPES = {
    "RAW_RIR_DATA", "TARGET_WEB_CONTENT", "TARGET_WEB_CONTENT_TYPE",
    "AFFILIATE_WEB_CONTENT", "HTTP_CODE", "WEBSERVER_HTTPHEADERS",
    "SSL_CERTIFICATE_RAW", "DOMAIN_WHOIS", "AFFILIATE_DOMAIN_WHOIS",
}

POLL_INTERVAL = 30    # secondes entre chaque fetch incrémental
MAX_DURATION  = 3600  # timeout global 60 min


# ── Config ────────────────────────────────────────────────────────────────────
def _cfg():
    from app.settings_service import get_env_value
    url = get_env_value("SPIDERFOOT_URL") or "http://127.0.0.1:5001"
    key = get_env_value("SPIDERFOOT_API_KEY") or ""
    return url.rstrip("/"), key

def _hdrs(key=""):
    return {"Authorization": f"Bearer {key}"} if key else {}


# ── Statut ────────────────────────────────────────────────────────────────────
def check_spiderfoot_available():
    base, key = _cfg()
    try:
        if requests.get(base, timeout=3).status_code == 200:
            return {"available": True, "url": base}
    except Exception:
        pass
    return {"available": False, "url": base, "help": "spiderfoot -l 127.0.0.1:5001"}

def get_sf_scans():
    base, key = _cfg()
    try:
        r = requests.get(f"{base}/scanlist", headers=_hdrs(key), timeout=10)
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return []


# ── Lancement principal ───────────────────────────────────────────────────────
def run_spiderfoot(scan: Scan, db: Session, modules: str = "") -> None:
    scan.status     = ScanStatus.RUNNING
    scan.started_at = datetime.utcnow()
    db.commit()

    target    = scan.target.strip()
    base, key = _cfg()
    log.info(f"[SF] Démarrage scan {target} sur {base}")

    try:
        try:
            requests.get(base, timeout=5).raise_for_status()
        except Exception as e:
            raise Exception(f"SpiderFoot inaccessible: {e}")

        if not modules:
            modules = (
                "sfp_dns,sfp_dnsresolve,sfp_whois,"
                "sfp_email,sfp_pgp,sfp_social,"
                "sfp_crt,sfp_sslcert,sfp_spider,"
                "sfp_crossref,sfp_webanalytics"
            )

        scan_name  = f"CB_{target.replace('.','_')}_{int(time.time())}"
        scan_id_sf = _start_scan(base, key, scan_name, target, modules)
        log.info(f"[SF] scan_id={scan_id_sf}")

        # Fetch incrémental toutes les 30s
        seen_keys = set()
        total_new = 0
        start_t   = time.time()

        while time.time() - start_t < MAX_DURATION:
            raw = _fetch_all_results(base, key, scan_id_sf)
            if raw:
                parsed      = _parse_results(raw)
                new_results = [r for r in parsed if r["key"] not in seen_keys]
                if new_results:
                    _persist(new_results, scan, db)
                    db.commit()
                    for r in new_results:
                        seen_keys.add(r["key"])
                    total_new += len(new_results)
                    log.info(f"[SF] +{len(new_results)} nouveaux ({total_new} total)")

                scan.raw_output = json.dumps({
                    "scan_id_sf": scan_id_sf,
                    "total": total_new,
                    "elapsed_s": int(time.time() - start_t),
                })
                db.commit()

            status = _get_status(base, key, scan_id_sf)
            log.info(f"[SF] status={status} | total={total_new}")
            if status in ("FINISHED", "ERROR-FAILED", "ABORTED", "ERROR"):
                # Dernier fetch
                raw = _fetch_all_results(base, key, scan_id_sf)
                if raw:
                    parsed      = _parse_results(raw)
                    new_results = [r for r in parsed if r["key"] not in seen_keys]
                    if new_results:
                        _persist(new_results, scan, db)
                        total_new += len(new_results)
                break

            time.sleep(POLL_INTERVAL)

        scan.status      = ScanStatus.DONE
        scan.finished_at = datetime.utcnow()
        scan.raw_output  = json.dumps({"scan_id_sf": scan_id_sf, "total": total_new})
        db.commit()
        log.info(f"[SF] ✓ {total_new} résultats")

    except Exception as e:
        scan.status    = ScanStatus.FAILED
        scan.error_msg = str(e)
        log.error(f"[SF] ERREUR: {e}", exc_info=True)
        db.commit()


# ── Helpers API SF ─────────────────────────────────────────────────────────────
def _start_scan(base, key, scan_name, target, modules):
    r = requests.post(
        f"{base}/startscan",
        data={"scanname": scan_name, "scantarget": target,
              "modulelist": modules, "typelist": "", "usecase": "all"},
        headers={**_hdrs(key), "Content-Type": "application/x-www-form-urlencoded"},
        timeout=30,
    )
    r.raise_for_status()
    raw = r.text.strip()
    ct  = r.headers.get("Content-Type", "")
    log.info(f"[SF] startscan ct={ct} len={len(raw)}")

    scan_id = None

    # Cas 1 : JSON propre
    if "json" in ct.lower():
        try:
            j = r.json()
            if isinstance(j, dict):   scan_id = j.get("id") or j.get("scanId")
            elif isinstance(j, list): scan_id = j[1] if len(j) > 1 else j[0]
            elif isinstance(j, str):  scan_id = j
        except Exception:
            pass

    # Cas 2 : HTML — extraire l'ID depuis les appels JS SF
    if not scan_id or len(str(scan_id).strip()) < 4:
        for pattern in [
            r'scanSummaryView\("([0-9A-Fa-f]{8})"\)',
            r'browseEventList\("([0-9A-Fa-f]{8})"\)',
            r'viewScanConfig\("([0-9A-Fa-f]{8})"\)',
        ]:
            m = re.search(pattern, raw)
            if m:
                scan_id = m.group(1)
                log.info(f"[SF] ID extrait du HTML: {scan_id}")
                break

    # Cas 3 : /scanlist — méthode la plus fiable sur SF 4.0
    if not scan_id or len(str(scan_id).strip()) < 4:
        time.sleep(2)  # laisser SF référencer le scan
        scan_id = _find_scan_by_name(base, key, scan_name)

    if not scan_id:
        raise Exception(f"Impossible d'obtenir l'ID SF. ct={ct} Début: {raw[:150]}")

    return str(scan_id).strip()


def _get_status(base, key, scan_id):
    try:
        r = requests.get(f"{base}/scanstatus",
                         params={"id": scan_id}, headers=_hdrs(key), timeout=15)
        if r.status_code != 200:
            return "UNKNOWN"
        d = r.json()
        if isinstance(d, dict):
            return d.get("status", d.get("STATUS", "")).upper()
        elif isinstance(d, list) and d:
            first = d[0]
            if isinstance(first, dict): return first.get("status", "").upper()
            if isinstance(first, list) and first: return str(first[0]).upper()
            return str(first).upper()
    except Exception as e:
        log.warning(f"[SF] get_status: {e}")
    return "UNKNOWN"


def _fetch_all_results(base, key, scan_id):
    try:
        r = requests.get(f"{base}/scaneventresults",
                         params={"id": scan_id, "eventType": "ALL"},
                         headers=_hdrs(key), timeout=120)
        if r.status_code != 200:
            return []
        text = r.text.strip()
        if not text or text in ("null", "[]", "{}"):
            return []
        return r.json()
    except Exception as e:
        log.warning(f"[SF] fetch_results: {e}")
        return []


def _find_scan_by_name(base, key, scan_name):
    """Cherche un scan par son nom dans /scanlist (JSON natif SF 4.0)."""
    try:
        r = requests.get(f"{base}/scanlist", headers=_hdrs(key), timeout=15)
        if r.status_code == 200:
            for s in r.json():
                if isinstance(s, list) and len(s) > 1 and s[1] == scan_name:
                    log.info(f"[SF] trouvé via /scanlist: {s[0]} ({s[6]})")
                    return s[0]
    except Exception as e:
        log.warning(f"[SF] /scanlist: {e}")
    return None


# ── Parsing ────────────────────────────────────────────────────────────────────
def _parse_results(raw_results, seen=None):
    """Parse les résultats bruts de /scaneventresults.

    Format confirmé par analyse CSV SF 4.0 :
      item[0] = Source  (ex: "nako.fr", une URL…)
      item[1] = Data    (la valeur générée — ce qu'on veut afficher)
      item[2] = Type    (ex: "IP_ADDRESS", "INTERNET_NAME"…)
      item[3] = Module  (ex: "sfp_dns"…)
    """
    if seen is None:
        seen = set()
    results = []

    for item in raw_results:
        if isinstance(item, dict):
            sf_type = str(item.get("type", item.get("eventtype", ""))).strip()
            data    = str(item.get("data", item.get("generated", ""))).strip()

        elif isinstance(item, list) and len(item) >= 2:
            # Format SF 4.0 confirmé par analyse API directe :
            # item[0]  = date       "2026-06-17 05:40:11"
            # item[1]  = data       "104.21.7.117"   ← valeur utile
            # item[2]  = source     "nako.fr"
            # item[3]  = module     "sfp_dnsresolve"
            # item[-1] = type       "IP_ADDRESS"     ← DERNIER élément
            sf_type = str(item[-1]).strip()
            data    = str(item[1]).strip()

        else:
            continue

        if not sf_type or not data:  continue
        if sf_type in SKIP_TYPES:    continue

        key = f"{sf_type}:{data[:80]}"
        if key in seen:
            continue
        seen.add(key)

        category, severity = SF_TYPE_MAP.get(sf_type, DEFAULT)
        results.append({
            "key":      key,
            "sf_type":  sf_type,
            "data":     data,
            "category": category,
            "severity": severity,
            "label":    f"{sf_type}: {data[:200]}",
        })

    return results


# ── Persistance ────────────────────────────────────────────────────────────────
def _persist(results, scan, db):
    """Persistance sync — utilisée par le worker Celery (Session sync)."""
    from sqlalchemy import select as _select

    if not results:
        return

    existing = set(db.execute(
        _select(AutoMapping.label).where(
            AutoMapping.project_id == scan.project_id,
            AutoMapping.source_type == "spiderfoot",
        )
    ).scalars().all())

    new_count = 0
    for r in results:
        label = r["label"][:250]
        if label in existing:
            continue
        existing.add(label)
        new_count += 1
        db.add(_make_mapping(r, scan))
        if r["severity"] in ("critical", "high"):
            db.add(_make_alert(r, scan))

    log.info(f"[SF] _persist (sync): {new_count}/{len(results)} nouveaux")


async def _persist_async(results, scan, db):
    """Persistance async — utilisée par la route d'import (AsyncSession)."""
    from sqlalchemy import select as _select

    if not results:
        return 0

    r = await db.execute(
        _select(AutoMapping.label).where(
            AutoMapping.project_id == scan.project_id,
            AutoMapping.source_type == "spiderfoot",
        )
    )
    existing = set(r.scalars().all())

    new_count = 0
    for r in results:
        label = r["label"][:250]
        if label in existing:
            continue
        existing.add(label)
        new_count += 1
        db.add(_make_mapping(r, scan))
        if r["severity"] in ("critical", "high"):
            db.add(_make_alert(r, scan))

    log.info(f"[SF] _persist_async: {new_count}/{len(results)} nouveaux")
    return new_count


def _make_mapping(r, scan):
    return AutoMapping(
        scan_id     = scan.id,
        project_id  = scan.project_id,
        source_type = "spiderfoot",
        source_key  = r["sf_type"],
        category    = r["category"],
        label       = r["label"][:250],
        severity=enrich_mapping(r.get("label",""), r["severity"]),
    )

def _make_alert(r, scan):
    return Alert(
        project_id = scan.project_id,
        scan_id    = scan.id,
        severity=enrich_mapping(r.get("label",""), r["severity"]),
        title      = f"[SF] {r['sf_type'].replace('_',' ').title()}",
        detail     = r["data"][:500],
        host       = scan.target,
    )


# ── Import manuel ──────────────────────────────────────────────────────────────
def _fetch_results_by_type(base, key, scan_id):
    raw = _fetch_all_results(base, key, scan_id)
    return _parse_results(raw) if raw else []
