"""
tools/dnsdumpster.py — Énumération DNS pour CyberBox

Sources (fallback automatique) :
  1. HackerTarget API (gratuit, pas de CSRF, fiable)
  2. DNS direct via socket (A, MX, NS, TXT) si HackerTarget KO
  3. Parsing du paste DNSDumpster si fourni manuellement

Auto-catégorise et persiste DnsRecord + AutoMapping + Alert en DB.
"""

import re
import socket
import logging
from datetime import datetime

import requests
from sqlalchemy.orm import Session

from app.tools.severity_enricher import enrich_mapping
from app.models import (
    Scan, ScanStatus, DnsRecord, DnsRecordType,
    Alert, AlertSeverity, AutoMapping
)

log = logging.getLogger(__name__)

HACKERTARGET_URL = "https://api.hackertarget.com/hostsearch/?q={domain}"
HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; CyberBox/1.0)"}

APACHE_EOL = re.compile(r"Apache[/\s](1\.\d|2\.[0-3])", re.IGNORECASE)

BANNER_CATEGORY = [
    (["ftp","proftpd","vsftpd"],          "FTP",     AlertSeverity.HIGH),
    (["ssh","openssh"],                    "SSH",     AlertSeverity.INFO),
    (["apache","nginx","iis","lighttpd"],  "WAN",     AlertSeverity.LOW),
    (["wazo","asterisk","freepbx","sip"],  "VoIP",    AlertSeverity.INFO),
    (["cloudflare"],                       "WAN",     AlertSeverity.INFO),
    (["postfix","exim","outlook","smtp"],  "Email",   AlertSeverity.INFO),
    (["rdp","ms-wbt"],                     "RDP",     AlertSeverity.HIGH),
    (["smb","netbios"],                    "SMB",     AlertSeverity.HIGH),
    (["mysql","postgres","mssql","mongo"], "Database",AlertSeverity.HIGH),
    (["redis"],                            "Database",AlertSeverity.CRITICAL),
    (["vpn","openvpn","wireguard"],        "VPN",     AlertSeverity.INFO),
    (["backup","veeam","bacula"],          "Backup",  AlertSeverity.INFO),
]

TXT_CATEGORY = {
    "v=spf1":            "Email / SPF",
    "v=dmarc1":          "Email / DMARC",
    "v=dkim1":           "Email / DKIM",
    "ms=":               "Office 365",
    "google-site-verif": "Google Verification",
}


# ── Entrée principale ──────────────────────────────────────────────────────────

def run_dnsdumpster(scan: Scan, db: Session) -> None:
    scan.status     = ScanStatus.RUNNING
    scan.started_at = datetime.utcnow()
    db.commit()

    domain = scan.target.strip().lstrip("http://").lstrip("https://").rstrip("/")
    log.info(f"[dns] Énumération → {domain}")

    try:
        records = []

        # 1. HackerTarget (sous-domaines + IPs)
        ht_records = _hackertarget(domain)
        records.extend(ht_records)
        log.info(f"[dns] HackerTarget → {len(ht_records)} sous-domaines")

        # 2. Résolution DNS directe (MX, NS, TXT)
        dns_records = _resolve_dns(domain)
        records.extend(dns_records)
        log.info(f"[dns] DNS direct → {len(dns_records)} records")

        scan.raw_output = str(records)
        _persist(records, scan, db)

        scan.status      = ScanStatus.DONE
        scan.finished_at = datetime.utcnow()
        log.info(f"[dns] ✓ {len(records)} records total")

    except Exception as e:
        scan.status    = ScanStatus.FAILED
        scan.error_msg = str(e)
        log.error(f"[dns] Erreur : {e}", exc_info=True)
    finally:
        db.commit()


# ── HackerTarget ───────────────────────────────────────────────────────────────

def _hackertarget(domain: str) -> list[dict]:
    """Appelle l'API HackerTarget hostsearch — retourne la liste des sous-domaines."""
    try:
        url  = HACKERTARGET_URL.format(domain=domain)
        resp = requests.get(url, headers=HEADERS, timeout=20)
        resp.raise_for_status()

        text = resp.text.strip()

        # Réponses d'erreur HackerTarget
        if "error" in text.lower() and len(text) < 100:
            log.warning(f"[hackertarget] Réponse inattendue : {text}")
            return []

        records = []
        for line in text.splitlines():
            line = line.strip()
            if not line or "," not in line:
                continue
            parts = line.split(",")
            hostname = parts[0].strip()
            ip       = parts[1].strip() if len(parts) > 1 else None

            # Ignorer les lignes vides ou invalides
            if not hostname or not re.match(r"[\w\-\.]+", hostname):
                continue

            records.append({
                "record_type": "A",
                "hostname":    hostname,
                "ip":          ip,
                "value":       None,
                "asn":         None,
                "asn_name":    None,
                "country":     None,
                "banner":      None,
                "services":    [],
                "source":      "hackertarget",
            })
        return records

    except requests.RequestException as e:
        log.warning(f"[hackertarget] Requête échouée : {e}")
        return []


# ── DNS direct via socket ──────────────────────────────────────────────────────

def _resolve_dns(domain: str) -> list[dict]:
    """Résolution DNS basique via socket + nslookup pour MX/NS/TXT."""
    records = []

    # Essayer d'importer dnspython si dispo, sinon fallback subprocess
    try:
        import dns.resolver
        records.extend(_dns_python(domain))
    except ImportError:
        records.extend(_dns_subprocess(domain))

    return records


def _dns_python(domain: str) -> list[dict]:
    """Résolution via dnspython."""
    import dns.resolver
    records = []

    query_map = {
        "MX":  DnsRecordType.MX,
        "NS":  DnsRecordType.NS,
        "TXT": DnsRecordType.TXT,
        "A":   DnsRecordType.A,
    }

    for qtype, rtype in query_map.items():
        try:
            answers = dns.resolver.resolve(domain, qtype, lifetime=10)
            for rdata in answers:
                value = str(rdata).strip().rstrip(".")
                ip    = None

                if qtype == "A":
                    ip    = value
                    value = None
                elif qtype == "MX":
                    value = str(rdata.exchange).rstrip(".")
                    try:
                        ip = socket.gethostbyname(value)
                    except Exception:
                        pass

                records.append({
                    "record_type": qtype,
                    "hostname":    domain if qtype in ("MX","NS","TXT") else domain,
                    "ip":          ip,
                    "value":       value,
                    "asn":         None,
                    "asn_name":    None,
                    "country":     None,
                    "banner":      None,
                    "services":    [],
                    "source":      "dns_direct",
                })
        except Exception:
            pass

    return records


def _dns_subprocess(domain: str) -> list[dict]:
    """Fallback : résolution via socket uniquement (A records)."""
    records = []
    try:
        results = socket.getaddrinfo(domain, None)
        ips_seen = set()
        for res in results:
            ip = res[4][0]
            if ip not in ips_seen:
                ips_seen.add(ip)
                records.append({
                    "record_type": "A",
                    "hostname":    domain,
                    "ip":          ip,
                    "value":       None,
                    "asn":         None, "asn_name": None, "country": None,
                    "banner":      None, "services": [],
                    "source":      "socket",
                })
    except Exception:
        pass
    return records


# ── Persistance ───────────────────────────────────────────────────────────────

def _persist(records: list[dict], scan: Scan, db: Session) -> None:
    seen = set()

    for r in records:
        # Dédoublonner hostname+type
        key = (r.get("record_type"), r.get("hostname"), r.get("ip"), r.get("value"))
        if key in seen:
            continue
        seen.add(key)

        rtype_str = r.get("record_type", "A")
        try:
            rtype_enum = DnsRecordType(rtype_str)
        except ValueError:
            rtype_enum = DnsRecordType.A

        # Catégorie automatique
        if r.get("banner"):
            auto_cat, severity = _cat_from_banner(r["banner"])
        else:
            auto_cat, severity = _cat_from_type(rtype_str, r.get("value") or "")

        dns_rec = DnsRecord(
            project_id    = scan.project_id,
            scan_id       = scan.id,
            record_type   = rtype_enum,
            hostname      = r.get("hostname"),
            ip            = r.get("ip"),
            value         = r.get("value"),
            asn           = r.get("asn"),
            asn_name      = r.get("asn_name"),
            country       = r.get("country"),
            banner        = r.get("banner"),
            services      = r.get("services", []),
            auto_category = auto_cat,
        )
        db.add(dns_rec)

        db.add(AutoMapping(
            scan_id     = scan.id,
            project_id  = scan.project_id,
            source_type = "dns_record",
            source_key  = f"{rtype_str}:{r.get('hostname') or r.get('value','')}",
            category    = auto_cat,
            label       = f"{rtype_str} {r.get('hostname') or r.get('value','')} → {auto_cat}",
            severity    = severity,
        ))

        # Alertes
        banner = r.get("banner") or ""
        if "ftp" in banner.lower() and r.get("ip"):
            db.add(Alert(
                project_id = scan.project_id, scan_id = scan.id,
                severity   = AlertSeverity.HIGH,
                title      = f"FTP exposé : {r.get('hostname') or r.get('ip')}",
                detail     = f"Banner : {banner}",
                host       = r.get("hostname") or r.get("ip"), port=21,
            ))
        if APACHE_EOL.search(banner):
            m = APACHE_EOL.search(banner)
            db.add(Alert(
                project_id = scan.project_id, scan_id = scan.id,
                severity   = AlertSeverity.HIGH,
                title      = f"Apache EOL : {m.group(0)}",
                detail     = f"Hôte : {r.get('hostname')} — Banner : {banner}",
                host       = r.get("hostname"),
            ))


# ── Helpers catégorie ──────────────────────────────────────────────────────────

def _cat_from_banner(banner: str) -> tuple[str, AlertSeverity]:
    b = banner.lower()
    for keywords, category, severity in BANNER_CATEGORY:
        if any(kw in b for kw in keywords):
            return category, severity
    return "Other", AlertSeverity.INFO


def _cat_from_type(rtype: str, value: str) -> tuple[str, AlertSeverity]:
    v = value.lower()
    if rtype == "MX":
        if "outlook" in v or "protection.outlook" in v:
            return "Office 365 / Email", AlertSeverity.INFO
        if "google" in v:
            return "Google Workspace / Email", AlertSeverity.INFO
        return "Email", AlertSeverity.INFO
    if rtype == "TXT":
        for key, cat in TXT_CATEGORY.items():
            if key in v:
                return cat, AlertSeverity.INFO
    if rtype == "NS":
        return "DNS / Nameservers", AlertSeverity.INFO
    return "Hosts", AlertSeverity.INFO
