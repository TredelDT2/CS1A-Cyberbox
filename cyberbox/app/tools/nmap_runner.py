"""
tools/nmap_runner.py — Wrapper nmap pour CyberBox

Fonctionnement :
  1. Lance nmap via python-nmap (subprocess géré)
  2. Parse le résultat XML natif de nmap
  3. Auto-catégorise chaque port via PORT_CATEGORY_MAP
  4. Génère les alertes automatiques (EOL, FTP exposé, etc.)
  5. Persiste tout en DB (OpenPort, AutoMapping, Alert)
"""

import time
import logging
from datetime import datetime
from typing import Generator

import nmap
from sqlalchemy.orm import Session

from app.models import (
    Scan, ScanStatus, OpenPort, AutoMapping, Alert,
    PortCategory, AlertSeverity, PORT_CATEGORY_MAP
)

log = logging.getLogger(__name__)


# ─── Règles d'alerte automatique ─────────────────────────────────────────────
# (product_keyword, version_max, severity, message)
EOL_RULES = [
    ("Apache",      "2.4",  AlertSeverity.HIGH,   "Apache < 2.4 — version EOL, failles connues"),
    ("ProFTPD",     "1.3.6",AlertSeverity.HIGH,   "ProFTPD < 1.3.6 — vulnérabilités connues"),
    ("OpenSSH",     "7.0",  AlertSeverity.MEDIUM, "OpenSSH < 7.0 — mise à jour recommandée"),
    ("nginx",       "1.20", AlertSeverity.LOW,    "nginx < 1.20 — version ancienne"),
    ("Microsoft-IIS","8.0", AlertSeverity.MEDIUM, "IIS < 8.0 — version EOL"),
]

# Ports intrinsèquement risqués si exposés publiquement
RISKY_PORTS = {
    21:    (AlertSeverity.HIGH,     "FTP (port 21) exposé publiquement — protocole non chiffré"),
    23:    (AlertSeverity.CRITICAL, "Telnet (port 23) exposé — authentification en clair"),
    445:   (AlertSeverity.HIGH,     "SMB (port 445) exposé — risque EternalBlue/ransomware"),
    3389:  (AlertSeverity.HIGH,     "RDP (port 3389) exposé — risque brute-force / BlueKeep"),
    1433:  (AlertSeverity.HIGH,     "MSSQL (port 1433) exposé publiquement"),
    3306:  (AlertSeverity.HIGH,     "MySQL (port 3306) exposé publiquement"),
    5432:  (AlertSeverity.HIGH,     "PostgreSQL (port 5432) exposé publiquement"),
    6379:  (AlertSeverity.CRITICAL, "Redis (port 6379) exposé sans auth — données accessibles"),
    27017: (AlertSeverity.CRITICAL, "MongoDB (port 27017) exposé sans auth"),
}


# ─── Auto-catégorisation ──────────────────────────────────────────────────────

def categorize_port(port: int, service_name: str, product: str) -> PortCategory:
    """Détermine la catégorie d'un port ouvert."""
    if port in PORT_CATEGORY_MAP:
        return PORT_CATEGORY_MAP[port]

    svc = (service_name or "").lower()
    prd = (product or "").lower()

    if "ftp"    in svc or "ftp"    in prd: return PortCategory.FTP
    if "ssh"    in svc:                    return PortCategory.SSH
    if "smtp"   in svc or "imap" in svc or "pop" in svc: return PortCategory.SMTP
    if "http"   in svc:
        return PortCategory.HTTPS if "ssl" in svc or "tls" in svc else PortCategory.HTTP
    if "dns"    in svc:                    return PortCategory.DNS
    if "sip"    in svc or "voip" in svc:  return PortCategory.VOIP
    if "mysql"  in prd or "postgres" in prd or "mssql" in prd or "mongo" in prd:
        return PortCategory.DATABASE
    if "rdp"    in svc or "ms-wbt" in svc: return PortCategory.RDP
    if "smb"    in svc or "netbios" in svc: return PortCategory.SMB

    return PortCategory.OTHER


def check_version_eol(product: str, version: str) -> tuple[AlertSeverity, str] | None:
    """Compare la version détectée aux règles EOL. Retourne (severity, message) ou None."""
    if not product or not version:
        return None
    for keyword, min_version, severity, message in EOL_RULES:
        if keyword.lower() in product.lower():
            # Comparaison simplifiée : on compare les tuples de version
            try:
                detected = tuple(int(x) for x in version.split(".")[:2] if x.isdigit())
                minimum  = tuple(int(x) for x in min_version.split(".")[:2])
                if detected < minimum:
                    return severity, f"{message} (détecté : {product} {version})"
            except Exception:
                pass
    return None


# ─── Runner principal ─────────────────────────────────────────────────────────

def run_nmap(
    scan: Scan,
    db: Session,
    flags: str = "-sV --open",
    ports: str = "1-1000",
) -> None:
    """
    Lance le scan nmap, parse les résultats et persiste en DB.
    Appelé depuis une tâche Celery (thread sync).

    Args:
        scan:  objet Scan déjà créé en DB (status=PENDING)
        db:    session SQLAlchemy sync
        flags: options nmap (ex: "-sV -sC")
        ports: plage de ports (ex: "1-65535" ou "21,22,80,443")
    """
    scan.status     = ScanStatus.RUNNING
    scan.started_at = datetime.utcnow()
    db.commit()

    nm = nmap.PortScanner()
    start = time.time()

    log.info(f"[nmap] Scan démarré → {scan.target} | flags={flags} ports={ports}")

    try:
        nm.scan(
            hosts=scan.target,
            ports=ports,
            arguments=flags,
        )
        scan.raw_output = nm.get_nmap_last_output()
        scan.duration_s = time.time() - start

        _parse_and_persist(nm, scan, db)

        scan.status      = ScanStatus.DONE
        scan.finished_at = datetime.utcnow()
        log.info(f"[nmap] Scan terminé en {scan.duration_s:.1f}s")

    except nmap.PortScannerError as e:
        scan.status    = ScanStatus.FAILED
        scan.error_msg = str(e)
        log.error(f"[nmap] Erreur scan : {e}")

    finally:
        db.commit()


def _parse_and_persist(nm: nmap.PortScanner, scan: Scan, db: Session) -> None:
    """Parse la sortie nmap et crée les objets OpenPort + AutoMapping + Alert."""

    for host in nm.all_hosts():
        host_info = nm[host]
        hostname  = host_info.hostname() or host

        for proto in host_info.all_protocols():
            for port_num, port_data in host_info[proto].items():

                state        = port_data.get("state", "")
                service_name = port_data.get("name", "")
                product      = port_data.get("product", "")
                version      = port_data.get("version", "")
                extra_info   = port_data.get("extrainfo", "")

                if state != "open":
                    continue

                category = categorize_port(port_num, service_name, product)

                # ── OpenPort ──────────────────────────────────────────────────
                open_port = OpenPort(
                    scan_id      = scan.id,
                    project_id   = scan.project_id,
                    host         = hostname,
                    ip           = host,
                    port         = port_num,
                    protocol     = proto,
                    state        = state,
                    service_name = service_name,
                    product      = product,
                    version      = version,
                    extra_info   = extra_info,
                    category     = category,
                )
                db.add(open_port)

                # ── AutoMapping ───────────────────────────────────────────────
                mapping = AutoMapping(
                    scan_id     = scan.id,
                    project_id  = scan.project_id,
                    source_type = "port",
                    source_key  = str(port_num),
                    category    = category.value,
                    label       = f"Port {port_num}/{proto} → {service_name} {product} {version}".strip(),
                    severity    = AlertSeverity.INFO,
                )
                db.add(mapping)

                # ── Alerte : port risqué ──────────────────────────────────────
                if port_num in RISKY_PORTS:
                    sev, msg = RISKY_PORTS[port_num]
                    db.add(Alert(
                        project_id = scan.project_id,
                        scan_id    = scan.id,
                        severity   = sev,
                        title      = msg,
                        detail     = f"Hôte : {hostname} ({host}) — Port {port_num}/{proto}",
                        host       = hostname,
                        port       = port_num,
                    ))

                # ── Alerte : version EOL ──────────────────────────────────────
                eol = check_version_eol(product, version)
                if eol:
                    sev, msg = eol
                    db.add(Alert(
                        project_id = scan.project_id,
                        scan_id    = scan.id,
                        severity   = sev,
                        title      = msg,
                        detail     = f"Hôte : {hostname} ({host}) — Port {port_num}",
                        host       = hostname,
                        port       = port_num,
                    ))


# ─── Générateur de résumé (pour l'API) ───────────────────────────────────────

def summarize_host(nm: nmap.PortScanner, host: str) -> dict:
    """Retourne un dict propre pour un hôte scanné."""
    h = nm[host]
    ports = []
    for proto in h.all_protocols():
        for port_num, data in h[proto].items():
            if data.get("state") == "open":
                ports.append({
                    "port":     port_num,
                    "proto":    proto,
                    "service":  data.get("name", ""),
                    "product":  data.get("product", ""),
                    "version":  data.get("version", ""),
                    "category": categorize_port(
                        port_num, data.get("name",""), data.get("product","")
                    ).value,
                })
    return {
        "host":     host,
        "hostname": h.hostname(),
        "state":    h.state(),
        "ports":    ports,
    }
