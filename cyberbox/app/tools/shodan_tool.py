"""
tools/shodan_tool.py — Intégration Shodan pour CyberBox

Shodan fournit :
  - Ports ouverts + bannières sur une IP
  - Vulnérabilités CVE associées
  - Géolocalisation, ASN, organisation
  - Historique SSL, technologies web
"""
import logging
from datetime import datetime
from sqlalchemy.orm import Session
from app.models import Scan, ScanStatus, AutoMapping, Alert, AlertSeverity

log = logging.getLogger(__name__)


def _get_api_key():
    from app.settings_service import get_env_value
    return get_env_value("SHODAN_KEY") or ""


def check_shodan_available() -> dict:
    key = _get_api_key()
    if not key:
        return {"available": False, "help": "Clé API manquante — Paramètres & API > Shodan"}
    try:
        import shodan
        api = shodan.Shodan(key)
        info = api.info()
        return {"available": True, "credits": info.get("query_credits", "?")}
    except ImportError:
        return {"available": False, "help": "pip install shodan"}
    except Exception as e:
        return {"available": False, "help": str(e)[:80]}


def run_shodan(scan: Scan, db: Session) -> None:
    scan.status     = ScanStatus.RUNNING
    scan.started_at = datetime.utcnow()
    db.commit()

    target = scan.target.strip()
    log.info(f"[shodan] Recherche → {target}")

    try:
        import shodan
        key = _get_api_key()
        if not key:
            raise ValueError("Clé API Shodan non configurée — Paramètres & API > Shodan")

        api     = shodan.Shodan(key)
        results = []

        # ── Résolution IP si c'est un domaine ────────────────────────────────
        import socket, re
        ips_to_scan = []
        if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', target):
            ips_to_scan = [target]
        else:
            # Recherche par domaine dans Shodan
            try:
                dns_results = api.dns.resolve([target])
                ips_to_scan = list(dns_results.values())
                log.info(f"[shodan] DNS → {ips_to_scan}")
            except Exception:
                try:
                    ip = socket.gethostbyname(target)
                    ips_to_scan = [ip]
                except Exception:
                    ips_to_scan = []

            # Recherche hostname dans Shodan
            try:
                host_search = api.search(f'hostname:"{target}"', limit=20)
                for match in host_search.get("matches", []):
                    ip = match.get("ip_str", "")
                    if ip and ip not in ips_to_scan:
                        ips_to_scan.append(ip)
            except Exception as e:
                log.warning(f"[shodan] Recherche hostname : {e}")

        log.info(f"[shodan] IPs à scanner : {ips_to_scan}")

        # ── Scanner chaque IP ─────────────────────────────────────────────────
        for ip in ips_to_scan[:5]:  # max 5 IPs (quota)
            try:
                host = api.host(ip)
                results.extend(_parse_host(host, target))
                log.info(f"[shodan] {ip} → {len(host.get('data', []))} ports")
            except shodan.exception.APIError as e:
                if "No information available" in str(e):
                    log.info(f"[shodan] {ip} — aucune donnée dans Shodan")
                else:
                    log.warning(f"[shodan] {ip} erreur : {e}")

        # ── Recherche CVE/vulnérabilités par domaine ──────────────────────────
        try:
            vuln_search = api.search(
                f'ssl.cert.subject.cn:"{target}" vuln:*',
                limit=20
            )
            for match in vuln_search.get("matches", []):
                for cve_id, cve_info in match.get("vulns", {}).items():
                    score = float(cve_info.get("cvss", 0))
                    sev   = (AlertSeverity.CRITICAL if score >= 9 else
                             AlertSeverity.HIGH     if score >= 7 else
                             AlertSeverity.MEDIUM   if score >= 4 else AlertSeverity.LOW)
                    results.append({
                        "category": "Vulnérabilités",
                        "severity": sev,
                        "key":      f"cve:{cve_id}:{match.get('ip_str','')}",
                        "label":    f"CVE {cve_id} sur {match.get('ip_str','')} (CVSS {score})",
                        "alert":    score >= 7,
                        "title":    f"CVE {cve_id} (CVSS {score})",
                        "detail":   cve_info.get("summary", "")[:400],
                        "host":     match.get("ip_str", target),
                    })
        except Exception as e:
            log.warning(f"[shodan] CVE search : {e}")

        scan.raw_output = f"{len(results)} résultats Shodan"
        _persist(results, scan, db)
        scan.status      = ScanStatus.DONE
        scan.finished_at = datetime.utcnow()
        log.info(f"[shodan] ✓ {len(results)} résultats persistés")

    except Exception as e:
        scan.status    = ScanStatus.FAILED
        scan.error_msg = str(e)
        log.error(f"[shodan] ERREUR : {e}", exc_info=True)
    finally:
        db.commit()


def _parse_host(host: dict, target: str) -> list[dict]:
    results = []
    ip       = host.get("ip_str", "")
    org      = host.get("org", "")
    country  = host.get("country_name", "")
    asn      = host.get("asn", "")

    # Infos générales
    results.append({
        "category": "Exposition Internet",
        "severity": AlertSeverity.INFO,
        "key":      f"host:{ip}",
        "label":    f"Hôte: {ip} | Org: {org} | {country} | {asn}",
        "alert":    False,
        "title":    f"Hôte Shodan: {ip}",
        "detail":   f"Organisation: {org}\nPays: {country}\nASN: {asn}",
        "host":     ip,
    })

    # Ports ouverts
    risky_ports = {21, 23, 445, 3389, 1433, 3306, 5432, 6379, 27017}
    for service in host.get("data", []):
        port    = service.get("port", 0)
        banner  = service.get("data", "")[:200]
        product = service.get("product", "")
        version = service.get("version", "")
        transport = service.get("transport", "tcp")

        sev = AlertSeverity.HIGH if port in risky_ports else AlertSeverity.LOW
        results.append({
            "category": "Exposition Internet",
            "severity": sev,
            "key":      f"port:{ip}:{port}",
            "label":    f"Port {port}/{transport} ouvert sur {ip} — {product} {version}".strip(),
            "alert":    port in risky_ports,
            "title":    f"Port {port} exposé sur {ip}",
            "detail":   banner,
            "host":     ip,
        })

        # Vulnérabilités dans les bannières
        for cve_id, cve_info in service.get("vulns", {}).items():
            score = float(cve_info.get("cvss", 0))
            sev   = (AlertSeverity.CRITICAL if score >= 9 else
                     AlertSeverity.HIGH     if score >= 7 else
                     AlertSeverity.MEDIUM   if score >= 4 else AlertSeverity.LOW)
            results.append({
                "category": "Vulnérabilités",
                "severity": sev,
                "key":      f"cve:{cve_id}:{ip}",
                "label":    f"CVE {cve_id} sur {ip}:{port} (CVSS {score})",
                "alert":    score >= 7,
                "title":    f"CVE {cve_id} (CVSS {score})",
                "detail":   cve_info.get("summary", "")[:400],
                "host":     ip,
            })

        # SSL / Certificats
        ssl_info = service.get("ssl", {})
        if ssl_info:
            cert = ssl_info.get("cert", {})
            subject = cert.get("subject", {})
            cn = subject.get("CN", "")
            expires = cert.get("expires", "")
            results.append({
                "category": "SSL Tracker",
                "severity": AlertSeverity.INFO,
                "key":      f"ssl:{ip}:{port}",
                "label":    f"SSL {ip}:{port} — CN={cn} expire={expires}",
                "alert":    False,
                "title":    f"Certificat SSL: {cn}",
                "detail":   f"IP: {ip}:{port}\nCN: {cn}\nExpire: {expires}",
                "host":     ip,
            })

    return results


def _persist(results: list[dict], scan: Scan, db: Session) -> None:
    seen = set()
    for r in results:
        key = r.get("key", "")
        if not key or key in seen:
            continue
        seen.add(key)
        db.add(AutoMapping(
            scan_id=scan.id, project_id=scan.project_id,
            source_type="shodan", source_key=key,
            category=r["category"], label=r["label"][:250],
            severity=r["severity"],
        ))
        if r.get("alert"):
            db.add(Alert(
                project_id=scan.project_id, scan_id=scan.id,
                severity=r["severity"],
                title=r.get("title", "")[:255],
                detail=r.get("detail", "")[:1000],
                host=r.get("host", scan.target),
            ))
