"""
tools/opencti.py — Intégration OpenCTI pour CyberBox

Stratégie de recherche pour un domaine/IP/email :
  1. Observable exact (Domain-Name, URL, IPv4-Addr)
  2. Relations de cet observable → menaces, campagnes, malwares, rapports
  3. Indicateurs contenant la valeur (pattern STIX)
  4. Rapports mentionnant la cible dans leur nom/description
"""
import logging
from datetime import datetime
from sqlalchemy.orm import Session
from app.models import Scan, ScanStatus, AutoMapping, Alert

log = logging.getLogger(__name__)


def _cfg():
    from app.settings_service import get_env_value
    url   = get_env_value("OPENCTI_URL")   or ""
    token = get_env_value("OPENCTI_TOKEN") or ""
    return url.rstrip("/"), token


def check_opencti_available() -> dict:
    url, token = _cfg()
    if not token:
        return {"available": False, "url": url,
                "help": "Token manquant — Paramètres & API > OpenCTI"}
    if not url:
        return {"available": False, "url": "",
                "help": "URL manquante — Paramètres & API > OpenCTI"}
    try:
        import requests
        r = requests.get(f"{url}/graphql",
                         headers={"Authorization": f"Bearer {token}"},
                         timeout=5)
        if r.status_code in (200, 400):
            return {"available": True, "url": url}
        if r.status_code == 401:
            return {"available": False, "url": url, "help": "Token invalide (401)"}
        return {"available": False, "url": url, "help": f"HTTP {r.status_code}"}
    except Exception as e:
        return {"available": False, "url": url, "help": str(e)[:80]}


def run_opencti(scan: Scan, db: Session) -> None:
    scan.status     = ScanStatus.RUNNING
    scan.started_at = datetime.utcnow()
    db.commit()

    target = scan.target.strip()
    url, token = _cfg()

    try:
        if not token:
            raise ValueError("Token OpenCTI non configuré — Paramètres & API")
        if not url:
            raise ValueError("URL OpenCTI non configurée — Paramètres & API")

        import requests as _req

        # Client GraphQL direct — évite le healthcheck pycti qui peut échouer
        # sur certaines instances (demo.opencti.io, instances derrière proxy, etc.)
        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type":  "application/json",
        }

        def gql(query, variables=None):
            """Execute une requête GraphQL sur OpenCTI."""
            payload = {"query": query}
            if variables:
                payload["variables"] = variables
            r = _req.post(f"{url}/graphql", json=payload,
                          headers=headers, timeout=30)
            r.raise_for_status()
            data = r.json()
            if "errors" in data:
                log.warning(f"[opencti] GraphQL errors: {data['errors'][:1]}")
            return data.get("data", {})

        log.info(f"[opencti] GraphQL direct vers {url} — cible : {target}")

        results = []
        seen    = set()

        # ── 1. Observable exact ──────────────────────────────────────────────
        observable_ids = []
        try:
            OBS_QUERY = """
            query ObsSearch($filters: FilterGroup) {
              stixCyberObservables(filters: $filters, first: 10) {
                edges { node {
                  id entity_type observable_value
                } }
              }
            }"""
            data = gql(OBS_QUERY, variables={
                "filters": {
                    "mode": "and",
                    "filters": [{"key": "value", "values": [target], "operator": "eq",
                                 "mode": "or"}],
                    "filterGroups": [],
                }
            })
            obs_list = (data.get("stixCyberObservables") or {}).get("edges", [])
            for edge in obs_list:
                obs   = edge.get("node", {})
                oid   = obs.get("id", "")
                otype = obs.get("entity_type", "observable")
                oval  = obs.get("observable_value", target)
                observable_ids.append(oid)
                key = f"obs:{oid}"
                if key not in seen:
                    seen.add(key)
                    results.append({
                        "category": "IoC",
                        "severity": "high",
                        "key":      key,
                        "label":    f"Observable [{otype}]: {oval}",
                        "alert":    True,
                        "title":    f"Observable OpenCTI: {oval}",
                        "detail":   f"Type: {otype} | ID: {oid}",
                    })
            log.info(f"[opencti] {len(observable_ids)} observables exacts")
        except Exception as e:
            log.warning(f"[opencti] Observables: {e}")

        # ── 2. Relations de l'observable ─────────────────────────────────────
        for obs_id in observable_ids[:3]:
            # Rapports contenant cet observable
            try:
                REP_QUERY = """
                query Reports($filters: FilterGroup) {
                  reports(filters: $filters, first: 10) {
                    edges { node { id name published description } }
                  }
                }"""
                data = gql(REP_QUERY, variables={
                    "filters": {
                        "mode": "and",
                        "filters": [{"key": "objectContains", "values": [obs_id],
                                     "operator": "eq", "mode": "or"}],
                        "filterGroups": [],
                    }
                })
                for edge in (data.get("reports") or {}).get("edges", []):
                    rep = edge.get("node", {})
                    key = f"rep:{rep.get('id','')}"
                    if key not in seen:
                        seen.add(key)
                        pub = str(rep.get("published", ""))[:10]
                        results.append({
                            "category": "Rapports CTI", "severity": "medium",
                            "key":   key,
                            "label": f"Rapport: {rep.get('name','')} ({pub})",
                            "alert": True,
                            "title": rep.get("name","")[:255],
                            "detail": str(rep.get("description",""))[:500],
                        })
            except Exception as e:
                log.warning(f"[opencti] Rapports liés: {e}")

            # Relations STIX
            try:
                REL_QUERY = """
                query Rels($obsId: String!) {
                  stixCoreRelationships(
                    filters: {
                      mode: or
                      filters: [
                        {key: "fromId", values: [$obsId], operator: eq, mode: or}
                        {key: "toId",   values: [$obsId], operator: eq, mode: or}
                      ]
                      filterGroups: []
                    }
                    first: 20
                  ) {
                    edges { node {
                      relationship_type
                      from { ... on BasicObject { id entity_type }
                             ... on BasicRelationship { id entity_type }
                             ... on StixDomainObject { name description } }
                      to   { ... on BasicObject { id entity_type }
                             ... on BasicRelationship { id entity_type }
                             ... on StixDomainObject { name description } }
                    }}
                  }
                }"""
                data = gql(REL_QUERY, variables={"obsId": obs_id})
                for edge in (data.get("stixCoreRelationships") or {}).get("edges", []):
                    rel      = edge.get("node", {})
                    rel_type = rel.get("relationship_type", "")
                    for side in ["from", "to"]:
                        entity = rel.get(side) or {}
                        eid    = entity.get("id", "")
                        ename  = entity.get("name", "")
                        etype  = entity.get("entity_type", "")
                        if not eid or eid == obs_id: continue
                        key = f"rel:{obs_id[:8]}:{eid[:8]}"
                        if key not in seen:
                            seen.add(key)
                            cat, sev = _classify_entity(etype)
                            results.append({
                                "category": cat, "severity": sev,
                                "key":   key,
                                "label": f"{rel_type} → [{etype}] {ename}",
                                "alert": sev in ("critical","high"),
                                "title": f"{etype}: {ename}",
                                "detail": entity.get("description","")[:300],
                            })
            except Exception as e:
                log.warning(f"[opencti] Relations STIX: {e}")

        # ── 3. Indicateurs (pattern contains la cible) ───────────────────────
        try:
            IND_QUERY = """
            query Indicators($filters: FilterGroup) {
              indicators(filters: $filters, first: 20) {
                edges { node {
                  id name pattern x_opencti_score
                } }
              }
            }"""
            data = gql(IND_QUERY, variables={
                "filters": {
                    "mode": "and",
                    "filters": [{"key": "pattern", "values": [target],
                                 "operator": "contains", "mode": "or"}],
                    "filterGroups": [],
                }
            })
            for edge in (data.get("indicators") or {}).get("edges", []):
                ind   = edge.get("node", {})
                key   = f"ind:{ind.get('id','')}"
                if key not in seen:
                    seen.add(key)
                    score = ind.get("x_opencti_score", 0) or 0
                    sev   = "critical" if score >= 80 else "high" if score >= 50 else "medium"
                    results.append({
                        "category": "IoC", "severity": sev,
                        "key":   key,
                        "label": f"Indicateur: {ind.get('name','')} (score {score})",
                        "alert": score >= 50,
                        "title": ind.get("name","")[:255],
                        "detail": ind.get("pattern","")[:500],
                    })
            log.info(f"[opencti] indicateurs pattern OK")
        except Exception as e:
            log.warning(f"[opencti] Indicateurs pattern: {e}")

        # ── 4. Rapports mentionnant la cible ─────────────────────────────────
        try:
            REP2_QUERY = """
            query Reports2($filters: FilterGroup) {
              reports(filters: $filters, first: 10) {
                edges { node { id name published description } }
              }
            }"""
            data = gql(REP2_QUERY, variables={
                "filters": {
                    "mode": "and",
                    "filters": [{"key": "name", "values": [target],
                                 "operator": "contains", "mode": "or"}],
                    "filterGroups": [],
                }
            })
            for edge in (data.get("reports") or {}).get("edges", []):
                rep = edge.get("node", {})
                key = f"rep:{rep.get('id','')}"
                if key not in seen:
                    seen.add(key)
                    pub = str(rep.get("published",""))[:10]
                    results.append({
                        "category": "Rapports CTI", "severity": "info",
                        "key":   key,
                        "label": f"Rapport: {rep.get('name','')} ({pub})",
                        "alert": False,
                        "title": rep.get("name","")[:255],
                        "detail": rep.get("description","")[:500],
                    })
            log.info(f"[opencti] rapports nom OK")
        except Exception as e:
            log.warning(f"[opencti] Rapports nom: {e}")

        # ── 5. Résumé ─────────────────────────────────────────────────────────
        if not results:
            # Aucun résultat — c'est une info normale pour un domaine inconnu
            results.append({
                "category": "Rapports CTI",
                "severity": "info",
                "key":      f"notfound:{target}",
                "label":    f"Aucune menace connue pour {target}",
                "alert":    False,
                "title":    "Aucune menace trouvée",
                "detail":   f"{target} n'est référencé dans aucun rapport/indicateur OpenCTI.",
            })

        scan.raw_output = f"{len(results)} résultats OpenCTI pour {target}"
        _persist(results, scan, db)
        scan.status      = ScanStatus.DONE
        scan.finished_at = datetime.utcnow()
        log.info(f"[opencti] ✓ {len(results)} entités")

    except Exception as e:
        scan.status    = ScanStatus.FAILED
        scan.error_msg = str(e)
        log.error(f"[opencti] ERREUR: {e}", exc_info=True)
    finally:
        db.commit()


def _classify_entity(entity_type: str) -> tuple:
    """Retourne (catégorie, sévérité) selon le type d'entité STIX."""
    mapping = {
        "Malware":                  ("Threat Intelligence", "critical"),
        "Malware-Analysis":         ("Threat Intelligence", "high"),
        "Threat-Actor-Group":       ("Threat Intelligence", "high"),
        "Threat-Actor-Individual":  ("Threat Intelligence", "high"),
        "Intrusion-Set":            ("Threat Intelligence", "high"),
        "Campaign":                 ("Threat Intelligence", "medium"),
        "Attack-Pattern":           ("Vulnérabilités",      "medium"),
        "Vulnerability":            ("Vulnérabilités",      "high"),
        "Tool":                     ("Threat Intelligence", "medium"),
        "Infrastructure":           ("Exposition Internet", "medium"),
        "Identity":                 ("Identité Numérique",  "info"),
        "Location":                 ("Identité Numérique",  "info"),
        "Report":                   ("Rapports CTI",        "info"),
        "Indicator":                ("IoC",                 "high"),
    }
    return mapping.get(entity_type, ("Threat Intelligence", "info"))


def _persist(results, scan, db):
    seen = set()
    for r in results:
        key = r.get("key", "")
        if not key or key in seen:
            continue
        seen.add(key)
        sev = r["severity"]
        if hasattr(sev, "value"):
            sev = sev.value
        db.add(AutoMapping(
            scan_id     = scan.id,
            project_id  = scan.project_id,
            source_type = "opencti",
            source_key  = key,
            category    = r["category"],
            label       = r["label"][:250],
            severity    = sev,
        ))
        if r.get("alert"):
            db.add(Alert(
                project_id = scan.project_id,
                scan_id    = scan.id,
                severity   = sev,
                title      = r.get("title", "")[:255],
                detail     = r.get("detail", "")[:1000],
                host       = scan.target,
            ))
