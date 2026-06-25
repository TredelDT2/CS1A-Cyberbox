"""
tasks.py — Tâches Celery pour les scans en arrière-plan

Chaque outil tourne dans un worker séparé, sans bloquer l'API.
"""

from celery import Celery
from app.config import settings

celery_app = Celery(
    "cyberbox",
    broker=settings.REDIS_URL,
    backend=settings.REDIS_URL,
)

celery_app.conf.update(
    task_serializer    = "json",
    result_serializer  = "json",
    accept_content     = ["json"],
    timezone           = "Europe/Paris",
    task_track_started = True,
    # Timeout global (court pour nmap/dns)
    task_soft_time_limit = 600,    # 10 min
    task_time_limit      = 660,
    broker_connection_retry_on_startup = True,
)


@celery_app.task(bind=True, name="tasks.run_nmap_scan")
def run_nmap_scan(self, scan_id: str, flags: str = "-sV --open", ports: str = "1-1000"):
    """Lance un scan nmap en arrière-plan."""
    from app.database import get_sync_db
    from app.models import Scan
    from app.tools.nmap_runner import run_nmap
    import uuid

    for db in get_sync_db():
        scan = db.query(Scan).filter(Scan.id == uuid.UUID(scan_id)).first()
        if not scan:
            raise ValueError(f"Scan {scan_id} introuvable")

        # Mise à jour du celery_id pour tracking
        scan.celery_id = self.request.id
        db.commit()

        run_nmap(scan, db, flags=flags, ports=ports)
    return {"scan_id": scan_id, "status": "done"}


@celery_app.task(bind=True, name="tasks.run_dnsdumpster_scan")
def run_dnsdumpster_scan(self, scan_id: str):
    """Lance un scraping DNSDumpster en arrière-plan."""
    from app.database import get_sync_db
    from app.models import Scan
    from app.tools.dnsdumpster import run_dnsdumpster
    import uuid

    for db in get_sync_db():
        scan = db.query(Scan).filter(Scan.id == uuid.UUID(scan_id)).first()
        if not scan:
            raise ValueError(f"Scan {scan_id} introuvable")

        scan.celery_id = self.request.id
        db.commit()

        run_dnsdumpster(scan, db)
    return {"scan_id": scan_id, "status": "done"}


@celery_app.task(bind=True, name="tasks.run_spiderfoot_scan", soft_time_limit=3600, time_limit=3720)
def run_spiderfoot_scan(self, scan_id: str, modules: str = ""):
    from app.database import get_sync_db
    from app.models import Scan
    from app.tools.spiderfoot import run_spiderfoot
    import uuid
    for db in get_sync_db():
        scan = db.query(Scan).filter(Scan.id == uuid.UUID(scan_id)).first()
        if not scan: raise ValueError(f"Scan {scan_id} introuvable")
        scan.celery_id = self.request.id
        db.commit()
        run_spiderfoot(scan, db, modules=modules)
    return {"scan_id": scan_id, "status": "done"}


@celery_app.task(bind=True, name="tasks.run_opencti_scan", soft_time_limit=600, time_limit=660)
def run_opencti_scan(self, scan_id: str):
    from app.database import get_sync_db
    from app.models import Scan
    from app.tools.opencti import run_opencti
    import uuid
    for db in get_sync_db():
        scan = db.query(Scan).filter(Scan.id == uuid.UUID(scan_id)).first()
        if not scan: raise ValueError(f"Scan {scan_id} introuvable")
        scan.celery_id = self.request.id
        db.commit()
        run_opencti(scan, db)
    return {"scan_id": scan_id, "status": "done"}

@celery_app.task(bind=True, name="tasks.run_shodan_scan")
def run_shodan_scan(self, scan_id: str):
    from app.database import get_sync_db
    from app.models import Scan
    from app.tools.shodan_tool import run_shodan
    import uuid
    for db in get_sync_db():
        scan = db.query(Scan).filter(Scan.id == uuid.UUID(scan_id)).first()
        if not scan: raise ValueError(f"Scan {scan_id} introuvable")
        scan.celery_id = self.request.id
        db.commit()
        run_shodan(scan, db)
    return {"scan_id": scan_id, "status": "done"}


@celery_app.task(bind=True, name="tasks.run_theharvester_scan", soft_time_limit=1200, time_limit=1260)
def run_theharvester_scan(self, scan_id: str):
    from app.database import get_sync_db
    from app.models import Scan
    from app.tools.theharvester_tool import run_theharvester
    import uuid
    for db in get_sync_db():
        scan = db.query(Scan).filter(Scan.id == uuid.UUID(scan_id)).first()
        if not scan: raise ValueError(f"Scan {scan_id} introuvable")
        scan.celery_id = self.request.id
        db.commit()
        run_theharvester(scan, db)
    return {"scan_id": scan_id, "status": "done"}


@celery_app.task(bind=True, name="tasks.run_whois_scan", soft_time_limit=60, time_limit=90)
def run_whois_scan(self, scan_id: str):
    from app.tools.whois_tool import run_whois
    from app.database import get_sync_db
    from app.models import Scan
    import uuid as _uuid
    for db in get_sync_db():
        scan = db.query(Scan).filter(Scan.id == _uuid.UUID(scan_id)).first()
        if not scan: return {"error": "Scan not found"}
        run_whois(scan, db)
        return {"scan_id": scan_id, "status": scan.status}


@celery_app.task(bind=True, name="tasks.run_amass_scan", soft_time_limit=3600, time_limit=3720)
def run_amass_scan(self, scan_id: str):
    from app.database import get_sync_db
    from app.models import Scan
    from app.tools.amass_tool import run_amass
    import uuid
    for db in get_sync_db():
        scan = db.query(Scan).filter(Scan.id == uuid.UUID(scan_id)).first()
        if not scan: raise ValueError(f"Scan {scan_id} introuvable")
        scan.celery_id = self.request.id
        db.commit()
        run_amass(scan, db)
    return {"scan_id": scan_id, "status": "done"}

