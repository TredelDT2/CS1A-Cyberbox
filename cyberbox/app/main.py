"""
main.py — CyberBox FastAPI
Routes UI (HTMX/Jinja2) + Routes API REST
"""

from datetime import datetime
import warnings
warnings.filterwarnings("ignore", message="urllib3.*doesn't match a supported version")
warnings.filterwarnings("ignore", category=DeprecationWarning, module="requests")

from fastapi import FastAPI, Depends, HTTPException, Request, status
from fastapi.responses import StreamingResponse
import io
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from pydantic import BaseModel
from typing import Literal
import uuid, os

from app.database import get_db
from app.models import (
    Project, Scan, ScanTool, ScanStatus,
    DnsRecord, OpenPort, Alert, AutoMapping, Setting
)

app = FastAPI(title="CyberBox API", version="0.1.0")

@app.on_event("startup")
async def startup():
    """Démarrage CyberBox — vérification .env."""
    import logging
    log = logging.getLogger(__name__)
    from app.settings_service import ENV_PATH
    if ENV_PATH.exists():
        log.info(f"[startup] .env chargé depuis {ENV_PATH}")
    else:
        log.warning(f"[startup] .env introuvable : {ENV_PATH}")

static_dir = os.path.join(os.path.dirname(__file__), "static")
if os.path.exists(static_dir):
    app.mount("/static", StaticFiles(directory=static_dir), name="static")

templates = Jinja2Templates(directory=os.path.join(os.path.dirname(__file__), "templates"))

# Enregistrer le filtre tojson pour les templates Jinja2
import json as _json
templates.env.filters["tojson"] = lambda v: _json.dumps(v, ensure_ascii=False)


# ── Middleware F5/refresh ────────────────────────────────────────────────────
# Les routes /ui/section/*, /ui/dashboard et /ui/scan-form retournent un
# partial HTML (sans layout) destiné à être injecté dans #content via HTMX.
# Si la page est rechargée directement (F5 / Ctrl+Shift+R / lien copié),
# le navigateur fait une requête SANS le header HX-Request : on wrappe alors
# le partial dans base.html pour conserver topbar/sidebar/styles.
WRAPPABLE_PREFIXES = ("/ui/section/", "/ui/dashboard", "/ui/scan-form")

@app.middleware("http")
async def wrap_partial_on_direct_load(request: Request, call_next):
    path = request.url.path
    is_wrappable = any(path == p or path.startswith(p) for p in WRAPPABLE_PREFIXES)
    is_htmx      = request.headers.get("HX-Request") == "true"

    if not (is_wrappable and not is_htmx):
        return await call_next(request)

    # Requête directe (F5) sur une route partial → wrapper dans base.html
    response = await call_next(request)

    if response.status_code != 200:
        return response
    if "text/html" not in response.headers.get("content-type", ""):
        return response

    # Lire le corps du partial
    try:
        body_chunks = [chunk async for chunk in response.body_iterator]
        partial_html = b"".join(body_chunks).decode("utf-8")
    except AttributeError:
        # Réponse sans body_iterator (déjà bufferisée) — laisser passer tel quel
        return response

    # Reconstruire le contexte minimal pour base.html
    project_id = request.query_params.get("project_id", "")
    db_gen = get_db()
    db = await db_gen.__anext__()
    try:
        projects = await _get_projects(db)
        current  = await _get_project(db, project_id) if project_id else None

        # Déterminer la section active pour le surlignage du sidebar
        section = "home"
        if path.startswith("/ui/section/"):
            section = path.removeprefix("/ui/section/").split("?")[0]
        elif path.startswith("/ui/dashboard"):
            section = "home"

        wrapped = templates.get_template("base.html").render(
            request=request, projects=projects, current_project=current,
            section=section, title="CyberBox",
            _injected_content=partial_html,
        )
        return HTMLResponse(content=wrapped, status_code=200)
    finally:
        await db_gen.aclose()

SECTION_LABELS = {
    "fiche":"Fiche ID","contacts":"Contacts","locations":"Locations",
    "documents":"Documents","depannages":"Dépannages","montages":"Montages",
    "rapports":"Rapports d'intervention","checklists":"Checklists",
    "passwords":"Passwords","wan":"Internet / WAN","lan":"LAN",
    "email":"Email","antivirus":"Antivirus","licences":"Licences",
    "o365":"Office 365","vpn":"VPN","wifi":"Wi-Fi","ftp":"FTP",
    "ad":"Active Directory","backup":"Backup","voip":"VoIP",
    "win-srv":"Windows Server","win-desk":"Windows Desktop","win-lap":"Windows Laptop",
    "vm":"VM","router":"Router","switch":"Switch","nas":"NAS",
    "printer":"Printer","phone":"Téléphone","mappings":"Auto-mappings","whois":"WHOIS",
}

# ── Helpers ───────────────────────────────────────────────────────────────────

async def _get_projects(db):
    r = await db.execute(select(Project).order_by(Project.created_at.desc()))
    return list(r.scalars().all())

async def _get_project(db, pid):
    if not pid: return None
    try: uid = uuid.UUID(pid)
    except ValueError: return None
    r = await db.execute(select(Project).where(Project.id == uid))
    return r.scalar_one_or_none()

async def _get_or_404(db, model, id_str):
    try: uid = uuid.UUID(id_str)
    except ValueError: raise HTTPException(400, "UUID invalide")
    r = await db.execute(select(model).where(model.id == uid))
    obj = r.scalar_one_or_none()
    if not obj: raise HTTPException(404, f"{model.__name__} introuvable")
    return obj

async def _dashboard_ctx(db, project):
    if not project:
        return {"dns_count":0,"port_count":0,"alert_count":0,"scan_count":0,
                "alerts":[],"mappings":[],"scans":[]}
    uid = project.id
    dc = (await db.execute(select(func.count()).select_from(DnsRecord).where(DnsRecord.project_id==uid))).scalar()
    pc = (await db.execute(select(func.count()).select_from(OpenPort).where(OpenPort.project_id==uid))).scalar()
    ac = (await db.execute(select(func.count()).select_from(Alert).where(Alert.project_id==uid,Alert.resolved==False))).scalar()
    sc = (await db.execute(select(func.count()).select_from(Scan).where(Scan.project_id==uid))).scalar()
    ar = (await db.execute(select(Alert).where(Alert.project_id==uid,Alert.resolved==False).order_by(Alert.created_at.desc()).limit(5))).scalars().all()
    mr = (await db.execute(select(AutoMapping).where(AutoMapping.project_id==uid).order_by(AutoMapping.created_at.desc()).limit(10))).scalars().all()
    sr = (await db.execute(select(Scan).where(Scan.project_id==uid).order_by(Scan.created_at.desc()).limit(8))).scalars().all()
    return {"dns_count":dc,"port_count":pc,"alert_count":ac,"scan_count":sc,
            "alerts":[_ad(a) for a in ar],"mappings":[_md(m) for m in mr],"scans":[_sd(s) for s in sr]}

# serializers
def _pd(p): return {"id":str(p.id),"name":p.name,"domain":p.domain,"description":p.description,"color":p.color,"created_at":p.created_at.isoformat() if p.created_at else None}
def _sd(s): return {"id":str(s.id),"tool":s.tool.value if hasattr(s.tool,"value") else s.tool,"status":s.status.value if hasattr(s.status,"value") else s.status,"target":s.target,"options":s.options,"duration_s":s.duration_s,"error_msg":s.error_msg,"started_at":s.started_at.isoformat() if s.started_at else None,"finished_at":s.finished_at.isoformat() if s.finished_at else None,"created_at":s.created_at.isoformat() if s.created_at else None}
def _dd(r): return {"id":str(r.id),"record_type":r.record_type.value if hasattr(r.record_type,"value") else r.record_type,"hostname":r.hostname,"ip":r.ip,"value":r.value,"asn":r.asn,"asn_name":r.asn_name,"country":r.country,"banner":r.banner,"services":r.services,"auto_category":r.auto_category}
def _ppd(p): return {"id":str(p.id),"host":p.host,"ip":p.ip,"port":p.port,"protocol":p.protocol,"state":p.state,"service_name":p.service_name,"product":p.product,"version":p.version,"category":p.category.value if hasattr(p.category,"value") else p.category}
def _ad(a): return {"id":str(a.id),"severity":a.severity.value if hasattr(a.severity,"value") else a.severity,"title":a.title,"detail":a.detail,"host":a.host,"port":a.port,"resolved":a.resolved,"created_at":a.created_at.isoformat() if a.created_at else None}
def _md(m): return {"id":str(m.id),"source_type":m.source_type,"source_key":m.source_key,"category":m.category,"label":m.label,"severity":m.severity.value if hasattr(m.severity,"value") else m.severity}

# ── UI Routes ─────────────────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def root(request: Request, project_id: str = "", db: AsyncSession = Depends(get_db)):
    projects = await _get_projects(db)
    current  = await _get_project(db, project_id) or (projects[0] if projects else None)
    ctx      = await _dashboard_ctx(db, current)
    return templates.TemplateResponse("base.html", {
        "request":request,"projects":projects,"current_project":current,
        "section":"home","title":"Tableau de bord",**ctx})

@app.get("/ui/dashboard", response_class=HTMLResponse)
async def ui_dashboard(request: Request, project_id: str = "", db: AsyncSession = Depends(get_db)):
    current = await _get_project(db, project_id)
    ctx = await _dashboard_ctx(db, current)
    return templates.TemplateResponse("partials/dashboard.html", {"request":request,"current_project":current,**ctx})

@app.get("/ui/switch-project", response_class=HTMLResponse)
async def ui_switch(request: Request, project_select: str = "", db: AsyncSession = Depends(get_db)):
    current = await _get_project(db, project_select)
    ctx = await _dashboard_ctx(db, current)
    return templates.TemplateResponse("partials/dashboard.html", {"request":request,"current_project":current,**ctx})

@app.get("/ui/section/dns", response_class=HTMLResponse)
async def ui_dns(request: Request, project_id: str = "", db: AsyncSession = Depends(get_db)):
    current = await _get_project(db, project_id)
    if not current: return HTMLResponse("<div class='empty'>Sélectionne un projet</div>")
    uid = current.id
    all_dns = (await db.execute(select(DnsRecord).where(DnsRecord.project_id==uid).order_by(DnsRecord.record_type))).scalars().all()
    ports   = (await db.execute(select(OpenPort).where(OpenPort.project_id==uid).order_by(OpenPort.port))).scalars().all()
    def bt(t): return [r for r in all_dns if (r.record_type.value if hasattr(r.record_type,"value") else r.record_type)==t]
    return templates.TemplateResponse("partials/dns.html", {
        "request":request,"current_project":current,"dns_records":all_dns,
        "a_records":bt("A"),"mx_records":bt("MX"),"ns_records":bt("NS"),"txt_records":bt("TXT"),"ports":ports})

@app.get("/ui/section/nmap", response_class=HTMLResponse)
async def ui_nmap(request: Request, project_id: str = "", db: AsyncSession = Depends(get_db)):
    current = await _get_project(db, project_id)
    ports = []
    if current:
        ports = list((await db.execute(select(OpenPort).where(OpenPort.project_id==current.id).order_by(OpenPort.port))).scalars().all())
    return templates.TemplateResponse("partials/nmap.html", {"request":request,"current_project":current,"last_ports":ports})

@app.get("/ui/section/dnsdump", response_class=HTMLResponse)
async def ui_dnsdump(request: Request, project_id: str = "", db: AsyncSession = Depends(get_db)):
    return await ui_dns(request, project_id, db)

@app.get("/ui/section/alerts", response_class=HTMLResponse)
async def ui_alerts(request: Request, project_id: str = "", db: AsyncSession = Depends(get_db)):
    current = await _get_project(db, project_id)
    alerts = []
    if current:
        alerts = [_ad(a) for a in (await db.execute(select(Alert).where(Alert.project_id==current.id,Alert.resolved==False).order_by(Alert.created_at.desc()))).scalars().all()]
    return templates.TemplateResponse("partials/alerts.html", {"request":request,"current_project":current,"alerts":alerts})

@app.get("/ui/section/mappings", response_class=HTMLResponse)
async def ui_mappings(request: Request, project_id: str = "", db: AsyncSession = Depends(get_db)):
    current = await _get_project(db, project_id)
    mappings = []
    if current:
        mappings = [_md(m) for m in (await db.execute(select(AutoMapping).where(AutoMapping.project_id==current.id).order_by(AutoMapping.created_at.desc()))).scalars().all()]
    ctx = await _dashboard_ctx(db, current)
    ctx["mappings"] = mappings
    return templates.TemplateResponse("partials/dashboard.html", {"request":request,"current_project":current,**ctx})

@app.get("/ui/section/spiderfoot", response_class=HTMLResponse)
async def ui_spiderfoot(request: Request, project_id: str = "", db: AsyncSession = Depends(get_db)):
    from app.tools.spiderfoot import check_spiderfoot_available
    current = await _get_project(db, project_id)
    sf_status = check_spiderfoot_available()
    mappings_by_cat = {}
    if current:
        r = await db.execute(
            select(AutoMapping).where(
                AutoMapping.project_id == current.id,
                AutoMapping.source_type == "spiderfoot"
            ).order_by(AutoMapping.created_at.desc())
        )
        for m in r.scalars().all():
            md = _md(m)
            mappings_by_cat.setdefault(md["category"], []).append(md)
    return templates.TemplateResponse("partials/spiderfoot.html", {
        "request": request, "current_project": current,
        "sf_available": sf_status["available"],
        "sf_url": sf_status.get("url", ""),
        "mappings_by_cat": mappings_by_cat,
    })


@app.get("/ui/section/opencti", response_class=HTMLResponse)
async def ui_opencti(request: Request, project_id: str = "", db: AsyncSession = Depends(get_db)):
    from app.tools.opencti import check_opencti_available
    current = await _get_project(db, project_id)
    octi_status = check_opencti_available()
    mappings_by_cat = {}
    if current:
        r = await db.execute(
            select(AutoMapping).where(
                AutoMapping.project_id == current.id,
                AutoMapping.source_type == "opencti"
            ).order_by(AutoMapping.created_at.desc())
        )
        for m in r.scalars().all():
            md = _md(m)
            mappings_by_cat.setdefault(md["category"], []).append(md)
    return templates.TemplateResponse("partials/opencti.html", {
        "request": request, "current_project": current,
        "octi_available": octi_status["available"],
        "octi_url": octi_status.get("url", ""),
        "mappings_by_cat": mappings_by_cat,
    })


OSINT_SECTIONS = {
    "osint":        ("Empreinte OSINT",     "🔭", None),
    "exposition":   ("Exposition Internet", "🌐", "Exposition Internet"),
    "identite":     ("Identité Numérique",  "👤", "Identité Numérique"),
    "fuites":       ("Fuites & Credentials","💧", "Fuites & Credentials"),
    "reputation":   ("Réputation",          "⭐", "Réputation"),
    "threat-intel": ("Threat Intelligence", "🎯", "Threat Intelligence"),
    "ioc":          ("IoC",                 "🔴", "IoC"),
    "vulns":        ("Vulnérabilités",      "🩹", "Vulnérabilités"),
    "rapports-cti": ("Rapports CTI",        "📊", "Rapports CTI"),
    "ssl-tracker":  ("SSL Tracker",         "🔐", "SSL Tracker"),
}




@app.get("/ui/section/shodan", response_class=HTMLResponse)
async def ui_shodan(request: Request, project_id: str = "", db: AsyncSession = Depends(get_db)):
    from app.tools.shodan_tool import check_shodan_available
    current = await _get_project(db, project_id)
    status  = check_shodan_available()
    mappings_by_cat = {}
    if current:
        r = await db.execute(select(AutoMapping).where(
            AutoMapping.project_id == current.id,
            AutoMapping.source_type == "shodan"
        ).order_by(AutoMapping.created_at.desc()))
        for m in r.scalars().all():
            md = _md(m)
            mappings_by_cat.setdefault(md["category"], []).append(md)
    return templates.TemplateResponse("partials/shodan.html", {
        "request": request, "current_project": current,
        "available": status.get("available"), "status": status,
        "mappings_by_cat": mappings_by_cat,
    })


@app.get("/ui/section/theharvester", response_class=HTMLResponse)
async def ui_theharvester(request: Request, project_id: str = "", db: AsyncSession = Depends(get_db)):
    from app.tools.theharvester_tool import check_theharvester_available
    current = await _get_project(db, project_id)
    status  = check_theharvester_available()
    mappings_by_cat = {}
    if current:
        r = await db.execute(select(AutoMapping).where(
            AutoMapping.project_id == current.id,
            AutoMapping.source_type == "theharvester"
        ).order_by(AutoMapping.created_at.desc()))
        for m in r.scalars().all():
            md = _md(m)
            mappings_by_cat.setdefault(md["category"], []).append(md)
    return templates.TemplateResponse("partials/theharvester.html", {
        "request": request, "current_project": current,
        "available": status.get("available"), "status": status,
        "mappings_by_cat": mappings_by_cat,
    })


@app.get("/ui/section/amass", response_class=HTMLResponse)
async def ui_amass(request: Request, project_id: str = "", db: AsyncSession = Depends(get_db)):
    from app.tools.amass_tool import check_amass_available
    current = await _get_project(db, project_id)
    status  = check_amass_available()
    mappings_by_cat = {}
    if current:
        r = await db.execute(select(AutoMapping).where(
            AutoMapping.project_id == current.id,
            AutoMapping.source_type == "amass"
        ).order_by(AutoMapping.created_at.desc()))
        for m in r.scalars().all():
            md = _md(m)
            mappings_by_cat.setdefault(md["category"], []).append(md)
    return templates.TemplateResponse("partials/amass.html", {
        "request": request, "current_project": current,
        "available": status.get("available"), "status": status,
        "mappings_by_cat": mappings_by_cat,
    })


@app.get("/api/tools/shodan/status")
async def shodan_status():
    from app.tools.shodan_tool import check_shodan_available
    return check_shodan_available()


@app.get("/api/tools/theharvester/status")
async def theharvester_status():
    from app.tools.theharvester_tool import check_theharvester_available
    return check_theharvester_available()


@app.get("/api/tools/amass/status")
async def amass_status():
    from app.tools.amass_tool import check_amass_available
    return check_amass_available()


@app.get("/ui/section/whois", response_class=HTMLResponse)
async def ui_whois(request: Request, project_id: str = "", db: AsyncSession = Depends(get_db)):
    from app.tools.whois_tool import check_whois_available
    current = await _get_project(db, project_id)
    mappings_by_cat = {}
    if current:
        r = await db.execute(
            select(AutoMapping).where(
                AutoMapping.project_id == current.id,
                AutoMapping.source_type == "whois"
            ).order_by(AutoMapping.created_at.desc())
        )
        for m in r.scalars().all():
            mappings_by_cat.setdefault(m.category, []).append(m)
    return templates.TemplateResponse("partials/whois.html", {
        "request": request, "current_project": current,
        "mappings_by_cat": mappings_by_cat,
        "whois_ok": check_whois_available(),
        "section": "whois",
    })


@app.get("/ui/section/settings", response_class=HTMLResponse)
async def ui_settings_partial(request: Request, project_id: str = "", db: AsyncSession = Depends(get_db)):
    from app.settings_service import get_all_settings
    return templates.TemplateResponse("partials/settings.html", {
        "request": request,
        "current_project": await _get_project(db, project_id),
        "settings_by_cat": get_all_settings(),
    })

@app.get("/ui/section/resultats", response_class=HTMLResponse)
@app.get("/ui/section/resultats/{cat_slug}", response_class=HTMLResponse)
async def ui_resultats(request: Request, project_id: str = "",
                       cat_slug: str = "", db: AsyncSession = Depends(get_db)):
    CATEGORY_MAP = {
        "dns":        "DNS",
        "exposition": "Exposition Internet",
        "identite":   "Identité Numérique",
        "ioc":        "IoC",
        "fuites":     "Fuites & Credentials",
        "vuln":       "Vulnérabilités",
        "reputation": "Réputation",
        "cti":        "Threat Intelligence",
        "ssl":        "SSL Tracker",
    }
    current = await _get_project(db, project_id)
    filters = [AutoMapping.project_id == uuid.UUID(project_id)] if project_id else []

    # Filtre par catégorie si slug fourni
    category_label = "Tous les résultats"
    if cat_slug and cat_slug in CATEGORY_MAP:
        filters.append(AutoMapping.category == CATEGORY_MAP[cat_slug])
        category_label = CATEGORY_MAP[cat_slug]

    if filters:
        r = await db.execute(
            select(AutoMapping).where(*filters).order_by(AutoMapping.created_at.desc())
        )
        mappings = r.scalars().all()
    else:
        mappings = []

    # Grouper par catégorie
    mappings_by_cat = {}
    sources_count   = {}
    for m in mappings:
        mappings_by_cat.setdefault(m.category, []).append(m)
        sources_count[m.source_type] = sources_count.get(m.source_type, 0) + 1

    return templates.TemplateResponse("partials/resultats.html", {
        "request":         request,
        "current_project": current,
        "mappings_by_cat": mappings_by_cat,
        "category_label":  category_label,
        "sources_count":   sources_count,
        "total":           len(mappings),
        "section":         f"resultats/{cat_slug}" if cat_slug else "resultats",
    })


@app.get("/ui/section/{slug}", response_class=HTMLResponse)
async def ui_osint_or_generic(slug: str, request: Request, project_id: str = "", db: AsyncSession = Depends(get_db)):
    current = await _get_project(db, project_id)
    if slug in OSINT_SECTIONS:
        label, icon, cat_filter = OSINT_SECTIONS[slug]
        mappings = []
        if current:
            query = select(AutoMapping).where(
                AutoMapping.project_id == current.id,
                AutoMapping.source_type.in_(["spiderfoot", "opencti"])
            )
            if cat_filter:
                query = query.where(AutoMapping.category == cat_filter)
            r = await db.execute(query.order_by(AutoMapping.created_at.desc()))
            mappings = [_md(m) for m in r.scalars().all()]
        return templates.TemplateResponse("partials/osint_section.html", {
            "request": request, "current_project": current,
            "section_label": label, "section_icon": icon,
            "mappings": mappings,
        })
    # fallback générique


@app.get("/ui/scan-form", response_class=HTMLResponse)
async def ui_scan_form(request: Request, project_id: str = "", db: AsyncSession = Depends(get_db)):
    current = await _get_project(db, project_id)
    return templates.TemplateResponse("partials/scan_form.html", {"request":request,"current_project":current})

# ── API Routes ────────────────────────────────────────────────────────────────

class ProjectCreate(BaseModel):
    name: str; domain: str|None=None; description: str|None=None; color: str="#00d9a3"

class ScanCreate(BaseModel):
    tool: Literal["nmap","dnsdumpster","whois","spiderfoot","opencti","shodan","theharvester","amass"]; target: str
    flags: str="-sV --open"; ports: str="1-1000"

@app.post("/api/projects", status_code=201)
async def create_project(body: ProjectCreate, db: AsyncSession = Depends(get_db)):
    p = Project(**body.model_dump()); db.add(p); await db.flush(); await db.refresh(p); return _pd(p)

@app.get("/api/projects")
async def list_projects(db: AsyncSession = Depends(get_db)):
    return [_pd(p) for p in await _get_projects(db)]

@app.delete("/api/projects/{pid}", status_code=200)
async def delete_project(pid: str, db: AsyncSession = Depends(get_db)):
    """Supprime un projet et toutes ses données (scans, résultats, alertes, DNS, ports)."""
    from sqlalchemy import delete as _del
    project = await _get_or_404(db, Project, pid)
    uid = project.id

    # Supprimer en cascade (ordre respectant les FK)
    for model in [AutoMapping, Alert, DnsRecord, OpenPort, Scan]:
        await db.execute(_del(model).where(
            getattr(model, "project_id", getattr(model, "id", None)) == uid
            if hasattr(model, "project_id") else _del(model).where(model.id == uid)
        ))
    await db.delete(project)
    await db.commit()
    return {"deleted": pid, "name": project.name}


@app.get("/api/projects/{pid}")
async def get_project(pid: str, db: AsyncSession = Depends(get_db)):
    return _pd(await _get_or_404(db, Project, pid))

@app.get("/api/projects/{pid}/scans")
async def list_scans(pid: str, db: AsyncSession = Depends(get_db)):
    await _get_or_404(db, Project, pid)
    r = await db.execute(
        select(Scan).where(Scan.project_id == uuid.UUID(pid))
        .order_by(Scan.created_at.desc()).limit(50)
    )
    return [_sd(s) for s in r.scalars().all()]


@app.post("/api/projects/{pid}/scans", status_code=202)
async def launch_scan(pid: str, body: ScanCreate, db: AsyncSession = Depends(get_db)):
    project = await _get_or_404(db, Project, pid)
    target  = body.target or project.domain
    if not target: raise HTTPException(400, "Cible requise")
    scan = Scan(project_id=project.id, tool=body.tool, target=target,
                options={"flags":body.flags,"ports":body.ports}, status=ScanStatus.PENDING)
    db.add(scan); await db.flush(); await db.refresh(scan)
    sid = str(scan.id)
    if body.tool == "nmap":
        from app.tasks import run_nmap_scan
        task = run_nmap_scan.delay(sid, flags=body.flags, ports=body.ports)
    elif body.tool == "dnsdumpster":
        from app.tasks import run_dnsdumpster_scan
        task = run_dnsdumpster_scan.delay(sid)
    elif body.tool == "spiderfoot":
        from app.tasks import run_spiderfoot_scan
        task = run_spiderfoot_scan.delay(sid, modules=body.flags)
    elif body.tool == "opencti":
        from app.tasks import run_opencti_scan
        task = run_opencti_scan.delay(sid)
    elif body.tool == "shodan":
        from app.tasks import run_shodan_scan
        task = run_shodan_scan.delay(sid)
    elif body.tool == "theharvester":
        from app.tasks import run_theharvester_scan
        task = run_theharvester_scan.delay(sid)
    elif body.tool == "amass":
        from app.tasks import run_amass_scan
        task = run_amass_scan.delay(sid)
    elif body.tool == "whois":
        from app.tasks import run_whois_scan
        task = run_whois_scan.delay(sid)
    else:
        raise HTTPException(400, f"Outil non supporté: {body.tool}")
    return {"scan_id":sid,"celery_id":task.id,"status":"pending","message":f"Scan {body.tool} lance -> {target}"}

@app.get("/api/scans/{sid}")
async def get_scan(sid: str, db: AsyncSession = Depends(get_db)):
    s = await _get_or_404(db, Scan, sid)
    d = _sd(s)
    d["raw_output"] = s.raw_output  # inclure le raw pour debug
    return d

@app.post("/api/projects/{pid}/enrich", status_code=200)
async def enrich_project_severities(pid: str, db: AsyncSession = Depends(get_db)):
    """
    Ré-analyse et met à jour les sévérités de tous les auto_mappings
    du projet en appliquant les règles d'escalade par mots-clés.
    """
    from app.tools.severity_enricher import enrich_mapping
    await _get_or_404(db, Project, pid)
    uid = uuid.UUID(pid)

    r = await db.execute(select(AutoMapping).where(AutoMapping.project_id == uid))
    mappings = r.scalars().all()

    updated = 0
    for m in mappings:
        new_sev = enrich_mapping(m.label, m.severity)
        if new_sev != m.severity:
            m.severity = new_sev
            updated += 1

    await db.commit()
    return {"total": len(mappings), "updated": updated}


@app.get("/api/projects/{pid}/dns")
async def get_dns(pid: str, db: AsyncSession = Depends(get_db)):
    await _get_or_404(db, Project, pid)
    r = await db.execute(select(DnsRecord).where(DnsRecord.project_id==uuid.UUID(pid)).order_by(DnsRecord.created_at.desc()))
    return [_dd(x) for x in r.scalars().all()]

@app.get("/api/projects/{pid}/ports")
async def get_ports(pid: str, db: AsyncSession = Depends(get_db)):
    await _get_or_404(db, Project, pid)
    r = await db.execute(select(OpenPort).where(OpenPort.project_id==uuid.UUID(pid)).order_by(OpenPort.port))
    return [_ppd(x) for x in r.scalars().all()]

@app.get("/api/projects/{pid}/alerts")
async def get_alerts(pid: str, resolved: bool=False, db: AsyncSession = Depends(get_db)):
    await _get_or_404(db, Project, pid)
    r = await db.execute(select(Alert).where(Alert.project_id==uuid.UUID(pid),Alert.resolved==resolved).order_by(Alert.created_at.desc()))
    return [_ad(x) for x in r.scalars().all()]

@app.patch("/api/alerts/{aid}/resolve", response_class=HTMLResponse)
async def resolve_alert(aid: str, db: AsyncSession = Depends(get_db)):
    a = await _get_or_404(db, Alert, aid)
    a.resolved = True; await db.commit()
    return HTMLResponse("")

@app.delete("/api/projects/{pid}/mappings/cleanup")
async def cleanup_bad_mappings(pid: str, db: AsyncSession = Depends(get_db)):
    """Supprime les auto-mappings corrompus (source_key = timestamp ou vide)."""
    from sqlalchemy import delete
    import re as _re
    date_re = _re.compile(r"^\d{4}-\d{2}-\d{2}")
    r = await db.execute(
        select(AutoMapping).where(AutoMapping.project_id == uuid.UUID(pid))
    )
    to_delete = []
    for m in r.scalars().all():
        if not m.source_key or date_re.match(str(m.source_key)):
            to_delete.append(m.id)
    if to_delete:
        from sqlalchemy import delete as _del
        await db.execute(
            _del(AutoMapping).where(AutoMapping.id.in_(to_delete))
        )
        await db.commit()
    return {"deleted": len(to_delete), "message": f"{len(to_delete)} mappings corrompus supprimés"}


@app.post("/api/scans/{sid}/abort")
async def abort_scan(sid: str, db: AsyncSession = Depends(get_db)):
    """Force un scan bloqué en 'running' à passer en 'failed'."""
    scan = await _get_or_404(db, Scan, sid)
    scan.status    = "failed"
    scan.error_msg = "Scan annulé manuellement (bloqué)"
    scan.finished_at = datetime.utcnow()
    await db.commit()
    return {"id": sid, "status": "failed"}


@app.get("/api/tools/spiderfoot/raw/{sf_scan_id}")
async def sf_raw_sample(sf_scan_id: str):
    """Montre les 5 premiers items bruts — pour déboguer le format exact."""
    from app.tools.spiderfoot import _cfg, _hdrs
    import requests as _req
    base, key = _cfg()
    r = _req.get(f"{base}/scaneventresults",
                 params={"id": sf_scan_id, "eventType": "ALL"},
                 headers=_hdrs(key), timeout=60)
    if r.status_code != 200:
        return {"error": f"HTTP {r.status_code}", "body": r.text[:200]}
    data = r.json()
    if not data:
        return {"total": 0, "samples": []}
    # Montrer le format de chaque indice pour les 5 premiers
    samples = []
    for item in data[:5]:
        if isinstance(item, list):
            samples.append({
                f"item[{i}]": str(v)[:80]
                for i, v in enumerate(item)
            })
        else:
            samples.append(item)
    return {
        "total":   len(data),
        "samples": samples,
    }



@app.get("/api/tools/spiderfoot/status")
async def sf_status():
    from app.tools.spiderfoot import check_spiderfoot_available
    return check_spiderfoot_available()


@app.get("/api/tools/spiderfoot/scans")
async def sf_list_scans():
    """Liste les scans SF — pour diagnostic."""
    from app.tools.spiderfoot import get_sf_scans
    return get_sf_scans()


@app.get("/api/tools/spiderfoot/import/{sf_scan_id}")
async def sf_import(sf_scan_id: str, project_id: str, db: AsyncSession = Depends(get_db)):
    """Importe les résultats d'un scan SpiderFoot existant dans CyberBox."""
    from app.tools.spiderfoot import _cfg, _hdrs, _fetch_results_by_type, _persist_async
    from app.models import Scan
    import asyncio, concurrent.futures

    project = await _get_project(db, project_id)
    if not project:
        raise HTTPException(404, "Projet introuvable")

    base, key = _cfg()

    # Fetch dans un thread (requests est synchrone)
    loop = asyncio.get_event_loop()
    with concurrent.futures.ThreadPoolExecutor() as pool:
        results = await loop.run_in_executor(
            pool, lambda: _fetch_results_by_type(base, key, sf_scan_id)
        )

    if not results:
        return {"sf_scan_id": sf_scan_id, "imported": 0,
                "message": "Aucun résultat — vérifier l'ID SF et que le scan est FINISHED"}

    # Créer un scan CyberBox pour stocker les résultats
    scan = Scan(
        project_id = project.id,
        tool       = "spiderfoot",
        target     = f"import:{sf_scan_id}",
        status     = "done",
        raw_output = f"Import manuel {sf_scan_id}",
    )
    db.add(scan)
    await db.flush()
    await db.refresh(scan)

    count = await _persist_async(results, scan, db)
    await db.commit()

    return {"sf_scan_id": sf_scan_id, "imported": count,
            "message": f"{count} résultats importés"}

    # Créer un scan CyberBox pour stocker les résultats
    scan = Scan(project_id=project.id, tool="spiderfoot",
                target=f"import:{sf_scan_id}", status="done",
                raw_output=f"Import manuel {sf_scan_id} — {len(results)} résultats")
    db.add(scan)
    await db.flush()
    await db.refresh(scan)

    # Persister (synchrone OK car on est dans une session async)
    _persist(results, scan, db)
    await db.commit()

    return {"sf_scan_id": sf_scan_id, "imported": len(results),
            "message": f"{len(results)} résultats importés dans le projet"}


@app.get("/api/tools/spiderfoot/fetch/{sf_scan_id}")
async def sf_fetch_results(sf_scan_id: str, project_id: str, db: AsyncSession = Depends(get_db)):
    """Récupère manuellement les résultats d'un scan SF par son ID."""
    from app.tools.spiderfoot import _cfg, _hdrs, _parse_results, _persist
    import requests as _req
    base, key = _cfg()
    r = _req.get(f"{base}/scaneventresults",
                 params={"id": sf_scan_id, "eventType": "ALL"},
                 headers=_hdrs(key), timeout=60)
    raw = r.json()
    results = _parse_results(raw)
    # Créer un scan "manuel" pour stocker les résultats
    project = await _get_project(db, project_id)
    if project:
        from app.models import Scan, ScanStatus
        scan = Scan(project_id=project.id, tool="spiderfoot",
                    target=sf_scan_id, status="done",
                    raw_output=f"Manuel import SF {sf_scan_id}")
        db.add(scan)
        await db.flush()
        _persist(results, scan, db)
        await db.commit()
    return {"sf_scan_id": sf_scan_id, "results_count": len(results)}


@app.delete("/api/projects/{pid}/mappings/cleanup")
async def cleanup_bad_mappings(pid: str, db: AsyncSession = Depends(get_db)):
    """Supprime les auto-mappings corrompus (source_key = timestamp ou vide)."""
    from sqlalchemy import delete
    import re as _re
    date_re = _re.compile(r"^\d{4}-\d{2}-\d{2}")
    r = await db.execute(
        select(AutoMapping).where(AutoMapping.project_id == uuid.UUID(pid))
    )
    to_delete = []
    for m in r.scalars().all():
        if not m.source_key or date_re.match(str(m.source_key)):
            to_delete.append(m.id)
    if to_delete:
        from sqlalchemy import delete as _del
        await db.execute(
            _del(AutoMapping).where(AutoMapping.id.in_(to_delete))
        )
        await db.commit()
    return {"deleted": len(to_delete), "message": f"{len(to_delete)} mappings corrompus supprimés"}


@app.post("/api/scans/{sid}/abort")
async def abort_scan(sid: str, db: AsyncSession = Depends(get_db)):
    """Force un scan bloqué en 'running' à passer en 'failed'."""
    scan = await _get_or_404(db, Scan, sid)
    scan.status    = "failed"
    scan.error_msg = "Scan annulé manuellement (bloqué)"
    scan.finished_at = datetime.utcnow()
    await db.commit()
    return {"id": sid, "status": "failed"}


@app.get("/api/tools/spiderfoot/raw/{sf_scan_id}")
async def sf_raw_sample(sf_scan_id: str):
    """Montre les 5 premiers items bruts — pour déboguer le format exact."""
    from app.tools.spiderfoot import _cfg, _hdrs
    import requests as _req
    base, key = _cfg()
    r = _req.get(f"{base}/scaneventresults",
                 params={"id": sf_scan_id, "eventType": "ALL"},
                 headers=_hdrs(key), timeout=60)
    if r.status_code != 200:
        return {"error": f"HTTP {r.status_code}", "body": r.text[:200]}
    data = r.json()
    if not data:
        return {"total": 0, "samples": []}
    # Montrer le format de chaque indice pour les 5 premiers
    samples = []
    for item in data[:5]:
        if isinstance(item, list):
            samples.append({
                f"item[{i}]": str(v)[:80]
                for i, v in enumerate(item)
            })
        else:
            samples.append(item)
    return {
        "total":   len(data),
        "samples": samples,
    }



@app.get("/api/tools/spiderfoot/status")
async def sf_status():
    from app.tools.spiderfoot import check_spiderfoot_available
    return check_spiderfoot_available()

@app.get("/api/tools/opencti/status")
async def octi_status():
    from app.tools.opencti import check_opencti_available
    return check_opencti_available()

# ── Settings routes ──────────────────────────────────────────────────────────

@app.get("/ui/settings", response_class=HTMLResponse)
async def ui_settings(request: Request, db: AsyncSession = Depends(get_db)):
    from app.settings_service import get_all_settings
    projects = await _get_projects(db)
    return templates.TemplateResponse("base.html", {
        "request": request,
        "projects": projects,
        "current_project": None,
        "section": "settings",
        "title": "Paramètres",
        "settings_by_cat": get_all_settings(),
        "dns_count":0,"port_count":0,"alert_count":0,"scan_count":0,
        "alerts":[],"mappings":[],"scans":[],
    })



class SettingUpdate(BaseModel):
    value: str


@app.get("/api/projects/{pid}/mappings/{source_type}")
async def get_mappings_by_source(pid: str, source_type: str, db: AsyncSession = Depends(get_db)):
    """Retourne les mappings filtrés par source_type (theharvester, amass, spiderfoot, etc.)"""
    await _get_or_404(db, Project, pid)
    r = await db.execute(
        select(AutoMapping)
        .where(AutoMapping.project_id == uuid.UUID(pid),
               AutoMapping.source_type == source_type)
        .order_by(AutoMapping.created_at.desc())
    )
    items = [_md(m) for m in r.scalars().all()]
    return {"source_type": source_type, "count": len(items), "items": items}


@app.get("/api/settings/debug")
async def debug_settings():
    """Route de debug — vérifie le chemin .env et son contenu (clés seulement)."""
    from app.settings_service import ENV_PATH, read_env
    env_data = read_env()
    return {
        "env_path": str(ENV_PATH),
        "env_exists": ENV_PATH.exists(),
        "keys_found": list(env_data.keys()),
        "has_opencti_token": bool(env_data.get("OPENCTI_TOKEN")),
        "has_shodan_key":    bool(env_data.get("SHODAN_KEY")),
    }


@app.post("/api/settings/init")
async def init_settings_route():
    """Retourne les settings actuels depuis .env."""
    from app.settings_service import get_all_settings
    return get_all_settings()


@app.put("/api/settings/{key}")
async def update_setting(key: str, body: SettingUpdate):
    from app.settings_service import write_env_key
    write_env_key(key, body.value)
    return {"key": key, "ok": True}


@app.get("/api/settings")
async def get_settings():
    from app.settings_service import get_all_settings
    return get_all_settings()




@app.get("/api/export/{pid}")
async def export_project(pid: str, format: str = "pdf", db: AsyncSession = Depends(get_db)):
    """Export CSV, XLSX ou PDF du projet complet."""
    from app.tools.exporter import export_csv, export_xlsx, export_pdf

    project = await _get_or_404(db, Project, pid)
    uid = project.id

    # Collecter toutes les données
    ports_r   = await db.execute(select(OpenPort).where(OpenPort.project_id==uid).order_by(OpenPort.port))
    dns_r     = await db.execute(select(DnsRecord).where(DnsRecord.project_id==uid))
    alerts_r  = await db.execute(select(Alert).where(Alert.project_id==uid, Alert.resolved==False).order_by(Alert.created_at.desc()))
    sf_r      = await db.execute(select(AutoMapping).where(AutoMapping.project_id==uid, AutoMapping.source_type=="spiderfoot"))
    octi_r    = await db.execute(select(AutoMapping).where(AutoMapping.project_id==uid, AutoMapping.source_type=="opencti"))
    harv_r    = await db.execute(select(AutoMapping).where(AutoMapping.project_id==uid, AutoMapping.source_type=="theharvester"))
    amass_r   = await db.execute(select(AutoMapping).where(AutoMapping.project_id==uid, AutoMapping.source_type=="amass"))
    shodan_r  = await db.execute(select(AutoMapping).where(AutoMapping.project_id==uid, AutoMapping.source_type=="shodan"))
    # Tous les résultats groupés par catégorie
    all_r     = await db.execute(select(AutoMapping).where(AutoMapping.project_id==uid).order_by(AutoMapping.category, AutoMapping.source_type))

    data = {
        "project":          _pd(project),
        "ports":            [_ppd(p) for p in ports_r.scalars().all()],
        "dns":              [_dd(r) for r in dns_r.scalars().all()],
        "alerts":           [_ad(a) for a in alerts_r.scalars().all()],
        "mappings_sf":      [_md(m) for m in sf_r.scalars().all()],
        "mappings_octi":    [_md(m) for m in octi_r.scalars().all()],
        "mappings_harv":    [_md(m) for m in harv_r.scalars().all()],
        "mappings_amass":   [_md(m) for m in amass_r.scalars().all()],
        "mappings_shodan":  [_md(m) for m in shodan_r.scalars().all()],
        "all_mappings":     [_md(m) for m in all_r.scalars().all()],
    }

    name = project.name.replace(" ", "_")

    if format == "csv":
        content_bytes = export_csv(data)
        return StreamingResponse(
            io.BytesIO(content_bytes),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="cyberbox_{name}.csv"'}
        )
    elif format == "xlsx":
        content_bytes = export_xlsx(data)
        return StreamingResponse(
            io.BytesIO(content_bytes),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": f'attachment; filename="cyberbox_{name}.xlsx"'}
        )
    elif format == "pdf":
        content_bytes = export_pdf(data)
        return StreamingResponse(
            io.BytesIO(content_bytes),
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="cyberbox_{name}.pdf"'}
        )
    else:
        raise HTTPException(400, f"Format non supporté: {format}. Utilise csv, xlsx ou pdf")


@app.get("/api/projects/{pid}/mappings")
async def get_mappings(pid: str, db: AsyncSession = Depends(get_db)):
    await _get_or_404(db, Project, pid)
    r = await db.execute(select(AutoMapping).where(AutoMapping.project_id==uuid.UUID(pid)).order_by(AutoMapping.created_at.desc()))
    return [_md(x) for x in r.scalars().all()]
