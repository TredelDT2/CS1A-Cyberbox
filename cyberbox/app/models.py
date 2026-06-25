"""
models.py — Tous les modèles SQLAlchemy de CyberBox

Tables :
  Project       → un client / périmètre isolé
  Scan          → une exécution d'outil (nmap, dnsdumpster…)
  DnsRecord     → enregistrement DNS (A, MX, NS, TXT…)
  OpenPort      → port ouvert détecté par nmap
  AutoMapping   → résultat de l'auto-catégorisation port→catégorie
  Alert         → alerte générée automatiquement (EOL, FTP exposé…)
  User          → compte admin
"""

import enum
from datetime import datetime
from sqlalchemy import (
    Column, String, Integer, Boolean, DateTime, Text, Enum,
    ForeignKey, JSON, Float
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import DeclarativeBase, relationship
import uuid


class Base(DeclarativeBase):
    pass


# ─── Enums ────────────────────────────────────────────────────────────────────

class ScanStatus(str, enum.Enum):
    PENDING  = "pending"
    RUNNING  = "running"
    DONE     = "done"
    FAILED   = "failed"

class ScanTool(str, enum.Enum):
    NMAP         = "nmap"
    DNSDUMPSTER  = "dnsdumpster"
    WHOIS        = "whois"
    SHODAN       = "shodan"
    SPIDERFOOT   = "spiderfoot"
    OPENCTI      = "opencti"
    THEHARVESTER = "theharvester"
    AMASS        = "amass"
    MANUAL       = "manual"

class DnsRecordType(str, enum.Enum):
    A     = "A"
    AAAA  = "AAAA"
    MX    = "MX"
    NS    = "NS"
    TXT   = "TXT"
    CNAME = "CNAME"
    PTR   = "PTR"

class AlertSeverity(str, enum.Enum):
    INFO     = "info"
    LOW      = "low"
    MEDIUM   = "medium"
    HIGH     = "high"
    CRITICAL = "critical"

class PortCategory(str, enum.Enum):
    FTP            = "FTP"
    SSH            = "SSH"
    SMTP           = "SMTP"
    DNS            = "DNS"
    HTTP           = "HTTP"
    HTTPS          = "HTTPS"
    SMB            = "SMB"
    RDP            = "RDP"
    VOIP           = "VoIP"
    DATABASE       = "Database"
    MONITORING     = "Monitoring"
    REMOTE_MGMT    = "Remote Management"
    OTHER          = "Other"


# ─── Port → Catégorie (référentiel) ───────────────────────────────────────────

PORT_CATEGORY_MAP: dict[int, PortCategory] = {
    20: PortCategory.FTP,
    21: PortCategory.FTP,
    22: PortCategory.SSH,
    23: PortCategory.REMOTE_MGMT,   # Telnet
    25: PortCategory.SMTP,
    53: PortCategory.DNS,
    80: PortCategory.HTTP,
    110: PortCategory.SMTP,          # POP3
    143: PortCategory.SMTP,          # IMAP
    443: PortCategory.HTTPS,
    445: PortCategory.SMB,
    993: PortCategory.SMTP,          # IMAPS
    995: PortCategory.SMTP,          # POP3S
    1433: PortCategory.DATABASE,     # MSSQL
    1723: PortCategory.REMOTE_MGMT, # PPTP
    3306: PortCategory.DATABASE,     # MySQL
    3389: PortCategory.RDP,
    5060: PortCategory.VOIP,
    5061: PortCategory.VOIP,
    5432: PortCategory.DATABASE,     # PostgreSQL
    5900: PortCategory.REMOTE_MGMT, # VNC
    6379: PortCategory.DATABASE,     # Redis
    8080: PortCategory.HTTP,
    8443: PortCategory.HTTPS,
    9200: PortCategory.DATABASE,     # Elasticsearch
    27017: PortCategory.DATABASE,    # MongoDB
}


# ─── Models ───────────────────────────────────────────────────────────────────

class Project(Base):
    __tablename__ = "projects"

    id          = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name        = Column(String(128), nullable=False, unique=True)
    domain      = Column(String(255))           # ex: nako.fr
    description = Column(Text)
    color       = Column(String(7), default="#00d9a3")
    created_at  = Column(DateTime, default=datetime.utcnow)
    updated_at  = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    scans       = relationship("Scan",      back_populates="project", cascade="all, delete")
    dns_records = relationship("DnsRecord", back_populates="project", cascade="all, delete")
    alerts      = relationship("Alert",     back_populates="project", cascade="all, delete")

    def __repr__(self):
        return f"<Project {self.name}>"


class Scan(Base):
    __tablename__ = "scans"

    id          = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    project_id  = Column(UUID(as_uuid=True), ForeignKey("projects.id"), nullable=False)
    tool        = Column(String(64), nullable=False)
    status      = Column(String(64), nullable=False, default="pending")
    target      = Column(String(512), nullable=False)   # IP, domaine, CIDR
    options     = Column(JSON, default=dict)             # ex: {"flags": "-sV -p 1-1000"}
    raw_output  = Column(Text)                           # sortie brute de l'outil
    error_msg   = Column(Text)
    duration_s  = Column(Float)                         # secondes
    celery_id   = Column(String(255))                   # task id Celery
    started_at  = Column(DateTime)
    finished_at = Column(DateTime)
    created_at  = Column(DateTime, default=datetime.utcnow)

    project    = relationship("Project",   back_populates="scans")
    ports      = relationship("OpenPort",  back_populates="scan", cascade="all, delete")
    mappings   = relationship("AutoMapping", back_populates="scan", cascade="all, delete")

    def __repr__(self):
        return f"<Scan {self.tool} → {self.target} [{self.status}]>"


class DnsRecord(Base):
    __tablename__ = "dns_records"

    id           = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    project_id   = Column(UUID(as_uuid=True), ForeignKey("projects.id"), nullable=False)
    scan_id      = Column(UUID(as_uuid=True), ForeignKey("scans.id"), nullable=True)
    record_type  = Column(String(16), nullable=False)
    hostname     = Column(String(512))
    ip           = Column(String(45))
    value        = Column(Text)                  # champ brut (TXT, MX…)
    asn          = Column(String(32))
    asn_name     = Column(String(255))
    country      = Column(String(4))
    banner       = Column(Text)                  # ex: "Apache/2.2.22 (Debian)"
    services     = Column(JSON, default=list)    # services détectés
    auto_category = Column(String(64))           # catégorie déduite
    notes        = Column(Text)
    created_at   = Column(DateTime, default=datetime.utcnow)

    project = relationship("Project", back_populates="dns_records")

    def __repr__(self):
        return f"<DnsRecord {self.record_type} {self.hostname} → {self.ip}>"


class OpenPort(Base):
    __tablename__ = "open_ports"

    id           = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    scan_id      = Column(UUID(as_uuid=True), ForeignKey("scans.id"), nullable=False)
    project_id   = Column(UUID(as_uuid=True), ForeignKey("projects.id"), nullable=False)
    host         = Column(String(255), nullable=False)
    ip           = Column(String(45))
    port         = Column(Integer, nullable=False)
    protocol     = Column(String(8), default="tcp")   # tcp / udp
    state        = Column(String(16))                  # open / filtered / closed
    service_name = Column(String(64))                  # nmap service name
    product      = Column(String(128))                 # ex: Apache httpd
    version      = Column(String(128))                 # ex: 2.2.22
    extra_info   = Column(Text)
    banner       = Column(Text)
    category     = Column(String(64), default="Other")
    created_at   = Column(DateTime, default=datetime.utcnow)

    scan    = relationship("Scan",    back_populates="ports")
    project = relationship("Project")

    def __repr__(self):
        return f"<OpenPort {self.host}:{self.port}/{self.protocol} [{self.service_name}]>"


class AutoMapping(Base):
    """Trace l'auto-catégorisation : quel port/service → quelle section de l'app."""
    __tablename__ = "auto_mappings"

    id          = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    scan_id     = Column(UUID(as_uuid=True), ForeignKey("scans.id"), nullable=False)
    project_id  = Column(UUID(as_uuid=True), ForeignKey("projects.id"), nullable=False)
    source_type = Column(String(32))    # "port", "banner", "dns_record"
    source_key  = Column(String(128))   # "21", "Apache/2.2.22", "MX"
    category    = Column(String(64))    # section cible dans l'UI
    label       = Column(String(256))   # description humaine
    severity    = Column(String(64), default="info")
    created_at  = Column(DateTime, default=datetime.utcnow)

    scan    = relationship("Scan", back_populates="mappings")
    project = relationship("Project")


class Alert(Base):
    __tablename__ = "alerts"

    id          = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    project_id  = Column(UUID(as_uuid=True), ForeignKey("projects.id"), nullable=False)
    scan_id     = Column(UUID(as_uuid=True), ForeignKey("scans.id"), nullable=True)
    severity    = Column(String(64), nullable=False)
    title       = Column(String(255), nullable=False)
    detail      = Column(Text)
    host        = Column(String(255))
    port        = Column(Integer)
    resolved    = Column(Boolean, default=False)
    created_at  = Column(DateTime, default=datetime.utcnow)

    project = relationship("Project", back_populates="alerts")

    def __repr__(self):
        return f"<Alert [{self.severity}] {self.title}>"


class User(Base):
    __tablename__ = "users"

    id           = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    username     = Column(String(64), unique=True, nullable=False)
    email        = Column(String(255), unique=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    is_active    = Column(Boolean, default=True)
    is_admin     = Column(Boolean, default=False)
    created_at   = Column(DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f"<User {self.username}>"

class Setting(Base):
    """Paramètres persistants — stockés en DB, éditables via l'UI Settings."""
    __tablename__ = "settings"

    key        = Column(String(128), primary_key=True)
    value      = Column(Text, default="")
    label      = Column(String(255))
    category   = Column(String(64), default="general")
    is_secret  = Column(Boolean, default=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def __repr__(self):
        return f"<Setting {self.key}>"


# Paramètres par défaut insérés au démarrage
DEFAULT_SETTINGS = [
    # SpiderFoot
    ("spiderfoot_url",   "http://127.0.0.1:5001", "URL SpiderFoot",        "spiderfoot", False),
    ("spiderfoot_key",   "",                       "API Key SpiderFoot",    "spiderfoot", True),
    # OpenCTI
    ("opencti_url",      "https://demo.opencti.io","URL OpenCTI",           "opencti",    False),
    ("opencti_token",    "",                       "Token OpenCTI",         "opencti",    True),
    # Shodan
    ("shodan_key",       "",                       "API Key Shodan",        "shodan",     True),
    # VirusTotal
    ("virustotal_key",   "",                       "API Key VirusTotal",    "virustotal", True),
    # AbuseIPDB
    ("abuseipdb_key",    "",                       "API Key AbuseIPDB",     "abuseipdb",  True),
]

