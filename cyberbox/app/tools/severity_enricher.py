"""
tools/severity_enricher.py — Escalade automatique de sévérité

Applique des règles basées sur des mots-clés dans les valeurs OSINT
pour détecter des actifs potentiellement sensibles qui méritent
une attention particulière même sans CVE ou IOC.
"""

# ── Règles d'escalade ─────────────────────────────────────────────────────────
# Format : (mots-clés, sévérité cible, raison)
ESCALATION_RULES = [
    # Critical — accès direct ou exposition critique
    (["shell", "exploit", "c2", "c&c", "command-and-control", "malware",
      "botnet", "phishing", "ransom"],
     "critical", "Infrastructure malveillante potentielle"),

    # High — serveurs sensibles / infrastructure critique
    (["backup", "bkp", "bak", "sauvegarde",
      "vpn", "rdp", "citrix", "remote-access", "remote", "teamviewer",
      "admin", "administration", "manager", "console",
      "firewall", "fortinet", "paloalto", "checkpoint",
      "cyberbackup", "veeam", "acronis",
      "exchange", "zimbra", "roundcube"],
     "high", "Actif sensible — accès/infrastructure critique"),

    # Medium — environnements non-prod / services exposés risqués
    (["dev", "develop", "development", "test", "testing", "sandbox",
      "staging", "preprod", "pre-prod", "uat", "qa", "recette",
      "demo", "preview", "beta",
      "old", "legacy", "ancien", "archive",
      "ftp", "sftp", "ftps",
      "db", "database", "mysql", "postgres", "mssql", "oracle", "mongo",
      "sql", "redis", "elasticsearch", "kibana", "phpmyadmin",
      "git", "gitlab", "github", "jenkins", "ci", "cd", "sonar",
      "monitor", "monitoring", "nagios", "zabbix", "grafana", "prometheus",
      "intranet", "extranet", "portal", "portail",
      "api", "gateway", "swagger", "docs",
      "smtp", "mail", "webmail", "imap", "pop",
      "wazo", "voip", "pbx", "asterisk",
      "ldap", "sso", "auth", "login", "password",
      "pay", "payment", "paiement", "shop", "store", "cart"],
     "medium", "Environnement sensible ou service exposé"),
]


def enrich_severity(value: str, current_severity: str = "info") -> tuple[str, str]:
    """
    Retourne (nouvelle_sévérité, raison) si une escalade est justifiée.
    Ne fait jamais descendre la sévérité (ex: high → medium).

    Args:
        value: la valeur brute (domaine, URL, label)
        current_severity: sévérité actuelle

    Returns:
        (severity, reason) — reason est vide si pas d'escalade
    """
    SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    current_rank = SEV_RANK.get(str(current_severity).lower(), 0)

    val_lower = str(value).lower()

    best_sev    = current_severity
    best_rank   = current_rank
    best_reason = ""

    for keywords, target_sev, reason in ESCALATION_RULES:
        target_rank = SEV_RANK.get(target_sev, 0)
        if target_rank <= best_rank:
            continue
        for kw in keywords:
            # Chercher le mot-clé comme sous-composant du domaine/URL
            # Ex: "backup.nako.fr" → "backup" présent ✓
            # "backuplabel.nako.fr" → "backup" présent ✓
            # "contactback.nako.fr" → "back" présent — on vérifie les séparateurs
            if kw in val_lower:
                # Vérification plus stricte : le mot-clé doit être délimité
                # par des séparateurs courants (., -, _, /, espaces)
                import re as _re
                pattern = r'(?:^|[.\-_/\s:])' + _re.escape(kw) + r'(?:[.\-_/\s:]|$)'
                if _re.search(pattern, val_lower):
                    best_sev    = target_sev
                    best_rank   = target_rank
                    best_reason = reason
                    break

    return best_sev, best_reason


def enrich_mapping(label: str, value: str = "", current_severity: str = "info") -> str:
    """
    Helper simplifié : retourne juste la sévérité enrichie.
    Cherche dans label ET value.
    """
    # Chercher dans les deux champs
    sev1, _ = enrich_severity(label,  current_severity)
    sev2, _ = enrich_severity(value or label, current_severity)

    SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    if SEV_RANK.get(sev1, 0) >= SEV_RANK.get(sev2, 0):
        return sev1
    return sev2
