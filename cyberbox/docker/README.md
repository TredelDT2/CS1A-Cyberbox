# Docker — Perspective d'évolution

> ⚠️ **Non utilisé en production actuelle.**
> CyberBox tourne directement sur Kali Linux via `install.sh`.
> Ce dossier est conservé comme base de travail pour une future
> conteneurisation (perspective documentée dans le document technique).

## Limitations actuelles

Le `docker-compose.yml` ne couvre pas :
- Les outils natifs Kali (nmap, theHarvester, amass v5, spiderfoot)
- La configuration réseau nécessaire pour les scans actifs
- Les migrations de schema (enum → varchar)

## Pour l'activer

```bash
# Adapter d'abord le Dockerfile pour inclure les outils Kali
docker compose -f docker/docker-compose.yml up -d
```

## Déploiement actuel (recommandé)

```bash
sudo bash install.sh   # installation complète
bash start_all.sh      # démarrage
```
