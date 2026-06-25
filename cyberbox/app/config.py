"""config.py — Variables d'environnement via pydantic-settings"""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    DATABASE_URL:      str = "postgresql+asyncpg://cyberbox:password@localhost:5432/cyberbox"
    DATABASE_URL_SYNC: str = "postgresql+psycopg2://cyberbox:password@localhost:5432/cyberbox"
    REDIS_URL:         str = "redis://localhost:6379/0"
    SECRET_KEY:        str = "change-me"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    DEBUG: bool = False

    # nmap
    NMAP_PATH: str = "/usr/bin/nmap"

    # SpiderFoot — serveur local (lancer avec : python3 sf.py -l 127.0.0.1:5001)
    SPIDERFOOT_URL: str = "http://127.0.0.1:5001"
    SPIDERFOOT_API_KEY: str = ""          # vide = pas d'auth (mode local)

    # OpenCTI — instance self-hosted ou cloud
    OPENCTI_URL: str = "http://localhost:8080"
    OPENCTI_TOKEN: str = ""               # API token OpenCTI


settings = Settings()
