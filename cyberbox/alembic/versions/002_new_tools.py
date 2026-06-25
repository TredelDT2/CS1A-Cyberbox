"""Convert enum columns to varchar and add settings table

Revision ID: 002_new_tools
Revises: 
Create Date: 2026-05-20
"""
from alembic import op
import sqlalchemy as sa

revision     = "002_new_tools"
down_revision = None
branch_labels = None
depends_on    = None


def upgrade() -> None:
    conn = op.get_bind()

    # Convertir TOUTES les colonnes enum en VARCHAR
    # et normaliser les valeurs en minuscules
    migrations = [
        ("scans",        "tool",     "varchar(64)"),
        ("scans",        "status",   "varchar(64)"),
        ("alerts",       "severity", "varchar(64)"),
        ("auto_mappings","severity", "varchar(64)"),
        ("open_ports",   "category", "varchar(64)"),
        ("dns_records",  "record_type", "varchar(16)"),
    ]

    for table, col, typ in migrations:
        try:
            conn.execute(sa.text(
                f"ALTER TABLE {table} ALTER COLUMN {col} TYPE {typ} "
                f"USING lower({col}::text)"
            ))
        except Exception:
            try:
                conn.execute(sa.text(
                    f"ALTER TABLE {table} ALTER COLUMN {col} TYPE {typ}"
                ))
            except Exception:
                pass  # Déjà en varchar

    # Créer la table settings
    conn.execute(sa.text("""
        CREATE TABLE IF NOT EXISTS settings (
            key        VARCHAR(128) PRIMARY KEY,
            value      TEXT DEFAULT \'\',
            label      VARCHAR(255),
            category   VARCHAR(64) DEFAULT \'general\',
            is_secret  BOOLEAN DEFAULT FALSE,
            updated_at TIMESTAMP WITHOUT TIME ZONE DEFAULT now()
        )
    """))


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS settings")
