"""Adopt Alembic on an existing database and upgrade it to head.

Existing deployments created their schema with SQLAlchemy create_all and have no
alembic_version table. This script detects the real schema state, stamps the
correct revision (baseline, or head if the latest columns already exist) and then
runs `alembic upgrade head`. A backup of the SQLite file is made first.

Usage (project root): python scripts/migrate_db.py [--database sqlite:///...]
"""

from __future__ import annotations

import argparse
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

BASELINE_REVISION = "1572bd41dfc7"


def _sqlite_path(url: str) -> Path | None:
    if not url.startswith("sqlite:///"):
        return None
    return Path(url.removeprefix("sqlite:///")).resolve()


def main() -> int:
    parser = argparse.ArgumentParser(description="Adopt Alembic and upgrade the database to head")
    parser.add_argument("--database", default="", help="SQLAlchemy URL (default: application settings)")
    parser.add_argument("--no-backup", action="store_true")
    args = parser.parse_args()

    if args.database:
        url = args.database
    else:
        from backend.core.config import get_settings

        url = get_settings().database_url
    env = dict(os.environ, ALEMBIC_DATABASE_URL=url)

    db_path = _sqlite_path(url)
    if db_path is not None:
        if not db_path.exists():
            print(f"Base absente ({db_path}) : `alembic upgrade head` créera le schéma complet.")
        else:
            con = sqlite3.connect(db_path)
            try:
                tables = {row[0] for row in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                user_cols = [row[1] for row in con.execute("PRAGMA table_info(users)")]
            finally:
                con.close()
            if "alembic_version" not in tables:
                revision = "head" if "mfa_enabled" in user_cols else BASELINE_REVISION
                print(f"Base existante sans historique Alembic : stamp {revision}")
                subprocess.check_call([sys.executable, "-m", "alembic", "stamp", revision], cwd=ROOT, env=env)
            if not args.no_backup:
                backup = db_path.with_name(db_path.name + ".before_migration")
                shutil.copy2(db_path, backup)
                print(f"Copie de sécurité : {backup}")

    subprocess.check_call([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=ROOT, env=env)
    print("Schéma à jour (alembic upgrade head).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
