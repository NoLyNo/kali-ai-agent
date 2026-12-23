"""Generate a professional audit report from the current database.

Usage (from the project root):
    python scripts/generate_report.py --format html
    python scripts/generate_report.py --format pdf --title "Audit DMZ"
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate an audit report from persisted data")
    parser.add_argument("--format", choices=["html", "pdf"], default="html")
    parser.add_argument("--title", default="Rapport d'audit de sécurité")
    parser.add_argument("--actor", default="local-cli")
    args = parser.parse_args()

    from backend.core.config import get_settings
    from backend.database.base import get_session_factory, init_db
    from backend.reporting.generator import generate_report

    get_settings().ensure_directories()
    init_db()
    db = get_session_factory()()
    try:
        result = generate_report(db, title=args.title, fmt=args.format, actor=args.actor)
        print(result["file_path"])
    finally:
        db.close()


if __name__ == "__main__":
    main()
