"""CLI entrypoint for running database migrations."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models.database import init_db


if __name__ == "__main__":
    db_path = os.environ.get("PRIVSHARE_DATABASE", "privshare.db")
    init_db(db_path)
    print(f"Database migrated successfully at {db_path}")
