"""Root database initialization script."""

import os
from models.database import init_db


if __name__ == "__main__":
    db_path = os.environ.get("PRIVSHARE_DATABASE", "privshare.db")
    init_db(db_path)
    print(f"PrivShare database initialized at: {db_path}")
