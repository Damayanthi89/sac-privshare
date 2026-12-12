"""Database migration runner."""

from models.database import init_db


def run_migrations(db_path: str | None = None) -> None:
    """Apply schema initialization and migrations."""
    init_db(db_path)
