"""SQLite-backed user store.

All queries go through SQLAlchemy ORM with bound parameters - no raw SQL is
ever assembled from user input, so SQL injection is structurally impossible
on this layer.

The DB file lives outside the container at the path bind-mounted to
USERS_DB_PATH (default /data/users.db). It is created on first start with
0600 permissions.
"""

import logging
import os
import threading
from contextlib import contextmanager
from typing import Iterator

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from . import config

log = logging.getLogger(__name__)


class Base(DeclarativeBase):
    pass


_engine: Engine | None = None
_SessionFactory: sessionmaker[Session] | None = None
_init_lock = threading.Lock()


def _make_engine() -> Engine:
    db_path = config.USERS_DB_PATH
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    url = f"sqlite:///{db_path}"
    eng = create_engine(
        url,
        # Single writer + many readers via WAL is fine for our scale.
        connect_args={"check_same_thread": False, "timeout": 30},
        future=True,
    )

    @event.listens_for(eng, "connect")
    def _on_connect(dbapi_conn, _record):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA synchronous=NORMAL")
        cur.close()

    return eng


def init_db() -> None:
    """Create the engine, the schema, and tighten file perms. Idempotent."""
    global _engine, _SessionFactory
    with _init_lock:
        if _engine is not None:
            return
        _engine = _make_engine()
        # Import models so Base.metadata is populated before create_all.
        from . import models  # noqa: F401

        Base.metadata.create_all(_engine)
        _SessionFactory = sessionmaker(bind=_engine, autoflush=False, expire_on_commit=False)

        try:
            os.chmod(config.USERS_DB_PATH, 0o600)
        except OSError as e:
            log.warning("Could not chmod %s: %s", config.USERS_DB_PATH, e)

        log.info("Users DB ready at %s", config.USERS_DB_PATH)


def get_session() -> Session:
    """Return a new session. Caller is responsible for closing it."""
    if _SessionFactory is None:
        init_db()
    assert _SessionFactory is not None
    return _SessionFactory()


@contextmanager
def session_scope() -> Iterator[Session]:
    """Context-managed session that commits on success, rolls back on error."""
    s = get_session()
    try:
        yield s
        s.commit()
    except Exception:
        s.rollback()
        raise
    finally:
        s.close()
