"""Entrypoint - configure logging, start IP enrichment loop and malware watcher."""

import logging
import sys
import threading
from . import config
from . import feeds
from .worker import run_loop
from .malware_watcher import run_watcher
from .es_client import get_client


def setup_logging() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
        stream=sys.stdout,
    )
    logging.getLogger("elastic_transport").setLevel(logging.WARNING)
    logging.getLogger("urllib3").setLevel(logging.WARNING)


if __name__ == "__main__":
    setup_logging()

    # Malware watcher runs as a daemon thread alongside the IP enrichment loop.
    # It shares the same ES client since elasticsearch-py is thread-safe.
    es = get_client()
    watcher_thread = threading.Thread(
        target=run_watcher,
        args=(es,),
        daemon=True,
        name="malware-watcher",
    )
    watcher_thread.start()

    # Offline threat-intel feeds refresher (downloads public blocklists,
    # matches every IP offline - no API credits). Daemon thread alongside
    # enrichment; a failed download keeps the last good cached copy.
    if config.FEEDS_ENABLED:
        feeds_thread = threading.Thread(
            target=feeds.run_refresher,
            daemon=True,
            name="feeds-refresher",
        )
        feeds_thread.start()

    run_loop()
