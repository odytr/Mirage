"""Shared retry decorator and timeout constant for enrichment API clients."""

import logging
import requests
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
    before_sleep_log,
)

log = logging.getLogger(__name__)

# Single timeout value used by all API clients - override with API_TIMEOUT env var
import os as _os
API_TIMEOUT: int = int(_os.environ.get("API_TIMEOUT", 15))


class TransientAPIError(Exception):
    pass


def raise_if_transient(r: requests.Response) -> None:
    if r.status_code in (429, 502, 503, 504):
        raise TransientAPIError(f"HTTP {r.status_code}")


transient_retry = retry(
    retry=retry_if_exception_type(
        (TransientAPIError, requests.exceptions.Timeout, requests.exceptions.ConnectionError)
    ),
    stop=stop_after_attempt(3),
    wait=wait_exponential(multiplier=1, min=2, max=30),
    before_sleep=before_sleep_log(log, logging.WARNING),
    reraise=True,
)
