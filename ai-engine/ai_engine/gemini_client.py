"""
LLM client - supports Groq (default) and Gemini.

Set LLM_PROVIDER in .env: groq (default) or gemini.

Groq: cloud inference via OpenAI-compatible endpoint (https://api.groq.com/openai/v1).
  Uses the openai Python SDK. API key: GROQ_API_KEY.

Gemini: free tier, 1,500 req/day. DAILY_CALL_BUDGET is a conservative
  in-process cap so a runaway cycle doesn't exhaust the quota. Resets midnight UTC.
"""

import logging
from datetime import datetime, timezone

import requests as _requests
from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type

from . import config

log = logging.getLogger(__name__)

_gemini_model = None
_calls_today: int = 0
_calls_date = None


class DailyBudgetExceeded(Exception):
    pass


# Gemini

def _get_gemini_model():
    global _gemini_model
    if _gemini_model is None:
        import google.generativeai as genai
        genai.configure(api_key=config.GEMINI_API_KEY)
        _gemini_model = genai.GenerativeModel(config.GEMINI_MODEL)
    return _gemini_model


def _check_and_tick() -> None:
    global _calls_today, _calls_date
    today = datetime.now(timezone.utc).date()
    if _calls_date != today:
        _calls_today = 0
        _calls_date = today
    if _calls_today >= config.DAILY_CALL_BUDGET:
        raise DailyBudgetExceeded(
            f"Daily LLM budget of {config.DAILY_CALL_BUDGET} calls reached."
        )
    _calls_today += 1


@retry(
    stop=stop_after_attempt(3),
    wait=wait_exponential(multiplier=2, min=4, max=30),
    retry=retry_if_exception_type(Exception),
    reraise=True,
)
def _gemini_generate(prompt: str) -> str:
    model = _get_gemini_model()
    response = model.generate_content(prompt)
    if not response.candidates:
        raise ValueError("Gemini returned no candidates (likely blocked by safety filters).")
    text = response.text
    log.debug("Gemini call #%d today - prompt=%d chars, response=%d chars",
              _calls_today, len(prompt), len(text))
    return text


# Groq

_groq_key_index = 0


def _groq_generate(prompt: str) -> str:
    global _groq_key_index
    from openai import OpenAI

    keys = config.GROQ_KEYS
    if not keys:
        raise ValueError("No Groq API keys configured (GROQ_API_KEY / GROQ_API_KEY1 / GROQ_API_KEY2)")

    last_exc = None
    for _ in range(len(keys)):
        key = keys[_groq_key_index % len(keys)]
        _groq_key_index = (_groq_key_index + 1) % len(keys)
        try:
            client = OpenAI(api_key=key, base_url="https://api.groq.com/openai/v1")
            completion = client.chat.completions.create(
                model=config.GROQ_MODEL,
                messages=[{"role": "user", "content": prompt}],
            )
            text = completion.choices[0].message.content or ""
            log.debug("Groq response - model=%s key=#%d prompt=%d chars response=%d chars",
                      config.GROQ_MODEL, _groq_key_index, len(prompt), len(text))
            return text
        except Exception as e:
            if "429" in str(e) or "rate_limit" in str(e).lower() or "tokens per" in str(e).lower():
                log.warning("Groq key #%d rate-limited, trying next key (%d available)",
                            _groq_key_index, len(keys))
                last_exc = e
                continue
            raise

    raise last_exc


# Public interface

def generate(prompt: str) -> str:
    """
    Send a prompt to the configured LLM and return the response text.
    Provider is selected by LLM_PROVIDER env var: groq (default) or gemini.
    Enforces DAILY_CALL_BUDGET for both providers.
    """
    _check_and_tick()
    if config.LLM_PROVIDER == "groq":
        return _groq_generate(prompt)
    return _gemini_generate(prompt)


def calls_today() -> int:
    """LLM calls made today across all providers. Resets at midnight UTC."""
    global _calls_today, _calls_date
    today = datetime.now(timezone.utc).date()
    if _calls_date != today:
        _calls_today = 0
        _calls_date = today
    return _calls_today


def active_model() -> str:
    """Return the model name string for whichever provider is active."""
    if config.LLM_PROVIDER == "groq":
        return config.GROQ_MODEL
    return config.GEMINI_MODEL
