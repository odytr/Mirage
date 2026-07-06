FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Download MITRE ATT&CK Enterprise dataset at build time so the container
# has no runtime network dependency for lookups.
RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && curl -fsSL \
       "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json" \
       -o /app/enterprise-attack.json \
    && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

COPY ai_engine/ ./ai_engine/

ENV PYTHONUNBUFFERED=1

CMD ["python", "-m", "ai_engine.main"]
