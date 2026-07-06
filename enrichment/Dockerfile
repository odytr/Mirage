FROM python:3.12-slim

WORKDIR /app

# yara-python needs build tools on slim images
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc python3-dev libssl-dev libmagic1 \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY enrichment/ ./enrichment/
COPY yara-rules/ ./yara-rules/

# Offline GeoLite2-City database for the maxmind.lookup fallback.
# The file is gitignored and is fetched from the logstash image by
# scripts/fetch_geoip.sh before docker build. If absent, the maxmind
# module degrades to a no-op rather than failing the build.
COPY geoip/ ./geoip/
COPY datasets/ ./datasets/

ENV PYTHONUNBUFFERED=1

CMD ["python", "-m", "enrichment.main"]
