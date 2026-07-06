FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY smtp_sink/ ./smtp_sink/

ENV PYTHONUNBUFFERED=1

# Storage for raw .eml, parsed NDJSON, and attachments (bind-mounted in prod).
VOLUME ["/data"]

CMD ["python", "-m", "smtp_sink.main"]
