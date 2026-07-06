.PHONY: help up down up-prod intelligence monitoring logs rebuild shell \
        es-snapshot backup lint

COMPOSE  = docker compose
SERVICE ?= portal-backend

help:
	@echo ""
	@echo "  Mirage Platform"
	@echo ""
	@echo "  make up                   Start the full stack (intelligence profile)"
	@echo "  make down                 Stop the full stack"
	@echo "  make intelligence         Start the intelligence profile only"
	@echo "  make monitoring           Start Prometheus + Grafana (port 3000/9090)"
	@echo "  make logs SERVICE=<name>  Tail logs for a service (default: portal-backend)"
	@echo "  make rebuild SERVICE=<n>  Rebuild and restart one service"
	@echo "  make shell SERVICE=<n>    Open a shell in a running container"
	@echo "  make es-snapshot          Trigger a manual Elasticsearch snapshot"
	@echo "  make backup               Archive ES data dir + .env to /tmp"
	@echo "  make lint                 Run black + isort checks on Python services"
	@echo ""

up:
	$(COMPOSE) --profile intelligence up -d

down:
	$(COMPOSE) down

intelligence:
	$(COMPOSE) --profile intelligence up -d

monitoring:
	$(COMPOSE) --profile intelligence --profile monitoring up -d

logs:
	$(COMPOSE) logs -f $(SERVICE)

rebuild:
	$(COMPOSE) --profile intelligence up -d --build --no-deps $(SERVICE)

shell:
	$(COMPOSE) exec $(SERVICE) /bin/sh

es-snapshot:
	@echo "Triggering Elasticsearch snapshot..."
	curl -s -X PUT "http://localhost:9200/_snapshot/mirage_backup/snap_$$(date +%Y%m%d_%H%M%S)?wait_for_completion=true" | python3 -m json.tool

backup:
	$(eval ARCHIVE := /tmp/mirage-backup-$(shell date +%Y%m%d_%H%M%S).tar.gz)
	@echo "Creating backup at $(ARCHIVE)..."
	tar -czf $(ARCHIVE) \
		--exclude='*.log' \
		$${ES_DATA_PATH:-/opt/mirage/es-data} \
		.env 2>/dev/null || true
	@echo "Backup saved to $(ARCHIVE)"

lint:
	@echo "--- portal/backend ---"
	black --check --line-length 100 portal/backend
	isort --check-only --profile black --line-length 100 portal/backend
	@echo "--- ai-engine ---"
	black --check --line-length 100 ai-engine
	isort --check-only --profile black --line-length 100 ai-engine
	@echo "--- enrichment ---"
	black --check --line-length 100 enrichment
	isort --check-only --profile black --line-length 100 enrichment
	@echo "All checks passed."
