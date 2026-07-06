#!/usr/bin/env bash
# setup_kibana.sh - one-shot setup for the Mirage Kibana/ES stack
#
# Run this from the project root after the stack is up:
#   bash elastic/kibana/setup_kibana.sh
#
# What it does:
#   1. Waits for Elasticsearch and Kibana to be ready
#   2. Applies the mirage-* index template to Elasticsearch
#   3. Imports saved objects (index pattern, searches, visualizations, dashboards)
#   4. Creates Kibana alerting rule: fires when cowrie.login.success is detected
#   5. Creates Discord webhook connector and wires it to the rule (only if DISCORD_WEBHOOK_URL is set)
#
# Prerequisites: .env must be sourced or ELASTIC_PASSWORD / KIBANA_PASSWORD set.

set -euo pipefail

# ES is on an internal Docker network - not exposed to the host on port 9200.
# All ES calls route through `docker exec` so the script works from the host.
ES_CONTAINER="mirage-elasticsearch"
ES_URL="http://localhost:9200"   # URL used *inside* the container
KB_URL="http://localhost:5601"   # Kibana IS exposed to the host on 5601
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

# Load .env if it exists and variables aren't already set
if [[ -z "${ELASTIC_PASSWORD:-}" && -f "${PROJECT_ROOT}/.env" ]]; then
  set -a
  # shellcheck source=/dev/null
  source "${PROJECT_ROOT}/.env"
  set +a
fi

if [[ -z "${ELASTIC_PASSWORD:-}" ]]; then
  echo "ERROR: ELASTIC_PASSWORD is not set. Source .env or export it before running." >&2
  exit 1
fi

# helpers

# Route ES curl calls through the container so port 9200 doesn't need to be
# exposed on the host. Usage: es_curl [curl-flags] <path>
es_curl() {
  docker exec "${ES_CONTAINER}" \
    curl -sf -u "elastic:${ELASTIC_PASSWORD}" "$@"
}

wait_for_es() {
  echo "Waiting for Elasticsearch..."
  local attempts=0
  until es_curl "${ES_URL}/_cluster/health" \
        | grep -qE '"status":"(green|yellow)"'; do
    attempts=$((attempts + 1))
    if [[ $attempts -ge 30 ]]; then
      echo "ERROR: Elasticsearch did not become ready after 150s" >&2
      exit 1
    fi
    sleep 5
  done
  echo "  Elasticsearch is ready."
}

wait_for_kibana() {
  echo "Waiting for Kibana..."
  local attempts=0
  until curl -sf "${KB_URL}/api/status" | grep -q '"level":"available"'; do
    attempts=$((attempts + 1))
    if [[ $attempts -ge 36 ]]; then
      echo "ERROR: Kibana did not become ready after 180s" >&2
      exit 1
    fi
    sleep 5
  done
  echo "  Kibana is ready."
}

# 1. Wait for services
wait_for_es
wait_for_kibana

# 2. Apply ILM retention policy
echo ""
echo "Applying ILM retention policy (mirage-retention)..."

ILM_FILE="${PROJECT_ROOT}/elastic/elasticsearch/ilm_policy.json"

response=$(docker exec -i "${ES_CONTAINER}" \
  curl -sf -u "elastic:${ELASTIC_PASSWORD}" \
  -X PUT "${ES_URL}/_ilm/policy/mirage-retention" \
  -H "Content-Type: application/json" \
  -d @- < "${ILM_FILE}")

if echo "${response}" | grep -q '"acknowledged":true'; then
  echo "  ILM policy applied (warm at 2d → forcemerge; delete at 30d)."
else
  echo "  WARNING: unexpected response from ILM PUT:" >&2
  echo "  ${response}" >&2
fi

# 3. Apply Elasticsearch index template
echo ""
echo "Applying mirage-* index template..."

TEMPLATE_FILE="${PROJECT_ROOT}/elastic/elasticsearch/index_template.json"

response=$(docker exec -i "${ES_CONTAINER}" \
  curl -sf -u "elastic:${ELASTIC_PASSWORD}" \
  -X PUT "${ES_URL}/_index_template/mirage" \
  -H "Content-Type: application/json" \
  -d @- < "${TEMPLATE_FILE}")

if echo "${response}" | grep -q '"acknowledged":true'; then
  echo "  Index template applied."
else
  echo "  WARNING: unexpected response from template PUT:" >&2
  echo "  ${response}" >&2
fi

# 4. Import Kibana saved objects
echo ""
echo "Importing Kibana saved objects..."

NDJSON_FILE="${SCRIPT_DIR}/dashboards/saved_objects.ndjson"

response=$(curl -sf \
  -u "elastic:${ELASTIC_PASSWORD}" \
  -X POST "${KB_URL}/api/saved_objects/_import?overwrite=true" \
  -H "kbn-xsrf: true" \
  -F "file=@${NDJSON_FILE}")

success=$(echo "${response}" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('success','?'))" 2>/dev/null || echo "?")
errors=$(echo "${response}"  | python3 -c "import sys,json; d=json.load(sys.stdin); errs=d.get('errors',[]); [print('  -',e['id'],e.get('error',{}).get('type','?')) for e in errs]" 2>/dev/null || true)

if [[ "${success}" == "True" ]]; then
  count=$(echo "${response}" | python3 -c "import sys,json; print(json.load(sys.stdin).get('successCount',0))" 2>/dev/null || echo "?")
  echo "  Imported ${count} objects successfully."
else
  echo "  WARNING: import reported success=${success}" >&2
  if [[ -n "${errors}" ]]; then
    echo "  Errors:" >&2
    echo "${errors}" >&2
  fi
  echo "  Full response: ${response}" >&2
fi

# 5. Kibana alerting - Cowrie successful login rule
# Uses the Kibana Alerting API (free/basic tier - no Security license needed).
# Rule type: .index-threshold - fires when count of matching docs exceeds 0
# in a 5-minute window, checked every minute.
echo ""
echo "Creating Kibana alerting rule: Cowrie Successful SSH Login..."

DISCORD_ACTION="[]"

# Optional: create Discord connector if DISCORD_WEBHOOK_URL is configured.
# Kibana uses the generic .webhook connector type - Discord accepts a JSON POST
# with {"content": "message"} to its webhook URL.
if [[ -n "${DISCORD_WEBHOOK_URL:-}" ]]; then
  echo "  DISCORD_WEBHOOK_URL found - creating Discord webhook connector..."
  connector_response=$(curl -sf \
    -X POST "${KB_URL}/api/actions/connector" \
    -H "kbn-xsrf: true" \
    -H "Content-Type: application/json" \
    -d "{
      \"name\": \"Mirage Discord Alerts\",
      \"connector_type_id\": \".webhook\",
      \"config\": {
        \"url\": \"${DISCORD_WEBHOOK_URL}\",
        \"method\": \"post\",
        \"headers\": {\"Content-Type\": \"application/json\"}
      },
      \"secrets\": {}
    }" 2>/dev/null || echo "")

  connector_id=$(echo "${connector_response}" | python3 -c \
    "import sys,json; print(json.load(sys.stdin).get('id',''))" 2>/dev/null || echo "")

  if [[ -n "${connector_id}" ]]; then
    echo "  Discord connector created (id: ${connector_id})"
    DISCORD_ACTION="[{\"id\":\"${connector_id}\",\"group\":\"default\",\"params\":{\"body\":\"{\\\"content\\\":\\\"[Mirage Alert] Successful SSH login on Cowrie honeypot detected. Check Kibana dashboard.\\\"}\"}}]"
  else
    echo "  WARNING: Discord connector creation failed - rule will have no actions" >&2
    echo "  Response: ${connector_response}" >&2
  fi
else
  echo "  DISCORD_WEBHOOK_URL not set - rule will fire silently (visible in Kibana Alerts)."
fi

# Create (or overwrite) the alerting rule with a fixed ID so re-runs are idempotent
RULE_ID="mirage-cowrie-login-success"

# Delete existing rule with this ID if present (Kibana has no upsert for rules)
curl -sf -X DELETE "${KB_URL}/api/alerting/rule/${RULE_ID}" \
  -H "kbn-xsrf: true" > /dev/null 2>&1 || true

rule_response=$(curl -sf \
  -X POST "${KB_URL}/api/alerting/rule/${RULE_ID}" \
  -H "kbn-xsrf: true" \
  -H "Content-Type: application/json" \
  -d "{
    \"name\": \"Cowrie - Successful SSH Login\",
    \"rule_type_id\": \".index-threshold\",
    \"consumer\": \"alerts\",
    \"enabled\": true,
    \"schedule\": {\"interval\": \"1m\"},
    \"params\": {
      \"index\": [\"mirage-cowrie-*\"],
      \"timeField\": \"@timestamp\",
      \"aggType\": \"count\",
      \"groupBy\": \"all\",
      \"termSize\": 5,
      \"timeWindowSize\": 5,
      \"timeWindowUnit\": \"m\",
      \"thresholdComparator\": \">\",
      \"threshold\": [0],
      \"filterKuery\": \"eventid:cowrie.login.success\"
    },
    \"actions\": ${DISCORD_ACTION}
  }" 2>/dev/null || echo "")

rule_id_created=$(echo "${rule_response}" | python3 -c \
  "import sys,json; print(json.load(sys.stdin).get('id','ERROR'))" 2>/dev/null || echo "ERROR")

if [[ "${rule_id_created}" != "ERROR" && -n "${rule_id_created}" ]]; then
  echo "  Alerting rule created (id: ${rule_id_created})"
else
  echo "  WARNING: alerting rule creation may have failed." >&2
  echo "  Response: ${rule_response}" >&2
  echo "  Create manually: Kibana → Stack Management → Rules → Create rule" >&2
fi

# 6. Summary
echo ""
echo "Done. Open Kibana at http://127.0.0.1:5601 (via SSH tunnel if remote)."
echo ""
echo "  Stack Management → Data Views     → mirage-*  /  mirage-enrichment  /  mirage-ai-analysis"
echo "  Dashboards                         → Mirage - Overview / Cowrie / Zeek / Dionaea"
echo "  Dashboards                         → Mirage - Enrichment Intelligence"
echo "  Dashboards                         → Mirage - AI Threat Analysis"
echo "  Stack Management → Rules           → Cowrie - Successful SSH Login"
echo ""
echo "Verify indices:"
echo "  curl -s -u elastic:\${ELASTIC_PASSWORD} \\"
echo "    '${ES_URL}/_cat/indices/mirage-*?v&h=index,docs.count'"
