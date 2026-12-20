#!/usr/bin/env bash
# End-to-end check of a running stack (docker compose up): real Keycloak tokens,
# PostgreSQL, the S3 store and every access rule that matters most.
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; source .env; set +a

API=${API:-http://localhost:8000}
KC=${KC:-http://localhost:8080}

login() {
  curl -fsS "$KC/realms/afya/protocol/openid-connect/token" \
    --data-urlencode grant_type=password --data-urlencode client_id=afya-web \
    --data-urlencode "username=$1" --data-urlencode "password=$DEMO_USER_PASSWORD" | jq -r .access_token
}
status() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
expect() { [ "$1" = "$2" ] || { echo "FAIL: $3 (expected $2, got $1)"; exit 1; }; echo "ok: $3"; }

DR=$(login dr.wanjiku)
OTHER=$(login dr.otieno)
AUDITOR=$(login auditor.njeri)

expect "$(status "$API/fhir/Patient?identifier=1")" 401 "no token is refused"

PATIENT=$(curl -fsS "$API/fhir/Patient" -H "Authorization: Bearer $DR" -H 'Content-Type: application/fhir+json' -d '{
  "resourceType":"Patient","gender":"female","birthDate":"1990-04-12",
  "identifier":[{"system":"http://health.go.ke/fhir/identifier/national-id","value":"30111222"}],
  "name":[{"family":"Wanjiru","given":["Grace"]}]}' | jq -r .id)
expect "${#PATIENT}" 36 "clinician registers a patient"

curl -fsS "$API/fhir/Observation" -H "Authorization: Bearer $DR" -H 'Content-Type: application/fhir+json' -d '{
  "resourceType":"Observation","status":"final","subject":{"reference":"Patient/'"$PATIENT"'"},
  "code":{"coding":[{"system":"http://loinc.org","code":"8480-6"}]},
  "effectiveDateTime":"2026-12-01T09:00:00+03:00","valueQuantity":{"value":128,"unit":"mmHg"}}' >/dev/null
TOTAL=$(curl -fsS "$API/fhir/Observation?patient=$PATIENT&code=8480-6" -H "Authorization: Bearer $DR" | jq .total)
expect "$TOTAL" 1 "searches by blind-indexed code"

expect "$(status "$API/fhir/Patient/$PATIENT" -H "Authorization: Bearer $OTHER")" 403 "another facility is refused"
expect "$(status "$API/fhir/Patient/$PATIENT" -H "Authorization: Bearer $OTHER" \
  -H 'X-Break-Glass-Reason: Unconscious patient in casualty after a road accident')" 200 "break-glass works"

printf '%%PDF-1.7\nlab report\n' > /tmp/report.pdf
URL=$(curl -fsS "$API/attachments?patient=Patient/$PATIENT" -H "Authorization: Bearer $DR" \
  -H 'Content-Type: application/pdf' --data-binary @/tmp/report.pdf | jq -r .url)
curl -fsS "$URL" -H "Authorization: Bearer $DR" | cmp - /tmp/report.pdf && echo "ok: attachment round trip through S3"

BG=$(curl -fsS "$API/admin/audit?break-glass=true" -H "Authorization: Bearer $AUDITOR" | jq '.records | length')
expect "$BG" 1 "auditor sees the break-glass access"
VALID=$(curl -fsS "$API/admin/audit/verify" -H "Authorization: Bearer $AUDITOR" | jq .valid)
expect "$VALID" true "audit hash chain verifies"
echo "all end-to-end checks passed"
