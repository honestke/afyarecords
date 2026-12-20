# AfyaRecords

A **consent-aware health records API** for clinics, hospitals and county health
systems. It speaks **FHIR R4**, the international standard for exchanging health
data. It encrypts every record, lets other facilities see a patient's history only
with that patient's consent, and keeps a tamper-evident audit trail of every access.

Built for the Kenya **Data Protection Act, 2019** and the **Digital Health Act, 2023**:
health data is sensitive personal data, so access must have a lawful basis, be
limited to what is needed, and be traceable.

| | |
|---|---|
| **API** | Python 3.14, FastAPI, FHIR R4 (JSON) |
| **Identity** | Keycloak (OpenID Connect): realm roles, facility groups, SMART-on-FHIR scopes |
| **Data** | PostgreSQL 17 with Alembic migrations; every resource AES-256-GCM encrypted |
| **Files** | Any S3-compatible store (AWS S3, SeaweedFS, MinIO, Ceph), encrypted before upload |
| **Deploy** | Docker, Helm chart (HPA, PDB, NetworkPolicy, restricted pod security, migration hook) |

## What it does

- **FHIR resources:** Patient, Encounter, Observation, Condition, AllergyIntolerance, MedicationRequest, Immunization, DocumentReference and Consent.
  - Supports create, read, versioned update (`If-Match`), soft delete, `_history`, search and `Patient/$everything`.
  - Search by national ID, family name, code (LOINC, SNOMED, ICD) and date ranges. Searches work on encrypted data through keyed blind indexes.
- **Referrals with consent.** The registering facility records the patient's consent, and the receiving facility can then see the record. Revoking the consent ends that access at once.
- **Emergency "break-glass".** A clinician can open a record they would not normally see by giving a written reason. The access is allowed for that one request, flagged, and listed for the patient's home facility's auditor.
- **Attachments** (lab reports, scans, referral letters):
  - Only PDF, PNG and JPEG, identified by their content rather than by the declared type.
  - Size-limited and encrypted before storage.
  - Served as downloads under a sandbox CSP.
- **Audit trail:**
  - Records who did what, to which patient, from which facility and IP, and whether it was allowed.
  - Hash-chained and append-only, with `/admin/audit/verify` to prove nothing was altered.

## Quick start

```bash
cp .env.example .env        # fill in every value (commands are in the file)
docker compose up --build   # API :8000, Keycloak :8080
./scripts/smoke.sh          # signs in as the demo users and exercises the rules
```

Demo users (password: `DEMO_USER_PASSWORD` from your `.env`):

| User | Role | Facility |
|---|---|---|
| `dr.wanjiku` | clinician | KNH |
| `dr.otieno` | clinician | MBAGATHI |
| `clerk.amina` | records-clerk | KNH |
| `auditor.njeri` | auditor | KNH |

```bash
TOKEN=$(curl -s localhost:8080/realms/afya/protocol/openid-connect/token \
  -d grant_type=password -d client_id=afya-web -d username=dr.wanjiku -d password=$DEMO_USER_PASSWORD | jq -r .access_token)
curl localhost:8000/fhir/Patient -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/fhir+json' \
  -d '{"resourceType":"Patient","name":[{"family":"Wanjiru","given":["Grace"]}],"identifier":[{"system":"http://health.go.ke/fhir/identifier/national-id","value":"30111222"}]}'
```

The demo client allows password sign-in for convenience. Production clients use the
authorization-code flow with PKCE, which the realm also configures.

## Who can see what

| | Registering facility | Facility with consent | Other facility | Other facility, break-glass |
|---|---|---|---|---|
| Read / search the patient's records | ✅ | ✅ | ❌ (403, audited) | ✅ clinicians only, reason required, flagged |
| Find the patient by national ID | ✅ full record | ✅ full record | Registering facility only | ✅ |
| Find the patient by surname | ✅ | ✅ | ❌ (no results) | ✅ |
| Change or delete a record | Only the facility that wrote it | | | |
| Record or withdraw consent | ✅ | ❌ | ❌ | ❌ |

Roles narrow this further:
- **records-clerk:** demographics only.
- **clinician:** clinical read and write.
- **records-admin:** corrections (soft delete, history kept).
- **auditor:** the audit trail only, with no clinical data.

SMART scopes in a token (`user/Observation.rs`) can only narrow what the role allows.

## Security

See [SECURITY.md](SECURITY.md) and the [threat model](docs/threat-model.md). In short:
- **Encryption.** Every resource version is AES-256-GCM encrypted and bound to its row, with key rotation. Search uses HMAC blind indexes, so a database dump reveals no names, IDs, diagnoses or results.
- **Tokens.**
  - Asymmetric algorithms only, so `alg: none` and HS256 key confusion are refused.
  - Issuer, audience and expiry are always checked.
  - JWKS are cached and refreshed when the key changes.
- **No bulk queries.** A clinical search must name one patient, so nobody can trawl records across patients.
- **Immutable history.** History and audit tables are append-only, enforced by PostgreSQL triggers, and the audit trail is also hash-chained.
- **Hardened HTTP.** Strict security headers, body limits, uploads checked by content, and no internal details in errors.
- **Kubernetes.** Non-root, read-only filesystem, all capabilities dropped, seccomp, no service-account token, and NetworkPolicy limiting traffic in and out.

## Deploying with Helm

```bash
kubectl create secret generic afyarecords \
  --from-literal=AFYA_DATABASE_URL='postgresql+psycopg://…?sslmode=verify-full' \
  --from-literal=AFYA_DATA_KEYS='k1:…' --from-literal=AFYA_INDEX_KEY='…'
helm upgrade --install afya deploy/helm/afyarecords \
  --set config.oidcIssuer=https://id.example.com/realms/afya --set ingress.host=records.example.com
```

Migrations run as a pre-upgrade hook. In production, use a secrets operator
(External Secrets, Vault) rather than `kubectl create secret`, and workload identity
for S3.

## Development

```bash
uv sync                                    # or: python -m venv .venv && pip install -e . pytest pytest-cov httpx2 ruff mypy
uv run pytest --cov                        # SQLite
TEST_DATABASE_URL=postgresql+psycopg://… uv run pytest   # also runs the real migrations (CI does this)
uv run ruff check . && uv run ruff format --check . && uv run mypy
```
