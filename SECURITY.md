# Security

## Reporting a vulnerability

Please report privately through a GitHub security advisory ("Report a
vulnerability"), not in a public issue. Expect a reply within 3 working days.
Never include real patient data in a report.

## Controls

| Area | Control | Where |
|---|---|---|
| Authentication | OIDC bearer tokens from Keycloak. Asymmetric algorithms only; issuer, audience, `exp`, `iat` and `sub` required; 30 s clock leeway; JWKS cached 5 min and refetched on an unknown key id | `auth.py` |
| Authorisation | Realm roles map to resource types and interactions. SMART scopes can only narrow. The facility comes from Keycloak group membership, and `X-Facility` can only choose among the user's own groups | `auth.py` |
| Patient-level access | Registering facility, active unexpired permit consent with no deny, or clinician break-glass with a reason (15+ characters). Only the authoring facility may change a record | `service.py` |
| Consent integrity | Only the registering facility can record or withdraw consent, so a facility cannot grant itself access | `service.py` |
| Enumeration | Clinical search must name one patient. A cross-facility surname search returns nothing. A national-ID search returns only where the patient is registered | `service.py` |
| Encryption at rest | AES-256-GCM per resource version. Associated data `Type/id/version` stops ciphertexts being swapped between rows or versions. Key ids allow rotation | `crypto.py` |
| Searchable encryption | HMAC-SHA256 blind indexes over normalised values, with a key separate from the data keys | `crypto.py` |
| Attachments | Type detected from content (PDF/PNG/JPEG only) and must match the declared type. Size limit enforced while streaming. Encrypted before upload; SHA-256 checked on download. Served as an attachment with a `sandbox` CSP | `service.py`, `storage.py` |
| Audit | Every create, read, search, update, delete, export and denial is recorded. Hash chain with a verify endpoint. PostgreSQL triggers forbid UPDATE/DELETE | `audit.py`, migration |
| History | Every version kept (medico-legal). Deletes are soft. Version history is append-only by trigger | `db.py`, migration |
| HTTP | HSTS, CSP `default-src 'none'`, `nosniff`, `no-store`, `DENY` framing; 1 MB FHIR bodies; OperationOutcome errors that never include internals; no API docs in production | `app.py` |
| Identity provider | Brute-force lockout, 12+ character password policy with history, 5-minute access tokens, refresh-token rotation, PKCE S256 | `deploy/keycloak` |
| Runtime | Non-root UID 10001, read-only root filesystem, no capabilities, seccomp RuntimeDefault, no service-account token, NetworkPolicy for ingress and egress | Dockerfile, Helm chart |
| Supply chain | Locked dependencies (`uv.lock`), `pip-audit` in CI, Dependabot for Python, Actions, Docker and Compose | CI |

## Operator checklist

- Keep `AFYA_DATA_KEYS` and `AFYA_INDEX_KEY` in a KMS-backed secret store, separate from database backups.
- Rotate data keys by putting the new key first in `AFYA_DATA_KEYS` and keeping the old ones after it.
- Turn off `directAccessGrantsEnabled` on `afya-web` in production, and require MFA for clinicians in Keycloak.
- Use `sslmode=verify-full` for PostgreSQL and TLS at the ingress.
- Have auditors review the break-glass report (`/admin/audit?break-glass=true`) every day.
- Under the Data Protection Act, report breaches to the ODPC within 72 hours.
