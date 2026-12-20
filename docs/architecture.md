# Architecture

```
 clinician app ──(OIDC code + PKCE)──► Keycloak realm "afya"
      │                                   │  roles, /facilities/<code> groups
      │ Bearer access token               │  JWKS
      ▼                                   ▼
 Ingress (TLS, rate limit) ──► AfyaRecords API pods (FastAPI, stateless, HPA)
                                   │            │
                    sealed rows    │            │  sealed files
                                   ▼            ▼
                          PostgreSQL 17     S3-compatible bucket
```

## Request path

1. **Authenticate** (`auth.py`): verify the token signature against the realm JWKS, then issuer, audience and expiry. Derive the roles, the facility and any SMART scopes.
2. **Role check:** may this role perform this interaction on this resource type?
3. **Patient check** (`service.py`): does this facility have a basis to see this patient? The bases are: registering facility, consent, record author, or break-glass.
4. **Act** in one database transaction:
   - seal the body (`Type/id/version` as associated data);
   - write the current row and an immutable version row;
   - rebuild the blind-index search tokens;
   - append the audit record to the hash chain under an advisory lock.
5. **Denials** are audited in their own transaction, so they are kept even though the request fails.

## Data model

| Table | Holds | Plaintext columns |
|---|---|---|
| `resources` | Current version of each resource | id, type, version, facility, patient id, date (yyyy-mm-dd), deleted |
| `resource_versions` | Every version (append-only) | id, version, author, time |
| `search_tokens` | HMAC tokens for identifier, family and code | type, parameter |
| `consent_grants` | Projection of Consent resources used for access decisions | patient id, grantee facility, decision, active, end date |
| `attachments` | Metadata for encrypted files | type, size, hash, object key |
| `audit_records` | Hash-chained audit trail (append-only) | all |

## Why these choices

- **Encrypt resources, not columns.** FHIR resources are deeply nested and change shape. Sealing the whole JSON per version is simpler and leaves nothing behind. Search uses a small set of indexed tokens instead of database JSON queries.
- **Consent as data.** Consents are ordinary FHIR resources, versioned and audited. A projection table makes the access check a single indexed lookup.
- **Facility from groups, not a free-text attribute.** Group membership is managed by identity administrators and comes through in standard claims, so a user cannot pick their own facility.
- **Any S3 store.** Counties run on AWS, on-premises Ceph or a single server with SeaweedFS. Files are encrypted by the API, so the store needs no encryption features.
