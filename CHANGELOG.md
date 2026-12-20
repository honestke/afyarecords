# Changelog

## 0.1.0 – 2026-12-21

First release.

- FHIR R4 API for nine resource types: CRUD, versioning with `If-Match`, `_history`, search and `Patient/$everything`.
- Keycloak/OIDC authentication with roles, facility groups and SMART scope narrowing.
- Consent-based sharing between facilities and audited break-glass access.
- AES-256-GCM encryption of every resource version and attachment; blind-index search.
- Hash-chained, append-only audit trail with verification.
- Alembic migrations, Docker Compose stack (PostgreSQL, Keycloak, SeaweedFS) and a Helm chart.
