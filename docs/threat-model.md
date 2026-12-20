# Threat model

**Assets:** patients' clinical records and identities (sensitive personal data), the
integrity of records clinicians act on, the audit trail, and the encryption keys.

**Actors:** staff at another facility; curious staff at the patient's own facility
(registration desk, auditors); an attacker with stolen credentials; anyone holding a
database or bucket backup; an attacker on the network.

| # | Threat | STRIDE | Mitigation | Test |
|---|---|---|---|---|
| T1 | Forged token (`alg: none`, HS256 signed with the public key) | Spoofing | Asymmetric algorithms only; key from the realm JWKS | `test_rejects_alg_none_and_hmac_confusion` |
| T2 | Token for another app or realm, or expired | Spoofing | Audience, issuer and expiry required | `test_rejects_wrong_issuer_and_audience`, `…expired…` |
| T3 | User claims a facility they do not work at | Elevation | Facility only from Keycloak group membership | `test_facility_comes_from_group_membership` |
| T4 | Another facility reads a patient's history | Info. disclosure | Consent check on every read, search, export and attachment | `test_other_facilities_need_consent` |
| T5 | A facility grants itself consent | Elevation | Only the registering facility records consent | same |
| T6 | Access continues after consent is withdrawn or expires; deny ignored | Info. disclosure | Grants re-evaluated per request; deny wins; period end checked | `test_deny_overrides_permit_and_consent_expires` |
| T7 | Break-glass misused to browse records | Info. disclosure | Clinicians only, written reason, per-request, flagged for the home facility's auditor | `test_break_glass_for_emergencies_is_allowed_and_flagged` |
| T8 | Registration desk or auditor reads diagnoses | Info. disclosure | Role permissions per resource type | `test_roles` |
| T9 | Trawling: list all HIV results, or all patients named Otieno | Info. disclosure | Clinical searches must name a patient; no cross-facility surname results | `test_clinical_search_must_name_a_patient…`, `test_other_facilities_need_consent` |
| T10 | Database dump or backup leaks records | Info. disclosure | AES-256-GCM per version; blind indexes; keys held outside the database | `test_records_are_encrypted_at_rest…`, `test_crypto.py` |
| T11 | Ciphertext swapped between patients or versions in the database | Tampering | Associated data binds type, id and version | `test_round_trip_and_context_binding` |
| T12 | Lost update when two clinicians edit at once | Tampering | Row lock and `If-Match` versioning (412) | `test_create_read_update_with_versions` |
| T13 | Record silently moved to another patient | Tampering | Patient reference is immutable | `test_records_cannot_be_moved_between_patients` |
| T14 | Evidence erased: history or audit edited | Repudiation | Append-only triggers and hash chain with verify | `test_migrations_build_the_schema_and_lock_history`, `test_audit_trail_records_everything_and_detects_tampering` |
| T15 | Malicious upload (HTML/SVG served as an image, XSS) | Tampering | Content sniffing allow-list; download as attachment with sandbox CSP | `test_attachments_are_checked_encrypted_and_access_controlled` |
| T16 | Bucket leak exposes documents | Info. disclosure | Files encrypted before upload; hash checked on download | same |
| T17 | Oversized requests exhaust memory | Denial of service | Body limits checked before and during streaming; ingress rate limit | `test_body_size_limit`, attachments test |
| T18 | Errors leak patient data or secrets | Info. disclosure | Generic OperationOutcome; details only in server logs | `test_errors_do_not_leak_internals` |
| T19 | Password guessing against Keycloak | Spoofing | Brute-force lockout; password policy; MFA in production | realm config |
| T20 | Compromised pod reaches other services | Elevation | NetworkPolicy, no service-account token, read-only non-root container | Helm chart, CI `kubeconform` |

## Residual risks

- An insider at the registering facility, with a legitimate role, can read their own patients' records. The audit trail makes this visible but does not prevent it.
- Break-glass is trust-then-verify. Its value depends on auditors actually reviewing it.
- Blind indexes reveal equality: two patients with the same surname have the same token. Dates used for range search are stored in plain form, without the record they belong to.
