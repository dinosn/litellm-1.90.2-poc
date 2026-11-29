# Validation results — LiteLLM 1.90.2

Final clean matrix: `evidence/all-d33801e1.json` (default configuration),
`evidence/ssrf-1c221ea5.json`, `evidence/deployment_poisoning-9e1ed42e.json`
(opt-in client-side endpoint overrides), and
`evidence/salt_key_control-145530cc.json` (configuration-off control).

The matrix ran against `ghcr.io/berriai/litellm:v1.90.2` with Postgres, a local
mock provider, mock IdP, and a local HTTP/HTTPS collector. All credentials are
synthetic. The supplied A1-A10 analysis report and coverage ledger are included in the
unified runner.

## Verdicts

| Case | Minimum privilege / precondition | Verdict | Discriminator |
|---|---|---|---|
| CVE-2026-114612 salt-key admin + RCE | `internal_user`; `EXPERIMENTAL_UI_LOGIN=true` | **PROVEN** | 403 baseline, forged-session 200, fresh MCP RCE nonce read back |
| Salt configuration-off control | Flag false | **CONTROL_PASS** | Same replay refused with 401 |
| CVE-2026-108574 session IDOR | Internal user plus victim session ID | **PROVEN** | Different user retrieved victim's spend row |
| CVE-2026-108575 secret resolution | `/model/new` requires proxy admin in stock OSS | **NOT_REPRODUCED** | Ordinary user 403; privileged upstream sent literal `os.environ/LITELLM_MASTER_KEY`, not the resolved secret |
| CVE-2026-93355 JWT takeover | Trusted IdP can emit unverified victim email | **PROVEN_OFFLINE_VENDOR_CODE** | Real JWT verification, email fallback, admin inheritance, persistent SSO rebind |
| CVE-2026-84377 plain `api_base` SSRF | Internal user; client-side overrides enabled | **PROVEN** | Collector received marker and stored provider credential |
| GHSA-g5ff Vertex file read + RCE | Viewer key; executable flag for RCE | **PROVEN** | `/proc/self/environ` receipt and executable-created nonce file receipt |
| GHSA-2rwg Azure Entra secret disclosure | Azure model; no Azure API key | **PROVEN** | Mock Entra received and reflected the resolved synthetic master key |
| GHSA-w4c7 Enterprise file read | Valid Enterprise licence | **SKIP_LICENSE_REQUIRED** | No licence was supplied or bypassed; unlicensed control produced no secret callback |
| GHSA-m8fp deployment poisoning | Client-side endpoint overrides enabled | **PROVEN** | Another user's request reached poisoned deployment with provider credential |
| A1 `aws_profile_name` env reflection | Any virtual key | **PROVEN** | Error response contained synthetic salt key |
| A2 Vertex alias file read | Same Vertex case above | **PROVEN** | File contents reached collector |
| A3 `fallbacks[*].api_base` credential disclosure | Plain restricted key; default settings | **PROVEN** | Fallback URL received direct stored provider credential |
| A4 agents SSRF + read-back | Any virtual key | **PROVEN** | GET and POST collector receipts; collector JSON returned to caller |
| A5 model allow-list bypass | Key restricted to `victim-model` | **PROVEN** | 403 body-model baseline; query and path forms used restricted model/key |
| A6 invitation takeover | Team admin (`internal_user`) | **PROVEN** | Fresh target became proxy admin; new admin created; non-admin control refused |
| A7 org-admin user deletion | Org admin | **PROVEN** | 403 baseline; after enrollment target row was deleted |
| A8 organization password hash | Org admin | **PROVEN** | `scrypt:` hash appeared after enrollment; hash redacted from evidence |
| A9 stored credential by name | Key plus credential name | **PROVEN** | Vector search and RAG ingest used stored key upstream |
| A10 watsonx credential URL override | Key restricted to watsonx model | **PROVEN** | Both credential aliases sent stored bearer token to collector |

**Totals:** 15 live `PROVEN`, one offline real-code proof, one measured
`NOT_REPRODUCED`, and one Enterprise license-required skip, plus passing
collector, baseline, and salt configuration-off controls.

## Enterprise boundary

No licence is bundled, forged, or bypassed. The Enterprise positive case is
implemented but remains unexecuted. Run it with a legitimate entitlement:

```bash
LITELLM_LICENSE_FILE=/secure/path ./scripts/validate.sh enterprise_file_read
```

Full-proxy JWT authentication is also Enterprise-gated. The unlicensed JWT
result deliberately uses real LiteLLM `1.90.2` classes with only the IdP and
Prisma user table mocked; it is not represented as a full-proxy result.

## Verification notes

- Python compilation, shell syntax, and Compose configuration checks passed.
- After replacing static key fixtures with per-run generation, the JWT offline
  proof and Azure live proof both passed again using the generated fixtures.
- The collector recorded a known positive-control nonce before attack cases.
- HTTP status alone was not accepted as RCE proof; fresh nonces were required.
- `scripts/validate.sh all` exits `1` while a case is `NOT_REPRODUCED`; in this
  run that is the intentional measured CVE-2026-108575 negative, not a harness
  failure. No `HARNESS_ERROR` or `CONTROL_FAILED` results occurred in the final
  matrix.
- The runner tears down its own containers and volumes. The separate supplied
  hunt lab on port `14000` was not targeted or modified; this lab uses `14010`.
