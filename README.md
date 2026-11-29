# LiteLLM 1.90.2 unified PoC lab

Pinned, isolated validation for the nine initial LiteLLM findings plus the
supplied A1-A10 live-analysis cases. The target, mock IdP,
mock provider, and exfiltration collector run only on a dedicated internal
Docker network. Credentials are synthetic; RSA keys and TLS certificates are
generated per run and removed during cleanup.

Final clean-matrix verdicts and evidence links are in [RESULTS.md](RESULTS.md).

## Cases

- CVE-2026-114612: salt-key privilege escalation and MCP stdio RCE, with a
  separate `EXPERIMENTAL_UI_LOGIN=false` control.
- CVE-2026-108574: cross-tenant session spend-log IDOR.
- CVE-2026-108575: environment-secret resolution/exfiltration, including the
  ordinary-user negative control and proxy-admin positive control.
- CVE-2026-93355: JWT unverified-email account takeover and persistent rebind.
- CVE-2026-84377: authenticated SSRF/provider-credential disclosure.
- GHSA-g5ff-637f-6q2m: Vertex credential file read and executable-source RCE.
- GHSA-2rwg-2wh4-7c4f: Azure Entra credential-parameter secret disclosure.
- GHSA-w4c7-34wj-hqm8: Enterprise unauthenticated GCS callback file read.
- GHSA-m8fp-3f3g-j5p7: persistent cross-user deployment poisoning.
- A1: `aws_profile_name` environment-variable reflection.
- A2 (same Vertex case above): file read and executable-source RCE.
- A3: nested `fallbacks[*].api_base` provider-key exfiltration on default settings.
- A4: `/v1beta/agents*` SSRF with response read-back.
- A5: query-string/path model allow-list bypass.
- A6: team-admin invitation takeover to proxy admin.
- A7: org-admin deletion of an org-less proxy admin.
- A8: organization member password-hash disclosure.
- A9: stored credential use through `litellm_credential_name`.
- A10: watsonx stored-token exfiltration through credential URL overrides.

The aggregate driver runs default-configuration cases first, then starts a
separate opt-in lab for plain `api_base` SSRF and deployment poisoning, and a
third lab for the salt-key configuration-off control. Host port `14010` is used
so an existing hunt lab on `14000` is not touched.

## Run

Requires Docker Compose v2. From this directory:

```bash
./scripts/validate.sh
```

Run one case in a fresh lab:

```bash
./scripts/validate.sh salt_key
./scripts/validate.sh idor
./scripts/validate.sh secret_resolution
./scripts/validate.sh jwt_takeover
./scripts/validate.sh ssrf
./scripts/validate.sh vertex_file_read
./scripts/validate.sh azure_entra
./scripts/validate.sh deployment_poisoning
./scripts/validate.sh salt_key_control
./scripts/validate.sh a1_env_reflection
./scripts/validate.sh a3_fallback_credential
./scripts/validate.sh a4_agents_ssrf
./scripts/validate.sh a5_model_allowlist
./scripts/validate.sh a6_invitation
./scripts/validate.sh a7_org_delete
./scripts/validate.sh a8_password_hash
./scripts/validate.sh a9_credential_name
./scripts/validate.sh a10_watsonx
```

The runner requires `--i-have-authorization` and an explicit target internally;
it rejects non-lab targets. `scripts/validate.sh` tears down every container and
volume after each run. Deployment poisoning executes last in the aggregate run.

## Enterprise

No licence is bundled or bypassed. Supply a legitimate trial/entitlement through
`LITELLM_LICENSE` to execute the Enterprise positive case:

```bash
LITELLM_LICENSE_FILE=/secure/path ./scripts/validate.sh enterprise_file_read
```

For shell safety, the driver reads the file into `LITELLM_LICENSE`; it never
prints the value. Without a licence the case reports `SKIP_LICENSE_REQUIRED`
and records only the unlicensed negative control. A missing licence is not a
not-vulnerable verdict.

## Evidence

JSON results are written to `evidence/`. Reports contain statuses, booleans,
and per-run nonces; synthetic master/provider/salt values are redacted. Verdicts:

- `PROVEN`: the claimed primitive produced a nonce/secret receipt or an
  authorization differential.
- `PROVEN_OFFLINE_VENDOR_CODE`: the primitive fired in the real pinned
  LiteLLM implementation with only external infrastructure mocked. For the JWT
  case this means real signature verification, claim extraction, email fallback,
  and SSO rebind; full-proxy JWT remains Enterprise-gated.
- `PROVEN_PRIVILEGED_ONLY`: the primitive fired, but only with elevated
  privileges; the ordinary-user control was refused.
- `NOT_REPRODUCED`: the harness and observation controls passed, but the
  exploit discriminator did not fire.
- `HARNESS_ERROR`: setup, transport, or a positive control failed; this is not
  evidence about exploitability.
- `SKIP_LICENSE_REQUIRED`: Enterprise positive execution needs a valid licence.

The local collector has its own positive control before any attack case. The
RCE cases require a fresh nonce read back through LiteLLM or the collector;
process-launch HTTP status alone is never accepted as proof.
