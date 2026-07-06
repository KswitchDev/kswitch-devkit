# KSwitch DevKit

KSwitch DevKit is the Apache-2.0 local stack for developers who want to build
against the SDKs, get a flavour of governed agent control, or run a small
prototype without standing up the full enterprise KSwitch platform.

Current DevKit runtime image: `ghcr.io/kswitchdev/kswitch:v1.39-pg`.
The public runtime images must be anonymously pullable; no GitHub or GHCR
login is required for `make up`.

KSwitch grants this repository an Apache-2.0 licence to the ATCP-derived
features and materials it uses, limited to what is committed here or published
as public DevKit runtime images. The grant does not include private ATCP source,
hosted KSwitch services, enterprise-only features, trademarks, support, or
service-level commitments.

It should be meaningful enough to exercise key product flows locally:

- Register an agent or MCP server.
- Route a governed MCP call through the local gateway.
- Install `kswitch-mcp` and `kswitch-proxy` for MCP-compatible developer tools.
- Evaluate policy through the local PDP path.
- Emit an audit event.
- Trigger and observe a kill-switch decision.
- Exercise SPIFFE/WIMSE workload identity rather than long-lived shared
  service secrets.

It should not dilute the enterprise product:

- No production deployment licence.
- No cloud deployment templates.
- No HA, multi-region, SIEM, or enterprise SSO packaging.
- No desktop hard egress containment.
- No Tetragon/eBPF host enforcement.
- No L2/L3 device assurance, TPM proof, or break-glass FIDO2.
- No fleet specialist agents or workflow automation tier.
- No commercial support entitlement or SLA.

## Quick Start

```sh
cd devkit
cp .env.example .env
# Set KEYCLOAK_ADMIN_PASSWORD to a strong local password.
make up
```

If `make up` reports that a `ghcr.io/kswitchdev/*` image is not publicly
pullable, that is a KSwitch release issue rather than an end-user credential
issue. Do not paste personal GitHub or GHCR tokens into public issues or local
quick-start commands.

`make up` starts:

- KSwitch control plane image.
- Postgres and Valkey.
- Keycloak local realm for human PKCE login.
- SPIRE server and SPIRE agent for workload identity.
- OPA and Envoy MCP gateway.
- KSwitch MCP package (`kswitch-mcp`, `kswitch-proxy`,
  `kswitch-brain-mcp`, `kswitch-service-mcp`) installable from
  `../mcp-server`.
- A simple gateway upstream for end-to-end examples.
- Seed data, starter policies, and SDK walkthrough examples.

Observability is optional. Vault is behind the explicit `secretless` profile
(`make up-with-vault`) and remains disabled in normal DevKit runs unless an
example is explicitly demonstrating secretless integration. Vault fallback is
fail-closed by default.

The gateway and the MCP package are different surfaces. The gateway is an
Envoy/OPA network proxy. The MCP package installs stdio commands for local tools
such as Claude Code, Cursor, Windsurf, OpenCode, OpenClaw, and Cline. The
bundled gateway upstream remains an echo container by default; point Envoy at a
real upstream MCP service when testing network-path enforcement.

DevKit evidence is local developer evidence. The gateway and proxy demonstrate
controls for traffic routed through them; they are not host-level egress
containment and they do not prevent direct MCP bypass without managed runtime
controls.

Do not treat DevKit as the production trust control plane for business-critical
or regulated workloads. For production workloads, KSwitch can provide the full
platform as SaaS or as an on-prem deployment with the production controls,
support model, and operating posture that DevKit intentionally omits.

## Entitlement Model

The public developer path is Apache-2.0. It does not use the pilot renewal flow
and does not ship a customer licence file.

DevKit uses a local entitlement overlay:

- No licence file required for DevKit.
- The overlay returns a fixed local entitlement for the DevKit compose path.
- Hard caps are enforced locally by the existing server-side cap decorators.
- Enterprise-only features remain unavailable.

Hard local caps:

| Resource | Cap |
| --- | ---: |
| Agents | 10 |
| MCP servers | 10 |
| Tools | 100 |
| Skills | 100 |

See:

- [`../LICENSE.md`](../LICENSE.md)
- [`../LICENSES/Apache-2.0.txt`](../LICENSES/Apache-2.0.txt)
- [`../LICENSES/ATCP-DEVKIT-GRANT.md`](../LICENSES/ATCP-DEVKIT-GRANT.md)
- [`../LICENSES/KSWITCH-DEVKIT-LICENSE.md`](../LICENSES/KSWITCH-DEVKIT-LICENSE.md)
- [`../COMMERCIAL-USE.md`](../COMMERCIAL-USE.md)

## Authentication Contract

The public examples should show this order:

1. Human/local: PKCE token from the bundled CLI.
2. Workload/service: SPIFFE JWT-SVID or WIMSE from SPIRE.
3. Compatibility fallback: OAuth2 client credentials.

WLID is the intended service-to-service path for KSwitch: short-lived,
workload-bound assertions, with key custody and rotation handled by the identity
provider. Client credentials remain a compatibility bridge for legacy IdP
deployments until the runtime can issue workload-bound tokens.

## Import Source

This directory should be built from:

```text
/Users/Max1/agent-registration-config-pg/customer-bundles/edition-pilot/
```

Use `MIGRATION_FROM_PILOT.md` for the exact keep/change/drop map.
