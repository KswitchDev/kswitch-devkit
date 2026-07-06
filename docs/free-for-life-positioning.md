# Apache-2.0 DevKit Positioning

KSwitch DevKit should be generous enough that developers can build, test, and
demo real governed agent flows without speaking to sales.

It should also be bounded enough that users understand the public Apache-2.0
repository is not the full private ATCP product and does not include hosted
service commitments.

## Public Promise

Suggested wording:

> KSwitch DevKit is Apache-2.0 open source. It includes SDKs, MCP tooling, a
> local control-plane runtime, policy examples, workload-identity examples, and
> public DevKit runtime images for local development and integration.

> DevKit is designed to start the conversation and give teams a practical
> flavour of governed agent control. It is not the production trust control
> plane for business-critical or regulated workloads; production should move to
> the full KSwitch platform as SaaS or on-prem.

Also say:

> KSwitch grants the public DevKit repository an Apache-2.0 licence to the
> ATCP-derived features and materials it uses. The grant covers only material
> committed to the DevKit repository or published as public DevKit runtime
> images; it does not grant private ATCP source, hosted KSwitch services,
> enterprise-only features, trademarks, support, or service-level commitments.

Avoid calling DevKit production-ready. Avoid calling local proxy routing hard
desktop containment. Avoid promising support, uptime, managed deployment, cloud
templates, or regulated-workload enforcement in the public repo.

When describing the gateway or MCP proxy, scope claims to routed/proxied calls.
The local DevKit does not provide host-level egress containment, managed device
assurance, or production attestation evidence.

## What Is Public

- Language SDKs under Apache-2.0.
- Local control-plane container image.
- Local Keycloak realm for PKCE.
- Local SPIRE for workload identity.
- Local MCP gateway with Envoy and OPA for routed-path examples.
- Local KSwitch MCP commands for developer tools.
- Governing proxy for wrapping existing upstream MCP servers.
- Starter policies and examples.
- Audit and kill-switch walkthroughs.
- Local smoke and doctor checks.

## What Requires Separate KSwitch Engagement

- Production workloads and regulated trust-control-plane operation.
- SaaS or on-prem delivery of the full KSwitch platform.
- Hosted KSwitch or managed enterprise deployment.
- Enterprise support and SLA.
- Cloud/Kubernetes deployment packages.
- HA, backup/restore, multi-region, and fleet operations.
- Enterprise SSO and directory integration beyond local Keycloak.
- Desktop hard egress containment.
- Host-level eBPF/Tetragon detection.
- L2/L3 device assurance, TPM proof, WebAuthn step-up, and break-glass FIDO2.
- Streaming SIEM/event bus integrations.
- Workflow automation and fleet specialist agents.
- Commercial policy packs and managed compliance reporting.

## Recommended Limits

Use hard local caps to keep DevKit small and understandable:

| Resource | Public DevKit |
| --- | ---: |
| Tenants | 1 local tenant |
| Agents | 10 |
| MCP servers | 10 |
| Tools | 100 |
| Skills | 100 |
| Deployment target | Local/laptop only |

The next step after DevKit can be a KSwitch engagement for hosted services,
managed deployment, support, or enterprise feature packs.
