# KSwitch.io Website Handoff - Apache-2.0 DevKit

Date: 2026-07-06

Source repo: `KswitchDev/kswitch-devkit`

## What Changed In The DevKit Repo

- DevKit is now Apache-2.0 open source across SDKs, MCP tooling, local runtime
  composition, examples, docs, scripts, tests, and public runtime artefacts.
- Added ATCP-derived DevKit feature grant:
  `LICENSES/ATCP-DEVKIT-GRANT.md`.
- Kept the historical licence URL
  `LICENSES/KSWITCH-DEVKIT-LICENSE.md`, now pointing to Apache-2.0 and the
  ATCP-derived grant.
- Removed the old licence assent gate from quick start.
- Added anonymous GHCR image verification for `ghcr.io/kswitchdev/*`.

## Website Routes To Add Or Fix

1. Keep the live DevKit page:
   `https://kswitch.io/pages/devkit.html`.
2. Redirect historical `/pages/developer-edition` and `/pages/devkit`
   links to `/pages/devkit.html`.
3. Fix marketing-site footer links that point to `/pages/developer-edition`
   or `/pages/devkit` so they point to `/pages/devkit.html`.
4. Do not use `.html` links for routes that are not deployed by the static host.

## Required DevKit Page Copy

Add this near the top of the DevKit page:

```html
<div class="endpoint-card">
  <h4><span class="method-badge method-patch">LICENCE</span> Apache-2.0 open source</h4>
  <p>KSwitch DevKit is Apache-2.0 open source. It includes SDKs, MCP tooling, a local control-plane runtime, policy examples, workload-identity examples, and public DevKit runtime images for local development and integration.</p>
  <p>DevKit is designed to start the conversation and give teams a practical flavour of governed agent control. It is not the production trust control plane for business-critical or regulated workloads; production should move to the full KSwitch platform as SaaS or on-prem.</p>
  <p>KSwitch grants the public DevKit repository an Apache-2.0 licence to the ATCP-derived features and materials it uses. The grant covers only material committed to the DevKit repository or published as public DevKit runtime images; it does not grant private ATCP source, hosted KSwitch services, enterprise-only features, trademarks, support, or service-level commitments.</p>
  <p>See <a href="https://github.com/KswitchDev/kswitch-devkit/blob/main/LICENSE.md">LICENSE.md</a>, <a href="https://github.com/KswitchDev/kswitch-devkit/blob/main/LICENSES/Apache-2.0.txt">Apache-2.0</a>, and the <a href="https://github.com/KswitchDev/kswitch-devkit/blob/main/LICENSES/ATCP-DEVKIT-GRANT.md">ATCP-derived DevKit feature grant</a>.</p>
</div>
```

Update the "Bring Up DevKit" block:

```html
<pre>git clone https://github.com/KswitchDev/kswitch-devkit.git
cd kswitch-devkit/devkit
cp .env.example .env

# Set KEYCLOAK_ADMIN_PASSWORD in .env to a strong local password.
make up</pre>
```

Update the "DevKit Boundary" intro:

```html
<p>DevKit is Apache-2.0 open source and useful on purpose, while staying bounded to the material shipped in the public DevKit repository and public runtime images. It is not the production trust control plane for business-critical or regulated workloads and does not grant private ATCP source, hosted KSwitch services, enterprise-only features, trademarks, support, service levels, or production fitness claims.</p>
```

Update the boundary close:

```html
<p>For production workloads, move to the full KSwitch platform delivered as SaaS or on-prem. Hosted KSwitch, managed enterprise deployment, support, service-level commitments, commercial policy packs, managed compliance reporting, fleet operations, SIEM packages, hard desktop containment, HA, and multi-region deployment require a separate KSwitch engagement.</p>
```

## Pricing Page Copy

DevKit card:

```html
<p class="text-muted text-small">Apache-2.0 open-source DevKit for local development and integration</p>
```

FAQ:

```html
<p class="text-muted text-small">KSwitch DevKit is Apache-2.0 open source. KSwitch grants the public DevKit repository an Apache-2.0 licence to the ATCP-derived features and materials it uses, limited to material committed to the DevKit repository or published as public DevKit runtime images. The grant does not include private ATCP source, hosted KSwitch services, enterprise-only features, trademarks, support, or service-level commitments.</p>
```

## Legal Links To Expose

Add footer or page links to:

- `https://github.com/KswitchDev/kswitch-devkit/blob/main/LICENSE.md`
- `https://github.com/KswitchDev/kswitch-devkit/blob/main/LICENSES/Apache-2.0.txt`
- `https://github.com/KswitchDev/kswitch-devkit/blob/main/LICENSES/ATCP-DEVKIT-GRANT.md`
- `https://github.com/KswitchDev/kswitch-devkit/blob/main/COMMERCIAL-USE.md`
- `https://github.com/KswitchDev/kswitch-devkit/blob/main/TRADEMARKS.md`
- `https://github.com/KswitchDev/kswitch-devkit/blob/main/PRIVACY.md`
- `https://github.com/KswitchDev/kswitch-devkit/blob/main/SECURITY.md`

## Deployment Verification

After updating `.io`, verify:

```sh
curl -fsSL https://kswitch.io/pages/devkit.html | grep -i "Apache-2.0"
curl -fsSL https://kswitch.io/pages/devkit.html | grep -i "ATCP-derived"
curl -fsSL https://kswitch.io/pages/devkit.html | grep -i "private ATCP source"
curl -fsSL -I https://kswitch.io/pages/developer-edition
curl -fsSL -I https://hub.kswitch.io/pages/devkit
```
