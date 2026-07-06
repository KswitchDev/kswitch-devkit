# Release Legal Checklist

Complete this checklist before publishing a DevKit release, release
archive, package, image, or website update.

- [ ] Apache-2.0 licence map reviewed: `LICENSE.md`
- [ ] ATCP-derived DevKit feature grant reviewed:
      `LICENSES/ATCP-DEVKIT-GRANT.md`
- [ ] Historical DevKit licence link reviewed:
      `LICENSES/KSWITCH-DEVKIT-LICENSE.md`
- [ ] Commercial-use wording reviewed for Apache-2.0 compatibility:
      `COMMERCIAL-USE.md`
- [ ] Trademark wording reviewed: `TRADEMARKS.md`
- [ ] Privacy/telemetry posture reviewed: `PRIVACY.md`
- [ ] Security reporting posture reviewed: `SECURITY.md`
- [ ] Contribution policy reviewed: `CONTRIBUTING.md`
- [ ] Dependency licence policy reviewed: `DEPENDENCY-LICENSE-POLICY.md`
- [ ] Third-party notices refreshed: `THIRD-PARTY-NOTICES.md`
- [ ] SDK package metadata points to Apache-2.0 where intended
- [ ] DevKit runtime/devkit surfaces point to Apache-2.0 and the ATCP-derived
      DevKit feature grant
- [ ] DevKit runtime images published under `ghcr.io/kswitchdev/*` by the
      trusted product release lane; DevKit must not hold private product
      source-read credentials
- [ ] `ghcr.io/kswitchdev/*` runtime images are set to public package
      visibility and pass anonymous pull verification; public docs and
      marketing links must never require an end-user GHCR token
- [ ] `devkit/image-digests.lock` refreshed from the published image digests
      and `make -C devkit pull` / `make -C devkit verify-digests` pass
- [ ] `scripts/validate_legal_boundary.py` passes
- [ ] Website and docs portal copy say Apache-2.0/open source, explain the
      ATCP-derived DevKit feature grant, and do not imply private ATCP,
      trademark, hosted-service, support, SLA, or enterprise-only feature rights
- [ ] Public docs avoid unapproved "secure", "bank-grade", "compliant",
      "production ready", "enterprise ready", "zero trust", or regulated-use
      claims for DevKit
- [ ] Issue and PR templates warn against secrets, customer data, production
      logs, personal data, private URLs, and proprietary third-party code
- [ ] Export/sanctions and jurisdiction-specific terms reviewed
