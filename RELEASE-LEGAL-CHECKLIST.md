# Release Legal Checklist

Complete this checklist before publishing a DevKit release, release
archive, package, image, or website update.

- [ ] Licence map reviewed: `LICENSE.md`
- [ ] DevKit Licence reviewed by counsel:
      `LICENSES/KSWITCH-DEVKIT-LICENSE.md`
- [ ] Commercial-use wording reviewed: `COMMERCIAL-USE.md`
- [ ] Trademark wording reviewed: `TRADEMARKS.md`
- [ ] Privacy/telemetry posture reviewed: `PRIVACY.md`
- [ ] Security reporting posture reviewed: `SECURITY.md`
- [ ] Contribution policy reviewed: `CONTRIBUTING.md`
- [ ] Dependency licence policy reviewed: `DEPENDENCY-LICENSE-POLICY.md`
- [ ] Third-party notices refreshed: `THIRD-PARTY-NOTICES.md`
- [ ] SDK package metadata points to Apache-2.0 where intended
- [ ] DevKit runtime/devkit surfaces point to the DevKit
      Licence
- [ ] DevKit runtime images published under `ghcr.io/kswitchdev/*` by the
      trusted product release lane; DevKit must not hold private product
      source-read credentials
- [ ] `devkit/image-digests.lock` refreshed from the published image digests
      and `make -C devkit pull` / `make -C devkit verify-digests` pass
- [ ] `scripts/validate_legal_boundary.py` passes
- [ ] Website copy says source-available, non-commercial, not open source, and
      commercial evaluation/use moves into a scoped KSwitch POC engagement
- [ ] Public docs avoid unapproved "secure", "bank-grade", "compliant",
      "production ready", "enterprise ready", "zero trust", or regulated-use
      claims for DevKit
- [ ] Issue and PR templates warn against secrets, customer data, production
      logs, personal data, private URLs, and proprietary third-party code
- [ ] Export/sanctions and jurisdiction-specific terms reviewed
