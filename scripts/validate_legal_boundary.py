#!/usr/bin/env python3
"""Validate the public DevKit legal/licence boundary.

This is intentionally static and dependency-free so CI can run it before any
SDK package install. It catches the failures that matter most for EP-227:
missing legal files, stale pre-DevKit terms, SDK licence drift, missing ATCP
grant text, and copy that could imply the public DevKit repository grants
private ATCP source, hosted-service, trademark, support, SLA, or
enterprise-only feature rights.
"""
from __future__ import annotations

import json
import re
import shlex
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

REQUIRED_FILES = [
    "LICENSE.md",
    "COMMERCIAL-USE.md",
    "NOTICE",
    "PRIVACY.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "DEPENDENCY-LICENSE-POLICY.md",
    "TRADEMARKS.md",
    "THIRD-PARTY-NOTICES.md",
    "RELEASE-LEGAL-CHECKLIST.md",
    "LICENSES/Apache-2.0.txt",
    "LICENSES/ATCP-DEVKIT-GRANT.md",
    "LICENSES/KSWITCH-DEVKIT-LICENSE.md",
    "devkit/scripts/verify-public-images.py",
    "reports/ep227/WEBSITE-HANDOFF.md",
]

TEXT_CHECKS = {
    "LICENSE.md": [
        "Apache License, Version 2.0",
        "ATCP-Derived DevKit Feature Grant",
        "private ATCP source",
        "python/",
        "typescript/",
        "go/",
        "mcp-server/",
        "devkit/",
    ],
    "COMMERCIAL-USE.md": [
        "Apache-2.0 permits commercial use",
        "ATCP-derived DevKit feature grant",
        "not packaged, supported, or represented as a production trust control plane",
        "SaaS or as an on-prem deployment",
        "private ATCP source",
        "hosted KSwitch services",
    ],
    "LICENSES/ATCP-DEVKIT-GRANT.md": [
        "KSwitch ATCP remains the private source of truth",
        "Apache License, Version 2.0",
        "public DevKit runtime images",
        "private ATCP source",
    ],
    "LICENSES/KSWITCH-DEVKIT-LICENSE.md": [
        "Apache License, Version 2.0",
        "historical DevKit licence path",
        "ATCP-derived DevKit feature grant",
        "public DevKit runtime images",
    ],
    "README.md": [
        "Apache-2.0",
        "open source",
        "ATCP-derived",
        "private ATCP source",
        "production trust control plane",
        "SaaS or as an on-prem deployment",
        "no GitHub or GHCR login is required",
    ],
    "devkit/README.md": [
        "Apache-2.0",
        "ATCP-derived",
        "private ATCP source",
        "production trust control plane",
        "SaaS or as an on-prem deployment",
        "no GitHub or GHCR login is required",
    ],
    "devkit/.env.example": [
        "licensed under Apache-2.0",
        "ATCP-derived",
        "LICENSES/ATCP-DEVKIT-GRANT.md",
    ],
    "devkit/Makefile": [
        "Apache-2.0",
        "licence-terms",
        "ATCP grant",
    ],
    "reports/ep227/WEBSITE-HANDOFF.md": [
        "Apache-2.0 open source",
        "ATCP-derived",
        "private ATCP source",
        "https://kswitch.io/pages/devkit.html",
    ],
}

OLD_EDITION = "Developer" + " Edition"
STALE_TERMS = [
    "KSWITCH_ACCEPT_" + "DEVELOPER_EDITION_LICENSE",
    "KSWITCH_ACCEPT_DEVKIT_LICENSE",
    "LICENSES/KSWITCH-" + "DEVELOPER-EDITION-LICENSE.md",
    "KSwitch " + OLD_EDITION,
    OLD_EDITION + " Licence",
    "source-available, non-commercial",
    "not open source",
    "POC engagement",
    "DevKit itself is not licensed for commercial use",
]


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def fail(message: str) -> None:
    print(f"FAIL: {message}", file=sys.stderr)
    raise SystemExit(1)


def normalize(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def assert_required_files() -> None:
    missing = [path for path in REQUIRED_FILES if not (ROOT / path).is_file()]
    if missing:
        fail(f"missing required legal files: {', '.join(missing)}")


def assert_text_checks() -> None:
    for path, needles in TEXT_CHECKS.items():
        text = read(path)
        normalized_text = normalize(text)
        missing = [needle for needle in needles if normalize(needle) not in normalized_text]
        if missing:
            fail(f"{path} missing required text: {', '.join(missing)}")


def assert_no_stale_terms() -> None:
    checked = [
        "LICENSE.md",
        "COMMERCIAL-USE.md",
        "README.md",
        "devkit/README.md",
        "devkit/.env.example",
        "devkit/Makefile",
        "reports/ep227/WEBSITE-HANDOFF.md",
        "RELEASE-LEGAL-CHECKLIST.md",
    ]
    for path in checked:
        text = read(path)
        stale = [term for term in STALE_TERMS if term in text]
        if stale:
            fail(f"{path} contains stale pre-DevKit terms: {', '.join(stale)}")


def assert_sdk_metadata() -> None:
    pyproject = read("python/pyproject.toml")
    if 'license = "Apache-2.0"' not in pyproject:
        fail("python/pyproject.toml must declare Apache-2.0")
    if "License :: OSI Approved :: Apache Software License" not in pyproject:
        fail("python/pyproject.toml classifier must declare Apache Software License")
    if not read("python/LICENSE").startswith("Apache License"):
        fail("python/LICENSE must be Apache-2.0")

    package = json.loads(read("typescript/package.json"))
    if package.get("license") != "Apache-2.0":
        fail("typescript/package.json must declare Apache-2.0")

    mcp_project = read("mcp-server/pyproject.toml")
    if 'license = "Apache-2.0"' not in mcp_project:
        fail("mcp-server/pyproject.toml must declare Apache-2.0")

    go_licence = read("go/LICENSE")
    if "Apache License" not in go_licence:
        fail("go/LICENSE must be Apache-2.0")


def assert_no_confusing_runtime_claims() -> None:
    checked = [
        "README.md",
        "devkit/README.md",
        "docs/free-for-life-positioning.md",
        "devkit/.env.example",
    ]
    stale_restricted_runtime = re.compile(
        r"DevKit[^.\n]{0,160}(?:source-available|not open source|non-commercial only|"
        r"commercial use (?:is )?outside|POC engagement)",
        re.IGNORECASE,
    )
    for path in checked:
        text = read(path)
        if stale_restricted_runtime.search(text):
            fail(f"{path} appears to carry stale restricted-licence DevKit copy")


def assert_devkit_runtime_posture() -> None:
    compose = read("devkit/docker-compose.yml")
    makefile = read("devkit/Makefile")
    image_lock = read("devkit/image-digests.lock")
    mcp_readme = read("mcp-server/README.md")
    workflow_paths = sorted((ROOT / ".github" / "workflows").glob("*.yml")) + sorted(
        (ROOT / ".github" / "workflows").glob("*.yaml")
    )
    workflow_texts = {
        path.relative_to(ROOT).as_posix(): path.read_text(encoding="utf-8")
        for path in workflow_paths
    }
    workflow_text = "\n".join(workflow_texts.values())

    forbidden_compose = [
        "KSWITCH_ENV: production",
        "VAULT_FALLBACK_ALLOWED: ${VAULT_FALLBACK_ALLOWED:-true}",
        "ghcr.io/maxcope-alt/",
        "envoyproxy/envoy:v1.29-latest",
        "mendhak/http-https-echo:latest",
        "openpolicyagent/opa:0.69-rootless",
        "The ONLY process permitted",
        "It proves KSwitch",
        "container_name:",
    ]
    for needle in forbidden_compose:
        if needle in compose:
            fail(f"devkit/docker-compose.yml contains forbidden DevKit posture text: {needle}")

    forbidden_workflows = [
        "KSWITCH_PRODUCT_REPO_TOKEN",
        "maxcope-alt/ATCP",
        "github.com/maxcope-alt/ATCP",
        "product_repository:",
        "pull_request_target:",
    ]
    for needle in forbidden_workflows:
        if needle in workflow_text:
            fail(f".github/workflows contains forbidden backward product access: {needle}")
    for path, text in workflow_texts.items():
        if "packages: read" in text and "pull_request:" in text:
            if "if: github.event_name != 'pull_request'" not in text:
                fail(
                    f"{path} grants packages: read without excluding pull_request image access"
                )
        if "docker/login-action" in text and "pull_request:" in text:
            if "if: github.event_name != 'pull_request'" not in text:
                fail(
                    f"{path} logs into a registry without excluding pull_request execution"
                )

    required_compose = [
        "KSWITCH_ENV: ${KSWITCH_ENV:-development}",
        "VAULT_FALLBACK_ALLOWED: ${VAULT_FALLBACK_ALLOWED:-false}",
        "ghcr.io/kswitchdev/kswitch:${KSWITCH_IMAGE_TAG:-v1.39-pg}",
        "ghcr.io/kswitchdev/kswitch-spire-agent-wrapper:1.11.0",
        'profiles: ["secretless"]',
    ]
    for needle in required_compose:
        if needle not in compose:
            fail(f"devkit/docker-compose.yml missing required DevKit posture text: {needle}")

    forbidden_makefile = [
        "pg_dump",
        ".sql.gz",
    ]
    for needle in forbidden_makefile:
        if needle in makefile:
            fail(f"devkit/Makefile contains forbidden raw backup path: {needle}")

    required_makefile = [
        "COMPOSE_PROJECT_NAME ?= kswitch-devkit-",
        "COMPOSE_PROJECT_NAME=$(COMPOSE_PROJECT_NAME) docker compose",
        "verify-public-images",
        "verify-public-images.py",
        "refresh-image-digests",
        "verify-digests",
        'docker pull "$$locked"',
        "python -m app.backups.cli backup",
    ]
    for needle in required_makefile:
        if needle not in makefile:
            fail(f"devkit/Makefile missing required hardening text: {needle}")

    if "make refresh-image-digests" not in image_lock:
        fail("devkit/image-digests.lock must document the maintainer refresh path")
    rendered_images = {
        re.sub(r"\$\{[^:}]+:-([^}]+)\}", r"\1", match.group(1).strip())
        for match in re.finditer(r"^[ \t]+image:[ \t]+(.+)$", compose, re.MULTILINE)
    }
    if "falkordb/falkordb:4" in rendered_images:
        fail("devkit/docker-compose.yml uses unresolved falkordb/falkordb:4 tag")
    if "ghcr.io/spiffe/spire-server:1.10" in rendered_images:
        fail("devkit/docker-compose.yml uses unresolved ghcr.io/spiffe/spire-server:1.10 tag")
    digest_rows = []
    locked_refs = set()
    for line in image_lock.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = shlex.split(stripped)
        if len(parts) != 2:
            fail(f"devkit/image-digests.lock has invalid row: {line}")
        ref, locked = parts
        if not re.fullmatch(r".+@sha256:[0-9a-f]{64}", locked):
            fail(f"devkit/image-digests.lock row for {ref} is not digest-pinned")
        locked_refs.add(ref)
        digest_rows.append((ref, locked))
    if not digest_rows:
        fail("devkit/image-digests.lock must contain at least one digest-pinned image row")
    missing_locks = sorted(rendered_images - locked_refs)
    if missing_locks:
        fail("devkit/image-digests.lock is missing rendered images: " + ", ".join(missing_locks))

    forbidden_mcp_claims = [
        "Containment guarantee",
        "Every call is enforcement-checked",
        "Every tool call passes through seven steps",
        "written append-only",
    ]
    for needle in forbidden_mcp_claims:
        if needle in mcp_readme:
            fail(f"mcp-server/README.md contains overbroad proxy claim: {needle}")


def main() -> int:
    assert_required_files()
    assert_text_checks()
    assert_no_stale_terms()
    assert_sdk_metadata()
    assert_no_confusing_runtime_claims()
    assert_devkit_runtime_posture()
    print("legal-boundary: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
