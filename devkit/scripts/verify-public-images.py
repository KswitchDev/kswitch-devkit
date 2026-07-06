#!/usr/bin/env python3
"""Verify public DevKit runtime images before Docker pull.

This check intentionally ignores local Docker and GitHub credentials. The
public DevKit lane is linked from public docs and marketing pages, so the
KSwitch-owned runtime images must be anonymously pullable from GHCR.

Vendor contract references, retrieved 2026-07-06:
- GitHub Packages visibility/access:
  https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility
- GitHub Container registry:
  https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry
"""
from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping


ACCEPT_MANIFEST = (
    "application/vnd.oci.image.index.v1+json,"
    "application/vnd.oci.image.manifest.v1+json,"
    "application/vnd.docker.distribution.manifest.list.v2+json,"
    "application/vnd.docker.distribution.manifest.v2+json"
)
KSWITCHDEV_PREFIX = "ghcr.io/kswitchdev/"
DEFAULT_REQUIRED_PLATFORMS = ("linux/amd64", "linux/arm64")
INDEX_MEDIA_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
USER_AGENT = "kswitch-devkit-public-image-check/1.0"


class VerificationError(RuntimeError):
    """Raised when an image is not anonymously pullable."""


@dataclass(frozen=True)
class ImageRef:
    original: str
    registry: str
    repository: str
    reference: str


def iter_public_runtime_refs(lock_path: Path) -> list[str]:
    refs: list[str] = []
    for line in lock_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = shlex.split(stripped)
        if len(parts) != 2:
            raise VerificationError(f"{lock_path}: invalid digest row: {line}")
        ref, locked = parts
        if ref.startswith(KSWITCHDEV_PREFIX):
            refs.append(locked)
    if not refs:
        raise VerificationError(f"{lock_path}: no {KSWITCHDEV_PREFIX} runtime rows found")
    return refs


def parse_image_ref(value: str) -> ImageRef:
    if "://" in value:
        raise VerificationError(f"image references must not include a URL scheme: {value}")
    if "/" not in value:
        raise VerificationError(f"image reference must include registry/repository: {value}")

    registry, remainder = value.split("/", 1)
    if not registry or not remainder:
        raise VerificationError(f"invalid image reference: {value}")

    if "@" in remainder:
        repo_part, reference = remainder.rsplit("@", 1)
        repository = _strip_tag(repo_part)
    else:
        slash = remainder.rfind("/")
        colon = remainder.rfind(":")
        if colon <= slash:
            raise VerificationError(f"image reference must be tag- or digest-pinned: {value}")
        repository = remainder[:colon]
        reference = remainder[colon + 1 :]

    if not repository or not reference:
        raise VerificationError(f"invalid image reference: {value}")
    return ImageRef(value, registry, repository, reference)


def _strip_tag(repo_part: str) -> str:
    slash = repo_part.rfind("/")
    colon = repo_part.rfind(":")
    if colon > slash:
        return repo_part[:colon]
    return repo_part


def _request(url: str, *, token: str | None = None) -> tuple[int, Mapping[str, str], bytes]:
    headers = {
        "Accept": ACCEPT_MANIFEST,
        "User-Agent": USER_AGENT,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read()
    except urllib.error.URLError as exc:
        raise VerificationError(f"{url}: network error: {exc.reason}") from exc


def _parse_bearer_challenge(header: str | None) -> dict[str, str]:
    if not header or not header.lower().startswith("bearer "):
        raise VerificationError("registry did not return a Docker bearer-token challenge")
    return dict(re.findall(r'([A-Za-z_][A-Za-z0-9_]*)="([^"]*)"', header))


def _anonymous_token(challenge: Mapping[str, str]) -> str:
    realm = challenge.get("realm")
    if not realm:
        raise VerificationError("registry bearer-token challenge did not include realm")
    query = {
        key: value
        for key, value in {
            "service": challenge.get("service"),
            "scope": challenge.get("scope"),
        }.items()
        if value
    }
    url = realm + ("?" + urllib.parse.urlencode(query) if query else "")
    status, _headers, body = _request(url)
    if status != 200:
        raise VerificationError(f"anonymous token request failed with HTTP {status}")
    try:
        payload = json.loads(body.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise VerificationError("anonymous token response was not JSON") from exc
    token = payload.get("token") or payload.get("access_token")
    if not isinstance(token, str) or not token:
        raise VerificationError("anonymous token response did not include a token")
    return token


def _normalize_platform(value: str) -> str:
    parts = value.split("/")
    if len(parts) < 2 or not parts[0] or not parts[1]:
        raise VerificationError(f"invalid required platform: {value}")
    return f"{parts[0]}/{parts[1]}"


def _manifest_platforms(ref: str, body: bytes) -> set[str]:
    try:
        payload = json.loads(body.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise VerificationError(f"{ref}: manifest response was not JSON") from exc

    media_type = payload.get("mediaType")
    if media_type not in INDEX_MEDIA_TYPES:
        raise VerificationError(
            f"{ref}: expected multi-platform image index, got {media_type or 'unknown media type'}"
        )

    platforms: set[str] = set()
    for manifest in payload.get("manifests", []):
        platform = manifest.get("platform") if isinstance(manifest, dict) else None
        if not isinstance(platform, dict):
            continue
        os_name = platform.get("os")
        architecture = platform.get("architecture")
        if not os_name or not architecture or os_name == "unknown" or architecture == "unknown":
            continue
        platforms.add(f"{os_name}/{architecture}")
    return platforms


def _verify_required_platforms(ref: str, body: bytes, required_platforms: tuple[str, ...]) -> None:
    if not required_platforms:
        return
    present = _manifest_platforms(ref, body)
    required = {_normalize_platform(platform) for platform in required_platforms}
    missing = sorted(required - present)
    if missing:
        raise VerificationError(
            f"{ref}: missing required platform(s): {', '.join(missing)} "
            f"(present: {', '.join(sorted(present)) or 'none'})"
        )


def verify_image(ref: str, required_platforms: tuple[str, ...] = DEFAULT_REQUIRED_PLATFORMS) -> None:
    image = parse_image_ref(ref)
    manifest_ref = urllib.parse.quote(image.reference, safe=":")
    manifest_url = f"https://{image.registry}/v2/{image.repository}/manifests/{manifest_ref}"

    status, headers, body = _request(manifest_url)
    if 200 <= status < 300:
        _verify_required_platforms(image.original, body, required_platforms)
        return
    if status != 401:
        raise VerificationError(f"{image.original}: manifest request failed with HTTP {status}")

    token = _anonymous_token(_parse_bearer_challenge(headers.get("WWW-Authenticate")))
    status, _headers, body = _request(manifest_url, token=token)
    if 200 <= status < 300:
        _verify_required_platforms(image.original, body, required_platforms)
        return
    raise VerificationError(
        f"{image.original}: anonymous manifest pull failed with HTTP {status}"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--required-platform",
        action="append",
        default=list(DEFAULT_REQUIRED_PLATFORMS),
        help="Required OS/architecture platform in the public image index. May be repeated.",
    )
    parser.add_argument("image_lock", type=Path, help="Path to image-digests.lock")
    args = parser.parse_args(argv)
    required_platforms = tuple(args.required_platform)

    failures = []
    try:
        refs = iter_public_runtime_refs(args.image_lock)
    except VerificationError as exc:
        failures.append(str(exc))
        refs = []

    for ref in refs:
        try:
            verify_image(ref, required_platforms)
            print(f"[public-images] PASS {ref}")
        except VerificationError as exc:
            failures.append(str(exc))

    if failures:
        print("[public-images] FATAL: public DevKit runtime images are not ready", file=sys.stderr)
        for failure in failures:
            print(f"- {failure}", file=sys.stderr)
        print(
            "\nThis is a KSwitch release issue, not an end-user Docker login issue.",
            file=sys.stderr,
        )
        print(
            "Maintainers: publish the images from ATCP main, set each "
            "ghcr.io/kswitchdev/* package visibility to Public, refresh "
            "devkit/image-digests.lock, and rerun make -C devkit pull.",
            file=sys.stderr,
        )
        print(
            "Public users should not paste personal GitHub or GHCR tokens into "
            "public issues or local quick-start commands.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
