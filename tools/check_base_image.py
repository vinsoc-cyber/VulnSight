"""Is the Dockerfile's base image digest still the one the tag points at?

A digest pin makes a build reproducible and stops a re-pushed upstream tag
arriving unannounced. It also stops Debian's security updates arriving,
because the pin is exactly what refuses a new image, so a pin nobody looks
at is worse than the mutable tag it replaced.

This is what looks at it. It asks Docker Hub what the tag resolves to now
and compares. It is the only thing in this tree that talks to a registry,
which is why it is a command rather than a test: the suite is offline by
design and must stay runnable with no network.

    python tools/check_base_image.py            # 0 current, 1 behind, 2 error
    python tools/check_base_image.py --update   # rewrite the pin, then review

Run it when you would otherwise rebuild for a CVE in the base image, and
read what changed before committing the new digest.
"""

from __future__ import annotations

import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCKERFILE = ROOT / "Dockerfile"

#: `FROM <repo>:<tag>@sha256:<digest>`, which is the only form this reads:
#: a bare tag has nothing to compare and is reported as unpinned.
_FROM = re.compile(
    r"^FROM\s+(?P<image>[^\s:@]+):(?P<tag>[^\s@]+)@(?P<digest>sha256:[0-9a-f]{64})\s*$",
    re.MULTILINE)

TAGS_URL = "https://hub.docker.com/v2/repositories/library/{image}/tags/{tag}/"
TIMEOUT_SECONDS = 20


def pinned() -> tuple[str, str, str]:
    """(image, tag, digest) from the Dockerfile. Raises if it is not pinned."""
    match = _FROM.search(DOCKERFILE.read_text(encoding="utf-8"))
    if match is None:
        raise SystemExit(
            "Dockerfile has no `FROM image:tag@sha256:...` line. The base "
            "image is on a mutable tag, so there is nothing to check.")
    return match["image"], match["tag"], match["digest"]


def published(image: str, tag: str) -> str:
    """What the tag resolves to now, from Docker Hub."""
    url = TAGS_URL.format(image=image, tag=tag)
    request = urllib.request.Request(
        url, headers={"User-Agent": "vulnsight/1.0 (+base image pin check)",
                      "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
        # 1 MiB is far past a tag document and bounds a hostile answer.
        body = json.loads(response.read(1 << 20))
    digest = body.get("digest")
    if not isinstance(digest, str) or not digest.startswith("sha256:"):
        raise SystemExit(f"{url} did not answer with a digest")
    return digest


def rewrite(old: str, new: str) -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    DOCKERFILE.write_text(text.replace(old, new, 1), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    image, tag, have = pinned()
    try:
        now = published(image, tag)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        print(f"could not ask Docker Hub what {image}:{tag} is now: {exc}",
              file=sys.stderr)
        return 2

    if now == have:
        print(f"{image}:{tag} is pinned to the digest it currently resolves to")
        return 0

    print(f"{image}:{tag} has moved:\n  pinned     {have}\n  published  {now}")
    if "--update" not in argv:
        print("\nRun with --update to rewrite the pin, then read what changed "
              "in the base image before committing it.")
        return 1
    rewrite(have, now)
    print(f"\nrewrote the pin in {DOCKERFILE.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
