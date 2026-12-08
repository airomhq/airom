#!/usr/bin/env python3
"""Regenerate sdk/python/THIRD_PARTY_NOTICES.txt.

The airom executable statically links open-source Go modules whose licenses
(MIT, BSD, Apache-2.0) require their notices to travel with every copy of the
binary. AIROM itself is proprietary, so those notices are the only license
text in the wheel that is not AIROM's own, and they must stay current: run
`make notices` after any change to go.mod, and commit the result.

The module set comes from `go list -deps` over ./cmd/airom, so only code that
is actually linked in is listed — not test-only or tool dependencies.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
OUT = REPO / "sdk" / "python" / "THIRD_PARTY_NOTICES.txt"
LICENSE_FILE = re.compile(r"(?i)^(licen[cs]e|copying|notice)(\.md|\.txt)?$")

HEADER = """\
AIROM THIRD-PARTY NOTICES
=========================

The airom executable distributed in this package is built from proprietary
source code and statically links the third-party open-source components
listed below. Each component is used under its own license, reproduced in
full. These licenses apply only to the listed components, not to AIROM.
"""


def go(*args: str) -> str:
    return subprocess.check_output(["go", *args], cwd=REPO, text=True).strip()


def escape(module: str) -> str:
    # The module cache spells capitals as "!" + lowercase (CycloneDX -> !cyclone!d!x).
    return re.sub(r"[A-Z]", lambda m: "!" + m.group().lower(), module)


def license_text(directory: Path) -> str:
    files = sorted(f for f in os.listdir(directory) if LICENSE_FILE.match(f))
    if not any(re.match(r"(?i)^(licen|copying)", f) for f in files):
        sys.exit(f"no license file in {directory}; refusing to write incomplete notices")
    return "\n\n".join(
        f"--- {f} ---\n" + (directory / f).read_text(errors="replace").strip() for f in files
    )


def main() -> None:
    main_module = go("list", "-m")
    listed = go(
        "list", "-deps", "-f", "{{with .Module}}{{.Path}} {{.Version}}{{end}}", "./cmd/airom"
    )
    modules = sorted(
        {
            tuple(line.split())
            for line in listed.splitlines()
            if line and line.split()[0] != main_module
        }
    )
    goroot = Path(go("env", "GOROOT"))
    go_license = next(p for p in (goroot / "LICENSE", goroot.parent / "LICENSE") if p.exists())
    cache = Path(go("env", "GOMODCACHE"))

    blocks = [
        ("The Go programming language (standard library and runtime)", go_license.read_text())
    ]
    for path, version in modules:
        directory = cache / f"{escape(path)}@{version}"
        if not directory.is_dir():
            go("mod", "download", f"{path}@{version}")
        blocks.append((f"{path} {version}", license_text(directory)))

    rule = "-" * 78
    body = [HEADER] + [f"{rule}\n{name}\n{rule}\n\n{text.strip()}\n" for name, text in blocks]
    OUT.write_text("\n".join(body))
    print(f"wrote {OUT.relative_to(REPO)}: {len(blocks)} components")


if __name__ == "__main__":
    main()
