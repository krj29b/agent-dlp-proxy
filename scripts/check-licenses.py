"""Check the license metadata reported for the independently installed runtime wheels."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys


APPROVED_LICENSES = frozenset({
    "Apache-2.0", "Apache 2.0 License", "Apache Software License",
    "Apache-2.0 AND MIT", "Apache-2.0 AND CNRI-Python",
    "Apache-2.0 OR BSD-2-Clause", "Apache-2.0 OR BSD-3-Clause",
    "BSD-2-Clause", "BSD-3-Clause", "3-Clause BSD License", "BSD License",
    "BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0",
    "ISC License (ISCL)", "MIT", "MIT License", "MIT-0", "MIT License, Apache License, Version 2.0",
    "MPL-2.0", "MPL-2.0 AND (Apache-2.0 OR MIT)", "MPL-2.0 AND MIT", "Mozilla Public License 2.0 (MPL 2.0)",
    "GNU Lesser General Public License v3 (LGPLv3)", "LGPL-2.1-only",
    "PSF-2.0", "Python Software Foundation License",
})

# These exact wheels omit license classifiers. Both ship the upstream v0.12.16 MIT license.
MISSING_METADATA = frozenset({("mitmproxy-linux", "0.12.16"), ("mitmproxy-rs", "0.12.16")})

# The Linux tiktoken wheel declares the full MIT license text instead of a short label.
REVIEWED_LICENSE_TEXT = {
    ("tiktoken", "0.14.0"): "418cb499b436128d653d79941333a5437b7be2ea9213dcc2f04d15d5d2c51d86",
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    args = parser.parse_args()
    packages = json.loads(args.inventory.read_text(encoding="utf-8"))
    if not packages:
        print("License inventory is empty", file=sys.stderr)
        return 1

    failed = False
    for package in packages:
        name, version, license_label = package["Name"], package["Version"], package["License"]
        identity = (re.sub(r"[-_.]+", "-", name).lower(), version)
        if license_label == "UNKNOWN" and identity in MISSING_METADATA:
            continue
        if APPROVED_LICENSES.issuperset(license_label.split("; ")):
            continue
        if hashlib.sha256(license_label.encode()).hexdigest() == REVIEWED_LICENSE_TEXT.get(identity):
            continue
        print(f"License review required for {name!r} {version!r}: {license_label!r}", file=sys.stderr)
        failed = True
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
