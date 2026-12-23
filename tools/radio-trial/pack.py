# SPDX-License-Identifier: GPL-3.0-only
"""Package only the pair of lab helpers built together, without device data."""
import base64
import gzip
import hashlib
from pathlib import Path
import sys

work, dest = map(Path, sys.argv[1:])
header = Path(__file__).with_name("trial.sh").read_bytes()
chunks = []
dex_hash = None
for name, tag in [("classes.dex", b"L"), ("reader", b"R")]:
    blob = (work / name).read_bytes()
    key = b"@" + tag + b"@"
    if not blob or header.count(key) != 1:
        raise ValueError(name)
    digest = hashlib.sha256(blob).hexdigest().encode()
    header = header.replace(key, digest)
    if tag == b"L":
        dex_hash = digest
    else:
        if dex_hash not in blob:
            raise ValueError("reader was not built with this DEX digest")
        blob = gzip.compress(blob, mtime=0)
    encoded = base64.b64encode(blob)
    chunks.extend(b"#@" + tag + b" " + encoded[i:i+120] + b"\n" for i in range(0, len(encoded), 120))
dest.write_bytes(header + b"\n" + b"".join(chunks))
