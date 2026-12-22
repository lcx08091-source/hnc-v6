"""Generate the single-file diagnostic. No device output is embedded."""
import base64
import gzip
import hashlib
from pathlib import Path
import sys

work, dest = map(Path, sys.argv[1:])
header = Path(__file__).with_name("probe.sh").read_bytes()
chunks = []
for name, tag in [("classes.dex", b"L"), ("reader", b"R")]:
    blob = (work / name).read_bytes()
    key = b"@" + tag + b"@"
    if not blob or header.count(key) != 1:
        raise ValueError(name)
    header = header.replace(key, hashlib.sha256(blob).hexdigest().encode())
    encoded = base64.b64encode(gzip.compress(blob, mtime=0) if tag == b"R" else blob)
    chunks.extend(b"#@" + tag + b" " + encoded[i:i+120] + b"\n" for i in range(0, len(encoded), 120))
dest.write_bytes(header + b"\n" + b"".join(chunks))
