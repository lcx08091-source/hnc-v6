"""Only stage the verified RC3 DEX and WebUI for the disposable AOSP guest test.
No native executable, package scripts, manifest or other release file is loaded."""
import hashlib
from pathlib import Path
import stat
import sys
import zipfile

def sha(b):
    return hashlib.sha256(b).hexdigest()

def check(val, msg):
    if not val:
        raise RuntimeError(msg)

def verify():
    target = Path(sys.argv[2]) / "hnc_applabel.dex"
    src = Path(sys.argv[1])
    check(src.is_file() and src.stat().st_size < 40000000, "unexpected package")
    check(target.is_file() and not target.is_symlink(), "no prior baseline")
    check(sha(src.read_bytes()) == "d92b1ed7036b773f44a4dd1c3720afaa65f9ff043f65ff55cbc1425d28783d3a", "not the verified release")
    files = {s.as_posix() for s in Path("webroot").rglob("*")
             if s.is_file() and not s.name.startswith(".")}
    check(len(files)==38 and "webroot/js/radio.js" in files, "unexpected source assets")
    with zipfile.ZipFile(src) as z:
        names = z.namelist()
        check(len(names) == len(set(names)), "duplicate paths")
        check(set(s for s in names if s.startswith("webroot/") and not s.endswith("/")) == files, "asset mismatch")
        check(z.read("module.prop") == Path("module.prop").read_bytes(), "module metadata mismatch")
        dex = z.read("bin/hnc_applabel.dex")
        check(sha(dex)=="e5ed82d021e958fae7e81af4e950f77884d4a520bec350c97ef37bb4583ee658" and b"Lio/hnc/applabel/RadioCards;" in dex
              and b"Lio/hnc/applabel/RadioRanges;" in dex and b"RF_MAP" in dex, "wrong helper")
        for name in sorted(files):
            dst=Path(name)
            check(not dst.is_symlink() and dst.is_file() and
                  not stat.S_ISLNK(z.getinfo(name).external_attr>>16), "not a plain file")
            extracted=z.read(name)
            dst.write_bytes(extracted)
            check(dst.read_bytes()==extracted, "asset staging failure")
        print("RC3 candidate arm64 ZIP", sha(src.read_bytes()))
        print("RC3 reference DEX",sha(target.read_bytes()))
        target.write_bytes(dex)
        check(target.read_bytes()==dex,"wrong staged helper")
        print("RC3 deployed DEX",sha(target.read_bytes()))
        print("RC3 WebUI files",len(files),"radio.js",sha(Path("webroot/js/radio.js").read_bytes()))

if __name__ == "__main__":
    verify()
