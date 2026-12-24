"""Only stage the verified RC2 DEX and WebUI for the disposable AOSP guest test.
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
    check(sha(src.read_bytes()) == "91756581c68b6026c76550d867915c8c3fc8593f6088cdff63abd1c53c51c8ce", "not the verified release")
    files = {s.as_posix() for s in Path("webroot").rglob("*")
             if s.is_file() and not s.name.startswith(".")}
    check(len(files)==38 and "webroot/js/radio.js" in files, "unexpected source assets")
    with zipfile.ZipFile(src) as z:
        names = z.namelist()
        check(len(names) == len(set(names)), "duplicate paths")
        check(set(s for s in names if s.startswith("webroot/") and not s.endswith("/")) == files, "asset mismatch")
        check(z.read("module.prop") == Path("module.prop").read_bytes(), "module metadata mismatch")
        dex = z.read("bin/hnc_applabel.dex")
        check(sha(dex)=="9e01e6b4b6b77f2185386b863c1d8736e91789a6b828c090e28f32fb3a44f436" and b"Lio/hnc/applabel/RadioCards;" in dex
              and b"Lio/hnc/applabel/RadioRanges;" in dex, "wrong helper")
        for name in sorted(files):
            dst=Path(name)
            check(not dst.is_symlink() and dst.is_file() and
                  not stat.S_ISLNK(z.getinfo(name).external_attr>>16), "not a plain file")
            extracted=z.read(name)
            dst.write_bytes(extracted)
            check(dst.read_bytes()==extracted, "asset staging failure")
        print("RC2 candidate arm64 ZIP", sha(src.read_bytes()))
        print("RC2 reference DEX",sha(target.read_bytes()))
        target.write_bytes(dex)
        check(target.read_bytes()==dex,"wrong staged helper")
        print("RC2 deployed DEX",sha(target.read_bytes()))
        print("RC2 WebUI files",len(files),"radio.js",sha(Path("webroot/js/radio.js").read_bytes()))

if __name__ == "__main__":
    verify()
