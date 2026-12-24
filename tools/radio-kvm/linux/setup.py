#!/usr/bin/env python3
"""Prepare the Linux guest next to this file. Never install host packages."""
from pathlib import Path
import argparse, hashlib, json, os, platform, subprocess, tempfile
D=Path(__file__).resolve().parent
parser=argparse.ArgumentParser()
parser.add_argument('cache', type=Path, nargs='?',default=D/'deb')
parser.add_argument('--download',action='store_true',help='Fetch missing .deb files from the Debian mirror')
args=parser.parse_args()
if os.getuid()==0 or platform.system()!='Linux' or platform.machine()!='x86_64':
    raise SystemExit('Use a non-root Linux amd64 user')
if (D/'tools').exists():
    raise SystemExit('Use a new directory to prepare a different image')
for path in ('init',):
    (D/path).chmod(0o700)
(D/'tmp').mkdir(mode=0o700,exist_ok=True)
(D/'results').mkdir(mode=0o700,exist_ok=True)
args.cache.mkdir(parents=True,exist_ok=True)
deps=json.loads((D/'packages.json').read_text())
def check(f,meta):
    if f.stat().st_size!=meta['size']:
        raise SystemExit('Unexpected size: '+str(f))
    with f.open('rb') as src:
        if hashlib.file_digest(src,'sha256').hexdigest()!=meta['sha256']:
            raise SystemExit('Digest mismatch: '+str(f))
with tempfile.TemporaryDirectory(dir=D) as tmp:
    work=Path(tmp)/'tools'
    work.mkdir(mode=0o700)
    for name,meta in deps.items():
        f=args.cache/(name+'.deb')
        if not f.is_file():
            if not args.download:
                raise SystemExit('Supply '+str(f)+' or use --download')
            if not meta['path'].startswith('pool/main/'):
                raise SystemExit('Unexpected Debian archive path')
            with tempfile.NamedTemporaryFile(dir=args.cache) as t:
                url='https://deb.debian.org/debian/'+meta['path']
                subprocess.run(['curl','--retry','2','--proto','=https','-fsSL','--connect-timeout','15','--max-time','240','-o',t.name,url],check=True)
                check(Path(t.name),meta)
                os.link(t.name,f)
        check(f,meta)
        print('SHA256 OK', name, meta['version'], flush=True)
        subprocess.run(['dpkg-deb','-x',f,work/meta['group']],check=True)
    usr=work/'guest/usr'
    env=dict(PATH='/usr/bin:/bin',LANG='C',LD_LIBRARY_PATH=str(usr/'lib/x86_64-linux-gnu'))
    subprocess.run([usr/'sbin/depmod','-a','-b',work/'kernel/usr','6.12.117+deb13-amd64'],env=env,check=True)
    work.rename(D/'tools')
print('Local packages ready. No host mounts or installed files.')
