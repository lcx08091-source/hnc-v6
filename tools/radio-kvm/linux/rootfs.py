"""In-memory newc image builder. No mounts or device files created on the host."""
import hashlib, os, re, stat, subprocess, sys
from pathlib import Path
D=Path(__file__).resolve().parent
G=D/'tools/guest/usr'
VERSION='6.12.117+deb13-amd64'
def command(*args):
    env=dict(PATH='/usr/bin:/bin',LANG='C',LD_LIBRARY_PATH=str(G/'lib/x86_64-linux-gnu'))
    return subprocess.check_output(args,env=env,text=True)
class Archive:
    def __init__(self):
        self.content={}
        self.lbl={}
    def add(self,name,mode,data=b'',dev=(0,0),src='generated'):
        name=name.lstrip('/')
        assert name and not any(p in ("",".","..") for p in name.split("/")),name
        if '/' in name:
            parent=name.rsplit('/',1)[0]
            if parent not in self.content:self.directory(parent)
            assert stat.S_ISDIR(self.content[parent][0]),parent
        record=(mode,data,dev)
        if name in self.content:
            assert self.content[name]==record,name
        self.content[name]=record
        self.lbl[name]=src
    def directory(self,name,bits=0o755):
        self.add(name,stat.S_IFDIR|bits)
    def text(self,name,data,exec=False):
        self.add(name,stat.S_IFREG|(0o755 if exec else 0o644),data.encode())
    def link(self,name,dest):
        self.add(name,stat.S_IFLNK|0o777,dest.encode())
    def file(self,name,path):
        p=Path(path).resolve(strict=True)
        assert p.is_file(),p
        self.add(name,stat.S_IFREG|(0o755 if os.access(p,os.X_OK) else 0o644),p.read_bytes(),src=str(p))
    def elf(self,name,path):
        self.file(name,path)
        for ln in command('ldd',path).splitlines():
            assert "not found" not in ln,ln
            result=re.match(r'^\s*(?:\S+ => )?(/\S+) \(',ln)
            if result:
                src=Path(result[1]); lib=src.name
                self.file(('lib64/' if lib.startswith("ld-linux") else 'lib/x86_64-linux-gnu/')+lib,src)
    def write(self,out):
        with open(out,'xb') as fh,open(str(out)+'.manifest','x') as mf:
            def put(b):
                fh.write(b)
                fh.write(b'\0'*(-len(b)%4))
            for i,(name,(mode,data,(major,minor))) in enumerate([*self.content.items(),('TRAILER!!!',(0,b'',(0,0)))],1):
                p=name.encode()+b'\0'
                h=(i,mode,0,0,2 if stat.S_ISDIR(mode) else 1,0,len(data),0,0,major,minor,len(p),0)
                put(b'070701'+''.join(f'{x:08x}' for x in h).encode('ascii')+p)
                put(data)
                print(f'{mode:06o}',hashlib.sha256(data).hexdigest(),name,self.lbl.get(name,''),file=mf)
            fh.write(b'\0'*(-fh.tell()%512))
def base(a,mode,rev,extra=()):
    for d in 'bin dev proc sys var run tmp root data/local/hnc etc system/bin usr'.split():a.directory(d)
    for k,v in {'usr/bin':'/bin','usr/sbin':'/bin','sbin':'/bin','var/run':'/run','etc/mtab':'/proc/self/mounts','system/bin/sh':'/bin/sh'}.items():a.link(k,v)
    a.add('dev/console',stat.S_IFCHR|0o600,dev=(5,1))
    a.add('dev/null',stat.S_IFCHR|0o666,dev=(1,3))
    a.file('bin/busybox',G/'bin/busybox')
    a.elf('bin/bash','/usr/bin/bash')
    a.link('bin/sh','bash')
    a.elf('bin/ip',G/'bin/ip')
    for key in command(G/'bin/busybox','--list').splitlines():
        if key not in extra and 'bin/'+key not in a.content:a.link('bin/'+key,'busybox')
    a.text('mode',mode+'\n')
    a.text('rev',rev+'\n')
    a.file('init',D/'init')
