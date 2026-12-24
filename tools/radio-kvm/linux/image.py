import sys,os,pathlib as pl
D=R=pl.Path(__file__).resolve().parent
J=pl.Path(os.environ["J"])
sys.path.insert(0,str(D))
from rootfs import Archive, base, G, VERSION
rev,stage,mode=sys.argv[1:]
dst=R/'results'/stage
dst.mkdir(parents=True,exist_ok=True)
a=Archive()
repl='insmod modprobe rmmod depmod lsmod kmod ping ping6 awk unshare tc iptables ip6tables conntrack arping grep flock'.split()
base(a,mode,rev,repl)
for n in ['unshare','grep','mawk','flock']:
    a.elf('bin/'+n,'/usr/bin/'+n)
a.link('bin/awk','mawk')
for n in ['bin/kmod','bin/arping','bin/ping','sbin/tc','sbin/xtables-legacy-multi','sbin/conntrack']:
    a.elf('bin/'+n.split('/')[1],G/n)
for n in ['modprobe','insmod','depmod','lsmod','rmmod']:a.link('bin/'+n,'kmod')
for n in ['iptables','ip6tables']:
    for ext in ['','-save','-restore']:a.link('bin/'+n+ext,'xtables-legacy-multi')
a.link('bin/ping6','ping')
a.link('usr/lib','/lib')
for f in (G/'lib/x86_64-linux-gnu').glob('*/*'):
    if f.is_file():a.file(str(f.relative_to(G)),f)
for f in (R/'tools/kernel/usr/lib/modules'/VERSION).rglob('*'):
    if f.is_file():a.file(str(f.relative_to(R/"tools/kernel/usr")),f)
for f in [*list((J/'bin').glob('*.sh')),J/'bin/hnc_json']:
    a.file('src/bin/'+f.name,f)
if mode=='modem':
    a.file('modem.test',os.environ['LAB'])
    a.text('network.sh','''#!/bin/bash
set -euo pipefail
[[ "$1" == modem && $(cat /mode) == modem && $(ls /sys/class/net) == lo ]] || exit 77
grep -qw hnc_tc_lab=1 /proc/cmdline || exit 77
modprobe qrtr
export HNC_QRTR_GUEST=1
exec /modem.test -test.v -test.run '^TestQRTRKernelControlGuest$' -test.timeout 70s
''',True)
else:
    a.file('lab.test',os.environ['LAB'])
    a.file('run_http_tc_lab.sh',J/'test/sim/run_http_tc_lab.sh')
    a.text('network.sh','''#!/bin/bash
set -eu
for m in veth sch_htb sch_netem sch_fq_codel sch_cake cls_u32 cls_fw act_mirred iptable_mangle ip6table_mangle iptable_filter ip6table_filter; do modprobe "$m"; done
if [ "$1" = offline ]; then export HNC_OFFLINE_LAB=1; elif [ "$1" != full ]; then export HNC_EXPRESS_LAB=$1; fi
exec bash /run_http_tc_lab.sh
''',True)
a.write(dst/'guest.cpio')
