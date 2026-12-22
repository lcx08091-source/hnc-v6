"""Run the packaged script against synthetic Android responses on a Linux host."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

# Keep real decompression, checksum verification, temp files, and output parser.
# Replace Android-only commands, never execute the packaged binary on the host.
STUB = r"""#!/bin/sh
case "${0##*/}" in
 id) echo "${UID_TEST:-0}" ;;
 stat) echo 0:700 ;;
 uname) echo "${CPU:-aarch64}" ;;
 getprop)
  case "$1" in
    ro.build.version.sdk) echo "$API" ;;
    ro.hardware) echo "${HARDWARE:-qcom}" ;;
    ro.soc.manufacturer) echo QTI; exit "${FAIL_MAKER:-0}" ;;
    *) exit 7 ;;
  esac ;;
 app_process)
  [ -f "$CLASSPATH" ] || exit 3
  if [ "$API" -lt 31 ]; then
    [ "$3" = slots ] || exit 3
    echo 'HNC-PREFERRED-1 2 LTE'
  else
    [ "$#" = 2 ] || exit 3
    if [ -f "$BOX/ran" ] && [ "$REMAP" = 1 ]; then
      echo 'HNC-POLICY-1 2 LTE_NR LTE_NR LTE'
    else
      echo "${FRAME:-HNC-POLICY-1 1 LTE_NR LTE_NR LTE}"
    fi
  fi
  exit "${FAIL_POLICY:-0}" ;;
 timeout)
  if [ "$1" = -k ]; then shift 2; fi
  shift
  case "$1" in
    getprop|app_process) exec "$@" ;;
    "$BOX"/private/hnc-radio-v64.????????/labreader)
     [ -x "$1" ] && [ "$#" = 1 ] || exit 4
     touch "$BOX/ran"
     echo "${SUMMARY:-Q64 EE? 0 0 BE? 15 0}"
     exit "${FAIL_READER:-0}" ;;
    *) exit 5 ;;
  esac ;;
 *) exit 6 ;;
esac
"""
def verify(shell, source):
    with tempfile.TemporaryDirectory() as temp:
        box = Path(temp)
        private = box / 'private'
        private.mkdir(mode=0o700)
        for name in ('stat', 'id', 'getprop', 'app_process', 'timeout', 'uname'):
            cmd = box / name
            cmd.write_text(STUB)
            cmd.chmod(0o700)
        script = box / 'probe.sh'
        body = source.replace('PATH=/system/bin ', f'PATH={box}:/usr/bin:/bin ').replace(
            'PRIVATE_HOME=/data/adb', f'PRIVATE_HOME={private}')
        assert str(private) in body and f'PATH={box}:' in body
        script.write_text(body)
        ran = box / 'ran'

        def check(needle, code=0, *, reader=True, **fixture):
            ran.unlink(missing_ok=True)
            env = dict({'BOX': str(box), 'API': '36'}, **fixture)
            p = subprocess.run([shell, str(script)], text=True, env=env,
                               capture_output=True, timeout=10)
            assert p.returncode == code and needle in p.stdout, (p.returncode, needle, p.stdout)
            assert not p.stderr and 'PRIVATE' not in p.stdout and str(box) not in p.stdout
            assert not list(private.iterdir()) and ran.exists() == reader
            assert ('主订阅 ·' in p.stdout) == (reader and code == 0)
            return p.stdout

        for api in range(29, 38):
            output = check('默认数据卡首选制式 · 卡 2 · LTE' if api < 31 else
                           '活动数据卡用户许可 · 卡 1 · LTE 和 NR', API=str(api))
            assert 'LTE 锁 空列表 · NR 锁 未知' in output and '新旧 LTE 字段并存' in output
        check('仅核对 Android 偏好', reader=False, HARDWARE='mtk')
        check('仅核对 Android 偏好', reader=False, CPU='x86_64')
        check('仅核对 Android 偏好', reader=False, FAIL_MAKER='1')
        check('目前支持', 2, reader=False, API='28')
        check('Root 终端', 2, reader=False, UID_TEST='2000')
        check('系统拒绝', 2, reader=False, FRAME='DENIED', FAIL_POLICY='1')
        check('制式回执异常', 2, reader=False, FRAME='HNC-POLICY-1 1 PRIVATE LTE_NR LTE')
        check('本轮结果已丢弃', 2, REMAP='1')
        check('失败或超时', 2, FAIL_READER='124', SUMMARY='PRIVATE')
        check('高通回执未确认', 2, SUMMARY='Q64 EE? 0 0 BE? 15 0\nPRIVATE')
        check('两次不同', SUMMARY='Q64 D?? 0 0 ??? 0 0')
        assert '15 个可比频段全部一致' in output
        result = check('共核对 15 个频段，1 个不同', SUMMARY='Q64 BEA 15 1 BE? 0 0')
        assert '两次仅有成功回执，锁状态未知' in result and '无法比较' in result
        for malformed in ('Q63 EE? BE?', 'Q64 BEA 15 0 B?? 15 16', 'Q64 EE? 2 0 D?? 0 0',
                          'Q64 B?? 40 1 D?? 0 0', 'Q64 B?? 01 1 BEA 15 0',
                          'Q64 B?? 15 1 BEA 15 PRIVATE', 'Q64 B?? 15 1 BEA 15 -1'):
            check('高通回执未确认', 2, SUMMARY=malformed)
        for tag in ('L', 'R'):
            prefix, payload = body.split('#@' + tag + ' ', 1)
            script.write_text(prefix + '#@' + tag + ' ' + ('A' if payload[0] != 'A' else 'B') + payload[1:])
            check('停止' if tag == 'L' else '未能载入', 2, reader=False)
    print('PASS', shell, 'packaged script, API 29–37 doubles, cleanup and failure cases')

if __name__ == '__main__':
    if not __debug__:
        sys.exit('Assertions required')
    package = Path(sys.argv[1]).read_text()
    for program in sys.argv[2:] or ['/bin/dash', '/bin/bash']:
        verify(program, package)
