#!/system/bin/sh
test_start "qdisc_caps: 无法创建沙箱时不操作 lo，不触发加载模块"
mock_setup
mock_set_exit ip 2
HNC_DIR="$HNC_TEST_DIR" HNC_TEST_MODE=1 HNC_SKIP_PATH_HARDENING=1 \
    TC_BIN="$(command -v tc)" IP_BIN="$(command -v ip)" MODPROBE_BIN="$(command -v tc)" \
    sh "$HNC_REPO_ROOT/bin/qdisc_caps.sh" probe >/dev/null 2>&1
rc=$?
assert_eq "75" "$rc" "临时设备不可用应报告需要重试" && \
    assert_mock_not_called "dev lo" "绝不操作系统回环网卡" && \
    assert_mock_not_called "sch_cake" "沙箱失败不尝试加载模块" && test_pass
mock_teardown
