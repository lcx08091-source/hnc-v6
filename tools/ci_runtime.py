"""回滚和卸载只在临时目录使用同版源码构建的 Linux 助手。"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class LinuxHTTPD(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not __debug__:
            raise RuntimeError("运行事务测试必须启用 Python 断言")
        build = tempfile.TemporaryDirectory(prefix="hnc-linux-")
        cls.addClassCleanup(build.cleanup)
        cls.httpd = Path(build.name) / "hnc_httpd"
        subprocess.run(["go", "build", "-buildvcs=false", "-o", cls.httpd, "."],
                       cwd=Path(__file__).resolve().parents[1] / "daemon/hnc_httpd",
                       env=dict(os.environ, GOWORK="off"), check=True)

    @classmethod
    def register(cls, cases, run):
        # 每个场景单独进入发现列表。中间一项失败，后面的场景仍会执行。
        if not cases:
            raise ValueError(f"{cls.__name__} 未提供场景")
        for case in cases:
            name = "test_" + case.replace("-", "_")
            if hasattr(cls, name):
                raise ValueError(f"重复的场景名 {name}")
            setattr(cls, name, lambda self, mode=case: run(self.httpd, mode))
