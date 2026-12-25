"""Run the complete service and CLI suite in isolation with native scrypt."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest


class MobileDropTests(unittest.TestCase):
    def test_native_service_and_cli(self):
        directory = Path(__file__).resolve().parent / "deployment/mobile-drop/tests"
        candidates = [os.environ.get("MOBILE_DROP_PYTHON"), sys.executable,
                      *[shutil.which(n) for n in ("python3", "python3.13", "python3.12", "python3.11")]]
        for python in dict.fromkeys(filter(None, candidates)):
            probe = subprocess.run([python, "-B", "-c", "from hashlib import scrypt"],
                                   capture_output=True)
            if probe.returncode == 0:
                subprocess.run([python, "-B", "-m", "unittest", "discover", "-v", "-s", str(directory)],
                               check=True)
                return
        self.skipTest("请指定支持原生 scrypt 的 MOBILE_DROP_PYTHON 单独运行服务及命令行测试")
