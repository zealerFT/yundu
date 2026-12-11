#!/usr/bin/env python3
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time


def fake_engine():
    root = Path(sys.argv[0]).parent
    profile = json.load(sys.stdin)

    def stop(signum, frame):
        (root / "stopped").touch()
        print("Rules cleared, tunnel stopped.", flush=True)
        sys.exit(0)

    signal.signal(signal.SIGTERM, stop)
    (root / "started").write_text(str(os.getpid()))
    if (root / "delayed").exists():
        time.sleep(10)
    print('Profile "Launchpad-Test": 1 proxies, 3 rules applied', flush=True)
    print("Redirecting traffic. Press Ctrl+C to stop.", flush=True)
    if sys.argv[sys.argv.index("--verbose") + 1] == "2":
        print("[time] TCP Other -> private.example:443 via Direct", flush=True)
        for config in profile["proxyConfigs"]:
            for name in ("Gemini", "Claude Helper (Renderer)"):
                print(f"[time] TCP {name} -> private.example:443 via HTTP 127.0.0.1:{config['port']}", flush=True)
    signal.pause()


def until_file(path, process):
    deadline = time.monotonic() + 4
    while not path.exists():
        if process.poll() is not None or time.monotonic() >= deadline:
            raise RuntimeError("Fixture did not reach startup")
        time.sleep(0.02)


def exercise(executable, scenario, monitored_app="com.google.GeminiMacOS"):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        fake = root / "fake-engine"
        shutil.copyfile(__file__, fake)
        fake.chmod(0o700)
        if scenario == "startup":
            (root / "delayed").touch()
        config = {"dnsEnabled": False, "proxyConfigs": [{"host": "127.0.0.1", "port": 24000}],
                  "proxyRules": [{"processNames": monitored_app}]}
        shared = ";" in monitored_app
        if shared:
            config["proxyConfigs"].append({"id": "launchpad-gemini-http", "host": "127.0.0.1", "port": 24001})
        with subprocess.Popen([executable, "--guard-fixture", folder, scenario], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) as process:
            try:
                process.stdin.write(json.dumps(config) + "\n")
                process.stdin.flush()
                if scenario != "empty" and scenario != "early":
                    until_file(root / "started", process)
                if scenario == "signal":
                    process.terminate()
                elif scenario in ("lease", "early", "startup"):
                    process.stdin.close()
                    process.stdin = None
                process.wait(timeout=6)
                output = process.stdout.read()
                assert process.returncode == (1 if scenario in ("empty", "loss") else 0), (scenario, output)
                assert (root / "stopped").exists() == (scenario not in ("empty", "early")), (scenario, output)
                assert "private.example" not in output and "google.example" not in output
                if shared:
                    assert output.count("GEMINI PROXY") == 1 and output.count("CLAUDE PROXY") == 1 and "确认撤回规则" in output, output
                elif scenario == "loss":
                    expected, other = ("GEMINI PROXY", "CLAUDE PROXY") if monitored_app == "com.google.GeminiMacOS" else ("CLAUDE PROXY", "GEMINI PROXY")
                    assert expected in output and other not in output and "日常网络复测通过" in output and "确认撤回规则" in output, output
                if (root / "started").exists():
                    pid = int((root / "started").read_text())
                    try:
                        os.kill(pid, 0)
                    except ProcessLookupError:
                        pass
                    else:
                        raise AssertionError("Orphaned fixture")
            finally:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=3)


if __name__ == "__main__":
    if sys.argv[1] == "--cli":
        fake_engine()
    else:
        for case in ("empty", "early", "startup", "lease", "signal", "loss"):
            exercise(sys.argv[1], case)
        exercise(sys.argv[1], "loss", "com.anthropic.claudefordesktop")
        exercise(sys.argv[1], "loss", "com.anthropic.claudefordesktop;com.google.GeminiMacOS")
        print("8 isolated bridge rollback and lifetime checks passed")
