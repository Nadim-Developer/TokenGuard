"""Runnable terminal demo script showing TokenGuard in-process or local-server quickstart."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

_HTTP_OK = 200


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="tg_demo_") as tmp:
        env = dict(os.environ)
        env["TG_STORAGE_DATA_DIR"] = tmp
        env["TG_DB_URL"] = f"sqlite+aiosqlite:///{Path(tmp).as_posix()}/tokenguard.db"
        env["TG_PROXY_HOST"] = "127.0.0.1"
        env["TG_PROXY_PORT"] = "18095"
        env["TG_SECURITY_ADMIN_TOKEN"] = "demo-local-token-only"
        env["TG_SECURITY_MASTER_KEY"] = "demo-local-master-key-32chars!!"

        sys.stdout.write("[1/3] Running `python -m tokenguard init`...\n")
        subprocess.run([sys.executable, "-m", "tokenguard", "init", "--dir", tmp], env=env, check=True)

        sys.stdout.write("[2/3] Starting gateway via `python -m tokenguard dev`...\n")
        proc = subprocess.Popen(
            [sys.executable, "-m", "tokenguard", "dev", "--port", "18095"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        try:
            with httpx.Client(trust_env=False, timeout=10.0) as client:
                for _ in range(40):
                    time.sleep(0.25)
                    try:
                        r = client.get("http://127.0.0.1:18095/health/ready", timeout=1.5)
                        if r.status_code == _HTTP_OK:
                            break
                    except Exception:
                        pass

                sys.stdout.write("[3/3] Sending zero-key request to tg-mock...\n")
                resp = client.post(
                    "http://127.0.0.1:18095/v1/chat/completions",
                    json={"model": "tg-mock", "messages": [{"role": "user", "content": "Hello from demo script!"}]},
                )
                resp.raise_for_status()
                data = resp.json()
                sys.stdout.write(f"  Response: {data['choices'][0]['message']['content']}\n")
                sys.stdout.write(f"  Usage: {data['usage']}\n")
        finally:
            proc.terminate()
            proc.wait(timeout=5)
    return 0


if __name__ == "__main__":
    sys.exit(main())
