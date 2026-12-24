"""Checks that a gated image can reach Slack and a mail server over encrypted connections, and refuses a certificate it cannot trust.

python evidence/run_alerts.py --gated airbyte/destination-postgres:3.0.24-gated

Every destination image brings its own certificates, so this has to be checked for each one. Needs Docker and openssl.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path


CERTIFICATES = "/etc/ssl/certs/ca-certificates.crt"
GATE = "/opt/pipeline-gate/pipeline-gate"
LOGIN = {"username": "gate", "password": "p", "from": "gate@example.com", "to": "data@example.com"}


def run(*command: object, **options: object) -> subprocess.CompletedProcess:
    return subprocess.run([str(c) for c in command], capture_output=True, text=True, **options)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--gated", required=True)
    image = p.parse_args().gated
    name = f"gate-evidence-{uuid.uuid4().hex[:6]}"
    failures = 0
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        tmp.chmod(0o755)
        subject = ["-subj", f"/CN={name}", "-addext", f"subjectAltName=DNS:{name}"]
        key = ["-newkey", "rsa:2048", "-nodes", "-keyout", tmp / "key.pem", "-out", tmp / "cert.pem"]
        run("openssl", "req", "-x509", "-days", "2", *key, *subject, check=True)
        (tmp / "key.pem").chmod(0o644)
        # The image's own certificates plus the test one, in the place where the image keeps them.
        own = run("docker", "run", "--rm", "--entrypoint", "cat", image, CERTIFICATES, check=True).stdout
        (tmp / "trusted.crt").write_text(own + "\n" + (tmp / "cert.pem").read_text())
        for security, port in (("starttls", 5870), ("tls", 4650)):
            settings = {"slack": {"webhook_url": f"https://{name}:8443/services/x"}}
            settings["email"] = {"host": name, "port": port, "security": security, **LOGIN}
            (tmp / f"{security}.json").write_text(json.dumps(settings))
        (tmp / "receiver.py").write_text((Path(__file__).parent / "receiver.py").read_text())
        run("docker", "network", "create", name, check=True)
        try:
            serve = ["python", "/t/receiver.py", "/t/cert.pem", "/t/key.pem"]
            run("docker", "run", "-d", "--name", name, "--network", name, "-v", f"{tmp}:/t:ro", "python:3.13-slim", *serve, check=True)
            for _ in range(100):
                if "ready" in run("docker", "logs", name).stdout:
                    break
                time.sleep(0.2)
            else:
                raise SystemExit("the receiver did not start")

            def send(security: str, trust: bool) -> tuple[int, str]:
                mounts = ["-v", f"{tmp}:/t:ro", *(["-v", f"{tmp / 'trusted.crt'}:{CERTIFICATES}:ro"] if trust else [])]
                command = [image, "test-alerts", "--alerts", f"/t/{security}.json"]
                done = run("docker", "run", "--rm", "--network", name, *mounts, "--entrypoint", GATE, *command)
                return done.returncode, done.stderr

            def received() -> list[str]:
                return [json.loads(line)["kind"] for line in run("docker", "logs", name).stdout.splitlines()[1:]]

            cases = [
                ("untrusted certificate is refused", "starttls", False, 3, []),
                ("Slack over HTTPS, email with STARTTLS", "starttls", True, 0, ["slack", "mail encrypted"]),
                ("Slack over HTTPS, email over TLS", "tls", True, 0, ["slack", "mail over tls encrypted"]),
            ]
            for title, security, trust, code, expected in cases:
                before = len(received())
                got, err = send(security, trust)
                kinds = received()[before:]
                good = got == code and kinds == expected
                failures += not good
                print(f"{'ok  ' if good else 'FAIL'} {title}" + ("" if good else f": exit {got}, received {kinds}\n{err}"))
        finally:
            run("docker", "rm", "-f", name)
            run("docker", "network", "rm", name)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
