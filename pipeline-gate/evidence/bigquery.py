"""A small BigQuery client for the image test: runs SQL with a service account key. Needs only openssl."""

from __future__ import annotations

import base64
import json
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


def encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class BigQuery:
    def __init__(self, key: dict[str, str], location: str) -> None:
        self.key, self.location = key, location
        self.token, self.expires = "", 0.0

    def call(self, url: str, body: bytes, headers: dict[str, str]) -> dict[str, Any]:
        try:
            with urllib.request.urlopen(urllib.request.Request(url, body, headers), timeout=120) as response:
                return json.loads(response.read())
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"Google answered {e.code}: {e.read().decode()[:600]}") from None

    def authorize(self) -> str:
        if time.time() > self.expires - 300:
            now, url = int(time.time()), "https://oauth2.googleapis.com/token"
            header = {"alg": "RS256", "typ": "JWT", "kid": self.key["private_key_id"]}
            claims = {"iss": self.key["client_email"], "aud": url, "iat": now, "exp": now + 3600}
            claims["scope"] = "https://www.googleapis.com/auth/bigquery"
            text = ".".join(encode(json.dumps(part).encode()) for part in (header, claims))
            with tempfile.NamedTemporaryFile("w") as handle:
                handle.write(self.key["private_key"])
                handle.flush()
                command = ["openssl", "dgst", "-sha256", "-sign", handle.name]
                signature = subprocess.run(command, input=text.encode(), capture_output=True, check=True).stdout
            form = {"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": f"{text}.{encode(signature)}"}
            answer = self.call(url, urllib.parse.urlencode(form).encode(), {})
            self.token, self.expires = answer["access_token"], now + answer["expires_in"]
        return self.token

    def query(self, sql: str) -> list[list[Any]]:
        base = f"https://bigquery.googleapis.com/bigquery/v2/projects/{self.key['project_id']}/queries"
        body = {"query": sql, "useLegacySql": False, "location": self.location, "timeoutMs": 100_000, "useQueryCache": False}
        headers = {"Authorization": f"Bearer {self.authorize()}", "Content-Type": "application/json"}
        answer = self.call(base, json.dumps(body).encode(), headers)
        if not answer.get("jobComplete"):
            raise RuntimeError("the query took more than 100 seconds")
        return [[cell["v"] for cell in row["f"]] for row in answer.get("rows", [])]
