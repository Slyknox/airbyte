"""How run_image.py starts, configures and reads each destination it can test. Everything runs in containers, without cloud accounts."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable


PASSWORD = "Gate-Evidence-1"
NO_TUNNEL = {"tunnel_method": {"tunnel_method": "NO_TUNNEL"}}
LOCAL_IMAGE = "python:3.13-bullseye"
COUNT = "select count(*), count(email) from {}.users"


def rows(output: str) -> tuple[int, int]:
    """Output of a SQL count: two numbers."""
    users, emails = output.replace("|", " ").replace(",", " ").split()
    return int(users), int(emails)


def lines(output: str) -> tuple[int, int]:
    """One JSON object for each user, wrapped by some destinations in fields of their own."""
    users = []
    for line in output.splitlines():
        value = json.loads(line)
        for wrapper in ("_source", "_airbyte_data", "data"):
            value = value.get(wrapper, value)
            value = json.loads(value) if isinstance(value, str) else value
        users.append(value)
    return len(users), sum(u.get("email") is not None for u in users)


@dataclass
class Target:
    config: Callable[[str, str], dict[str, Any]]  # server name, side ("plain" or "gated")
    count: Callable[[str], list[str] | tuple[int, int]]  # users of one side, or the command that prints them in the server
    parse: Callable[[str], tuple[int, int]] = rows
    server: list[str] = field(
        default_factory=lambda: [LOCAL_IMAGE, "sleep", "infinity"]
    )  # `docker run` arguments; empty for a cloud service
    ready: list[str] = field(default_factory=lambda: ["true"])
    setup: Callable[[str], list[str]] = lambda side: ["true"]
    # Whether Airbyte lists it as supporting refreshes, which decides how Airbyte talks to it.
    refreshes: bool = False
    # For destinations with no schema or folder setting, the two sides are kept apart by the stream's namespace.
    namespace: bool = False


def sql(*client: str) -> Callable[[str], list[str]]:
    return lambda side: [*client, COUNT.format(side)]


def script(code: str) -> Callable[[str], list[str]]:
    return lambda side: ["python", "-c", code, side]


MYSQL = ["mysql", "-h127.0.0.1", "-uroot", f"-p{PASSWORD}", "-Ne"]
MSSQL = ["/opt/mssql-tools18/bin/sqlcmd", "-C", "-b", "-U", "sa", "-P", PASSWORD, "-h", "-1", "-W", "-Q"]
CLICKHOUSE = ["clickhouse-client", "--password", PASSWORD, "-q"]
ELASTIC = "curl -sf localhost:9200"

TARGETS = {
    "postgres": Target(
        refreshes=True,
        server=["-e", "POSTGRES_PASSWORD=" + PASSWORD, "postgres:16-alpine"],
        ready=["psql", "-h", "127.0.0.1", "-U", "postgres", "-c", "select 1"],
        config=lambda host, side: {
            **{"host": host, "port": 5432, "database": "postgres", "schema": side, "username": "postgres", "password": PASSWORD},
            **{"ssl": False, "ssl_mode": {"mode": "disable"}},
        },
        count=sql("psql", "-U", "postgres", "-Atc"),
    ),
    "mysql": Target(
        server=["-e", "MYSQL_ROOT_PASSWORD=" + PASSWORD, "mysql:8.4", "--local-infile=1"],
        ready=[*MYSQL, "select 1"],
        setup=lambda side: [*MYSQL, f"create database {side}"],
        config=lambda host, side: {
            **{"host": host, "port": 3306, "database": side, "username": "root", "password": PASSWORD, "ssl": False},
            **{"jdbc_url_params": "allowPublicKeyRetrieval=true", **NO_TUNNEL},
        },
        count=sql(*MYSQL),
    ),
    "mssql": Target(
        refreshes=True,
        server=["-e", "ACCEPT_EULA=Y", "-e", "MSSQL_SA_PASSWORD=" + PASSWORD, "-e", "MSSQL_MEMORY_LIMIT_MB=1500"]
        + ["mcr.microsoft.com/mssql/server:2022-latest"],
        ready=[*MSSQL, "select 1"],
        config=lambda host, side: {
            **{"host": host, "port": 1433, "database": "master", "schema": side, "user": "sa", "password": PASSWORD},
            **{"ssl_method": {"name": "unencrypted"}, "load_type": {"load_type": "INSERT"}, **NO_TUNNEL},
        },
        count=lambda side: [*MSSQL, "set nocount on; " + COUNT.format(side)],
    ),
    "clickhouse": Target(
        refreshes=True,
        server=["-e", "CLICKHOUSE_PASSWORD=" + PASSWORD, "clickhouse/clickhouse-server:25.8-alpine"],
        ready=[*CLICKHOUSE, "select 1"],
        setup=lambda side: [*CLICKHOUSE, f"create database {side}"],
        config=lambda host, side: {
            **{"host": host, "port": "8123", "protocol": "http", "database": side, "username": "default", "password": PASSWORD},
            **NO_TUNNEL,
        },
        count=sql(*CLICKHOUSE),
    ),
    "s3": Target(
        refreshes=True,
        server=["-e", "MINIO_ROOT_USER=evidence", "-e", "MINIO_ROOT_PASSWORD=" + PASSWORD, "--entrypoint", "sh"]
        + ["airbyte/minio:RELEASE.2023-11-20T22-40-07Z", "-c", "mkdir -p /data/evidence && exec minio server /data"],
        ready=["mc", "alias", "set", "local", "http://127.0.0.1:9000", "evidence", PASSWORD],
        config=lambda host, side: {
            **{"access_key_id": "evidence", "secret_access_key": PASSWORD, "s3_endpoint": f"http://{host}:9000"},
            **{"s3_bucket_name": "evidence", "s3_bucket_path": side, "s3_bucket_region": "us-east-1"},
            "format": {"format_type": "JSONL", "flattening": "No flattening", "compression": {"compression_type": "No Compression"}},
        },
        count=lambda side: ["sh", "-c", f"mc find local/evidence/{side}/users --name '*.jsonl' | while read -r f; do mc cat \"$f\"; done"],
        parse=lines,
    ),
    "mongodb": Target(
        server=["mongo:7"],
        ready=["mongosh", "--quiet", "--eval", "db.runCommand({ping: 1})"],
        config=lambda host, side: {
            **{"instance_type": {"instance": "standalone", "host": host, "port": 27017, "tls": False}},
            **{"database": side, "auth_type": {"authorization": "none"}, **NO_TUNNEL},
        },
        count=lambda side: [
            *("mongosh", "--quiet", side, "--eval"),
            "db.getCollection('airbyte_raw_users').find().forEach(d => print(JSON.stringify(d)))",
        ],
        parse=lines,
    ),
    "elasticsearch": Target(
        server=["-e", "discovery.type=single-node", "-e", "xpack.security.enabled=false", "-e", "ES_JAVA_OPTS=-Xms512m -Xmx512m"]
        + ["elasticsearch:7.17.28"],
        ready=["sh", "-c", f"{ELASTIC}/_cluster/health"],
        config=lambda host, side: {
            **{"endpoint": f"http://{host}:9200", "upsert": False, "authenticationMethod": {"method": "none"}, **NO_TUNNEL}
        },
        count=lambda side: ["sh", "-c", f"{ELASTIC}/{side}_users/_refresh >/dev/null; {ELASTIC}/{side}_users/_search?size=10000"],
        parse=lambda out: lines("\n".join(json.dumps(hit) for hit in json.loads(out)["hits"]["hits"])),
        namespace=True,
    ),
    "redis": Target(
        server=["redis:7-alpine"],
        ready=["redis-cli", "ping"],
        config=lambda host, side: {
            **{"host": host, "port": 6379, "username": "default", "password": "", "cache_type": "hash", "ssl": False, **NO_TUNNEL}
        },
        count=lambda side: [
            *("sh", "-c"),
            f"redis-cli --scan --pattern '{side}:users:*' | sed 's/.*/hget \"&\" _airbyte_data/' | redis-cli --raw",
        ],
        parse=lines,
        namespace=True,
    ),
    "csv": Target(
        config=lambda host, side: {"destination_path": f"/local/{side}", "delimiter_type": {"delimiter": "\\u002c"}},
        count=script(
            "import csv, glob, sys; csv.field_size_limit(1 << 30)\n"
            "for f in glob.glob(f'/local/{sys.argv[1]}/*users*.csv'):\n"
            "    for r in csv.DictReader(open(f)): print(r['_airbyte_data'])"
        ),
        parse=lines,
    ),
    "local-json": Target(
        config=lambda host, side: {"destination_path": f"/local/{side}"},
        count=script("import glob, sys\nfor f in glob.glob(f'/local/{sys.argv[1]}/*users*.jsonl'): print(open(f).read(), end='')"),
        parse=lines,
    ),
    "sqlite": Target(
        config=lambda host, side: {"destination_path": f"/local/{side}.db"},
        count=script(
            "import sqlite3, sys\nfor r in sqlite3.connect(f'/local/{sys.argv[1]}.db').execute("
            "'select _airbyte_data from _airbyte_raw_users'): print(r[0])"
        ),
        parse=lines,
    ),
}
