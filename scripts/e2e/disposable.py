"""Run the product E2E suite inside a disposable, loopback-only Docker network namespace."""

import argparse
import json
import os
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack, closing
from functools import partial
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

POSTGRES = "public.ecr.aws/supabase/postgres@sha256:c141fd17ac6a76c4323e90b3aee8ff1a23d2e89e547c2b963cfadc309c079cc2"
POSTGREST = "public.ecr.aws/supabase/postgrest@sha256:1347d7552b88f17832912c06afbf7c43209af6eeeb60834b04aae12c9bd9d5cc"
AUTH = "public.ecr.aws/supabase/gotrue@sha256:1736a63078f5922b198c4cbe50f80ab9a2d3b54fe8b7b6cfb2e9dc5dbbc12c6b"
BASE = "debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
LOOPBACK = "127.0.0.1"
APP_PORT = 3000
REST_PORT = 3001
API_PORT = 54321
JWKS_ROUTE = "/auth/v1/.well-known/jwks.json"
INPUTS = Path("/inputs")
LABEL = "mipsorcu.disposable-e2e"
CONTAINER_ID = re.compile(r"[0-9a-f]{64}")


def checked(stage, command, *, env=None, data=None, timeout=30, visible=False):
    try:
        return subprocess.run(
            command,
            env=env,
            input=data,
            check=True,
            timeout=timeout,
            stdout=None if visible else subprocess.PIPE,
            stderr=None if visible else subprocess.PIPE,
        ).stdout
    except (OSError, subprocess.SubprocessError) as error:
        raise RuntimeError(f"{stage} failed") from error


def eventually(stage, probe):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            if probe():
                return
        except (OSError, RuntimeError):
            pass
        time.sleep(0.5)
    raise RuntimeError(f"{stage} did not become ready")


def local_docker():
    overrides = (
        "DOCKER_HOST",
        "DOCKER_CONTEXT",
        "DOCKER_TLS_VERIFY",
        "DOCKER_CERT_PATH",
    )
    if any(name in os.environ for name in overrides):
        raise RuntimeError("ambient Docker connection overrides are forbidden")
    docker = shutil.which("docker")
    if docker is None:
        raise RuntimeError("Docker CLI is unavailable")
    endpoint = (
        checked(
            "read Docker context",
            [docker, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
        )
        .decode()
        .strip()
    )
    if not endpoint.startswith("unix:///") or not stat.S_ISSOCK(
        os.stat(endpoint[7:]).st_mode
    ):
        raise RuntimeError("Docker must use a local Unix socket")
    return [docker, "--host", endpoint]


def create_container(
    docker, cleanup, run_id, role, image, network, options, env, command
):
    name = f"mipsorcu-e2e-{run_id}-{role}"
    inspect_fields = (
        "{{.Id}}|{{.Name}}|{{.Config.Image}}|{{.HostConfig.NetworkMode}}|"
        "{{len .HostConfig.PortBindings}}|{{.HostConfig.Privileged}}|"
        "{{.HostConfig.ReadonlyRootfs}}|{{.Config.User}}|"
        "{{.HostConfig.Memory}}|{{.HostConfig.NanoCpus}}|{{.HostConfig.PidsLimit}}|"
        '{{.HostConfig.LogConfig.Type}}|{{with index .HostConfig "Tmpfs"}}{{json .}}{{else}}{}{{end}}|'
        "{{range .Mounts}}{{.Type}}:{{.Destination}}:{{.RW}},{{end}}|"
        '{{index .Config.Labels "mipsorcu.disposable-e2e"}}'
    )

    def identity():
        record = checked(
            f"inspect owned {role} container",
            [*docker, "inspect", "--format", inspect_fields, name],
        )
        return record.decode().strip().split("|")

    def remove():
        current = (
            subprocess.run(
                [
                    *docker,
                    "container",
                    "ls",
                    "--all",
                    "--quiet",
                    "--no-trunc",
                    "--filter",
                    f"name=^/{name}$",
                    "--filter",
                    f"label={LABEL}={run_id}",
                ],
                capture_output=True,
                check=True,
                timeout=20,
            )
            .stdout.decode()
            .strip()
        )
        if current:
            if not CONTAINER_ID.fullmatch(current):
                raise RuntimeError(
                    "invalid disposable container identity during cleanup"
                )
            checked(
                "remove disposable container",
                [*docker, "rm", "-fv", current],
                timeout=30,
            )

    cleanup.callback(remove)
    args = [
        *docker,
        "create",
        "--pull=never",
        "--name",
        name,
        "--label",
        f"{LABEL}={run_id}",
        "--network",
        network,
        "--security-opt",
        "no-new-privileges",
        "--cap-drop",
        "ALL",
        "--memory",
        "768m",
        "--cpus",
        "1",
        "--pids-limit",
        "128",
        "--log-driver",
        "none",
        *options,
    ]
    for key in env:
        args.extend(["-e", key])
    base_env = {"PATH": os.environ.get("PATH", os.defpath)}
    container = (
        checked(f"create {role}", [*args, image, *command], env=base_env | env)
        .decode()
        .strip()
    )
    users = {
        "postgres": "",
        "postgrest": "65534:65534",
        "auth": "65534:65534",
        "runner": f"{os.getuid()}:{os.getgid()}",
    }
    tmpfs = {
        "postgres": {"/db": "rw,nosuid,nodev,size=512m"},
        "runner": {"/tmp": "rw,nosuid,nodev,mode=1777,size=64m"},
    }
    expected = [
        container,
        f"/{name}",
        image,
        network,
        "0",
        "false",
        "false" if role == "postgres" else "true",
        users[role],
        str(768 * 1024 * 1024),
        "1000000000",
        "128",
        "none",
        json.dumps(tmpfs.get(role, {}), separators=(",", ":")),
        "bind:/inputs:false," if role == "runner" else "",
        run_id,
    ]
    if not CONTAINER_ID.fullmatch(container) or identity() != expected:
        raise RuntimeError(
            f"{role} container has unexpected identity or network configuration"
        )
    checked(f"start {role}", [*docker, "start", container])
    return container


def derive_public_key(docker, runner, config):
    result = checked(
        "derive test ledger public key",
        [
            *docker,
            "exec",
            "-i",
            runner,
            "python3",
            "-B",
            "/inputs/disposable.py",
            "_public_key",
        ],
        data=json.dumps(config).encode(),
    )
    key = json.loads(result)["public_key_hex"]
    if not re.fullmatch(r"[0-9a-f]{64}", key):
        raise RuntimeError("invalid test ledger public key")
    return key


def remove_test_image(docker, image, run_id):
    exists = checked(
        "find disposable test image",
        [
            *docker,
            "image",
            "ls",
            "--quiet",
            "--filter",
            f"reference={image}",
            "--filter",
            f"label={LABEL}={run_id}",
        ],
    )
    if exists.strip():
        checked("remove disposable test image", [*docker, "image", "rm", image])


def run(binary, pull):
    from disposable_auth import ISSUER, create_auth

    docker = local_docker()
    source = Path(__file__).resolve().parent
    binary = binary.resolve(strict=True)
    if not binary.is_file():
        raise RuntimeError("a Linux mipsorcu ELF binary is required")
    with binary.open("rb") as executable:
        if executable.read(4) != b"\x7fELF":
            raise RuntimeError("a Linux mipsorcu ELF binary is required")
    for image in (POSTGRES, AUTH, POSTGREST, BASE):
        if pull:
            checked(
                "pull pinned test image",
                [*docker, "pull", image],
                timeout=300,
                visible=True,
            )
        checked(
            "inspect pinned test image",
            [*docker, "image", "inspect", "--format", "{{.Id}}", image],
        )

    run_id = secrets.token_hex(12)
    image = f"mipsorcu-disposable-e2e:{run_id}"
    password = secrets.token_hex(24)
    jwks, tokens, users = create_auth()
    config = {
        "jwks": jwks,
        "environment": {
            "MIPSORCU_LISTEN_ADDR": f"{LOOPBACK}:{APP_PORT}",
            "MIPSORCU_SUPABASE_URL": f"http://{LOOPBACK}:{API_PORT}",
            "MIPSORCU_SUPABASE_SERVICE_ROLE_KEY": tokens["service_role"],
            "MIPSORCU_SUPABASE_PUBLISHABLE_KEY": tokens["anon"],
            "MIPSORCU_JWT_ISSUER": ISSUER,
            "MIPSORCU_JWT_AUDIENCE": "authenticated",
            "MIPSORCU_JWKS_URL": f"http://{LOOPBACK}:{API_PORT}{JWKS_ROUTE}",
            "MIPSORCU_MASTER_KEY": secrets.token_hex(32),
            "MIPSORCU_KEY_VERSION": "1",
            "MIPSORCU_ALIAS_ENCRYPTION_KEY": secrets.token_hex(32),
            "MIPSORCU_ALIAS_ENCRYPTION_KEY_VERSION": "1",
            "MIPSORCU_ALIAS_FINGERPRINT_KEY": secrets.token_hex(32),
            "MIPSORCU_ALIAS_FINGERPRINT_KEY_VERSION": "1",
            "MIPSORCU_LEDGER_SIGNING_KEY": secrets.token_hex(32),
            "MIPSORCU_LEDGER_SIGNATURE_KEY_VERSION": "1",
        },
        "owner": tokens["owner"],
        "auditor": tokens["auditor"],
    }

    # Only test assets are copied into the runner's read-only mount.
    with (
        tempfile.TemporaryDirectory(prefix="mipsorcu-e2e-") as stage,
        ExitStack() as cleanup,
    ):
        shutil.copy2(binary, Path(stage) / "mipsorcu")
        for file in [
            *source.glob("0[0-7]-*.sh"),
            source / "lib.sh",
            source / "run-all.sh",
            source / "disposable.py",
        ]:
            if file.is_symlink() or not file.is_file():
                raise RuntimeError(f"unexpected product E2E input: {file.name}")
            shutil.copy2(file, stage)

        cleanup.callback(remove_test_image, docker, image, run_id)
        with tempfile.TemporaryDirectory(prefix="mipsorcu-e2e-buildx-") as build_config:
            checked(
                "build disposable test utilities",
                [
                    *docker,
                    "build",
                    "--pull=false",
                    "--label",
                    f"{LABEL}={run_id}",
                    "--tag",
                    image,
                    "-",
                ],
                env={
                    "HOME": str(Path.home()),
                    "PATH": os.environ.get("PATH", os.defpath),
                    "BUILDX_CONFIG": build_config,
                    "DOCKER_BUILDKIT": "1",
                },
                data=(source / "disposable.Dockerfile").read_bytes(),
                timeout=600,
                visible=True,
            )
        postgres = create_container(
            docker,
            cleanup,
            run_id,
            "postgres",
            POSTGRES,
            "none",
            [
                "--tmpfs",
                "/db:rw,nosuid,nodev,size=512m",
                "--cap-add",
                "CHOWN",
                "--cap-add",
                "SETUID",
                "--cap-add",
                "SETGID",
                "--cap-add",
                "DAC_OVERRIDE",
            ],
            {"POSTGRES_PASSWORD": password, "PGDATA": "/db/data"},
            ["postgres", "-c", f"listen_addresses={LOOPBACK}"],
        )
        psql_command = [
            *docker,
            "exec",
            "-i",
            postgres,
            "psql",
            "-X",
            "-d",
            "postgres",
            "-v",
            "ON_ERROR_STOP=1",
            "-qAt",
        ]
        psql = [*psql_command, "-U", "postgres"]
        eventually(
            "isolated PostgreSQL listener",
            lambda: (
                checked(
                    "probe PostgreSQL listener",
                    [*docker, "exec", postgres, "pg_isready", "-h", LOOPBACK],
                    timeout=5,
                )
                is not None
            ),
        )
        eventually(
            "isolated PostgreSQL schema",
            lambda: (
                checked(
                    "probe PostgreSQL",
                    [*psql, "-c", "select to_regclass('auth.users')"],
                    timeout=5,
                ).strip()
                == b"auth.users"
            ),
        )
        namespace = f"container:{postgres}"
        checked(
            "configure disposable Auth migration role",
            [*psql_command, "-U", "supabase_admin"],
            data=b"\\getenv password POSTGRES_PASSWORD\nALTER ROLE supabase_auth_admin PASSWORD :'password';\n",
        )
        # The Postgres image has the initial Auth schema. The Auth migrations
        # make auth.uid() read the JWT claims format used by this PostgREST.
        auth = create_container(
            docker,
            cleanup,
            run_id,
            "auth",
            AUTH,
            namespace,
            ["--read-only", "--user", "65534:65534"],
            {
                "GOTRUE_DB_DRIVER": "postgres",
                "GOTRUE_DB_DATABASE_URL": (
                    f"postgres://supabase_auth_admin:{password}@{LOOPBACK}:5432/postgres?sslmode=disable"
                ),
                "GOTRUE_JWT_SECRET": secrets.token_hex(32),
                "API_EXTERNAL_URL": f"http://{LOOPBACK}:{API_PORT}",
                "GOTRUE_SITE_URL": f"http://{LOOPBACK}:{API_PORT}",
            },
            ["auth", "migrate"],
        )
        if (
            checked(
                "wait for Supabase Auth migrations", [*docker, "wait", auth], timeout=90
            ).strip()
            != b"0"
        ):
            raise RuntimeError("Supabase Auth migrations failed")
        migrations = sorted((source.parents[1] / "supabase/migrations").glob("*.sql"))
        if not migrations:
            raise RuntimeError("product database migrations are missing")
        for migration in migrations:
            checked(
                f"apply {migration.name}", psql, data=migration.read_bytes(), timeout=90
            )

        runner = create_container(
            docker,
            cleanup,
            run_id,
            "runner",
            image,
            namespace,
            [
                "--read-only",
                "--user",
                f"{os.getuid()}:{os.getgid()}",
                "--tmpfs",
                "/tmp:rw,nosuid,nodev,mode=1777,size=64m",
                "--mount",
                f"type=bind,src={stage},dst=/inputs,readonly",
            ],
            {},
            ["sleep", "infinity"],
        )
        key = derive_public_key(docker, runner, config)
        fixture = r"""
\getenv password POSTGRES_PASSWORD
BEGIN;
ALTER ROLE authenticator PASSWORD :'password';
INSERT INTO auth.users (id) VALUES (:'owner'), (:'auditor');
DO $fixture$
BEGIN
  IF EXISTS (SELECT FROM public.ledger_signing_public_keys)
      OR EXISTS (SELECT FROM public.ledger_entries) THEN
    RAISE EXCEPTION 'disposable ledger is not empty';
  END IF;
END
$fixture$;
SELECT status || ':' || replayed
FROM public.rpc_register_ledger_signing_public_key(1, decode(:'public_key', 'hex'));
COMMIT;
"""
        result = checked(
            "seed disposable identities and initial public key",
            [
                *psql,
                "-v",
                f"owner={users['owner']}",
                "-v",
                f"auditor={users['auditor']}",
                "-v",
                f"public_key={key}",
            ],
            data=fixture.encode(),
        )
        if result.strip() != b"active:false":
            raise RuntimeError("initial test signing key was not newly activated")
        create_container(
            docker,
            cleanup,
            run_id,
            "postgrest",
            POSTGREST,
            namespace,
            ["--read-only", "--user", "65534:65534"],
            {
                "PGRST_DB_URI": f"postgres://authenticator:{password}@{LOOPBACK}:5432/postgres",
                "PGRST_DB_SCHEMAS": "public",
                "PGRST_DB_ANON_ROLE": "anon",
                "PGRST_SERVER_HOST": LOOPBACK,
                "PGRST_SERVER_PORT": str(REST_PORT),
                "PGRST_JWT_SECRET": json.dumps(jwks),
            },
            [],
        )
        checked(
            "product E2E",
            [
                *docker,
                "exec",
                "-i",
                runner,
                "python3",
                "-B",
                "/inputs/disposable.py",
                "_suite",
            ],
            data=json.dumps(config).encode(),
            timeout=420,
            visible=True,
        )
    print("Disposable E2E resources removed.")


class Gateway(BaseHTTPRequestHandler):
    def __init__(self, *args, jwks, **kwargs):
        self.jwks = jwks
        super().__init__(*args, **kwargs)

    def log_message(self, *_args):
        pass

    def do_GET(self):
        if self.path == JWKS_ROUTE:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(self.jwks)
        else:
            self.forward()

    def forward(self):
        if not self.path.startswith("/rest/v1/"):
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 <= length <= 1024 * 1024:
            self.send_error(413)
            return
        headers = {
            name: self.headers[name]
            for name in (
                "Authorization",
                "Content-Type",
                "Accept",
                "Prefer",
                "Range",
                "Range-Unit",
            )
            if name in self.headers
        }
        with closing(HTTPConnection(LOOPBACK, REST_PORT, timeout=5)) as upstream:
            upstream.request(
                self.command,
                self.path.removeprefix("/rest/v1"),
                body=self.rfile.read(length),
                headers=headers,
            )
            response = upstream.getresponse()
            body = response.read()
            if response.status >= 300:
                try:
                    code = json.loads(body).get("code")
                except (ValueError, AttributeError):
                    code = None
                if isinstance(code, str) and re.fullmatch(
                    r"PGRST[0-9]{3}|[A-Z0-9]{5}", code
                ):
                    print(
                        f"PostgREST HTTP {response.status} ({code})",
                        file=sys.stderr,
                        flush=True,
                    )
            self.send_response(response.status)
            for name in ("Content-Type", "Content-Range", "Content-Profile"):
                if value := response.getheader(name):
                    self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

    do_HEAD = forward
    do_POST = forward


def suite(stage):
    if os.getuid() == 0 or {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError(
            "product runner requires non-root execution and loopback-only networking"
        )
    config = json.load(sys.stdin)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="mipsorcu-") as scratch:
        os.chdir(scratch)
        env = {"PATH": f"{INPUTS}:/usr/bin:/bin", "HOME": scratch, "TMPDIR": scratch}
        app_env = (
            env
            | config["environment"]
            | {
                "MIPSORCU_AUDIT_FALLBACK_PATH": f"{scratch}/audit.jsonl",
                "MIPSORCU_AUDIT_FALLBACK_ARCHIVE_DIR": f"{scratch}/audit-archive",
                "MIPSORCU_SIEM_BUFFER_PATH": f"{scratch}/siem.jsonl",
                "MIPSORCU_SCHEDULER_LOCAL_ARCHIVE_DIR": f"{scratch}/scheduler-archive",
            }
        )
        if stage == "_public_key":
            sys.stdout.buffer.write(
                checked(
                    "product signature-key public-key",
                    ["mipsorcu", "signature-key", "public-key", "--format", "json"],
                    env=app_env,
                )
            )
            return

        probe = partial(checked, "check loopback health")
        eventually(
            "PostgREST",
            lambda: (
                probe(
                    [
                        "curl",
                        "--noproxy",
                        "*",
                        "-fsS",
                        f"http://{LOOPBACK}:{REST_PORT}/",
                    ],
                    env=env,
                    timeout=3,
                )
                is not None
            ),
        )
        with ThreadingHTTPServer(
            (LOOPBACK, API_PORT),
            partial(Gateway, jwks=json.dumps(config["jwks"]).encode()),
        ) as gateway:
            threading.Thread(target=gateway.serve_forever, daemon=True).start()
            server = subprocess.Popen(
                ["mipsorcu", "server"],
                env=app_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                url = f"http://{LOOPBACK}:{APP_PORT}"
                eventually(
                    "product server",
                    lambda: (
                        server.poll() is None
                        and json.loads(
                            probe(
                                ["curl", "--noproxy", "*", "-fsS", f"{url}/ready"],
                                env=env,
                                timeout=3,
                            )
                        )["status"]
                        == "ready"
                    ),
                )
                checked(
                    "run existing product E2E scenarios",
                    ["bash", "/inputs/run-all.sh"],
                    env=app_env
                    | {
                        "MIPSORCU_BASE_URL": url,
                        "MIPSORCU_E2E_MODE": "host",
                        "MIPSORCU_E2E_STATE_DIR": f"{scratch}/state",
                        "MIPSORCU_JWT": config["owner"],
                        "MIPSORCU_AUDITOR_JWT": config["auditor"],
                    },
                    timeout=300,
                    visible=True,
                )
            finally:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=5)
                gateway.shutdown()


def main():
    if sys.argv[1:] in (["_public_key"], ["_suite"]):
        suite(sys.argv[1])
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument(
        "--pull-images",
        action="store_true",
        help="pull the pinned base images before setup",
    )
    args = parser.parse_args()
    if os.getuid() == 0:
        raise RuntimeError("refusing to run disposable E2E as host root")
    run(args.binary, args.pull_images)


def interrupted(_signum, _frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    try:
        main()
    except (
        KeyboardInterrupt,
        RuntimeError,
        OSError,
        subprocess.SubprocessError,
    ) as error:
        print(
            f"Disposable E2E failed ({type(error).__name__})"
            + (f": {error}" if isinstance(error, RuntimeError) else ""),
            file=sys.stderr,
        )
        sys.exit(1)
