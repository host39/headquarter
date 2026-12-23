#!/usr/bin/env python3
"""Installs the agent on this Windows computer, runs it against a stand-in hub, updates it and
removes it (#93). For CI runners: it changes the computer and needs an elevated prompt.

    python3 -I scripts/agent-computer-check.py <release binary> <key> <old> <new>

<release binary> is the size-optimized build, whose idle cost is measured. <old> and <new> are two
builds that trust the Ed25519 key in the PEM file <key>, <new> with version 0.0.1;
`scripts/agent-computer-check.sh` makes all three. The stand-in hub checks no client certificate;
`apps/agent/tests/hub.rs` runs the agent against the real one on Linux.
"""

import base64
import gzip
import hashlib
import json
import os
import pathlib
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NAME = "headquarter-agent"
DEVICE = "00000000-0000-4000-8000-000000000001"
SID = "S-1-5-80-871087501-1996672157-3821804642-1357960056-4111862939"
PROGRAM = pathlib.Path(os.environ["ProgramFiles"], NAME, f"{NAME}.exe")
DATA = pathlib.Path(os.environ["ProgramData"], NAME)
ARCH = {"AMD64": "x64", "ARM64": "arm64"}[os.environ["PROCESSOR_ARCHITECTURE"]]
# What the hub's owner shares. `net.dns` is left out, so a report that has it breaks consent.
SHARED = [
    "device.hostname",
    "device.kernel",
    "device.model",
    "device.os",
    "device.uptime",
    "health.cpu",
    "health.disk",
    "health.memory",
    "net.addresses",
    "apps.host39",
]


class Hub:
    """Answers like a hub with one active device, and keeps every message it gets."""

    def __init__(self, folder, port):
        self.address = f"127.0.0.1:{port}"
        self.received = []
        self.commands = []
        self.releases = {}
        key, certificate = folder / "hub.key", folder / "hub.crt"
        run("openssl", "genpkey", "-algorithm", "ed25519", "-out", key)
        run("openssl", "req", "-new", "-x509", "-key", key, "-out", certificate,
            "-subj", "/CN=hub", "-days", "1")  # fmt: skip
        public = subprocess.run(
            ["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"],
            check=True, capture_output=True,
        ).stdout  # fmt: skip
        self.pin = text64(hashlib.sha256(public).digest())
        self.settings = {
            "version": 1,
            "interval": 60,
            "wait": 45,
            "policy": {"fields": SHARED, "capabilities": ["agent.update"]},
            "pins": [self.pin],
        }
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        server = ThreadingHTTPServer(("127.0.0.1", port), self.handler())
        server.daemon_threads = True
        server.socket = context.wrap_socket(
            server.socket, server_side=True, do_handshake_on_connect=False
        )
        threading.Thread(target=server.serve_forever, daemon=True).start()

    def token(self):
        parts = [text64(secrets.token_bytes(9)), text64(secrets.token_bytes(16)), self.pin]
        return "hq1." + ".".join(parts)

    def handler(hub):
        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                if self.headers["Content-Encoding"] == "gzip":
                    body = gzip.decompress(body)
                message = json.loads(body or b"null")
                name = self.path.rsplit("/", 1)[-1]
                hub.received.append((name, message))
                answer = hub.answer(name, message)
                self.send_response(200 if answer is not None else 404)
                self.send_header("Content-Length", str(len(answer or b"")))
                self.end_headers()
                self.wfile.write(answer or b"")

            def log_message(self, *_):
                pass

        return Handler

    def answer(self, name, message):
        if name == "update":
            return self.releases.get((message["version"], message["file"]))
        body = {}
        if name == "enroll":
            body = {"device": DEVICE, "state": "active", "settings": self.settings}
        elif name == "settings":
            body = self.settings
        elif name == "poll":
            until = time.monotonic() + min(message.get("wait") or 45, 45)
            while time.monotonic() < until and not self.commands:
                time.sleep(0.1)
            commands = [self.commands.pop(0)] if self.commands else []
            body = {"state": "active", "settings": 1, "commands": commands}
        return json.dumps(body).encode()

    def wait(self, name, start=0, seconds=60, accept=lambda _: True):
        """The first message called `name` at or after index `start`."""
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            for kind, message in self.received[start:]:
                if kind == name and accept(message):
                    return message
            time.sleep(0.2)
        raise SystemExit(f"No {name} within {seconds} s\n{logs()}")

    def update(self, version, binary, key):
        """Publishes a release, tells the device to install it and returns the outcome."""
        file = f"{NAME}-{version}-{ARCH}.exe"
        manifest = json.dumps(
            {
                "name": NAME,
                "version": version,
                "artifacts": [
                    {
                        "file": file,
                        "kind": "exe",
                        "isa": {"x64": "x86_64", "arm64": "aarch64"}[ARCH],
                        "arch": ARCH,
                        "target": "test",
                        "sha256": hashlib.sha256(binary).hexdigest(),
                        "size": len(binary),
                    }
                ],
            }
        ).encode()
        self.releases[version, "release.json"] = manifest
        self.releases[version, "release.json.minisig"] = sign(key, manifest)
        self.releases[version, file] = binary
        command = str(uuid.uuid4())
        start = len(self.received)
        self.commands.append(
            {"id": command, "capability": "agent.update", "arguments": {"version": version}}
        )
        ours = lambda message: any(result["id"] == command for result in message["results"])
        results = self.wait("results", start, 120, ours)["results"]
        return next(result for result in results if result["id"] == command), start


def text64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def sign(key, data):
    """A minisign signature: Ed25519 over the BLAKE2b hash of `data`."""

    def signature(message):
        with tempfile.TemporaryDirectory() as folder:
            file = pathlib.Path(folder, "message")
            file.write_bytes(message)
            command = ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", file]
            return subprocess.run(command, check=True, capture_output=True).stdout

    first = signature(hashlib.blake2b(data).digest())
    comment = b"test"
    return b"untrusted comment: test\n%s\ntrusted comment: %s\n%s\n" % (
        base64.b64encode(b"ED" + b"hqtest00" + first),
        comment,
        base64.b64encode(signature(first + comment)),
    )


def run(*command, check=True):
    done = subprocess.run(
        [str(word) for word in command], capture_output=True, text=True, errors="replace"
    )
    if check and done.returncode != 0:
        raise SystemExit(f"{command} returned {done.returncode}\n{done.stdout}{done.stderr}\n{logs()}")
    return done.stdout


def powershell(script):
    return run("powershell", "-NoProfile", "-Command", "$ErrorActionPreference = 'Stop';" + script)


def logs():
    files = [DATA / "log" / "agent.log", DATA / "update.log"]
    return "\n".join(f"{file}:\n{file.read_text()}" for file in files if file.exists())


def expect(condition, message):
    if not condition:
        raise SystemExit(f"{message}\n{logs()}")
    print(f"ok: {message}")


def install(hub, binary):
    """Installs `binary`, allows updates in its config and enrolls."""
    print(run(binary, "install", "--hub", hub.address))
    config = DATA / "config.json"
    config.write_text(json.dumps({"hub": hub.address, "capabilities": ["agent.update"]}))
    token = pathlib.Path(tempfile.gettempdir(), "headquarter-token")
    token.write_text(hub.token())
    print(run(PROGRAM, "enroll", "--token-file", token))
    expect(not token.exists(), "the token file is gone after enrollment")


def check_access():
    # icacls names the accounts; the system's own names are English on the runners.
    for folder in [DATA, DATA / "state", DATA / "state" / "key.der", DATA / "updater"]:
        rules = json.loads(
            powershell(
                f"(Get-Acl '{folder}').GetAccessRules($true, $true, "
                "[Security.Principal.SecurityIdentifier]) | ForEach-Object "
                "{ @{ who = $_.IdentityReference.Value; may = [int]$_.FileSystemRights } } "
                "| ConvertTo-Json"
            )
        )
        who = {rule["who"] for rule in rules}
        expect(who == {"S-1-5-18", "S-1-5-32-544", SID}, f"only the agent and administrators open {folder}")
        writes = any(rule["who"] == SID and rule["may"] & 2 for rule in rules)
        expect(writes == ("state" in folder.parts), f"the agent's write access to {folder} is right")
    account = powershell(f"(Get-CimInstance Win32_Service -Filter \"Name='{NAME}'\").StartName")
    expect(account.strip().lower() == rf"nt service\{NAME}", "the service runs as its own account")


def cost():
    """Processor time, memory and threads of the idle agent over a minute."""
    script = (
        f"$p = Get-Process {NAME}; @{{ cpu = $p.TotalProcessorTime.TotalMilliseconds; "
        "memory = $p.WorkingSet64; private = $p.PrivateMemorySize64; threads = $p.Threads.Count } "
        "| ConvertTo-Json"
    )
    before = json.loads(powershell(script))
    time.sleep(60)
    after = json.loads(powershell(script))
    line = (
        f"Idle for 60 s with one report: {after['cpu'] - before['cpu']:.0f} ms of processor time, "
        f"{after['memory'] / 2**20:.1f} MiB working set, {after['private'] / 2**20:.1f} MiB private, "
        f"{after['threads']} threads"
    )
    print(line)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a") as file:
            file.write(f"{ARCH}: {line}\n\n")


def check_running(hub):
    powershell(f"Start-Service {NAME}")
    report = hub.wait("reports")
    values = report["samples"][0]["values"]
    print(json.dumps(values, indent=2))
    first = set(values)
    # A virtual machine may have no model; the first sample may come before processor time passed.
    expect(first <= set(SHARED), "the report has only shared fields")
    expect(set(SHARED) - first <= {"device.model", "health.cpu"}, "the report has every shared field")
    check_access()

    start = len(hub.received)
    powershell(f"Restart-Service {NAME}")
    hub.wait("capabilities", start)
    expect(True, "the agent is back after a restart")

    start = len(hub.received)
    run("taskkill", "/F", "/IM", f"{NAME}.exe")
    hub.wait("capabilities", start)
    expect(True, "Windows starts the agent again after a crash")


def check_updates(hub, key, new):
    result, start = hub.update("0.0.1", new.read_bytes(), key)
    print(result, logs())
    expect(result["outcome"] == "applied", "the agent updated itself")
    agent = hub.wait("capabilities", start)["agent"]
    expect(agent == "0.0.1", "the new version announced itself")
    # A file Windows cannot run: the new agent does not start and the updater goes back.
    result, _ = hub.update("0.0.2", b"not a program", key)
    print(result)
    expect(
        result["outcome"] == "failed" and "rolled back to 0.0.1" in result["reason"],
        "a release that does not start is rolled back",
    )
    expect("0.0.1" in run(PROGRAM, "--version"), "the previous program is in place")


def main():
    release, key, old, new = (pathlib.Path(argument).resolve() for argument in sys.argv[1:])
    folder = pathlib.Path(tempfile.mkdtemp())
    hub = Hub(folder, 38443)
    install(hub, release)
    check_running(hub)
    cost()
    # Installing over a running agent brings it back with the new program.
    start = len(hub.received)
    print(run(old, "install"))
    hub.wait("capabilities", start)
    expect(True, "installing again keeps the enrollment")
    check_updates(hub, key, new)
    print(run(PROGRAM, "uninstall"))
    gone = powershell("Get-Service headquarter-agent* | Measure-Object | ForEach-Object Count")
    expect(gone.strip() == "0", "both services are gone")
    shutil.rmtree(PROGRAM.parent)
    shutil.rmtree(DATA)


main()
