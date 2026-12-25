#!/usr/bin/env python3
"""Installs the agent on this Windows computer (#93) or Mac (#91), runs it against a stand-in hub,
updates it and removes it. For CI runners: it changes the computer, and needs an elevated prompt
or root.

    python3 -I scripts/agent-computer-check.py <release> <key> <old> <new>

<release> is the size-optimized program or package, whose idle cost is measured. <old> and <new>
are two of them that trust the Ed25519 key in the PEM file <key>, <new> with version 0.0.1;
`scripts/agent-computer-check.sh` makes all three. The stand-in hub checks no client certificate;
`apps/agent/tests/hub.rs` runs the agent against the real one.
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


class Windows:
    kind = "exe"
    sid = "S-1-5-80-871087501-1996672157-3821804642-1357960056-4111862939"

    def __init__(self):
        self.program = pathlib.Path(os.environ["ProgramFiles"], NAME, f"{NAME}.exe")
        self.data = pathlib.Path(os.environ["ProgramData"], NAME)
        self.logs = [self.data / "log" / "agent.log", self.data / "update.log"]
        self.arch = {"AMD64": "x64", "ARM64": "arm64"}[os.environ["PROCESSOR_ARCHITECTURE"]]
        self.isa = {"x64": "x86_64", "arm64": "aarch64"}[self.arch]

    def install(self, program, hub):
        print(run(program, "install", "--hub", hub))

    def configure(self, text):
        (self.data / "config.json").write_text(text)

    def enroll(self, token):
        file = pathlib.Path(tempfile.gettempdir(), "headquarter-token")
        file.write_text(token)
        print(run(self.program, "enroll", "--token-file", file))
        return file

    def start(self):
        powershell(f"Start-Service {NAME}")

    def restart(self):
        powershell(f"Restart-Service {NAME}")

    def kill(self):
        run("taskkill", "/F", "/IM", f"{NAME}.exe")

    def check_access(self):
        state, updater = self.data / "state", self.data / "updater"
        for folder in [self.data, state, state / "key.der", updater]:
            rules = json.loads(
                powershell(
                    f"(Get-Acl '{folder}').GetAccessRules($true, $true, "
                    "[Security.Principal.SecurityIdentifier]) | ForEach-Object "
                    "{ @{ who = $_.IdentityReference.Value; may = [int]$_.FileSystemRights } } "
                    "| ConvertTo-Json"
                )
            )
            who = {rule["who"] for rule in rules}
            # The system, the administrators and the agent's account.
            expect(who == {"S-1-5-18", "S-1-5-32-544", self.sid}, f"{folder} is closed to users")
            writes = any(rule["who"] == self.sid and rule["may"] & 2 for rule in rules)
            expect(writes == ("state" in folder.parts), f"what the agent may write in {folder}")
        script = f"(Get-CimInstance Win32_Service -Filter \"Name='{NAME}'\").StartName"
        account = powershell(script).strip().lower()
        expect(account == rf"nt service\{NAME}", "the service runs as its own account")

    def usage(self):
        script = (
            f"$p = Get-Process {NAME}; @{{ cpu = $p.TotalProcessorTime.TotalMilliseconds; "
            "memory = $p.WorkingSet64 / 1MB; threads = $p.Threads.Count } | ConvertTo-Json"
        )
        return json.loads(powershell(script))

    def remove(self):
        print(run(self.program, "uninstall"))
        services = powershell(f"Get-Service {NAME}* | Measure-Object | ForEach-Object Count")
        expect(services.strip() == "0", "both services are gone")
        shutil.rmtree(self.program.parent)
        shutil.rmtree(self.data)


class Mac:
    kind = "pkg"
    user = f"_{NAME}"
    label = "system/com.host39.headquarter.agent"

    def __init__(self):
        self.program = pathlib.Path("/opt", NAME, "bin", NAME)
        self.data = pathlib.Path("/var/db", NAME)
        self.logs = [
            pathlib.Path("/var/log", NAME, "agent.log"),
            pathlib.Path(f"/var/log/{NAME}-update.log"),
            pathlib.Path("/var/log/install.log"),
        ]
        self.arch = os.uname().machine
        self.isa = {"x86_64": "x86_64", "arm64": "aarch64"}[self.arch]

    def install(self, package, _hub):
        print(run("installer", "-pkg", package, "-target", "/"))

    def configure(self, text):
        file = pathlib.Path("/etc", NAME, "config.json")
        # launchd starts a failed daemon again after ten seconds.
        time.sleep(15)
        log = logs()
        expect(log.count("agent.not-configured") == 1, "the agent waits quietly for its config")
        expect("ERROR" not in log, "neither daemon failed without a config")
        file.write_text(text)
        shutil.chown(file, "root", self.user)
        file.chmod(0o640)

    def enroll(self, token):
        file = self.data / "token"
        file.write_text(token)
        shutil.chown(file, self.user)
        print(run("sudo", "-u", self.user, self.program, "enroll", "--token-file", file))
        return file

    def start(self):
        run("launchctl", "kickstart", self.label)

    def restart(self):
        run("launchctl", "kickstart", "-k", self.label)

    def kill(self):
        run("kill", "-9", self.process())

    def process(self):
        return run("pgrep", "-u", self.user, "-x", NAME).strip()

    def check_access(self):
        def mode(path):
            return run("stat", "-f", "%Sp %Su", path).strip()

        for path, expected in {
            self.program: "-rwxr-xr-x root",
            f"/etc/{NAME}": "drwxr-x--- root",
            self.data: f"drwx------ {self.user}",
            self.data / "key.der": f"-rw------- {self.user}",
            f"{self.data}-update": "drwxr-xr-x root",
        }.items():
            expect(mode(path) == expected, f"{path} is {expected}")

    def plant(self):
        spool = self.data / "update"
        run("sudo", "-u", self.user, "rm", "-rf", spool)
        run("sudo", "-u", self.user, "ln", "-s", self.program.parent, spool)
        return spool

    def check_planted(self, spool):
        kept = run("stat", "-f", "%Sp %Su", self.program.parent).strip()
        expect(kept == "drwxr-xr-x root", "installing leaves the target of the link alone")
        spool.unlink()

    def usage(self):
        process = self.process()
        words = run("ps", "-o", "rss=,cputime=", "-p", process).split()
        minutes, seconds = words[1].rsplit(":", 1)
        cpu = (int(minutes.rsplit(":", 1)[-1]) * 60 + float(seconds)) * 1000
        threads = len(run("ps", "-M", "-p", process).splitlines()) - 1
        return {"cpu": cpu, "memory": int(words[0]) / 1024, "threads": threads}

    def remove(self):
        run(self.program.with_name("uninstall.sh"), "--purge")
        left = [self.program, self.data, pathlib.Path("/etc", NAME)]
        expect(not any(path.exists() for path in left), "the program and its data are gone")
        for label in [self.label, f"{self.label}.update"]:
            found = subprocess.run(["launchctl", "print", label], capture_output=True)
            expect(found.returncode != 0, f"{label} is gone")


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
            body = {
                "device": DEVICE,
                "state": "active",
                "read_only": False,
                "settings": self.settings,
            }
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

    def publish(self, version, program, key):
        """Puts a signed release with one program or package on the hub."""
        file = f"{NAME}-{version}-{COMPUTER.arch}.{COMPUTER.kind}"
        artifact = {
            "file": file,
            "kind": COMPUTER.kind,
            "isa": COMPUTER.isa,
            "arch": COMPUTER.arch,
            "target": "test",
            "sha256": hashlib.sha256(program).hexdigest(),
            "size": len(program),
        }
        manifest = {"name": NAME, "version": version, "artifacts": [artifact]}
        text = json.dumps(manifest).encode()
        self.releases[version, "release.json"] = text
        self.releases[version, "release.json.minisig"] = sign(key, text)
        self.releases[version, file] = program

    def update(self, version):
        """Tells the device to install a release and returns the outcome."""
        command = str(uuid.uuid4())
        start = len(self.received)
        self.commands.append(
            {"id": command, "capability": "agent.update", "arguments": {"version": version}}
        )

        def ours(message):
            return any(result["id"] == command for result in message["results"])

        results = self.wait("results", start, 180, ours)["results"]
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
    texts = {file: file.read_text(errors="replace") for file in COMPUTER.logs if file.exists()}
    return "\n".join(f"{file}:\n{text[-8000:]}" for file, text in texts.items())


def expect(condition, message):
    if not condition:
        raise SystemExit(f"Not true: {message}\n{logs()}")
    print(f"ok: {message}", flush=True)


def cost():
    """Processor time, memory and threads of the idle agent over a minute."""
    before = COMPUTER.usage()
    time.sleep(60)
    after = COMPUTER.usage()
    line = (
        f"{COMPUTER.kind} {COMPUTER.arch}, idle for 60 s: "
        f"{after['cpu'] - before['cpu']:.0f} ms of processor time, "
        f"{after['memory']:.1f} MiB resident, {after['threads']} threads"
    )
    print(line, flush=True)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a") as file:
            file.write(f"{line}\n\n")


def check_running(hub):
    COMPUTER.start()
    values = hub.wait("reports")["samples"][0]["values"]
    print(json.dumps(values, indent=2))
    first = set(values)
    expect(first <= set(SHARED), "the report has only shared fields")
    # A virtual machine may have no model; the first sample may come before processor time passed.
    missing = set(SHARED) - first - {"device.model", "health.cpu"}
    expect(not missing, f"the report has every shared field but {missing or 'none'}")
    COMPUTER.check_access()

    start = len(hub.received)
    COMPUTER.restart()
    hub.wait("capabilities", start)
    expect(True, "the agent is back after a restart")

    start = len(hub.received)
    COMPUTER.kill()
    hub.wait("capabilities", start)
    expect(True, "the system starts the agent again after a crash")


def check_updates(hub, key, old, new):
    hub.publish("0.0.0", old.read_bytes(), key)
    hub.publish("0.0.1", new.read_bytes(), key)
    hub.publish("0.0.2", b"not a program", key)
    result, start = hub.update("0.0.1")
    print(result, logs())
    expect(result["outcome"] == "applied", "the agent updated itself")
    agent = hub.wait("capabilities", start)["agent"]
    expect(agent == "0.0.1", "the new version announced itself")
    # A file the system can neither run nor install: the updater goes back at once.
    result, _ = hub.update("0.0.2")
    print(result)
    expect(
        result["outcome"] == "failed" and "rolled back to 0.0.1" in result["reason"],
        "a release that does not install is rolled back",
    )
    expect("0.0.1" in run(COMPUTER.program, "--version"), "the previous program is in place")


def main():
    release, key, old, new = (pathlib.Path(argument).resolve() for argument in sys.argv[1:])
    hub = Hub(pathlib.Path(tempfile.mkdtemp()), 38443)
    COMPUTER.install(release, hub.address)
    COMPUTER.configure(json.dumps({"hub": hub.address, "capabilities": ["agent.update"]}))
    token = COMPUTER.enroll(hub.token())
    expect(not token.exists(), "the token file is gone after enrollment")
    check_running(hub)
    cost()
    # Installing over a running agent brings it back with the new program.
    # On a Mac the agent's account has put a link to the program's folder where its spool goes.
    spool = COMPUTER.plant() if isinstance(COMPUTER, Mac) else None
    start = len(hub.received)
    COMPUTER.install(old, hub.address)
    hub.wait("capabilities", start)
    expect(True, "installing again keeps the enrollment")
    if spool:
        COMPUTER.check_planted(spool)
    check_updates(hub, key, old, new)
    COMPUTER.remove()


COMPUTER = Windows() if os.name == "nt" else Mac()
if isinstance(COMPUTER, Mac):
    SHARED.append("health.load")
main()
