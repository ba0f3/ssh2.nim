#!/usr/bin/env python3
"""Mock SSH server for ssh2.nim integration tests.

Speaks just enough of the SSH protocol (via asyncssh) for the test
suite: password auth, a few canned exec commands, the SCP protocol
used by libssh2's scp_send/scp_recv, and SFTP.

SCP and SFTP are asyncssh's own implementations, rooted at --root, so
the mock never touches the real filesystem outside the given root.

Usage:
    python3 server.py --port 2223 --root /tmp/ssh2test-xxx --ready-file /tmp/ssh2test-xxx/ready
"""

import argparse
import asyncio
import datetime
import functools
import os
import sys

import asyncssh

USERNAME = "nim"
PASSWORD = "secret"

# Remote paths ending in SHORT_SCP advertise 4096 extra bytes in the SCP
# C header and then stop sending mid-stream (fault injection for
# bounded-EAGAIN / atomic-download regressions).
SHORT_SCP_SUFFIX = b"SHORT_SCP"
SHORT_SCP_EXTRA = 4096
NO_PERMS_PATH = b"/tmp/NO_PERMS"


def load_authorized_key(script_dir):
    """Public key blob (without comment) backing key-auth tests."""
    with open(os.path.join(script_dir, "testkey.pub")) as f:
        parts = f.read().split()
    return " ".join(parts[:2])


class MockServer(asyncssh.SSHServer):
    def __init__(self, authorized_key):
        self._authorized_key = authorized_key

    def password_auth_supported(self):
        return True

    # Only the fixed test credentials are accepted.
    def validate_password(self, username, password):
        return username == USERNAME and password == PASSWORD

    def public_key_auth_supported(self):
        return True

    def validate_public_key(self, username, key):
        if username != USERNAME:
            return False
        offered = key.export_public_key().decode()
        return " ".join(offered.split()[:2]) == self._authorized_key


def exec_output(cmd):
    if cmd == "uptime":
        return " 12:00:00 up 1 day,  1 user,  load average: 0.00\n", "", 0
    if cmd.startswith("echoerr "):
        return "", cmd[len("echoerr "):] + "\n", 0
    if cmd == "outerr":
        return "out line\n", "err line\n", 0
    if cmd.startswith("bigout"):
        rest = cmd[len("bigout"):].strip()
        try:
            n = int(rest) if rest else 65536
        except ValueError:
            return "mock: bad bigout size\n", "", 1
        n = max(0, min(n, 1024 * 1024))
        return "x" * n + "\n", "", 0
    if cmd.startswith("echo "):
        return cmd[len("echo "):] + "\n", "", 0
    if cmd.startswith("exit "):
        try:
            return "", "", int(cmd[len("exit "):].strip())
        except ValueError:
            return "", "mock: bad exit code\n", 1
    if cmd.startswith("date"):
        return datetime.datetime.now().strftime("%H:%M:%S.%f") + "\n", "", 0
    return "mock: unknown command: %s\n" % cmd, "", 127


async def handle_exec(stdin, stdout, stderr):
    """Stream-session handler for non-SCP exec commands."""
    cmd = stdin.channel.get_command() or ""
    out, err, code = exec_output(cmd)
    if out:
        stdout.write(out)
    if err:
        stderr.write(err)
    stdout.channel.exit(code)


class FaultInjectingSFTPServer(asyncssh.SFTPServer):
    """SFTP server with a deterministic read-failure path for tests.

    Opening /tmp/READ_ERROR succeeds, but any read on it fails, so
    clients must surface a transfer error instead of silent EOF.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._fail_read_handles = set()
        self._short_scp_handles = set()
        self._no_perms_handles = set()

    def open(self, path, pflags, attrs):
        handle = super().open(path, pflags, attrs)
        if path.endswith(b"READ_ERROR"):
            try:
                handle.fail_read = True
            except (AttributeError, TypeError):
                self._fail_read_handles.add(id(handle))
        if path.endswith(SHORT_SCP_SUFFIX):
            try:
                handle.short_scp = True
            except (AttributeError, TypeError):
                self._short_scp_handles.add(id(handle))
        if path == NO_PERMS_PATH or path.endswith(b"NO_PERMS"):
            self._no_perms_handles.add(id(handle))
        return handle

    async def read(self, file_obj, offset, size):
        if getattr(file_obj, "fail_read", False) or \
                id(file_obj) in self._fail_read_handles:
            raise asyncssh.SFTPError(asyncssh.FX_FAILURE,
                                     "injected read error")
        if getattr(file_obj, "short_scp", False) or \
                id(file_obj) in self._short_scp_handles:
            # Send the first block, then stall forever: the C header
            # advertises more bytes than the server ever delivers.
            if offset > 0:
                await asyncio.sleep(30)
        return super().read(file_obj, offset, size)

    def _no_perms_attrs(self, path, size=13):
        if path == NO_PERMS_PATH or path.endswith(b"NO_PERMS"):
            return asyncssh.SFTPAttrs(size=size, permissions=None)
        return None

    def stat(self, path):
        if path == NO_PERMS_PATH or path.endswith(b"NO_PERMS"):
            st = super().stat(path)
            return asyncssh.SFTPAttrs(size=st.st_size, permissions=None)
        result = super().stat(path)
        if path.endswith(SHORT_SCP_SUFFIX):
            # Return SFTPAttrs: rebuilding an os.stat_result would drop
            # the *_ns fields that asyncssh's SFTPAttrs.from_local needs.
            attrs = asyncssh.SFTPAttrs.from_local(result)
            attrs.size = (attrs.size or 0) + SHORT_SCP_EXTRA
            return attrs
        return result

    def fstat(self, file_obj):
        if id(file_obj) in self._no_perms_handles:
            st = super().fstat(file_obj)
            return asyncssh.SFTPAttrs(size=st.st_size, permissions=None)
        return super().fstat(file_obj)


async def run_server(port, root, script_dir):
    key = asyncssh.generate_private_key("ssh-rsa")
    await asyncssh.create_server(
        functools.partial(
            MockServer, load_authorized_key(script_dir)),
        "127.0.0.1",
        port,
        server_host_keys=[key],
        session_factory=handle_exec,
        sftp_factory=functools.partial(FaultInjectingSFTPServer,
                                       chroot=root),
        allow_scp=True,
    )


async def amain(port, root, script_dir, ready_file):
    await run_server(port, root, script_dir)
    with open(ready_file, "w") as f:
        f.write("ready\n")
    print(
        "mock sshd listening on 127.0.0.1:%d (root %s)" % (port, root),
        file=sys.stderr,
        flush=True,
    )
    # Serve until terminated. asyncio.run() (instead of a manually
    # fetched event loop) works on every supported Python, including
    # 3.14 where get_event_loop() with no running loop fails.
    await asyncio.Event().wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=2223)
    parser.add_argument("--root", required=True)
    parser.add_argument("--ready-file", required=True)
    args = parser.parse_args()

    os.makedirs(args.root, exist_ok=True)
    # The tests use /tmp/... remote paths; make sure the parent exists
    # inside the mock root so mkdir/put work like on a real machine.
    os.makedirs(os.path.join(args.root, "tmp"), exist_ok=True)
    asyncio.run(amain(args.port, args.root,
                      os.path.dirname(os.path.abspath(__file__)),
                      args.ready_file))


if __name__ == "__main__":
    main()
