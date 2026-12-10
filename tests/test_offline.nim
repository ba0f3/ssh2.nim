## Offline unit tests for ssh2.
##
## These tests run without a live SSH server (`nimble test` must pass
## on a bare checkout). Live integration tests (test_exec, test_scp,
## test_sftp, ...) are gated behind SSH2_TEST_INTEGRATION=1 and skip
## gracefully when the variable is not set.
##
## NOTE: this file uses `import ssh2` for all ssh2 symbols (client,
## `initSCPClient`, `SFTPClient`, `SftpAttributes`, exceptions) plus
## `asyncdispatch` for `{.async.}`, `Future`, `waitFor` and `Port`.

import std/unittest
import std/asyncdispatch
import std/nativesockets
import std/os
import std/osproc
import std/random
import std/strutils
import std/times
import ssh2
import mock_server

suite "scp protocol helpers (no server)":
  test "shellQuote leaves safe paths alone":
    check shellQuote("/tmp/LICENSE") == "/tmp/LICENSE"
    check shellQuote("a-b_c.d+e,f:g@h") == "a-b_c.d+e,f:g@h"

  test "shellQuote quotes spaces and metacharacters":
    check shellQuote("/tmp/space name.txt") == "'/tmp/space name.txt'"
    check shellQuote("") == "''"
    check shellQuote("/tmp/o'clock") == "'/tmp/o'\"'\"'clock'"
    check shellQuote("/tmp/a;b") == "'/tmp/a;b'"

  test "scpHeaderSize accepts valid headers":
    check scpHeaderSize("C0644 1065 LICENSE\n", "/tmp/x") == 1065
    check scpHeaderSize("C0644 0 empty\n", "/tmp/x") == 0

  test "scpHeaderSize parses sizes beyond 2 GiB as int64":
    check scpHeaderSize("C0644 3221225472 big\n", "/tmp/x") is int64
    check scpHeaderSize("C0644 3221225472 big\n", "/tmp/x") == 3221225472'i64

  test "scpHeaderSize rejects negative sizes":
    expect SSHException:
      discard scpHeaderSize("C0644 -5 evil\n", "/tmp/x")

  test "scpHeaderSize rejects garbage":
    expect SSHException:
      discard scpHeaderSize("C0644 nope name\n", "/tmp/x")
    expect SSHException:
      discard scpHeaderSize("garbage\n", "/tmp/x")
    expect SSHException:
      discard scpHeaderSize("", "/tmp/x")
    expect SSHException:
      discard scpHeaderSize("\x01scp: nope\n", "/tmp/x")

  test "scpHeaderSize rejects overlong headers":
    expect SSHException:
      discard scpHeaderSize("C0644 5 " & 'x'.repeat(5000) & "\n", "/tmp/x")

suite "mock helper (no server)":
  test "handleMockUnavailable raises in strict mode":
    putEnv("SSH2_TEST_REQUIRE_MOCK", "1")
    var raised = false
    try:
      handleMockUnavailable("test_x",
        newException(MockServerUnavailable, "boom"))
    except MockServerUnavailable:
      raised = true
    finally:
      delEnv("SSH2_TEST_REQUIRE_MOCK")
    check raised

  test "terminate-before-drain returns promptly on a stuck child":
    # Regression test: draining a live child's output blocks until EOF,
    # so the child must be stopped before its output is read.
    var python = ""
    try:
      python = findPython()
    except MockServerUnavailable:
      skip()
    if python != "":
      var p = startProcess(python,
        args = @["-c", "import time; time.sleep(120)"],
        options = {poUsePath})
      let t0 = epochTime()
      discard terminateAndDrain(p)
      let dt = epochTime() - t0
      check not p.running()
      p.close()
      check dt < 20.0

suite "scp/sftp re-exports":
  test "asyncdispatch works alongside ssh2":
    # Future, waitFor, Port and the async pragma come from the re-export.
    proc helper(): Future[int] {.async.} =
      return 42
    check waitFor(helper()) == 42
    check Port(22) == Port(22)

  test "scp/sftp constructors resolve via ssh2":
    let client = newSSHClient()
    defer: client.disconnect()
    let scp = client.initSCPClient()
    check scp.session == client.session
    var sftp = SFTPClient(session: client.session, socket: client.socket)
    sftp.close()

  test "libssh2 types resolve via ssh2's sftp re-export":
    var attrs: SftpAttributes
    check attrs.filesize == 0

suite "client lifecycle (no server)":
  test "sshIoTimeoutMs defaults to 30s and is configurable":
    check sshIoTimeoutMs == 30_000
    let original = sshIoTimeoutMs
    try:
      sshIoTimeoutMs = 500
      check sshIoTimeoutMs == 500
    finally:
      sshIoTimeoutMs = original

  test "newSSHClient initializes and disconnect is safe":
    let client = newSSHClient()
    check client != nil
    check client.ownsLibRef
    client.disconnect()
    check not client.ownsLibRef
    # disconnect must be idempotent and nil-safe, and must not release
    # the libssh2 reference twice
    client.disconnect()
    check not client.ownsLibRef

  test "disconnect on fresh client does not crash":
    var client = newSSHClient()
    client.disconnect()
    check client.session == nil
    check client.socket == nil
    check not client.ownsLibRef

  test "two clients hold independent libssh2 references":
    let a = newSSHClient()
    let b = newSSHClient()
    check a.ownsLibRef and b.ownsLibRef
    a.disconnect()
    check not a.ownsLibRef
    check b.ownsLibRef
    b.disconnect()
    check not b.ownsLibRef

  test "randomized repeat disconnects stay balanced":
    var clients: seq[SSHClient] = @[]
    for _ in 0 ..< 6:
      clients.add(newSSHClient())
    var rng = initRand(0x5EED)
    for _ in 0 ..< 200:
      clients[rng.rand(clients.len - 1)].disconnect()
    for c in clients:
      check not c.ownsLibRef
      check c.session == nil
      check c.socket == nil

  test "initSCPClient wires session and socket through":
    let client = newSSHClient()
    defer: client.disconnect()
    let scp = client.initSCPClient()
    check scp.session == client.session
    check scp.socket == client.socket

suite "exception hierarchy":
  test "auth and file-not-found errors are SSHExceptions (IOError)":
    check AuthenticationException is SSHException
    check FileNotFoundException is SSHException
    check SSHException is IOError

  test "raising AuthenticationException can be caught as SSHException":
    expect SSHException:
      raise newException(AuthenticationException, "bad creds")

  test "raising FileNotFoundException can be caught as SSHException":
    expect SSHException:
      raise newException(FileNotFoundException, "no such file")

suite "offline failure paths (no server)":
  test "SCP upload of missing local file raises FileNotFoundException":
    let client = newSSHClient()
    defer: client.disconnect()
    let scp = client.initSCPClient()
    expect FileNotFoundException:
      waitFor scp.uploadFile(
        "definitely-missing-file-ssh2-test.txt", "/tmp/should-not-exist")

  test "SFTP put of missing local file raises FileNotFoundException":
    let client = newSSHClient()
    defer: client.disconnect()
    var sftp = SFTPClient(session: client.session, socket: client.socket)
    expect FileNotFoundException:
      waitFor sftp.put(
        "definitely-missing-file-ssh2-test.txt", "/tmp/should-not-exist")

  test "SFTP close on empty client is safe":
    var sftp = SFTPClient()
    sftp.close()
    check sftp.sftp_session == nil
