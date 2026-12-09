## Edge-case / bug-probing tests for ssh2 (mock-backed).
##
## Tests-first pass: these probes assert *desired* behavior. Several are
## expected to FAIL against the current implementation - each failure is
## a bug to fix later. No `src/` changes in this pass; only this file and
## `tests/mock_sshd/server.py` (new `echoerr`/`outerr`/`bigout` commands).
##
## Run: `nim c -r tests/test_edgecases.nim`
## Like the other integration tests, targets the mock by default and an
## external sshd with SSH2_TEST_INTEGRATION=1.

import asyncdispatch, os, sequtils, strutils
import ssh2
import ssh2/scp
import ssh2/sftp
import mock_server

var failures: seq[string] = @[]

template probe(name: string, body: untyped) =
  try:
    body
    echo "PASS: ", name
  except Exception as e:
    let msg = "FAIL: " & name & " -- " & e.msg
    echo msg
    failures.add(msg)

# ---------------- offline unit probes (no server) ----------------

proc runUnitProbes() =
  # shellQuote: leading dash must be quoted, otherwise `scp -t -evil`
  # parses as flags.
  probe("shellQuote leaves safe paths alone"):
    doAssert shellQuote("/tmp/LICENSE") == "/tmp/LICENSE"
  probe("shellQuote quotes spaces"):
    doAssert shellQuote("/tmp/space name.txt") == "'/tmp/space name.txt'"
  probe("shellQuote quotes leading dash"):
    # Currently returns "-evil" unquoted -> BUG.
    doAssert shellQuote("-evil") == "'-evil'"
    doAssert shellQuote("/tmp/-dash.txt") == "'/tmp/-dash.txt'"
    doAssert shellQuote("--help") == "'--help'"
  probe("shellQuote quotes shell metachars"):
    doAssert shellQuote("/tmp/a;b") == "'/tmp/a;b'"
    doAssert shellQuote("$HOME/x") == "'$HOME/x'"
    doAssert shellQuote("a*b") == "'a*b'"
    doAssert shellQuote("`id`") == "'`id`'"
    doAssert shellQuote("/tmp/o'clock") == "'/tmp/o'\"'\"'clock'"
  # scpHeaderSize: mode must be validated, not just prefix "C".
  probe("scpHeaderSize accepts valid headers"):
    doAssert scpHeaderSize("C0644 1065 LICENSE\n", "/tmp/x") == 1065
    doAssert scpHeaderSize("C0644 0 empty\n", "/tmp/x") == 0
  probe("scpHeaderSize rejects negative sizes"):
    var raised = false
    try:
      discard scpHeaderSize("C0644 -5 evil\n", "/tmp/x")
    except SSHException:
      raised = true
    doAssert raised, "negative size accepted"
  probe("scpHeaderSize rejects non-numeric modes"):
    # Currently accepted (only checks startsWith "C") -> BUG.
    var raised = false
    try:
      discard scpHeaderSize("CABC 5 file\n", "/tmp/x")
    except SSHException:
      raised = true
    doAssert raised, "CABC accepted"
  probe("scpHeaderSize rejects bare C without mode"):
    var raised = false
    try:
      discard scpHeaderSize("C 5 file\n", "/tmp/x")
    except SSHException:
      raised = true
    doAssert raised, "'C 5 file' accepted"
  probe("scpHeaderSize rejects directory headers"):
    var raised = false
    try:
      discard scpHeaderSize("D0755 0 somedir\n", "/tmp/x")
    except SSHException:
      raised = true
    doAssert raised, "D header accepted"
  probe("scpHeaderSize rejects short headers"):
    var raised = false
    try:
      discard scpHeaderSize("C0644 5\n", "/tmp/x")
    except SSHException:
      raised = true
    doAssert raised, "short header accepted"

# ---------------- integration probes ----------------

proc runAuthProbes(host: string, port: Port) {.async.} =
  probe("auth wrong password raises AuthenticationException"):
    var c = newSSHClient()
    try:
      await c.connect(host, "nim", port, password = "wrong")
      raise newException(AssertionDefect, "connect with wrong password succeeded")
    except AuthenticationException:
      discard
    finally:
      c.disconnect()
  probe("auth wrong user raises AuthenticationException"):
    var c = newSSHClient()
    try:
      await c.connect(host, "nosuchuser", port, password = "secret")
      raise newException(AssertionDefect, "connect with wrong user succeeded")
    except AuthenticationException:
      discard
    finally:
      c.disconnect()
  probe("auth missing key file raises"):
    var c = newSSHClient()
    var raised = false
    try:
      await c.connect(host, "nim", port, privKey = "definitely-missing-key-ssh2-test")
    except CatchableError:
      raised = true
    finally:
      c.disconnect()
    doAssert raised, "missing key file did not raise"
  probe("connect to closed port raises and disconnect stays safe"):
    var c = newSSHClient()
    var raised = false
    try:
      await c.connect("127.0.0.1", "nim", Port(9), password = "x")
    except CatchableError:
      raised = true
    c.disconnect() # must not crash after failed connect
    c.disconnect()
    doAssert raised, "connect to closed port did not raise"

proc runExecProbes(host: string, port: Port, user, password: string) {.async.} =
  var client = newSSHClient()
  defer: client.disconnect()
  await client.connect(host, user, port, password = password)
  probe("exec exit codes propagate"):
    let (_, _, c0) = await client.execCommand("exit 0")
    doAssert c0 == 0, "exit 0 gave " & $c0
    let (_, _, c3) = await client.execCommand("exit 3")
    doAssert c3 == 3, "exit 3 gave " & $c3
    let (_, _, c127) = await client.execCommand("no-such-command-ssh2-test")
    doAssert c127 == 127, "unknown gave " & $c127
  probe("exec stderr is captured"):
    let (outp, errp, code) = await client.execCommand("echoerr hello-err")
    doAssert code == 0, "echoerr exit=" & $code
    doAssert outp == "", "echoerr stdout=" & outp.repr
    doAssert errp == "hello-err\n", "echoerr stderr=" & errp.repr
  probe("exec stdout+stderr together"):
    let (outp, errp, code) = await client.execCommand("outerr")
    doAssert code == 0
    doAssert outp == "out line\n", "out=" & outp.repr
    doAssert errp == "err line\n", "err=" & errp.repr
  probe("exec large output roundtrips"):
    let (outp, errp, code) = await client.execCommand("bigout 131072")
    doAssert code == 0, "bigout exit=" & $code & " err=" & errp.repr
    doAssert outp.len == 131072 + 1, "bigout len=" & $outp.len
    doAssert outp[^1] == '\n'
  probe("exec repeated failures keep session usable"):
    for i in 0 ..< 5:
      let (_, _, c) = await client.execCommand("no-such-command-ssh2-test")
      doAssert c == 127, "iter " & $i & " gave " & $c
    let (outp, _, c) = await client.execCommand("echo after-failures")
    doAssert c == 0 and outp == "after-failures\n", "session wedged: " & outp.repr

proc runSftpProbes(host: string, port: Port, user, password,
                   localDir: string) {.async.} =
  var client = newSSHClient()
  defer: client.disconnect()
  await client.connect(host, user, port, password = password)
  var sftp = client.initSFTPClient()
  defer: sftp.close()

  probe("sftp spaces in remote path"):
    await sftp.put("LICENSE", "/tmp/space edge.txt")
    await sftp.get("/tmp/space edge.txt", localDir / "space-edge-back")
    doAssert readFile("LICENSE") == readFile(localDir / "space-edge-back")
    sftp.unlink("/tmp/space edge.txt")

  probe("sftp empty file roundtrip"):
    writeFile(localDir / "empty-local", "")
    await sftp.put(localDir / "empty-local", "/tmp/empty-edge")
    await sftp.get("/tmp/empty-edge", localDir / "empty-back")
    doAssert readFile(localDir / "empty-back") == ""
    sftp.unlink("/tmp/empty-edge")

  probe("sftp binary roundtrip incl NUL"):
    var binStr = newString(512)
    for i in 0 ..< 512:
      binStr[i] = char(i mod 256)
    writeFile(localDir / "bin-local", binStr)
    await sftp.put(localDir / "bin-local", "/tmp/bin-edge")
    await sftp.get("/tmp/bin-edge", localDir / "bin-back")
    doAssert readFile(localDir / "bin-back") == binStr, "binary mismatch"
    sftp.unlink("/tmp/bin-edge")

  probe("sftp buffer boundary sizes"):
    for n in [1023, 1024, 1025]:
      writeFile(localDir / "bound-local", 'b'.repeat(n))
      await sftp.put(localDir / "bound-local", "/tmp/bound-edge")
      await sftp.get("/tmp/bound-edge", localDir / "bound-back")
      doAssert readFile(localDir / "bound-back").len == n, "n=" & $n
    sftp.unlink("/tmp/bound-edge")

  probe("sftp get missing remote raises, no local file"):
    let lp = localDir / "should-not-exist-sftp"
    if fileExists(lp): removeFile(lp)
    var raised = false
    try:
      await sftp.get("/tmp/definitely-missing-ssh2-test", lp)
    except SSHException:
      raised = true
    doAssert raised, "get missing did not raise"
    doAssert not fileExists(lp), "failed get left a local file"

  probe("sftp put to missing remote dir raises"):
    var raised = false
    try:
      await sftp.put("LICENSE", "/no-such-dir-ssh2-test/file")
    except SSHException:
      raised = true
    doAssert raised, "put to missing dir did not raise"

  probe("sftp mkdir existing raises"):
    # wait() discards mkdir rc -> currently does NOT raise -> BUG.
    sftp.mkdir("/tmp/mkdir-edge")
    var raised = false
    try:
      sftp.mkdir("/tmp/mkdir-edge")
    except SSHException:
      raised = true
    if useExternalSsh():
      try: sftp.rmdir("/tmp/mkdir-edge")
      except CatchableError: discard
    else:
      try: removeDir(localDir / "tmp" / "mkdir-edge")
      except CatchableError: discard
    doAssert raised, "mkdir existing did not raise"

  probe("sftp unlink missing raises"):
    var raised = false
    try:
      sftp.unlink("/tmp/definitely-missing-ssh2-test")
    except SSHException:
      raised = true
    doAssert raised, "unlink missing did not raise"

  probe("sftp rmdir non-empty raises"):
    # Set up via local FS (mock.root == localDir) to isolate rmdir logic
    # from the mkdir-permissions bug: SFTP mkdir currently creates
    # unusable 0255 dirs.
    if useExternalSsh():
      # External sshd: no local-FS access to server root; best effort.
      sftp.mkdir("/tmp/nonempty-edge")
      await sftp.put("LICENSE", "/tmp/nonempty-edge/f")
    else:
      createDir(localDir / "tmp" / "nonempty-edge")
      writeFile(localDir / "tmp" / "nonempty-edge" / "f", "x")
    var raised = false
    try:
      sftp.rmdir("/tmp/nonempty-edge")
    except SSHException:
      raised = true
    if useExternalSsh():
      try: sftp.unlink("/tmp/nonempty-edge/f")
      except CatchableError: discard
      try: sftp.rmdir("/tmp/nonempty-edge")
      except CatchableError: discard
    else:
      try: removeFile(localDir / "tmp" / "nonempty-edge" / "f")
      except CatchableError: discard
      try: removeDir(localDir / "tmp" / "nonempty-edge")
      except CatchableError: discard
    doAssert raised, "rmdir non-empty did not raise"

  probe("sftp rename roundtrip + missing source raises"):
    await sftp.put("LICENSE", "/tmp/rename-src")
    await sftp.rename("/tmp/rename-src", "/tmp/rename-dst")
    await sftp.get("/tmp/rename-dst", localDir / "rename-back")
    doAssert readFile("LICENSE") == readFile(localDir / "rename-back")
    sftp.unlink("/tmp/rename-dst")
    var raised = false
    try:
      await sftp.rename("/tmp/definitely-missing-ssh2-test", "/tmp/rename-dst2")
    except SSHException:
      raised = true
    doAssert raised, "rename missing did not raise"

  probe("sftp dir missing path raises"):
    var raised = false
    try:
      discard await sftp.dir("/no-such-dir-ssh2-test")
    except SSHException:
      raised = true
    doAssert raised, "dir missing did not raise"

  probe("sftp mkdir creates usable dir"):
    # Focused mkdir test: dir created via SFTP must be listable and
    # writable. Currently FAILS (0255 perms from decimal/octal mixup).
    sftp.mkdir("/tmp/mkdir-usable-edge")
    try:
      discard await sftp.dir("/tmp/mkdir-usable-edge")
    except SSHException as e:
      raise newException(AssertionDefect, "dir of SFTP-mkdir dir failed: " & e.msg)
    try:
      await sftp.put("LICENSE", "/tmp/mkdir-usable-edge/f")
      await sftp.get("/tmp/mkdir-usable-edge/f", localDir / "mkdir-usable-back")
      doAssert readFile("LICENSE") == readFile(localDir / "mkdir-usable-back")
    finally:
      if not useExternalSsh():
        # SFTP unlink/rmdir may themselves swallow errors; clean via OS.
        try: removeFile(localDir / "tmp" / "mkdir-usable-edge" / "f")
        except CatchableError: discard
        try: removeDir(localDir / "tmp" / "mkdir-usable-edge")
        except CatchableError: discard
      else:
        try: sftp.unlink("/tmp/mkdir-usable-edge/f")
        except CatchableError: discard
        try: sftp.rmdir("/tmp/mkdir-usable-edge")
        except CatchableError: discard

  probe("sftp dir empty dir works"):
    # OS-created empty dir isolates dir() logic from the mkdir bug.
    if useExternalSsh():
      sftp.mkdir("/tmp/empty-dir-edge")
    else:
      createDir(localDir / "tmp" / "empty-dir-edge")
    let files = await sftp.dir("/tmp/empty-dir-edge")
    # mock may list . and ..; just assert no crash and LICENSE absent
    doAssert not files.anyIt(it.name == "LICENSE"), "unexpected: " & $files
    if useExternalSsh():
      sftp.rmdir("/tmp/empty-dir-edge")
    else:
      # SFTP rmdir swallows errors; clean via OS to avoid debris.
      try: removeDir(localDir / "tmp" / "empty-dir-edge")
      except CatchableError: discard

  probe("sftp iterator early break keeps session usable"):
    for i in 0 ..< 100:
      for item in sftp.items("/tmp"):
        discard item.name
        break
    let files = await sftp.dir("/tmp")
    doAssert files.len >= 0, "dir after breaks failed"

  probe("sftp double close is safe"):
    var s2 = client.initSFTPClient()
    s2.close()
    s2.close()
    # session still usable for a fresh client
    var s3 = client.initSFTPClient()
    defer: s3.close()
    discard await s3.dir("/tmp")

proc runScpProbes(host: string, port: Port, user, password,
                  localDir: string) {.async.} =
  var client = newSSHClient()
  defer: client.disconnect()
  await client.connect(host, user, port, password = password)
  let scp = client.initSCPClient()

  probe("scp empty file roundtrip"):
    writeFile(localDir / "scp-empty", "")
    await scp.uploadFile(localDir / "scp-empty", "/tmp/scp-empty-edge")
    await scp.downloadFile("/tmp/scp-empty-edge", localDir / "scp-empty-back")
    doAssert readFile(localDir / "scp-empty-back") == ""

  probe("scp binary roundtrip incl NUL"):
    var binStr = newString(5000)
    for i in 0 ..< binStr.len:
      binStr[i] = char((i * 7) mod 256)
    writeFile(localDir / "scp-bin", binStr)
    await scp.uploadFile(localDir / "scp-bin", "/tmp/scp-bin-edge")
    await scp.downloadFile("/tmp/scp-bin-edge", localDir / "scp-bin-back")
    doAssert readFile(localDir / "scp-bin-back") == binStr, "scp binary mismatch"

  probe("scp filename with quote roundtrip"):
    await scp.uploadFile("LICENSE", "/tmp/o'clock.txt")
    await scp.downloadFile("/tmp/o'clock.txt", localDir / "scp-quote-back")
    doAssert readFile("LICENSE") == readFile(localDir / "scp-quote-back")

  probe("scp leading-dash filename roundtrip"):
    # Absolute dash path survives (arg starts with '/'); bare relative
    # "-..." is parsed as flags unless quoted -> BUG (unit level).
    await scp.uploadFile("LICENSE", "/tmp/-dash.txt")
    await scp.downloadFile("/tmp/-dash.txt", localDir / "scp-dash-back")
    doAssert readFile("LICENSE") == readFile(localDir / "scp-dash-back")

  probe("scp bare leading-dash filename roundtrip"):
    await scp.uploadFile("LICENSE", "-dash-edge.txt")
    await scp.downloadFile("-dash-edge.txt", localDir / "scp-baredash-back")
    doAssert readFile("LICENSE") == readFile(localDir / "scp-baredash-back")

  probe("scp upload to missing remote dir raises"):
    var raised = false
    try:
      await scp.uploadFile("LICENSE", "/no-such-dir-ssh2-test/file")
    except SSHException:
      raised = true
    doAssert raised, "upload to missing dir did not raise"

  probe("scp download missing remote raises, no local file"):
    let lp = localDir / "scp-should-not-exist"
    if fileExists(lp): removeFile(lp)
    var raised = false
    try:
      await scp.downloadFile("/tmp/definitely-missing-ssh2-test", lp)
    except SSHException:
      raised = true
    doAssert raised, "download missing did not raise"
    doAssert not fileExists(lp), "failed download left a local file"

  probe("scp download to missing local dir raises, session survives"):
    var raised = false
    try:
      await scp.downloadFile("/tmp/scp-bin-edge", localDir / "no-such-subdir/x")
    except CatchableError:
      raised = true
    doAssert raised, "download to missing local dir did not raise"
    # session must still work
    await scp.downloadFile("/tmp/scp-bin-edge", localDir / "scp-after-localfail")
    doAssert readFile(localDir / "scp-bin") == readFile(localDir / "scp-after-localfail")

proc runAll(host: string, port: Port, user, password, localDir: string) {.async.} =
  runUnitProbes()
  await runAuthProbes(host, port)
  await runExecProbes(host, port, user, password)
  await runSftpProbes(host, port, user, password, localDir)
  await runScpProbes(host, port, user, password, localDir)

proc runMock() =
  var mock: MockServer
  try:
    mock = startMockServer()
  except MockServerUnavailable as e:
    handleMockUnavailable("test_edgecases", e)
  try:
    waitFor runAll("127.0.0.1", mock.port, MockUser, MockPassword, mock.root)
  finally:
    stopMockServer(mock)
  echo "----"
  if failures.len > 0:
    echo failures.len, " FAILURES:"
    for f in failures:
      echo f
    quit 1
  else:
    echo "all edge probes passed"

proc runExternal() =
  let localDir = getTempDir() / "ssh2edge-ext"
  createDir(localDir)
  try:
    waitFor runAll(
      getEnv("SSH2_TEST_HOST", "127.0.0.1"),
      Port(parseInt(getEnv("SSH2_TEST_PORT", "2222"))),
      getEnv("SSH2_TEST_USER", "nim"),
      getEnv("SSH2_TEST_PASSWORD", "secret"),
      localDir)
  finally:
    try: removeDir(localDir)
    except CatchableError: discard
  echo "----"
  if failures.len > 0:
    echo failures.len, " FAILURES:"
    for f in failures:
      echo f
    quit 1
  else:
    echo "all edge probes passed"

when isMainModule:
  if useExternalSsh():
    runExternal()
  else:
    runMock()
