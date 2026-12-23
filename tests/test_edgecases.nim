## Edge-case / regression tests for ssh2 (mock-backed).
##
## Offline unit probes plus integration probes that exercise failure
## paths against the mock SSH server (tests/mock_sshd/server.py).
##
## Run: `nim c -r tests/test_edgecases.nim`
## Like the other integration tests, targets the mock by default and an
## external sshd with SSH2_TEST_INTEGRATION=1.

import asyncdispatch, os, sequtils, strutils, times
when defined(posix):
  import posix
import ssh2
import ssh2/scp
import ssh2/sftp
import ssh2/private/utils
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

proc assertNoPartFiles(localDir: string) =
  let parts = toSeq(walkFiles(localDir / "*.part.*"))
  doAssert parts.len == 0, "leftover temp files: " & $parts

proc openFdCount(): int =
  ## Linux-only FD count; -1 elsewhere (used to detect connection leaks).
  when defined(linux):
    result = toSeq(walkDir("/proc/self/fd")).len
  else:
    result = -1

proc ensureTwoTmpEntries(sftp: SFTPClient, localDir: string) {.async.} =
  if useExternalSsh():
    await sftp.put("LICENSE", "/tmp/edge-iter-a")
    await sftp.put("LICENSE", "/tmp/edge-iter-b")
  else:
    writeFile(localDir / "tmp" / "edge-iter-a", "a")
    writeFile(localDir / "tmp" / "edge-iter-b", "b")

proc countTmpEntries(sftp: SFTPClient): int =
  for _ in sftp.items("/tmp"):
    inc result

# ---------------- offline unit probes (no server) ----------------

proc runUnitProbes() =
  # shellQuote: leading dash must be quoted, otherwise `scp -t -evil`
  # parses as flags.
  probe("shellQuote leaves safe paths alone"):
    doAssert shellQuote("/tmp/LICENSE") == "/tmp/LICENSE"
  probe("shellQuote quotes spaces"):
    doAssert shellQuote("/tmp/space name.txt") == "'/tmp/space name.txt'"
  probe("shellQuote quotes leading dash"):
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
  probe("scpHeaderMode parses octal mode"):
    doAssert scpHeaderMode("C0644 1065 LICENSE\n", "/tmp/x") == 0o644
    doAssert scpHeaderMode("C0600 3 f\n", "/tmp/x") == 0o600
    doAssert scpHeaderMode("C0755 0 d\n", "/tmp/x") == 0o755
  probe("modeToPermissions maps mode bits"):
    doAssert modeToPermissions(0o640) == {fpUserRead, fpUserWrite, fpGroupRead}
    doAssert modeToPermissions(0o600) == {fpUserRead, fpUserWrite}
    doAssert modeToPermissions(0o755) == {fpUserRead, fpUserWrite, fpUserExec,
      fpGroupRead, fpGroupExec, fpOthersRead, fpOthersExec}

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
  probe("failed connect does not leak FDs"):
    var c = newSSHClient()
    defer: c.disconnect()
    let before = openFdCount()
    for i in 0 ..< 5:
      var failed = false
      try:
        await c.connect("127.0.0.1", "nim", Port(9), password = "x")
      except CatchableError:
        failed = true
      doAssert failed, "connect to closed port succeeded"
      doAssert c.session == nil and c.socket == nil,
        "failed connect left session/socket alive"
    if before >= 0:
      doAssert openFdCount() <= before + 1,
        "failed connects leaked FDs: " & $openFdCount() & " vs " & $before
  probe("reconnect closes previous connection and stays usable"):
    var c = newSSHClient()
    defer: c.disconnect()
    await c.connect(host, "nim", port, password = "secret")
    let before = openFdCount()
    await c.connect(host, "nim", port, password = "secret")
    let (outp, _, code) = await c.execCommand("echo reconnect-ok")
    doAssert code == 0 and outp == "reconnect-ok\n", "reconnect wedged session"
    if before >= 0:
      doAssert openFdCount() <= before + 1,
        "reconnect leaked FDs: " & $openFdCount() & " vs " & $before
  probe("connect after disconnect re-initializes libssh2"):
    var c = newSSHClient()
    defer: c.disconnect()
    c.disconnect()
    await c.connect(host, "nim", port, password = "secret")
    doAssert c.ownsLibRef, "libssh2 was not re-initialized"
    let (outp, _, code) = await c.execCommand("echo reinit-ok")
    doAssert code == 0 and outp == "reinit-ok\n"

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
  probe("execCommand remains usable after transfer and exec stress"):
    let scpStress = client.initSCPClient()
    await scpStress.uploadFile("LICENSE", "/tmp/exec-stress")
    discard await client.execCommand("echo stress-1")
    discard await client.execCommand("exit 5")
    let (outp, _, code) = await client.execCommand("echo stress-after")
    doAssert code == 0 and outp == "stress-after\n"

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
    # Set up via local FS (mock.root == localDir).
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
    # Dir created via SFTP must be listable and writable.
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

  probe("sftp.items early break closes handles, session stays usable"):
    for i in 0 ..< 100:
      for item in sftp.items("/tmp"):
        discard item.name
        break
    let files = await sftp.dir("/tmp")
    doAssert files.len >= 0, "dir after breaks failed"

  when defined(posix):
    probe("sftp/scp downloads honor umask for new files"):
      if useExternalSsh():
        return
      let prev = posix.umask(Mode(0o077))
      try:
        writeFile(localDir / "umask-src", "umask-content")
        writeFile(localDir / "tmp" / "umask-remote644", "umask-content")
        setFilePermissions(localDir / "tmp" / "umask-remote644",
          {fpUserRead, fpUserWrite, fpGroupRead, fpOthersRead})
        writeFile(localDir / "tmp" / "umask-remote777", "umask-content")
        setFilePermissions(localDir / "tmp" / "umask-remote777",
          {fpUserRead, fpUserWrite, fpUserExec, fpGroupRead, fpGroupWrite,
           fpGroupExec, fpOthersRead, fpOthersWrite, fpOthersExec})
        let scpLocal = client.initSCPClient()
        let dest644 = localDir / "umask-scp-new644"
        let dest777 = localDir / "umask-scp-new777"
        removeFile(dest644); removeFile(dest777)
        await scpLocal.downloadFile("/tmp/umask-remote644", dest644)
        await scpLocal.downloadFile("/tmp/umask-remote777", dest777)
        doAssert getFilePermissions(dest644) == {fpUserRead, fpUserWrite}
        doAssert getFilePermissions(dest777) == {fpUserRead, fpUserWrite, fpUserExec}
        let destSftp = localDir / "umask-sftp-new644"
        removeFile(destSftp)
        await sftp.get("/tmp/umask-remote644", destSftp)
        doAssert getFilePermissions(destSftp) == {fpUserRead, fpUserWrite}
        let keep = localDir / "umask-scp-keep"
        writeFile(keep, "old")
        setFilePermissions(keep, {fpUserRead, fpUserWrite, fpGroupRead})
        await scpLocal.downloadFile("/tmp/umask-remote644", keep)
        doAssert getFilePermissions(keep) == {fpUserRead, fpUserWrite, fpGroupRead}
      finally:
        discard posix.umask(prev)

  probe("sftp.items disconnect during iteration raises"):
    await ensureTwoTmpEntries(sftp, localDir)
    doAssert countTmpEntries(sftp) >= 2, "need at least two /tmp entries"
    var c2 = newSSHClient()
    await c2.connect(host, user, port, password = password)
    var s2 = c2.initSFTPClient()
    var raised = false
    var saw = 0
    try:
      for item in s2.items("/tmp"):
        inc saw
        discard item.name
        if saw >= 2:
          c2.disconnect()
    except SSHException:
      raised = true
    doAssert raised, "disconnect during items did not raise SSHException"
    c2.disconnect()

  probe("sftp.items reconnect during iteration raises on continue"):
    await ensureTwoTmpEntries(sftp, localDir)
    doAssert countTmpEntries(sftp) >= 2, "need at least two /tmp entries"
    var c2 = newSSHClient()
    await c2.connect(host, user, port, password = password)
    var s2 = c2.initSFTPClient()
    var sawItem = 0
    var raised = false
    try:
      for item in s2.items("/tmp"):
        inc sawItem
        discard item.name
        if sawItem == 1:
          await c2.connect(host, user, port, password = password)
          continue
    except SSHException:
      raised = true
    doAssert sawItem >= 1
    doAssert raised, "reconnect during items did not raise SSHException on continue"
    c2.disconnect()

  probe("fresh sftp client works after reconnect during items"):
    var c3 = newSSHClient()
    defer: c3.disconnect()
    await c3.connect(host, user, port, password = password)
    var s3 = c3.initSFTPClient()
    defer: s3.close()
    discard await s3.dir("/tmp")

  probe("sftp.items disconnect during iteration break is safe"):
    var c2 = newSSHClient()
    await c2.connect(host, user, port, password = password)
    var s2 = c2.initSFTPClient()
    for item in s2.items("/tmp"):
      c2.disconnect()
      break
    c2.disconnect()

  probe("sftp.items reconnect during iteration break is safe"):
    var c2 = newSSHClient()
    await c2.connect(host, user, port, password = password)
    var s2 = c2.initSFTPClient()
    for item in s2.items("/tmp"):
      discard item.name
      await c2.connect(host, user, port, password = password)
      break
    c2.disconnect()

  probe("sftp.items close during iteration on continue is safe"):
    await ensureTwoTmpEntries(sftp, localDir)
    doAssert countTmpEntries(sftp) >= 2, "need at least two /tmp entries"
    for i in 0 ..< 5:
      var s2 = client.initSFTPClient()
      var raised = false
      var count = 0
      try:
        for item in s2.items("/tmp"):
          inc count
          discard item.name
          if count == 1:
            s2.close()
            continue
      except SSHException:
        raised = true
      doAssert raised, "close during items on continue did not raise SSHException"

  probe("sftp.items close during iteration on break is safe"):
    await ensureTwoTmpEntries(sftp, localDir)
    doAssert countTmpEntries(sftp) >= 2, "need at least two /tmp entries"
    for i in 0 ..< 5:
      var s2 = client.initSFTPClient()
      for item in s2.items("/tmp"):
        s2.close()
        break

  probe("sftp get without permissions attrs keeps private local mode"):
    if useExternalSsh():
      return
    writeFile(localDir / "tmp" / "NO_PERMS", "no-perms-data")
    let dest = localDir / "no-perms-local"
    removeFile(dest)
    await sftp.get("/tmp/NO_PERMS", dest)
    doAssert readFile(dest) == "no-perms-data"
    when defined(posix):
      doAssert getFilePermissions(dest) == {fpUserRead, fpUserWrite},
        "missing perms attrs must not create empty mode"

  probe("sftp double close is safe"):
    var s2 = client.initSFTPClient()
    s2.close()
    s2.close()
    # session still usable for a fresh client
    var s3 = client.initSFTPClient()
    defer: s3.close()
    discard await s3.dir("/tmp")

  probe("sftp rejects embedded NUL in paths"):
    let bad = "/tmp/bad\0name"
    var rejected = 0
    template rejects(body: untyped) =
      try: body
      except SSHException: inc rejected
    rejects: await sftp.put("LICENSE", bad)
    rejects: await sftp.get(bad, localDir / "nul-back")
    rejects: sftp.mkdir(bad)
    rejects: sftp.rmdir(bad)
    rejects: sftp.unlink(bad)
    rejects: await sftp.rename(bad, "/tmp/ok")
    rejects:
      for item in sftp.items(bad):
        discard item.name
    doAssert rejected == 7, "only " & $rejected & " of 7 ops rejected NUL"
    doAssert not fileExists(localDir / "nul-back"), "rejected get wrote a file"

  probe("failed sftp.get preserves the local file and leaves no temp files"):
    let lp = localDir / "sftp-preserve"
    let sentinel = "pre-existing\x00content-12345\n"
    writeFile(lp, sentinel)
    var failed = 0
    if not useExternalSsh():
      await sftp.put("LICENSE", "/tmp/READ_ERROR")
      try:
        await sftp.get("/tmp/READ_ERROR", lp)
      except SSHException:
        inc failed
      doAssert readFile(lp) == sentinel, "READ_ERROR clobbered local file"
    try:
      await sftp.get("/tmp/definitely-missing-ssh2-test", lp)
    except SSHException:
      inc failed
    doAssert readFile(lp) == sentinel, "missing remote clobbered local file"
    doAssert failed == (if useExternalSsh(): 1 else: 2),
      "only " & $failed & " get failures raised"
    assertNoPartFiles(localDir)
    if not useExternalSsh():
      try: sftp.unlink("/tmp/READ_ERROR")
      except CatchableError: discard

  probe("sftp download keeps dest permissions, new files inherit remote mode"):
    writeFile(localDir / "perm-src", "perm-content")
    await sftp.put(localDir / "perm-src", "/tmp/perm-edge")
    let lp = localDir / "sftp-perm-keep"
    writeFile(lp, "old")
    when defined(posix):
      setFilePermissions(lp, {fpUserRead, fpUserWrite, fpGroupRead})
    await sftp.get("/tmp/perm-edge", lp)
    doAssert readFile(lp) == "perm-content"
    when defined(posix):
      doAssert getFilePermissions(lp) ==
        {fpUserRead, fpUserWrite, fpGroupRead}, "dest perms clobbered"
    # New destination inherits the remote mode (0600 here). Mock-only:
    # the mock server ignores upload modes, so plant the remote file
    # directly (mock.root == localDir).
    when defined(posix):
      if not useExternalSsh():
        writeFile(localDir / "tmp" / "perm-remote0600", "perm-content")
        setFilePermissions(localDir / "tmp" / "perm-remote0600",
          {fpUserRead, fpUserWrite})
        let lp2 = localDir / "sftp-perm-new"
        if fileExists(lp2): removeFile(lp2)
        await sftp.get("/tmp/perm-remote0600", lp2)
        doAssert getFilePermissions(lp2) == {fpUserRead, fpUserWrite},
          "new file did not inherit remote mode"
    sftp.unlink("/tmp/perm-edge")
    assertNoPartFiles(localDir)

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
    # "-..." is parsed as flags unless quoted by scpCmd.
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

  probe("scp rejects control characters in remotePath"):
    var rejected = 0
    for c in ['\n', '\r', '\0']:
      let bad = "/tmp/line" & $c & "break.txt"
      try:
        await scp.uploadFile("LICENSE", bad)
      except SSHException:
        inc rejected
      try:
        await scp.downloadFile(bad, localDir / "scp-control-back")
      except SSHException:
        inc rejected
    doAssert rejected == 6, "only " & $rejected & " of 6 calls rejected"
    doAssert not fileExists(localDir / "scp-control-back")
    if not useExternalSsh():
      doAssert not fileExists(localDir / "tmp" / "line"),
        "injected protocol line created a remote file"

  probe("scp upload to trailing-slash directory uses the local filename"):
    await scp.uploadFile("LICENSE", "/tmp/")
    let back = localDir / "scp-dir-back"
    await scp.downloadFile("/tmp/LICENSE", back)
    doAssert readFile(back) == readFile("LICENSE"), "directory upload mismatch"
    if not useExternalSsh():
      doAssert readFile(localDir / "tmp" / "LICENSE") == readFile("LICENSE")

  probe("failed scp download preserves local file and leaves no temp files"):
    let lp = localDir / "scp-preserve"
    let sentinel = "pre-existing\x00content-12345\n"
    writeFile(lp, sentinel)
    var msg = ""
    try:
      await scp.downloadFile("/tmp/definitely-missing-ssh2-test", lp)
    except SSHException as e:
      msg = e.msg
    doAssert msg.startsWith("scp: /tmp/definitely-missing-ssh2-test:"),
      "unhelpful remote error: " & msg
    doAssert "bad file header" notin msg, "header error instead of remote message: " & msg
    doAssert readFile(lp) == sentinel, "missing remote clobbered local file"
    assertNoPartFiles(localDir)

  probe("scp download keeps dest permissions, new files inherit header mode"):
    writeFile(localDir / "scp-perm-src", "perm-content")
    await scp.uploadFile(localDir / "scp-perm-src", "/tmp/scp-perm-edge")
    let lp = localDir / "scp-perm-keep"
    writeFile(lp, "old")
    when defined(posix):
      setFilePermissions(lp, {fpUserRead, fpUserWrite, fpGroupRead})
    await scp.downloadFile("/tmp/scp-perm-edge", lp)
    doAssert readFile(lp) == "perm-content"
    when defined(posix):
      doAssert getFilePermissions(lp) ==
        {fpUserRead, fpUserWrite, fpGroupRead}, "dest perms clobbered"
      if not useExternalSsh():
        # Mock-only: the mock server ignores upload modes, so plant the
        # remote file directly (mock.root == localDir).
        writeFile(localDir / "tmp" / "scp-perm-remote0600", "perm-content")
        setFilePermissions(localDir / "tmp" / "scp-perm-remote0600",
          {fpUserRead, fpUserWrite})
        let lp2 = localDir / "scp-perm-new"
        if fileExists(lp2): removeFile(lp2)
        await scp.downloadFile("/tmp/scp-perm-remote0600", lp2)
        doAssert getFilePermissions(lp2) == {fpUserRead, fpUserWrite},
          "new file did not inherit header mode"

  probe("short/stalled SCP download raises promptly"):
    if not useExternalSsh():
      await scp.uploadFile("LICENSE", "/tmp/SHORT_SCP")
      let lp = localDir / "scp-short-back"
      let sentinel = "pre-existing\x00content-12345\n"
      writeFile(lp, sentinel)
      let original = sshIoTimeoutMs
      var failed = false
      var msg = ""
      let t0 = epochTime()
      try:
        sshIoTimeoutMs = 500
        try:
          await scp.downloadFile("/tmp/SHORT_SCP", lp)
        except SSHException as e:
          msg = e.msg
          failed = true
      finally:
        let dt = epochTime() - t0
        sshIoTimeoutMs = original
        doAssert dt < 10.0, "stalled download took " & $dt & " s"
      doAssert failed, "stalled download did not raise"
      doAssert "timed out" in msg, "unexpected stalled-download error: " & msg
      doAssert readFile(lp) == sentinel, "stalled download clobbered local file"
      assertNoPartFiles(localDir)

proc runStaleProbes(host: string, port: Port, user, password,
                    localDir: string) {.async.} =
  ## Transfer clients created before a reconnect reference a freed
  ## session; they must fail fast instead of touching it.
  var c = newSSHClient()
  try:
    await c.connect(host, user, port, password = password)
    let oldScp = c.initSCPClient()
    var oldSftp = c.initSFTPClient()
    await oldScp.uploadFile("LICENSE", "/tmp/stale-check")
    await c.connect(host, user, port, password = password)
    probe("stale SCP client fails fast after reconnect"):
      var raised = false
      try:
        await oldScp.downloadFile("/tmp/stale-check", localDir / "stale-back")
      except SSHException:
        raised = true
      doAssert raised, "stale SCP client did not raise"
      doAssert not fileExists(localDir / "stale-back"),
        "stale SCP client wrote a file"
    probe("stale SFTP client fails fast after reconnect"):
      var raised = 0
      try:
        discard await oldSftp.dir("/tmp")
      except SSHException:
        inc raised
      try:
        oldSftp.close()
      except SSHException:
        inc raised
      doAssert raised == 2, "only " & $raised & " of 2 stale SFTP ops raised"
    probe("fresh clients work after reconnect"):
      let newScp = c.initSCPClient()
      await newScp.downloadFile("/tmp/stale-check", localDir / "stale-back")
      doAssert readFile("LICENSE") == readFile(localDir / "stale-back")
      var newSftp = c.initSFTPClient()
      defer: newSftp.close()
      discard await newSftp.dir("/tmp")
  finally:
    c.disconnect()

proc runAll(host: string, port: Port, user, password, localDir: string) {.async.} =
  runUnitProbes()
  await runAuthProbes(host, port)
  await runExecProbes(host, port, user, password)
  await runSftpProbes(host, port, user, password, localDir)
  await runScpProbes(host, port, user, password, localDir)
  await runStaleProbes(host, port, user, password, localDir)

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
