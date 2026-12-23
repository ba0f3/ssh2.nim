## Bounded stress tests for ssh2 (mock-backed).
##
## Exercises stateful logic that unit tests miss: disconnect pairing,
## repeated connect/disconnect cycles, parallel clients, channel churn,
## large transfers (partial reads/writes, EAGAIN paths), and rapid mock
## restarts. All randomness uses fixed seeds; iteration counts and the
## payload size are overridable via SSH2_TEST_STRESS_N and
## SSH2_TEST_STRESS_BYTES. Total budget is well under a minute.
##
## Like the other integration tests, these run against the mock by
## default and against an external sshd with SSH2_TEST_INTEGRATION=1.

import asyncdispatch, os, random, strutils
import std/tempfiles
import ssh2
import ssh2/scp
import ssh2/sftp
import mock_server

proc stressCount(default: int): int =
  ## Iteration count, overridable for quicker/slower runs.
  let v = getEnv("SSH2_TEST_STRESS_N", "")
  if v == "":
    return default
  try:
    return max(1, parseInt(v))
  except ValueError:
    return default

proc stressBytes(default: int): int =
  let v = getEnv("SSH2_TEST_STRESS_BYTES", "")
  if v == "":
    return default
  try:
    return max(65536, parseInt(v))
  except ValueError:
    return default

proc cycleOnce(host: string, port: Port, user, password: string, i: int) {.async.} =
  var client = newSSHClient()
  try:
    await client.connect(host, user, port, password = password)
    let (outp, errp, code) = await client.execCommand("echo cycle" & $i)
    doAssert code == 0, "cycle exec failed: " & errp
    doAssert outp == "cycle" & $i & "\n", "unexpected echo: " & outp
  finally:
    client.disconnect()

proc oneExec(host: string, port: Port, user, password: string, i: int): Future[string] {.async.} =
  var client = newSSHClient()
  try:
    await client.connect(host, user, port, password = password)
    let (outp, errp, code) = await client.execCommand("echo worker" & $i)
    doAssert code == 0, "parallel exec failed: " & errp
    return outp
  finally:
    client.disconnect()

proc makePayload(path: string, size: int) =
  var rng = initRand(0xC0FFEE)
  var f = open(path, fmWrite)
  defer: f.close()
  var buf = newString(65536)
  var remaining = size
  while remaining > 0:
    let n = min(buf.len, remaining)
    for i in 0 ..< n:
      buf[i] = char(rng.rand(255))
    if f.writeBuffer(addr buf[0], n) != n:
      raise newException(IOError, "short write making payload")
    dec(remaining, n)

proc runAll(host: string, port: Port, user, password, localDir: string) {.async.} =
  let rounds = stressCount(15)

  # Repeated connect/disconnect cycles: catches init/exit imbalance
  # leaking into later connections.
  for i in 0 ..< rounds:
    await cycleOnce(host, port, user, password, i)

  # Parallel clients on separate connections.
  var futs: seq[Future[string]] = @[]
  for i in 0 ..< max(2, rounds div 3):
    futs.add(oneExec(host, port, user, password, i))
  let results = await all(futs)
  for i, r in results:
    doAssert r == "worker" & $i & "\n", "parallel mismatch: " & r

  # Channel churn on a single connection.
  var client = newSSHClient()
  try:
    await client.connect(host, user, port, password = password)
    for i in 0 ..< stressCount(30):
      let (outp, errp, code) = await client.execCommand("echo iter" & $i)
      doAssert code == 0, "churn exec failed at " & $i & ": " & errp
      doAssert outp == "iter" & $i & "\n", "churn mismatch at " & $i
  finally:
    client.disconnect()

  # Large transfers: exercises partial reads/writes and EAGAIN paths
  # that sub-kilobyte fixtures never hit.
  let payload = localDir / "big-local.bin"
  makePayload(payload, stressBytes(2 * 1024 * 1024))
  var tclient = newSSHClient()
  try:
    await tclient.connect(host, user, port, password = password)
    let scp = tclient.initSCPClient()
    await scp.uploadFile(payload, "/tmp/big-scp.bin")
    let scpBack = localDir / "big-scp-back.bin"
    await scp.downloadFile("/tmp/big-scp.bin", scpBack)
    doAssert readFile(payload) == readFile(scpBack),
      "SCP large roundtrip mismatch"
    var sftp = tclient.initSFTPClient()
    defer: sftp.close()
    await sftp.put(payload, "/tmp/big-sftp.bin")
    let sftpBack = localDir / "big-sftp-back.bin"
    await sftp.get("/tmp/big-sftp.bin", sftpBack)
    doAssert readFile(payload) == readFile(sftpBack),
      "SFTP large roundtrip mismatch"
    sftp.unlink("/tmp/big-sftp.bin")
  finally:
    tclient.disconnect()

proc runExternal() =
  let localDir = createTempDir("ssh2stress-", "-ext")
  try:
    waitFor runAll(
      getEnv("SSH2_TEST_HOST", "127.0.0.1"),
      Port(parseInt(getEnv("SSH2_TEST_PORT", "2222"))),
      getEnv("SSH2_TEST_USER", "nim"),
      getEnv("SSH2_TEST_PASSWORD", "secret"),
      localDir)
  finally:
    try:
      removeDir(localDir)
    except CatchableError:
      discard

proc runMock() =
  # Rapid mock restarts with a quick check each: catches port-bind
  # races and cleanup leaks.
  for i in 0 ..< max(2, stressCount(15) div 3):
    var mock: MockServer
    try:
      mock = startMockServer()
    except MockServerUnavailable as e:
      handleMockUnavailable("test_stress", e)
    try:
      waitFor cycleOnce("127.0.0.1", mock.port, MockUser, MockPassword, i)
    finally:
      stopMockServer(mock)
  # Full suite once against a fresh server.
  var mock: MockServer
  try:
    mock = startMockServer()
  except MockServerUnavailable as e:
    handleMockUnavailable("test_stress", e)
  try:
    waitFor runAll("127.0.0.1", mock.port, MockUser, MockPassword,
                   mock.root)
    echo "stress ok: cycles+parallel+churn+large-transfer roundtrips passed"
  finally:
    stopMockServer(mock)

when isMainModule:
  if useExternalSsh():
    runExternal()
  else:
    runMock()
