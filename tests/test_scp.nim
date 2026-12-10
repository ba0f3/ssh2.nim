import asyncdispatch, os, strutils
import ssh2
import ssh2/scp
import mock_server

proc runCase(host: string, port: Port, user, password, localCopy: string) {.async.} =
  var client = newSSHClient()
  defer: client.disconnect()
  await client.connect(host, user, port, password = password)
  let scp = client.initSCPClient()
  await scp.uploadFile("LICENSE", "/tmp/LICENSE")
  await scp.downloadFile("/tmp/LICENSE", localCopy)
  doAssert readFile("LICENSE") == readFile(localCopy),
    "SCP roundtrip mismatch"
  # Filenames with spaces must survive literally (shell quoting).
  await scp.uploadFile("LICENSE", "/tmp/space name.txt")
  await scp.downloadFile("/tmp/space name.txt", localCopy & "-space")
  doAssert readFile("LICENSE") == readFile(localCopy & "-space"),
    "SCP space roundtrip mismatch"
  # Failed transfers must release the channel and not wedge the
  # session: repeat failures, then prove a good transfer still works.
  for i in 0 ..< 3:
    var failed = false
    try:
      await scp.downloadFile("/tmp/definitely-missing.txt",
                             localCopy & "-missing")
    except SSHException:
      failed = true
    doAssert failed, "download of missing file did not raise"
  await scp.downloadFile("/tmp/LICENSE", localCopy & "-after-failures")
  doAssert readFile("LICENSE") == readFile(localCopy & "-after-failures"),
    "SCP mismatch after repeated failures"

proc runExternal() =
  waitFor runCase(
    getEnv("SSH2_TEST_HOST", "127.0.0.1"),
    Port(parseInt(getEnv("SSH2_TEST_PORT", "2222"))),
    getEnv("SSH2_TEST_USER", "root"),
    getEnv("SSH2_TEST_PASSWORD", "root"),
    "TEST")

proc runMock() =
  var mock: MockServer
  try:
    mock = startMockServer()
  except MockServerUnavailable as e:
    handleMockUnavailable("test_scp", e)
  try:
    waitFor runCase("127.0.0.1", mock.port, MockUser, MockPassword,
                    mock.root / "TEST")
  finally:
    stopMockServer(mock)

when isMainModule:
  if useExternalSsh():
    runExternal()
  else:
    runMock()
