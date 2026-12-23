import asyncdispatch, os, sequtils, strutils
import ssh2
import ssh2/sftp
import mock_server

proc runCase(host: string, port: Port, user, password, localCopy: string) {.async.} =
  var client = newSSHClient()
  defer: client.disconnect()
  await client.connect(host, user, port, password = password)
  var sftp = client.initSFTPClient()
  sftp.mkdir("/tmp/DIR1")
  await sftp.put("LICENSE", "/tmp/LICENSE")
  let files = await sftp.dir("/tmp")
  echo files
  doAssert files.anyIt(it.name == "LICENSE"), "LICENSE missing in /tmp: " & $files
  sftp.rmdir("/tmp/DIR1")
  # A failed upload must not clobber the existing remote file: the
  # source is opened before the destination is truncated.
  await sftp.put("LICENSE", "/tmp/SENTINEL")
  var putFailed = false
  try:
    await sftp.put("definitely-missing-file-ssh2-test.txt", "/tmp/SENTINEL")
  except FileNotFoundException:
    putFailed = true
  doAssert putFailed, "put() of a missing file did not raise"
  await sftp.get("/tmp/SENTINEL", localCopy & "-sentinel")
  doAssert readFile("LICENSE") == readFile(localCopy & "-sentinel"),
    "failed put() clobbered the remote file"
  sftp.unlink("/tmp/SENTINEL")
  await sftp.get("/tmp/LICENSE", localCopy)
  doAssert readFile("LICENSE") == readFile(localCopy),
    "SFTP roundtrip mismatch"
  sftp.unlink("/tmp/LICENSE")

  sftp.close()

proc runReadErrorCase(host: string, port: Port, user, password, localCopy: string) {.async.} =
  ## The mock fails reads on /tmp/READ_ERROR: get() must raise instead
  ## of reporting success with a partial file.
  var client = newSSHClient()
  defer: client.disconnect()
  await client.connect(host, user, port, password = password)
  var sftp = client.initSFTPClient()
  defer: sftp.close()
  await sftp.put("LICENSE", "/tmp/READ_ERROR")
  # Repeated failures must release the handle every time: a good
  # transfer on the same client still works afterwards.
  for i in 0 ..< 3:
    var getFailed = false
    try:
      await sftp.get("/tmp/READ_ERROR", localCopy)
    except SSHException:
      getFailed = true
    doAssert getFailed, "get() of an unreadable file reported success"
  await sftp.put("LICENSE", "/tmp/READ_OK")
  await sftp.get("/tmp/READ_OK", localCopy & "-after-failures")
  doAssert readFile("LICENSE") == readFile(localCopy & "-after-failures"),
    "SFTP mismatch after repeated failures"
  sftp.unlink("/tmp/READ_OK")
  sftp.unlink("/tmp/READ_ERROR")

proc runExternal() =
  waitFor runCase(
    getEnv("SSH2_TEST_HOST", "127.0.0.1"),
    Port(parseInt(getEnv("SSH2_TEST_PORT", "2222"))),
    getEnv("SSH2_TEST_USER", "nim"),
    getEnv("SSH2_TEST_PASSWORD", "secret"),
    "TEST")

proc runMock() =
  var mock: MockServer
  try:
    mock = startMockServer()
  except MockServerUnavailable as e:
    handleMockUnavailable("test_sftp", e)
  try:
    waitFor runCase("127.0.0.1", mock.port, MockUser, MockPassword,
                    mock.root / "TEST")
    waitFor runReadErrorCase("127.0.0.1", mock.port, MockUser, MockPassword,
                             mock.root / "TEST-readerror")
  finally:
    stopMockServer(mock)

when isMainModule:
  if useExternalSsh():
    runExternal()
  else:
    runMock()
