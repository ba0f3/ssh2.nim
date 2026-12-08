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
  await sftp.get("/tmp/LICENSE", localCopy)
  doAssert readFile("LICENSE") == readFile(localCopy),
    "SFTP roundtrip mismatch"
  sftp.unlink("/tmp/LICENSE")

  sftp.close()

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
    echo "SKIP test_sftp: ", e.msg
    quit 0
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
