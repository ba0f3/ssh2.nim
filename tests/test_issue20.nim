import std/asyncdispatch, std/os, std/strutils
import pkg/ssh2
import mock_server

proc runCase(host: string, port: Port, user, password: string) {.async.} =
  var client = newSSHClient()
  defer: client.disconnect()
  await client.connect(host, user, port, password = password)
  let x = await client.execCommand("date +\"%T.%N\"")
  echo x
  let y = await client.execCommand("date +\"%T.%N\"")
  echo y
  doAssert x[2] == 0, "first exec failed: " & $x
  doAssert y[2] == 0, "second exec failed: " & $y
  doAssert x[0].len > 0 and y[0].len > 0, "empty date output"

proc runExternal(): Future[void] =
  result = runCase(
    getEnv("SSH2_TEST_HOST", "127.0.0.1"),
    Port(parseInt(getEnv("SSH2_TEST_PORT", "2222"))),
    getEnv("SSH2_TEST_USER", "root"),
    getEnv("SSH2_TEST_PASSWORD", "root"))

proc pollMain(fut: Future[void]) =
  while not fut.finished:
    poll()
  fut.read

proc runMock() =
  var mock: MockServer
  try:
    mock = startMockServer()
  except MockServerUnavailable as e:
    echo "SKIP test_issue20: ", e.msg
    quit 0
  try:
    pollMain runCase("127.0.0.1", mock.port, MockUser, MockPassword)
  finally:
    stopMockServer(mock)

when isMainModule:
  if useExternalSsh():
    pollMain runExternal()
  else:
    runMock()
