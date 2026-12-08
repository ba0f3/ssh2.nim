import asyncdispatch, os, strutils
import ssh2
import mock_server

proc runCase(host: string, port: Port, user, password: string) {.async.} =
  var client = newSSHClient()
  defer: client.disconnect()
  await client.connect(host, user, port, password = password)
  let (outp, errp, code) = await client.execCommand("uptime")
  echo outp
  doAssert code == 0, "uptime failed, exit=" & $code & " stderr=" & errp
  doAssert "load average" in outp, "unexpected uptime output: " & outp

proc runExternal() =
  waitFor runCase(
    getEnv("SSH2_TEST_HOST", "127.0.0.1"),
    Port(parseInt(getEnv("SSH2_TEST_PORT", "2222"))),
    getEnv("SSH2_TEST_USER", "nim"),
    getEnv("SSH2_TEST_PASSWORD", "secret"))

proc runMock() =
  var mock: MockServer
  try:
    mock = startMockServer()
  except MockServerUnavailable as e:
    echo "SKIP test_exec: ", e.msg
    quit 0
  try:
    waitFor runCase("127.0.0.1", mock.port, MockUser, MockPassword)
  finally:
    stopMockServer(mock)

when isMainModule:
  if useExternalSsh():
    runExternal()
  else:
    runMock()
