## Helper to spawn the mock SSH server for integration tests.
##
## The mock (`tests/mock_sshd/server.py`, requires Python 3 + asyncssh)
## listens on 127.0.0.1 and accepts the fixed `nim` / `secret`
## credentials. Each test file starts its own instance on its own port
## and stops it afterwards (per-file start/stop).
##
## Set SSH2_TEST_INTEGRATION=1 to run against an external sshd instead
## (with SSH2_TEST_HOST/PORT/USER/PASSWORD, as before); the tests then
## skip the mock entirely.

import std/tempfiles
import net, nativesockets, os, osproc, streams

const
  MockUser* = "nim"
  MockPassword* = "secret"
  MockDefaultPort* = 2223
  MockMaxPort* = 2243

type
  MockServerUnavailable* = object of CatchableError
    ## Raised when the mock SSH server cannot be started
    ## (missing python3/asyncssh, no free port, ...).
    ## Tests catch this and SKIP gracefully.

  MockServer* = object
    process*: Process
    port*: Port
    root*: string

proc serverScriptPath*(): string =
  ## Absolute path of tests/mock_sshd/server.py.
  result = currentSourcePath().parentDir() / "mock_sshd" / "server.py"

proc testKeyPath*(): string =
  ## Absolute path of the fixed test private key (key auth fixture).
  result = currentSourcePath().parentDir() / "mock_sshd" / "testkey"

proc findPython*(): string =
  # `python3` on Unix, usually plain `python` on Windows.
  for name in ["python3", "python"]:
    result = findExe(name)
    if result.len != 0:
      return
  raise newException(MockServerUnavailable,
    "python3/python not found in PATH (required for the mock SSH server)")

proc checkAsyncssh*(python: string) =
  if execShellCmd(python & " -W ignore -c \"import asyncssh\"") != 0:
    raise newException(MockServerUnavailable,
      "Python package 'asyncssh' is not installed (pip install asyncssh)")

proc isPortFree*(port: int): bool =
  var s = newSocket()
  defer: s.close()
  try:
    s.bindAddr(Port(port), "127.0.0.1")
    result = true
  except OSError:
    result = false

proc findOpenPort*(preferred = MockDefaultPort): Port =
  ## Preferred port (2223) with sequential fallback, so parallel or
  ## repeated runs do not clash with a leftover server.
  if isPortFree(preferred):
    return Port(preferred)
  for port in preferred + 1 .. MockMaxPort:
    if isPortFree(port):
      return Port(port)
  raise newException(MockServerUnavailable,
    "no free port in range " & $preferred & ".." & $MockMaxPort)

proc readLogTail(p: Process, maxLen = 2000): string =
  try:
    let s = p.outputStream().readAll()
    if s.len > maxLen:
      result = "...[truncated]..." & s[^maxLen .. ^1]
    else:
      result = s
  except CatchableError:
    result = ""

proc stopMockServer*(mock: MockServer) =
  ## Terminates the mock server and removes its temp root.
  if mock.process != nil:
    try:
      if mock.process.running():
        mock.process.terminate()
        discard mock.process.waitForExit(5000)
    except CatchableError:
      discard
    try:
      mock.process.close()
    except CatchableError:
      discard
  if mock.root.len > 0 and dirExists(mock.root):
    try:
      removeDir(mock.root)
    except CatchableError:
      discard

proc startMockServer*(preferredPort = MockDefaultPort): MockServer =
  ## Starts the mock SSH server and waits until it accepts connections.
  ## Raises MockServerUnavailable if it cannot be started.
  let python = findPython()
  checkAsyncssh(python)
  let script = serverScriptPath()
  if not fileExists(script):
    raise newException(MockServerUnavailable,
      "mock server script not found: " & script)
  let port = findOpenPort(preferredPort)
  let root = createTempDir("ssh2test-", "-mock")
  let readyFile = root / "ready"
  let p = startProcess(python,
    args = @["-W", "ignore", script,
             "--port", $int(port),
             "--root", root,
             "--ready-file", readyFile],
    options = {poUsePath})
  result = MockServer(process: p, port: port, root: root)
  const timeoutMs = 30000
  var waited = 0
  while not fileExists(readyFile):
    if not p.running():
      let log = readLogTail(p)
      stopMockServer(result)
      raise newException(MockServerUnavailable,
        "mock sshd exited early (port " & $int(port) & "): " & log)
    if waited >= timeoutMs:
      let log = readLogTail(p)
      stopMockServer(result)
      raise newException(MockServerUnavailable,
        "mock sshd did not become ready in 30s (port " & $int(port) & "): " & log)
    sleep(100)
    waited += 100

proc useExternalSsh*(): bool =
  ## True when tests should target an external sshd instead of the mock.
  return getEnv("SSH2_TEST_INTEGRATION", "") == "1"
