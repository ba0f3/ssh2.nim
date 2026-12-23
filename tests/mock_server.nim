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
  # SSH2_TEST_PYTHON overrides discovery (needed on machines where
  # neither python3 nor python is on PATH, e.g. some Linux setups).
  # Otherwise `python3` on Unix, usually plain `python` on Windows.
  let override = getEnv("SSH2_TEST_PYTHON", "")
  if override.len != 0:
    if fileExists(override) or findExe(override) != "":
      return override
    raise newException(MockServerUnavailable,
      "SSH2_TEST_PYTHON points nowhere: " & override)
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

proc terminateAndDrain*(p: Process, logMaxLen = 2000): string =
  ## Best-effort terminate, then drain buffered output.
  ##
  ## The output stream is only read once the child has exited: reading it
  ## while the child is alive blocks until EOF, which hangs the caller
  ## forever if the child never exits on its own.
  if p == nil:
    return ""
  try:
    if p.running():
      p.terminate()
      discard p.waitForExit(5000)
    if p.running():
      try:
        p.kill()
      except CatchableError:
        discard
      discard p.waitForExit(5000)
  except CatchableError:
    discard
  if not p.running():
    try:
      let s = p.outputStream().readAll()
      if s.len > logMaxLen:
        result = "...[truncated]..." & s[^logMaxLen .. ^1]
      else:
        result = s
    except CatchableError:
      discard
  else:
    result = "<mock server would not terminate>"

proc stopMockServer*(mock: MockServer) =
  ## Terminates the mock server and removes its temp root.
  if mock.process != nil:
    discard terminateAndDrain(mock.process)
    try:
      mock.process.close()
    except CatchableError:
      discard
  if mock.root.len > 0 and dirExists(mock.root):
    # SFTP mkdir with wrong modes can leave unlistable subdirs behind;
    # restore traversal rights before removal (test-only cleanup).
    try:
      discard execShellCmd("chmod -R u+rwx '" & mock.root & "'")
    except CatchableError:
      discard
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
      let log = terminateAndDrain(p)
      try: p.close()
      except CatchableError: discard
      if dirExists(root):
        try: removeDir(root)
        except CatchableError: discard
      raise newException(MockServerUnavailable,
        "mock sshd exited early (port " & $int(port) & "): " & log)
    if waited >= timeoutMs:
      # Stop the child BEFORE draining: reading a live child's output
      # blocks until EOF and would hang here forever.
      let log = terminateAndDrain(p)
      try: p.close()
      except CatchableError: discard
      if dirExists(root):
        try: removeDir(root)
        except CatchableError: discard
      raise newException(MockServerUnavailable,
        "mock sshd did not become ready in 30s (port " & $int(port) & "): " & log)
    sleep(100)
    waited += 100

proc useExternalSsh*(): bool =
  ## True when tests should target an external sshd instead of the mock.
  return getEnv("SSH2_TEST_INTEGRATION", "") == "1"

proc handleMockUnavailable*(testName: string, e: ref MockServerUnavailable) =
  ## Report a mock startup failure: skip gracefully by default, but fail
  ## when SSH2_TEST_REQUIRE_MOCK=1 so CI cannot silently skip the
  ## integration tests.
  if getEnv("SSH2_TEST_REQUIRE_MOCK", "") == "1":
    raise e
  echo "SKIP " & testName & ": " & e.msg
  quit 0
