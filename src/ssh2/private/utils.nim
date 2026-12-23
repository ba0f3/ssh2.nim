import libssh2, types, asyncnet, strformat, strutils, os, nativesockets, random, parseutils, times

when defined(windows):
  import winlean
  {.push header: "#include <io.h>\n#include <fcntl.h>\n#include <sys/stat.h>\n#include <errno.h>".}
  proc wopenStage(path: WideCString, flags: cint, mode: cint): cint {.
    importc: "_wopen", header: "<io.h>".}
  proc closeCrtFd(fd: cint): cint {.importc: "_close", header: "<io.h>".}
  proc errnoCrtValue(): cint {.importc: "_errno", header: "<errno.h>".}
  {.pop.}
else:
  import posix

template isGenValid*(c: untyped): bool =
  c.client == nil or c.gen == c.client.generation

proc waitsocket*(session: Session, socket: AsyncSocket,
                 timeoutMs = sshIoTimeoutMs): int =
  let rawFd = socket.getFd()
  when defined(windows):
    if rawFd == osInvalidSocket:
      raise newException(SSHException, "ssh: invalid socket")
  else:
    let fd = rawFd.cint
    if fd < 0:
      raise newException(SSHException, "ssh: invalid socket")

  let dir = session.sessionBlockDirections()

  when defined(windows):
    if dir == 0:
      return 0 # select() with empty fd_sets fails with WSAEINVAL and spins
    var
      readfd: TFdSet
      writefd: TFdSet
      timeout: Timeval
    FD_ZERO(readfd)
    FD_ZERO(writefd)
    if (dir and LIBSSH2_SESSION_BLOCK_INBOUND) != 0:
      FD_SET(rawFd, readfd)
    if (dir and LIBSSH2_SESSION_BLOCK_OUTBOUND) != 0:
      FD_SET(rawFd, writefd)
    timeout.tv_sec = int32(timeoutMs div 1000)
    timeout.tv_usec = int32((timeoutMs mod 1000) * 1000)
    # Winsock ignores nfds; passing 0 avoids 64-bit SOCKET -> cint truncation.
    result = select(0, addr readfd, addr writefd, nil, addr timeout)
  else:
    var pfd: TPollfd
    pfd.fd = fd
    pfd.events = 0
    if (dir and LIBSSH2_SESSION_BLOCK_INBOUND) != 0:
      pfd.events = pfd.events or POLLIN
    if (dir and LIBSSH2_SESSION_BLOCK_OUTBOUND) != 0:
      pfd.events = pfd.events or POLLOUT
    while true:
      result = poll(addr pfd, 1, cint(timeoutMs))
      if result < 0 and errno == EINTR:
        continue
      break

proc waitsocket*(s: SSHClient, timeoutMs = sshIoTimeoutMs): int {.inline.} =
  waitsocket(s.session, s.socket, timeoutMs)

proc waitSocketOrRaise*(session: Session, socket: AsyncSocket,
                        timeoutMs = sshIoTimeoutMs) =
  ## Bounded EAGAIN wait: a stalled or failed socket must not loop forever.
  let rc = waitsocket(session, socket, timeoutMs)
  if rc < 0:
    raise newException(SSHException, &"ssh: waitsocket failed: {rc}")
  if rc == 0:
    raise newException(SSHException,
      &"ssh: socket timed out after {timeoutMs} ms")

template wait*(session: Session, socket: AsyncSocket, body: untyped) =
  while true:
    let rc {.inject.} = body
    if rc != LIBSSH2_ERROR_EAGAIN:
      break
    waitSocketOrRaise(session, socket)

proc freeChannelWithOwnership*(ch: var libssh2.Channel, ssh: SSHClient,
                               session: Session, socket: AsyncSocket,
                               allowWait = true,
                               freeFn: proc(c: libssh2.Channel): cint {.nimcall.} = nil,
                               waitFn: proc(): int {.nimcall.} = nil) =
  ## Retries channel_free on EAGAIN; parks the channel on ssh.pendingChannels
  ## if it cannot be freed yet. Clears ch when ownership is transferred.
  if ch == nil:
    return
  proc callFree(c: libssh2.Channel): cint =
    if freeFn != nil:
      freeFn(c)
    else:
      c.channel_free()
  if ssh == nil:
    discard callFree(ch)
    ch = nil
    return
  const maxGuard = 50
  var guard = 0
  while true:
    let rc = callFree(ch)
    if rc != LIBSSH2_ERROR_EAGAIN:
      ch = nil
      return
    let needsWait = allowWait and waitFn == nil
    if needsWait and (session == nil or socket == nil):
      break
    if allowWait:
      let wrc = if waitFn != nil: waitFn() else: waitsocket(session, socket, 100)
      if wrc <= 0:
        break
    else:
      break
    inc guard
    if guard >= maxGuard:
      break
  var dup = false
  for p in ssh.pendingChannels:
    if p == ch:
      dup = true
      break
  if not dup:
    ssh.pendingChannels.add(ch)
  ch = nil

proc drainPendingChannels*(ssh: SSHClient, allowWait = false,
                           freeFn: proc(c: libssh2.Channel): cint {.nimcall.} = nil,
                           waitFn: proc(): int {.nimcall.} = nil) =
  if ssh == nil or ssh.pendingChannels.len == 0:
    return
  let session = ssh.session
  let socket = ssh.socket
  if freeFn == nil and (session == nil or socket == nil):
    return
  proc callFree(c: libssh2.Channel): cint =
    if freeFn != nil:
      freeFn(c)
    else:
      c.channel_free()
  const maxGuard = 50
  var i = 0
  while i < ssh.pendingChannels.len:
    var ch = ssh.pendingChannels[i]
    var guard = 0
    block one:
      while true:
        let rc = callFree(ch)
        if rc != LIBSSH2_ERROR_EAGAIN:
          ssh.pendingChannels.delete(i)
          break one
        if not allowWait:
          inc i
          break one
        let needsWait = waitFn == nil
        if needsWait and (session == nil or socket == nil):
          inc i
          break one
        let wrc = if waitFn != nil: waitFn() else: waitsocket(session, socket, 100)
        if wrc <= 0:
          inc i
          break one
        inc guard
        if guard >= maxGuard:
          inc i
          break one

proc tempDownloadPath*(localPath: string): string =
  ## Unique sibling path for staging a download before the atomic rename.
  var counter {.global.} = 0
  inc counter
  result = localPath & ".part." & $getCurrentProcessId() & "." & $counter
  while fileExists(result):
    inc counter
    result = localPath & ".part." & $getCurrentProcessId() & "." & $counter

proc removeTempFile*(path: string) =
  ## Best-effort cleanup of a staged download. Never raises.
  if path.len == 0:
    return
  try:
    removeFile(path)
  except CatchableError:
    discard

var stagePathCounter {.global.} = 0
var stageRng {.global.}: Rand
var stageRngInit {.global.} = false

proc openStageTempFile*(localPath: string): tuple[file: File, path: string] =
  ## Creates a private staging file exclusively (O_EXCL); never overwrites.
  if not stageRngInit:
    stageRng = initRand(getTime().toUnix() xor getCurrentProcessId().int64)
    stageRngInit = true
  const maxTries = 128
  for _ in 0 ..< maxTries:
    inc stagePathCounter
    let candidate = localPath & ".part." & $getCurrentProcessId() & "." &
      $stagePathCounter & "." & stageRng.rand(0xFFFFFF).toHex(6)
    when defined(windows):
      # _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY (never 0x0040 = _O_TEMPORARY).
      const winOpenFlags = 0x0001 or 0x0100 or 0x0400 or 0x8000
      const winOpenMode = 0x0100 or 0x0080
      let fd = wopenStage(newWideCString(candidate), cint(winOpenFlags), cint(winOpenMode))
      if fd < 0:
        if fileExists(candidate) or dirExists(candidate) or errnoCrtValue() == 17:
          continue
        raise newException(SSHException,
          &"ssh: fail creating temp file {candidate}")
      result.path = candidate
      var outFile: File
      if not outFile.open(FileHandle(fd), fmWrite):
        discard closeCrtFd(fd)
        removeTempFile(candidate)
        raise newException(SSHException,
          &"ssh: fail opening temp file {candidate}")
      result.file = outFile
      return
    else:
      let fd = posix.open(candidate.cstring,
        O_WRONLY or O_CREAT or O_EXCL, cint(0o600))
      if fd < 0:
        if errno == EEXIST:
          continue
        raise newException(SSHException,
          &"ssh: fail creating temp file {candidate}: errno {errno}")
      result.path = candidate
      var outFile: File
      if not outFile.open(FileHandle(fd), fmWrite):
        discard posix.close(fd)
        removeTempFile(candidate)
        raise newException(SSHException,
          &"ssh: fail opening temp file {candidate}")
      result.file = outFile
      return
  raise newException(SSHException,
    &"ssh: could not allocate exclusive staging path for {localPath}")

template checkGen*(c: untyped) =
  ## Refuses to run a transfer client created before the owning
  ## connection was replaced (reconnect, failed-connect cleanup,
  ## disconnect). The native session it snapshots has been freed.
  ## Zero-initialized clients (nil owner) skip the check and keep
  ## their historical behavior.
  if c.client != nil and c.gen != c.client.generation:
    raise newException(SSHException,
      "ssh: transfer client predates the current connection; re-create it")

proc effectiveNewFileMode*(remoteMode, mask: int): int {.inline.} =
  (remoteMode and 0o777) and (not mask)

proc currentUmask*(): int =
  when defined(windows):
    result = 0
  elif defined(linux):
    result = -1
    try:
      for line in lines("/proc/self/status"):
        if line.startsWith("Umask:"):
          let rest = strip(line["Umask:".len .. ^1])
          var mode: int
          if rest.len > 0 and parseOct(rest, mode) == rest.len and
              mode >= 0 and mode <= 0o777:
            result = mode
            return
    except CatchableError:
      discard
    let m = posix.umask(Mode(0o077))
    discard posix.umask(m)
    result = m.int
  else:
    let m = posix.umask(Mode(0o077))
    discard posix.umask(m)
    result = m.int

proc modeToPermissions*(mode: int): set[FilePermission] =
  ## Unix permission bits (e.g. from an SCP C header or SFTP attrs)
  ## to a Nim permission set for setFilePermissions.
  if (mode and 0o400) != 0: result.incl(fpUserRead)
  if (mode and 0o200) != 0: result.incl(fpUserWrite)
  if (mode and 0o100) != 0: result.incl(fpUserExec)
  if (mode and 0o040) != 0: result.incl(fpGroupRead)
  if (mode and 0o020) != 0: result.incl(fpGroupWrite)
  if (mode and 0o010) != 0: result.incl(fpGroupExec)
  if (mode and 0o004) != 0: result.incl(fpOthersRead)
  if (mode and 0o002) != 0: result.incl(fpOthersWrite)
  if (mode and 0o001) != 0: result.incl(fpOthersExec)

proc stageTempFile*(tmpPath: string) =
  ## Locks a freshly created staging file down to owner-only access
  ## before any payload lands in it.
  try:
    setFilePermissions(tmpPath, {fpUserRead, fpUserWrite})
  except CatchableError as e:
    removeTempFile(tmpPath)
    raise newException(SSHException,
      &"ssh: fail securing temp file {tmpPath}: {e.msg}")

proc commitTempFile*(tmpPath, localPath: string, remoteMode = -1) =
  ## Sets the staged file's final permissions, then atomically renames
  ## it over the destination. An existing destination keeps its own
  ## permissions; a new file inherits the remote mode when known
  ## (negative means keep the private staging permissions).
  try:
    if fileExists(localPath):
      setFilePermissions(tmpPath, getFilePermissions(localPath))
    elif remoteMode >= 0:
      when defined(windows):
        setFilePermissions(tmpPath, modeToPermissions(remoteMode and 0o777))
      else:
        let eff = effectiveNewFileMode(remoteMode, currentUmask())
        setFilePermissions(tmpPath, modeToPermissions(eff))
  except CatchableError as e:
    removeTempFile(tmpPath)
    raise newException(SSHException,
      &"ssh: fail setting permissions on {tmpPath}: {e.msg}")
  try:
    moveFile(tmpPath, localPath)
  except CatchableError as e:
    removeTempFile(tmpPath)
    raise newException(SSHException,
      &"ssh: fail moving {tmpPath} to {localPath}: {e.msg}")

proc `|`*[T](a, b: T): T = cast[T](a or b)
