import libssh2, types, asyncnet, strformat, os, nativesockets

when defined(windows):
  import winlean
else:
  import posix

var sshIoTimeoutMs* = 30_000
  ## Maximum time a socket may stay unready during EAGAIN retries.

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

proc `|`*[T](a, b: T): T = cast[T](a or b)
