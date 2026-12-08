import libssh2, types, asyncnet

when defined(windows):
  import winlean
else:
  import posix

proc waitsocket*(session: Session, socket: AsyncSocket): int =
  var
    timeout: Timeval
    readfd: TFdSet
    writefd: TFdSet
    dir: int
  when defined(windows):
    timeout.tv_sec = 10
  else:
    timeout.tv_sec = 10.Time
  timeout.tv_usec = 0

  FD_ZERO(readfd)
  FD_ZERO(writefd)

  dir = session.sessionBlockDirections()

  if (dir and LIBSSH2_SESSION_BLOCK_INBOUND) != 0:
    FD_SET(socket.getFd(), readfd)

  if (dir and LIBSSH2_SESSION_BLOCK_OUTBOUND) != 0:
    FD_SET(socket.getFd(), writefd)

  let sfd = socket.getFd().cint + 1

  result = select(sfd, addr readfd, addr writefd, nil, addr timeout)

proc waitsocket*(s: SSHClient): int {.inline.} = waitsocket(s.session, s.socket)

template wait*(body: untyped) =
  while body == LIBSSH2_ERROR_EAGAIN:
    discard

template wait*(session: Session, socket: AsyncSocket, body: untyped) =
  while true:
    let rc {.inject.} = body
    if rc != LIBSSH2_ERROR_EAGAIN:
      break
    discard waitsocket(session, socket)

proc `|`*[T](a, b: T): T = cast[T](a or b)
