import os, libssh2, types, strformat, utils
from times import epochTime

when defined(windows):
  import winlean
else:
  import posix

proc spinDeadlineExceeded(start: float): bool =
  (epochTime() - start) * 1000.0 > sshIoTimeoutMs.float

proc initSession*(): Session =
  result = session_init()

proc setBlocking*(session: Session, blocking: bool) {.inline.} =
  session.session_set_blocking(blocking.cint)

proc handshake*(session: Session, fd: SocketHandle) {.inline.} =
  var rc: cint
  let start = epochTime()
  while true:
    rc = session.session_handshake(fd)
    if rc != LIBSSH2_ERROR_EAGAIN:
      break
    if spinDeadlineExceeded(start):
      raise newException(SSHException,
        "ssh: handshake timed out waiting for server")
    when defined(windows):
      # Direction is unknown before the handshake completes; poll both.
      var
        readfd: TFdSet
        writefd: TFdSet
        timeout: Timeval
      FD_ZERO(readfd)
      FD_ZERO(writefd)
      FD_SET(fd, readfd)
      FD_SET(fd, writefd)
      timeout.tv_sec = 0
      timeout.tv_usec = 100000 # 100 ms slices; deadline enforced above
      discard select(0, addr readfd, addr writefd, nil, addr timeout)
    else:
      var pfd: TPollfd
      pfd.fd = fd.cint
      pfd.events = POLLIN or POLLOUT
      pfd.revents = 0
      discard poll(addr pfd, 1, 100) # 100 ms slices
  if rc != 0:
    raise newException(SSHException, "Failure establing ssh connection")

proc authPassword*(session: Session, username, password: string): bool =
  let start = epochTime()
  while true:
    let rc = session.userauth_password(username, password, nil)
    if rc == LIBSSH2_ERROR_EAGAIN:
      if spinDeadlineExceeded(start):
        raise newException(AuthenticationException,
          &"Authentication with username {username} timed out!")
      sleep(10)
    elif rc < 0:
      raise newException(AuthenticationException, &"Authentication with username {username} and password failed!")
    else:
      break
  result = true

proc authPublicKey*(session: Session; username, privKey: string, pubKey = "", passphrase = ""): bool =
  let privKey = expandTilde(privKey)
  var pubKey = pubKey
  if pubKey.len > 0:
    pubKey = expandTilde(pubKey)

  let start = epochTime()
  while true:
    # libssh2 derives the public key from the private key when passed
    # NULL; an empty string would be treated as a (bogus) file path.
    let pubKeyArg: cstring =
      if pubKey.len > 0: pubKey.cstring else: nil
    let rc = session.userauth_publickey_from_file(username, pubKeyArg, privKey.cstring, passphrase)
    if rc == LIBSSH2_ERROR_EAGAIN:
      if spinDeadlineExceeded(start):
        raise newException(AuthenticationException,
          &"Authentication with privateKey {privKey} timed out!")
      sleep(10)
    elif rc < 0:
      raise newException(AuthenticationException, &"Authentication with privateKey {privKey} failed!")
    else:
      break
  result = true

proc getLastError*(session: Session): (string, int) =
  var
    errmsg: cstring
    errlen: cint
  let errcode = session.session_last_error(addr errmsg, addr errlen, 0)
  result = ($errmsg, errcode.int)

proc getLastErrorMessage*(session: Session): string =
  let (msg, code) = getLastError(session)
  result = &"{msg} ({code})"

proc close*(session: Session) =
  # Best-effort disconnect: bound the EAGAIN retries so a dead socket
  # cannot hang teardown, then always free the session.
  let start = epochTime()
  while session.session_disconnect("libssh2 wrapper for Nim, libssh2.nim/core") == LIBSSH2_ERROR_EAGAIN:
    if spinDeadlineExceeded(start):
      break
    sleep(10)
  discard session.session_free()

proc close_session*(session: Session) =
  close(session)
