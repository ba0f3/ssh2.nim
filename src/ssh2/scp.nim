## SCP (Secure Copy Protocol) Implementation
## ========================================
##
## This module provides SCP functionality for secure file transfers between local and remote systems.
## It implements both upload and download capabilities using the SSH protocol.
##
## Example
## -------
##
## ```nim
## import asyncdispatch
## import ssh2
## import ssh2/scp
##
## proc main() {.async.} =
##   let ssh = newSSHClient()
##   try:
##     await ssh.connect("example.com", "user", password = "pass")
##     let scp = initSCPClient(ssh)
##
##     # Upload a file
##     await scp.uploadFile("local.txt", "/remote/path/file.txt")
##
##     # Download a file
##     await scp.downloadFile("/remote/path/file.txt", "local_copy.txt")
##   finally:
##     ssh.disconnect()
##
## waitFor main()
## ```
##

import asyncdispatch, asyncnet, strformat, strutils, os
import libssh2, private/[types, utils, session]

const scpMaxLineLen* = 4096
  ## Maximum length of a single SCP protocol line (headers, errors).
  ## Bounds buffering against a misbehaving server.

proc permissionBits(path: string): int =
  ## Portable Unix permission bits for a local file (used for the
  ## remote copy). Avoids `struct stat`, whose layout differs between
  ## Nim's posix mapping and the C library on some targets.
  let perms = getFilePermissions(path)
  if fpUserRead in perms: result = result or 0o400
  if fpUserWrite in perms: result = result or 0o200
  if fpUserExec in perms: result = result or 0o100
  if fpGroupRead in perms: result = result or 0o040
  if fpGroupWrite in perms: result = result or 0o020
  if fpGroupExec in perms: result = result or 0o010
  if fpOthersRead in perms: result = result or 0o004
  if fpOthersWrite in perms: result = result or 0o002
  if fpOthersExec in perms: result = result or 0o001

proc shellQuote*(path: string): string =
  ## Quote a remote path for `scp -t`/`scp -f` so spaces and shell
  ## metacharacters survive literally (POSIX single-quote rules).
  ## Paths using only safe characters pass through unchanged, except
  ## any path with a component starting with `-` (leading dash or
  ## `/-`), which a remote shell would parse as flags.
  const safe = {'a'..'z', 'A'..'Z', '0'..'9',
                '/', '.', '-', '_', '+', '=', ',', ':', '@'}
  var needsQuote = path.len == 0 or path.startsWith("-")
  if not needsQuote and "/-" in path:
    needsQuote = true
  if not needsQuote:
    for c in path:
      if c notin safe:
        needsQuote = true
        break
  if not needsQuote:
    return path
  result = newStringOfCap(path.len + 2)
  result.add('\'')
  for c in path:
    if c == '\'':
      result.add("'\"'\"'")
    else:
      result.add(c)
  result.add('\'')

proc scpHeaderSize*(header, remotePath: string): int64 =
  ## Validates a `C<mode> <size> <name>` response line and returns the
  ## file size. Rejects malformed lines and negative sizes before any
  ## local file is created.
  let line = header.strip()
  if line.len > scpMaxLineLen:
    raise newException(SSHException,
      &"scp: {remotePath}: file header too long")
  let parts = line.split(' ', maxsplit = 2)
  if parts.len != 3 or parts[0].len != 5 or parts[0][0] != 'C' or
      parts[2].len == 0:
    raise newException(SSHException,
      &"scp: {remotePath}: bad file header: {line}")
  for i in 1 .. 4:
    if parts[0][i] notin {'0'..'7'}:
      raise newException(SSHException,
        &"scp: {remotePath}: bad file header: {line}")
  try:
    result = parseBiggestInt(parts[1])
  except Exception:
    raise newException(SSHException,
      &"scp: {remotePath}: bad file size: {parts[1]}")
  if result < 0:
    raise newException(SSHException,
      &"scp: {remotePath}: negative file size: {result}")

proc scpCmd*(mode, remotePath: string): string =
  ## Builds the remote `scp -t/-f` command. A `--` separator is added
  ## when the path starts with `-`: quoting alone is not enough, since
  ## the shell strips quotes before the server parses flags.
  if remotePath.startsWith("-"):
    result = "scp " & mode & " -- " & shellQuote(remotePath)
  else:
    result = "scp " & mode & " " & shellQuote(remotePath)

proc validateRemotePath(remotePath: string) =
  ## Rejects paths that would truncate `cmd.cstring` or inject SCP lines.
  if remotePath.len == 0:
    raise newException(SSHException, "scp: empty remote path")
  for c in remotePath:
    if c in {'\0', '\n', '\r'}:
      raise newException(SSHException,
        &"scp: invalid remote path: {remotePath.repr}")

proc scpHeaderFilename(localPath, remotePath: string): string =
  ## For directory targets (`/tmp/`) the sink needs the local basename.
  result = if remotePath.endsWith("/"): extractFilename(localPath)
           else: extractFilename(remotePath)
  if result.len == 0 or result == "." or result == "..":
    raise newException(SSHException,
      &"scp: invalid header filename: {result.repr}")
  for c in result:
    if c in {'\0', '\n', '\r', '/', '\\'}:
      raise newException(SSHException,
        &"scp: invalid header filename: {result.repr}")

proc freeChannel(channel: var libssh2.Channel, ssh: SSHClient,
                 session: Session, socket: AsyncSocket) =
  ## Best-effort channel teardown for error paths. Never raises.
  if channel == nil:
    return
  try:
    if ssh != nil:
      var guard = 0
      while guard < 50:
        let rc = channel.channel_close()
        if rc != LIBSSH2_ERROR_EAGAIN:
          break
        if session == nil or socket == nil or waitsocket(session, socket, 100) <= 0:
          break
        inc guard
    freeChannelWithOwnership(channel, ssh, session, socket, allowWait = true)
  except CatchableError:
    discard

proc sendAck(channel: libssh2.Channel, session: Session,
             socket: AsyncSocket) =
  ## Sends the single-zero-byte SCP acknowledgement, waiting if needed.
  var ack: char = '\0'
  while true:
    let rc = channel.channel_write(cast[cstring](addr ack), 1)
    if rc == LIBSSH2_ERROR_EAGAIN or rc == 0:
      waitSocketOrRaise(session, socket)
    elif rc == 1:
      break
    else:
      raise newException(SSHException, &"scp: failed to send ack: {rc}")

proc readScpLine(channel: libssh2.Channel, session: Session,
                 socket: AsyncSocket, remotePath, what: string): string =
  ## Reads a `\n`-terminated SCP protocol line one byte at a time,
  ## capped at scpMaxLineLen: pipelined bytes after the newline belong
  ## to the next protocol step and must not be consumed here.
  result = newStringOfCap(128)
  var b: char
  while true:
    if result.len >= scpMaxLineLen:
      raise newException(SSHException,
        &"scp: {remotePath}: {what} too long")
    let rc = channel.channel_read(addr b, 1)
    if rc == 1:
      result.add(b)
      if b == '\n':
        break
    elif rc == 0:
      break # EOF: caller validates content
    elif rc == LIBSSH2_ERROR_EAGAIN:
      waitSocketOrRaise(session, socket)
    else:
      let errmsg = session.getLastErrorMessage()
      raise newException(SSHException,
        &"scp: {remotePath}: error reading {what}: {errmsg} ({rc})")

proc remoteErrorText(channel: libssh2.Channel): string =
  ## Best-effort, non-blocking drain of the remote stderr stream.
  var buf: array[1024, char]
  try:
    let rc = channel.channel_read_stderr(addr buf, buf.len)
    if rc > 0:
      result = newString(rc.int)
      copyMem(addr result[0], addr buf[0], rc.int)
  except CatchableError:
    discard

proc readAck(channel: libssh2.Channel, session: Session,
             socket: AsyncSocket, remotePath, what: string) =
  ## Reads a one-byte SCP acknowledgement. `\0` passes; anything else
  ## is followed by a message line which is raised.
  var b: char
  while true:
    let rc = channel.channel_read(addr b, 1)
    if rc == 1:
      break
    elif rc == LIBSSH2_ERROR_EAGAIN:
      waitSocketOrRaise(session, socket)
    else:
      var msg = &"scp: {remotePath}: no {what} ack from server ({rc})"
      let err = remoteErrorText(channel).strip()
      if err.len > 0:
        msg.add(": " & err)
      raise newException(SSHException, msg)
  if b != '\0':
    let msg = readScpLine(channel, session, socket, remotePath,
                          what & " error")
    try:
      sendAck(channel, session, socket)
    except CatchableError:
      discard
    raise newException(SSHException, &"scp: {remotePath}: {msg.strip()}")

proc writeAll(channel: libssh2.Channel, session: Session,
              socket: AsyncSocket, buf: pointer, total: int,
              remotePath, what: string) =
  ## Writes all bytes, advancing past partial writes (flow control).
  var offset = 0
  while offset < total:
    let rc = channel.channel_write(
      cast[cstring](cast[uint](buf) + uint(offset)), total - offset)
    if rc == LIBSSH2_ERROR_EAGAIN or rc == 0:
      waitSocketOrRaise(session, socket)
    elif rc < 0:
      raise newException(SSHException,
        &"scp: {remotePath}: {what} failed: error {rc} after {offset} of {total} bytes")
    else:
      inc(offset, rc)

proc initSCPClient*(ssh: SSHClient): SCPClient =
  ## Creates a new SCP client from an existing SSH connection.
  ##
  ## Parameters:
  ##   ssh: An authenticated SSHClient instance
  ##
  ## Returns:
  ##   A new SCPClient instance ready for file transfers
  ##
  ## Note: The SSH connection must be established before creating an SCP client.
  result.session = ssh.session
  result.socket = ssh.socket
  result.client = ssh
  result.gen = ssh.generation
  drainPendingChannels(ssh, allowWait = false)

proc scpHeaderMode*(header, remotePath: string): int =
  ## Extracts the Unix mode bits from a validated `C<mode> ...` line.
  ## Call scpHeaderSize first; it rejects malformed headers.
  let parts = header.strip().split(' ', maxsplit = 2)
  result = 0
  for i in 1 .. 4:
    result = result shl 3 or (ord(parts[0][i]) - ord('0'))

proc uploadFile*(scp: SCPClient, localPath, remotePath: string) {.async.} =
  ## Uploads a file from the local system to the remote server using SCP.
  ##
  ## Parameters:
  ##   localPath: Path to the local file to upload
  ##   remotePath: Destination path on the remote server
  ##
  ## Raises:
  ##   FileNotFoundException: If the local file doesn't exist
  ##   SSHException: If the transfer fails
  ##
  ## Note: File permissions are preserved during transfer
  checkGen(scp)
  var
    buffer: array[1024, char]
    bytesRead: int
    f: File
  if not localPath.fileExists():
    raise newException(FileNotFoundException, &"{localPath}: No such file or directory")
  # Validate before opening a channel: a bad path must never reach
  # `channel_exec` or inject an extra SCP protocol line.
  validateRemotePath(remotePath)
  let headerName = scpHeaderFilename(localPath, remotePath)
  # Open the source before creating the remote file: sending to an
  # existing destination truncates it, which must not happen if the
  # source then turns out to be unreadable.
  f = open(localPath, fmRead)
  defer: f.close()
  let
    size = getFileSize(localPath)
    mode = permissionBits(localPath)
  var channel: libssh2.Channel = nil
  try:
    while true:
      channel = scp.session.channel_open_session()
      if channel != nil:
        break
      elif scp.session.session_last_errno() != LIBSSH2_ERROR_EAGAIN:
        let errmsg = scp.session.getLastErrorMessage()
        raise newException(SSHException, &"scp: {remotePath}: {errmsg}")
      else:
        waitSocketOrRaise(scp.session, scp.socket)
    let cmd = scpCmd("-t", remotePath)
    while true:
      let rc = channel.channel_exec(cmd.cstring)
      if rc == LIBSSH2_ERROR_EAGAIN:
        waitSocketOrRaise(scp.session, scp.socket)
      elif rc == 0:
        break
      else:
        raise newException(SSHException,
          &"scp: {remotePath}: remote exec failed: {scp.session.getLastErrorMessage()}")
    # The sink sends its ready byte before reading the C header.
    readAck(channel, scp.session, scp.socket, remotePath, "ready")
    let headLine = "C" & toOct(mode, 4) & " " & $size & " " &
      headerName & "\n"
    writeAll(channel, scp.session, scp.socket,
             addr headLine[0], headLine.len, remotePath, "header")
    readAck(channel, scp.session, scp.socket, remotePath, "header")
    while true:
      bytesRead = f.readBuffer(addr buffer, buffer.len)
      if bytesRead <= 0: break
      writeAll(channel, scp.session, scp.socket,
               addr buffer[0], bytesRead, remotePath, "write data")
    sendAck(channel, scp.session, scp.socket)
    readAck(channel, scp.session, scp.socket, remotePath, "done")
    wait(scp.session, scp.socket, channel.channel_send_eof())
    wait(scp.session, scp.socket, channel.channel_wait_eof())
    wait(scp.session, scp.socket, channel.channel_wait_closed())
    freeChannelWithOwnership(channel, scp.client, scp.session, scp.socket)
  finally:
    freeChannel(channel, scp.client, scp.session, scp.socket)

proc downloadFile*(scp: SCPClient, remotePath, localPath: string) {.async.} =
  ## Downloads a file from the remote server to the local system using SCP.
  ##
  ## Parameters:
  ##   remotePath: Path to the file on the remote server
  ##   localPath: Destination path on the local system
  ##
  ## Raises:
  ##   SSHException: If the file doesn't exist or transfer fails
  ##
  ## Note: File permissions from the remote file are preserved
  ##
  ## Implementation note: the transfer runs directly on a session
  ## channel (`scp -f`) instead of `scp_recv`, so no C `struct stat`
  ## crosses the FFI boundary (its layout differs between Nim's posix
  ## mapping and the C library on some targets, notably Windows).
  ##
  ## The payload stages in a sibling temp file locked to owner-only
  ## access; the destination keeps its own permissions on replacement,
  ## while a new file inherits the remote mode. The rename is the
  ## commit point: channel teardown afterwards is best-effort, so it
  ## can never turn a good download into a reported failure.
  checkGen(scp)
  var
    channel: libssh2.Channel = nil
    buffer: array[1024, char]
    f: File
    tmpPath: string = ""
  validateRemotePath(remotePath)
  try:
    while true:
      channel = scp.session.channel_open_session()
      if channel != nil:
        break
      elif scp.session.session_last_errno() != LIBSSH2_ERROR_EAGAIN:
        let errmsg = scp.session.getLastErrorMessage()
        raise newException(SSHException, &"scp: {remotePath}: {errmsg}")
      else:
        waitSocketOrRaise(scp.session, scp.socket)
    let cmd = scpCmd("-f", remotePath)
    while true:
      let rc = channel.channel_exec(cmd.cstring)
      if rc == LIBSSH2_ERROR_EAGAIN:
        waitSocketOrRaise(scp.session, scp.socket)
      elif rc == 0:
        break
      else:
        raise newException(SSHException,
          &"scp: {remotePath}: remote exec failed: {scp.session.getLastErrorMessage()}")

    # The source waits for our initial ack before sending anything.
    sendAck(channel, scp.session, scp.socket)

    # Read the "C<mode> <size> <name>\n" header, then validate it
    # before creating the local file: a negative size must never
    # silently truncate or over-allocate.
    let header = readScpLine(channel, scp.session, scp.socket,
                           remotePath, "file header")
    if header.len > 0 and header[0] in {'\1', '\2'}:
      # `scp -f` reports remote open failures as an error line instead
      # of a C header; surface that message like readAck does.
      try: sendAck(channel, scp.session, scp.socket)
      except CatchableError: discard
      raise newException(SSHException,
        "scp: " & remotePath & ": " & header[1..^1].strip())
    let size = scpHeaderSize(header, remotePath)

    sendAck(channel, scp.session, scp.socket)

    # Stage in a sibling temp file: localPath stays intact until the
    # transfer and its trailing ACK both succeed.
    let staged = openStageTempFile(localPath)
    tmpPath = staged.path
    f = staged.file
    var received: int64 = 0
    while received < size:
      let rc = channel.channel_read(addr buffer,
        min(int64(buffer.len), size - received).int)
      if rc > 0:
        let bytesWrite = f.writeBuffer(addr buffer, rc)
        if bytesWrite != rc:
          raise newException(SSHException, &"scp: fail to write data: {bytesWrite} wrote, {rc} expected")
        inc(received, int64(rc))
      elif rc == 0:
        raise newException(SSHException,
          &"scp: {remotePath}: unexpected EOF after {received} of {size} bytes")
      elif rc == LIBSSH2_ERROR_EAGAIN:
        waitSocketOrRaise(scp.session, scp.socket)
      else:
        let errmsg = scp.session.getLastErrorMessage()
        raise newException(SSHException, &"scp: error reading {remotePath}: {errmsg} ({rc})")

    # Consume the trailing status byte: \0 means done, anything else
    # carries a server-side error message.
    readAck(channel, scp.session, scp.socket, remotePath, "trailer")
    sendAck(channel, scp.session, scp.socket)
    let remoteMode = scpHeaderMode(header, remotePath)
    f.close()
    f = nil
    # Commit point: the rename replaces the destination atomically.
    # Channel teardown below is best-effort from here on.
    commitTempFile(tmpPath, localPath, remoteMode)
    tmpPath = ""

    try:
      wait(scp.session, scp.socket, channel.channel_send_eof())
      wait(scp.session, scp.socket, channel.channel_wait_eof())
      wait(scp.session, scp.socket, channel.channel_wait_closed())
    except CatchableError:
      discard
    freeChannelWithOwnership(channel, scp.client, scp.session, scp.socket)
  finally:
    if f != nil:
      try: f.close()
      except CatchableError: discard
    removeTempFile(tmpPath)
    freeChannel(channel, scp.client, scp.session, scp.socket)
