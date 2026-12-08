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

proc sendAck(channel: libssh2.Channel, session: Session,
             socket: AsyncSocket) =
  ## Sends the single-zero-byte SCP acknowledgement, waiting if needed.
  var ack: char = '\0'
  while true:
    let rc = channel.channel_write(cast[cstring](addr ack), 1)
    if rc == LIBSSH2_ERROR_EAGAIN or rc == 0:
      discard waitsocket(session, socket)
    elif rc == 1:
      break
    else:
      raise newException(SSHException, &"scp: failed to send ack: {rc}")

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
  var
    channel: libssh2.Channel
    buffer: array[1024, char]
    bytesRead: int
    bytesWrite: cint
    f: File
  if not localPath.fileExists():
    raise newException(FileNotFoundException, &"{localPath}: No such file or directory")
  # Open the source before creating the remote file: scp_send with an
  # existing destination truncates it, which must not happen if the
  # source then turns out to be unreadable.
  f = open(localPath, fmRead)
  defer: f.close()
  let
    size = getFileSize(localPath).int
    mode = permissionBits(localPath)
  while true:
    channel = scp.session.scp_send(remotePath, mode, size)
    if channel != nil: break
    elif scp.session.session_last_errno() != LIBSSH2_ERROR_EAGAIN:
      let errmsg = scp.session.getLastErrorMessage()
      raise newException(SSHException, &"scp: {remotePath}: {errmsg}")
    else:
      discard waitsocket(scp.session, scp.socket)
  while true:
    bytesRead = f.readBuffer(addr buffer, buffer.len)
    if bytesRead <= 0: break
    # channel_write may write fewer bytes than requested (flow
    # control), so advance through the buffer until it is drained.
    var offset = 0
    while offset < bytesRead:
      bytesWrite = channel.channel_write(
        cast[cstring](addr buffer[offset]), bytesRead - offset)
      if bytesWrite == LIBSSH2_ERROR_EAGAIN or bytesWrite == 0:
        discard waitsocket(scp.session, scp.socket)
      elif bytesWrite < 0:
        raise newException(SSHException,
          &"scp: fail to write data: error {bytesWrite} after {offset} of {bytesRead} bytes")
      else:
        inc(offset, bytesWrite)

  wait(scp.session, scp.socket, channel.channel_send_eof())
  wait(scp.session, scp.socket, channel.channel_wait_eof())
  wait(scp.session, scp.socket, channel.channel_wait_closed())
  discard channel.channel_free()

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
  var
    channel: libssh2.Channel
    buffer: array[1024, char]
    f: File
  while true:
    channel = scp.session.channel_open_session()
    if channel != nil:
      break
    elif scp.session.session_last_errno() != LIBSSH2_ERROR_EAGAIN:
      let errmsg = scp.session.getLastErrorMessage()
      raise newException(SSHException, &"scp: {remotePath}: {errmsg}")
    else:
      discard waitsocket(scp.session, scp.socket)
  let cmd = "scp -f " & remotePath
  while true:
    let rc = channel.channel_exec(cmd.cstring)
    if rc == LIBSSH2_ERROR_EAGAIN:
      discard waitsocket(scp.session, scp.socket)
    elif rc == 0:
      break
    else:
      raise newException(SSHException,
        &"scp: {remotePath}: remote exec failed: {scp.session.getLastErrorMessage()}")

  # The source waits for our initial ack before sending anything.
  sendAck(channel, scp.session, scp.socket)

  # Read the "C<mode> <size> <name>\n" header.
  var header = newStringOfCap(128)
  var hbuf: array[64, char]
  while not header.endsWith("\n"):
    let rc = channel.channel_read(addr hbuf, hbuf.len)
    if rc > 0:
      let prev = header.len
      header.setLen(prev + rc)
      copyMem(addr header[prev], addr hbuf[0], rc)
    elif rc == LIBSSH2_ERROR_EAGAIN:
      discard waitsocket(scp.session, scp.socket)
    else:
      raise newException(SSHException,
        &"scp: {remotePath}: no file header from server ({rc})")
  let parts = header.strip().split(' ', maxsplit = 2)
  if parts.len != 3 or not parts[0].startsWith("C"):
    raise newException(SSHException,
      &"scp: {remotePath}: bad file header: {header.strip()}")
  let size =
    try:
      parseInt(parts[1])
    except ValueError:
      raise newException(SSHException,
        &"scp: {remotePath}: bad file size: {parts[1]}")

  sendAck(channel, scp.session, scp.socket)

  f = open(localPath, fmWrite)
  defer: f.close()
  var received = 0
  while received < size:
    let rc = channel.channel_read(addr buffer, min(buffer.len, size - received))
    if rc > 0:
      let bytesWrite = f.writeBuffer(addr buffer, rc)
      if bytesWrite != rc:
        raise newException(SSHException, &"scp: fail to write data: {bytesWrite} wrote, {rc} expected")
      inc(received, rc)
    elif rc == 0:
      raise newException(SSHException,
        &"scp: {remotePath}: unexpected EOF after {received} of {size} bytes")
    elif rc == LIBSSH2_ERROR_EAGAIN:
      discard waitsocket(scp.session, scp.socket)
    else:
      let errmsg = scp.session.getLastErrorMessage()
      raise newException(SSHException, &"scp: error reading {remotePath}: {errmsg} ({rc})")

  # Consume the trailing status byte: \0 means done, anything else
  # carries a server-side error message.
  var status: char
  while true:
    let rc = channel.channel_read(addr status, 1)
    if rc == 1:
      break
    elif rc == LIBSSH2_ERROR_EAGAIN:
      discard waitsocket(scp.session, scp.socket)
    else:
      raise newException(SSHException,
        &"scp: {remotePath}: missing trailer byte ({rc})")
  if status != '\0':
    var msg = newStringOfCap(256)
    var mbuf: array[64, char]
    while not msg.endsWith("\n"):
      let rc = channel.channel_read(addr mbuf, mbuf.len)
      if rc > 0:
        let prev = msg.len
        msg.setLen(prev + rc)
        copyMem(addr msg[prev], addr mbuf[0], rc)
      elif rc == LIBSSH2_ERROR_EAGAIN:
        discard waitsocket(scp.session, scp.socket)
      else:
        break
    raise newException(SSHException, &"scp: {remotePath}: {msg.strip()}")
  sendAck(channel, scp.session, scp.socket)

  wait(scp.session, scp.socket, channel.channel_send_eof())
  wait(scp.session, scp.socket, channel.channel_wait_eof())
  wait(scp.session, scp.socket, channel.channel_wait_closed())
  discard channel.channel_free()
