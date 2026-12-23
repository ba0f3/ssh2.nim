## SFTP (SSH File Transfer Protocol) Implementation
## =============================================
##
## This module provides SFTP functionality for secure file operations over SSH.
## It supports file transfers, directory operations, and file system manipulation.
##
## Example
## -------
##
## ```nim
## import asyncdispatch
## import ssh2
## import ssh2/sftp
##
## proc main() {.async.} =
##   let ssh = newSSHClient()
##   try:
##     await ssh.connect("example.com", "user", password = "pass")
##     var sftp = initSFTPClient(ssh)
##     defer: sftp.close()
##
##     # Create a directory
##     sftp.mkdir("/remote/new_dir")
##
##     # Upload a file
##     await sftp.put("local.txt", "/remote/new_dir/file.txt")
##
##     # Download a file
##     await sftp.get("/remote/new_dir/file.txt", "local_copy.txt")
##
##     # List directory contents
##     let files = await sftp.dir("/remote/new_dir")
##     for file in files:
##       echo "Name: ", file.name
##       echo "Size: ", file.attributes.filesize
##   finally:
##     ssh.disconnect()
##
## waitFor main()
## ```
##

import asyncdispatch, strformat, strutils, os
import asyncnet
import libssh2, private/[types, utils, session]

export SftpAttributes

when defined(windows):
  const ssh2dynlib = "libssh2.dll"
elif defined(macosx):
  const ssh2dynlib = "libssh2.1.dylib"
else:
  const ssh2dynlib = "libssh2.so.1"

proc c_sftp_fstat_ex(h: SftpHandle, attrs: ptr SftpAttributes,
                     setstat: cint): cint {.
  cdecl, dynlib: ssh2dynlib, importc: "libssh2_sftp_fstat_ex".}
  ## Direct binding: the wrapper's sftp_fstat takes attrs by value
  ## (a struct copy, so retrieval would be lost) and the plain
  ## libssh2_sftp_fstat name is a C macro, not an exported symbol.


const sftpAttrPermissions* = 0x00000004'u64

proc sftpRemoteMode*(attrs: SftpAttributes): int =
  ## Remote Unix mode bits when SFTP attrs include LIBSSH2_SFTP_ATTR_PERMISSIONS.
  if (attrs.flags.uint64 and sftpAttrPermissions) == 0'u64:
    return -1
  attrs.permissions.int and 0o777

proc validatePath(path: string, what: string) =
  ## libssh2 takes paths as (ptr, len) but some C calls treat them as
  ## NUL-terminated; an embedded NUL would silently truncate the path.
  if path.len == 0 or '\0' in path:
    raise newException(SSHException, &"sftp: invalid {what} path: {path.repr}")

proc closeHandle*(handle: SftpHandle, session: Session, socket: AsyncSocket,
                   allowWait = true) =
  ## Best-effort SFTP handle close for all exit paths. Never raises.
  if handle == nil:
    return
  try:
    var guard = 0
    while guard < 50:
      let rc = handle.sftp_close()
      if rc != LIBSSH2_ERROR_EAGAIN:
        break
      if not allowWait:
        break
      if waitsocket(session, socket, 100) <= 0:
        break
      inc guard
  except CatchableError:
    discard

proc forceCloseSftpDirHandles*(ssh: SSHClient, onlyState: SftpState,
                               session: Session, socket: AsyncSocket,
                               allowWait = true) =
  if ssh == nil or ssh.sftpDirHandles.len == 0:
    return
  if session == nil or socket == nil:
    return
  var i = 0
  while i < ssh.sftpDirHandles.len:
    let box = ssh.sftpDirHandles[i]
    if onlyState != nil and box.state != onlyState:
      inc i
      continue
    if box.handle != nil:
      closeHandle(box.handle, session, socket, allowWait)
      box.handle = nil
    if box.state != nil:
      box.state.closed = true
    ssh.sftpDirHandles.delete(i)

proc initSFTPClient*(ssh: SSHClient): SFTPClient =
  ## Creates a new SFTP client from an existing SSH connection.
  ##
  ## Parameters:
  ##   ssh: An authenticated SSHClient instance
  ##
  ## Returns:
  ##   A new SFTPClient instance ready for file operations
  ##
  ## Raises:
  ##   SSHException: If SFTP session initialization fails
  ##
  ## Note: The SSH connection must be established before creating an SFTP client.
  result.session = ssh.session
  result.socket = ssh.socket
  result.client = ssh
  result.gen = ssh.generation
  result.state = SftpState(closed: false)
  drainPendingChannels(ssh, allowWait = false)

  while true:
    result.sftp_session = sftp_init(ssh.session)
    if result.sftp_session == nil and ssh.session.session_last_errno() == LIBSSH2_ERROR_EAGAIN:
      waitSocketOrRaise(ssh.session, ssh.socket)
    else:
      break
  if result.sftp_session == nil:
    raise newException(SSHException, ssh.session.getLastErrorMessage())

proc close*(client: var SFTPClient) =
  ## Closes the SFTP session and frees associated resources.
  ##
  ## Parameters:
  ##   client: The SFTP client to close
  ##
  ## Note: Always close the SFTP session when done to free resources.
  checkGen(client)
  if client.state != nil:
    client.state.closed = true
  if client.client != nil and client.session != nil and client.socket != nil:
    forceCloseSftpDirHandles(client.client, client.state,
      client.session, client.socket)
  if client.sftp_session != nil:
    discard client.sftp_session.sftp_shutdown()
    client.sftp_session = nil

proc put*(client: SFTPClient, localPath, remotePath: string) {.async.} =
  checkGen(client)
  validatePath(remotePath, "remote")
  var
    handle: SftpHandle = nil
    buffer: array[1024, char]
    bytesRead: int
    bytesWrite: cint
    f: File

  if not localPath.fileExists():
    raise newException(FileNotFoundException, &"{localPath}: No such file or directory")
  if client.state != nil and client.state.closed:
    raise newException(SSHException, "sftp: session is closed")

  # Open the source before the destination: opening the remote file with
  # TRUNC first would erase an existing remote file if the source then
  # turns out to be unreadable.
  f = open(localPath, fmRead)
  defer: f.close()

  # NB: libssh2's sftp_open wrapper drops flags/mode (it always sends
  # 0, 0), so call sftp_open_ex directly.
  # NB: the libssh2 wrapper defines LIBSSH2_SFTP_S_* in decimal, but the
  # SFTP protocol uses Unix octal modes -- use 0o literals directly.
  const openFlags = LIBSSH2_FXF_WRITE or LIBSSH2_FXF_CREAT or LIBSSH2_FXF_TRUNC
  const openMode = 0o644'i64
  try:
    while true:
      handle = client.sftp_session.sftp_open_ex(
        remotePath, remotePath.len.uint, openFlags, openMode,
        LIBSSH2_SFTP_OPENFILE)
      if handle != nil: break
      elif client.session.session_last_errno() != LIBSSH2_ERROR_EAGAIN:
        let errmsg = client.session.getLastErrorMessage()
        raise newException(SSHException, &"sftp: {remotePath}: {errmsg}")
      else:
        waitSocketOrRaise(client.session, client.socket)
    while true:
      bytesRead = f.readBuffer(addr buffer, buffer.len)
      if bytesRead <= 0: break
      # sftp_write may write fewer bytes than requested, so advance
      # through the buffer until it is drained.
      var offset = 0
      while offset < bytesRead:
        bytesWrite = handle.sftp_write(addr buffer[offset], bytesRead - offset)
        if bytesWrite == LIBSSH2_ERROR_EAGAIN or bytesWrite == 0:
          waitSocketOrRaise(client.session, client.socket)
        elif bytesWrite < 0:
          raise newException(SSHException,
            &"sftp: fail to write data: error {bytesWrite} after {offset} of {bytesRead} bytes")
        else:
          inc(offset, bytesWrite)
  finally:
    closeHandle(handle, client.session, client.socket)

proc get*(client: SFTPClient, remotePath, localPath: string) {.async.} =
  ## Downloads a file from the remote server to the local system using SFTP.
  ##
  ## Parameters:
  ##   remotePath: Path to the file on the remote server
  ##   localPath: Destination path on the local system where the file will be saved
  ##
  ## The procedure will:
  ## * Open the remote file in read mode
  ## * Create or overwrite the local file
  ## * Transfer the file contents in blocks
  ## * Automatically handle large files by using buffered transfer
  ##
  ## Raises:
  ##   SSHException: If the remote file doesn't exist or is not accessible
  ##   SSHException: If there are permission issues
  ##   SSHException: If the transfer fails or is interrupted
  ##   IOError: If the local file cannot be created or written to
  ##
  ## Example:
  ##   ```nim
  ##   let sftp = initSFTPClient(ssh)
  ##   try:
  ##     await sftp.get("/remote/data.txt", "local_data.txt")
  ##     echo "File downloaded successfully"
  ##   except SSHException as e:
  ##     echo "Download failed: ", e.msg
  ##   ```
  ##
  ## Note: The procedure uses a block size of 1024 bytes for efficient
  ## transfer and memory usage. The transfer is done asynchronously
  ## to prevent blocking the main thread.
  checkGen(client)
  if (client.state != nil and client.state.closed) or client.sftp_session == nil:
    raise newException(SSHException, "sftp: session is closed")
  validatePath(remotePath, "remote")
  const blockSize = 1024
  var
    handle: SftpHandle = nil
    buffer: array[blockSize, char]
    bytesRead: int
    f: File
    tmpPath: string = ""
  # NB: see put(): libssh2's sftp_open wrapper drops flags, so call
  # sftp_open_ex directly.
  try:
    while true:
      handle = client.sftp_session.sftp_open_ex(
        remotePath, remotePath.len.uint, LIBSSH2_FXF_READ, 0,
        LIBSSH2_SFTP_OPENFILE)
      if handle != nil: break
      elif client.session.session_last_errno() == LIBSSH2_ERROR_EAGAIN:
        waitSocketOrRaise(client.session, client.socket)
      else:
        let errmsg = client.session.getLastErrorMessage()
        raise newException(SSHException, &"sftp: {remotePath}: {errmsg}")

    # Stage in a sibling temp file locked to owner-only access:
    # localPath stays intact with its own permissions until EOF.
    let staged = openStageTempFile(localPath)
    tmpPath = staged.path
    f = staged.file

    # Best-effort remote mode for a new destination file (existing
    # destinations keep their own permissions at commit).
    var remoteMode = -1
    block fstatBlock:
      var attrs: SftpAttributes
      while true:
        let frc = c_sftp_fstat_ex(handle, addr attrs, 0)
        if frc == LIBSSH2_ERROR_EAGAIN:
          waitSocketOrRaise(client.session, client.socket)
        elif frc == 0:
          remoteMode = sftpRemoteMode(attrs)
          break fstatBlock
        else:
          break fstatBlock

    while true:
      let rc = handle.sftp_read(cast[ptr cstring](addr buffer[0]), blockSize)
      if rc > 0:
        let bytesWrite = f.writeBuffer(addr buffer[0], rc)
        if bytesWrite != rc:
          raise newException(SSHException, &"sftp: fail to write data: {bytesWrite} wrote, {rc} expected")
        inc(bytesRead, rc)
      elif rc == 0:
        break # clean EOF: the only success path out of the loop
      elif rc == LIBSSH2_ERROR_EAGAIN:
        waitSocketOrRaise(client.session, client.socket)
      else:
        let errmsg = client.session.getLastErrorMessage()
        raise newException(SSHException, &"sftp: error reading {remotePath}: {errmsg} ({rc})")
    f.close()
    f = nil
    commitTempFile(tmpPath, localPath, remoteMode)
    tmpPath = ""
  finally:
    if f != nil:
      try: f.close()
      except CatchableError: discard
    removeTempFile(tmpPath)
    closeHandle(handle, client.session, client.socket)

proc mkdir*(client: SFTPClient, path: string, mode: uint64 = 0) =
  ## Creates a directory on the remote file system.
  ##
  ## Parameters:
  ##   path: Path where to create the directory
  ##   mode: Unix-style permission mode (default: rwxr-xr-x)
  ##
  ## Note: If mode is 0, default permissions (0755) will be used.
  ## NB: LIBSSH2_SFTP_S_* constants in the wrapper are decimal, not
  ## octal -- use a 0o literal for the Unix mode.
  checkGen(client)
  if (client.state != nil and client.state.closed) or client.sftp_session == nil:
    raise newException(SSHException, "sftp: session is closed")
  validatePath(path, "remote")
  var mode = mode
  if mode == 0:
    mode = 0o755'u64

  while true:
    let rc = client.sftp_session.sftp_mkdir(path, mode)
    if rc == LIBSSH2_ERROR_EAGAIN:
      waitSocketOrRaise(client.session, client.socket)
    elif rc == 0:
      break
    else:
      raise newException(SSHException,
        &"sftp: {path}: {client.session.getLastErrorMessage()}")

proc rmdir*(client: SFTPClient, path: string) =
  ## Removes a directory from the remote file system.
  ##
  ## Parameters:
  ##   path: Path to the directory to remove
  ##
  ## Note: Directory must be empty to be removed
  checkGen(client)
  if (client.state != nil and client.state.closed) or client.sftp_session == nil:
    raise newException(SSHException, "sftp: session is closed")
  validatePath(path, "remote")
  while true:
    let rc = client.sftp_session.sftp_rmdir(path)
    if rc == LIBSSH2_ERROR_EAGAIN:
      waitSocketOrRaise(client.session, client.socket)
    elif rc == 0:
      break
    else:
      raise newException(SSHException,
        &"sftp: {path}: {client.session.getLastErrorMessage()}")

proc unlink*(client: SFTPClient, path: string) =
  ## Removes a file from the remote file system.
  ##
  ## Parameters:
  ##   path: Path to the file to remove
  checkGen(client)
  if (client.state != nil and client.state.closed) or client.sftp_session == nil:
    raise newException(SSHException, "sftp: session is closed")
  validatePath(path, "remote")
  while true:
    let rc = client.sftp_session.sftp_unlink(path)
    if rc == LIBSSH2_ERROR_EAGAIN:
      waitSocketOrRaise(client.session, client.socket)
    elif rc == 0:
      break
    else:
      raise newException(SSHException,
        &"sftp: {path}: {client.session.getLastErrorMessage()}")

proc rename*(client: SFTPClient, sourcefile, destfile: string) {.async.} =
  ## Renames or moves a file on the remote file system.
  ##
  ## Parameters:
  ##   sourcefile: Current path of the file
  ##   destfile: New path for the file
  checkGen(client)
  if (client.state != nil and client.state.closed) or client.sftp_session == nil:
    raise newException(SSHException, "sftp: session is closed")
  validatePath(sourcefile, "source")
  validatePath(destfile, "destination")
  while true:
    let rc = client.sftp_session.sftp_rename(sourcefile, destfile)
    if rc == LIBSSH2_ERROR_EAGAIN:
      waitSocketOrRaise(client.session, client.socket)
    elif rc == 0:
      break
    else:
      raise newException(SSHException,
        &"sftp: {sourcefile}: {client.session.getLastErrorMessage()}")

iterator items*(client: SFTPClient, path: string): tuple[name: string, attributes: SftpAttributes] =
  ## Iterates over the contents of a remote directory.
  ##
  ## Parameters:
  ##   path: Path to the directory to list
  ##
  ## Returns:
  ##   Iterator yielding tuples containing file names and their attributes
  ##
  ## Example:
  ##   ```nim
  ##   for item in sftp.items("/remote/dir"):
  ##     echo "File: ", item.name
  ##     echo "Size: ", item.attributes.filesize
  ##   ```
  checkGen(client)
  validatePath(path, "remote")
  if (client.state != nil and client.state.closed) or client.sftp_session == nil:
    raise newException(SSHException, "sftp: session is not active")
  var box: SftpDirHandleBox = nil
  var handle: SftpHandle = nil
  var rc: cint
  while true:
    handle = client.sftp_session.sftp_opendir(path, flags = 0, mode = 0)
    if handle != nil: break
    elif client.session.session_last_errno() == LIBSSH2_ERROR_EAGAIN:
      waitSocketOrRaise(client.session, client.socket)
    else:
      let errmsg = client.session.getLastErrorMessage()
      raise newException(SSHException, &"sftp: {path}: {errmsg}")
  if client.client != nil:
    box = SftpDirHandleBox(state: client.state, handle: handle)
    client.client.sftpDirHandles.add(box)
  try:
    while true:
      checkGen(client)
      if client.state == nil or client.state.closed or client.sftp_session == nil:
        raise newException(SSHException,
          "sftp: session closed during directory listing")
      const blockSize = 512
      var
        name: array[blockSize, char]
        attrs: SftpAttributes
      while true:
        rc = handle.sftp_readdir(cast[ptr cstring](addr name[0]), blockSize, addr attrs)
        if rc != LIBSSH2_ERROR_EAGAIN:
          break
        waitSocketOrRaise(client.session, client.socket)
      if rc > 0:
        yield ($cast[cstring](addr name[0]), attrs)
        checkGen(client)
        if client.state == nil or client.state.closed or client.sftp_session == nil:
          raise newException(SSHException,
            "sftp: session closed during directory listing")
      elif rc == 0:
        break
      else:
        let errmsg = client.session.getLastErrorMessage()
        raise newException(SSHException, &"sftp: error listing {path}: {errmsg} ({rc})")
  finally:
    if box != nil and client.client != nil:
      let idx = client.client.sftpDirHandles.find(box)
      if idx >= 0:
        client.client.sftpDirHandles.delete(idx)
    if handle != nil and isGenValid(client) and client.state != nil and
        not client.state.closed and client.sftp_session != nil:
      closeHandle(handle, client.session, client.socket)
    if box != nil:
      box.handle = nil

proc dir*(client: SFTPClient, path: string): Future[seq[tuple[name: string, attributes: SftpAttributes]]] {.async.} =
  ## Lists the contents of a remote directory asynchronously.
  ##
  ## Parameters:
  ##   path: Path to the directory to list
  ##
  ## Returns:
  ##   Sequence of tuples containing file names and their attributes
  ##
  ## Example:
  ##   ```nim
  ##   let files = await sftp.dir("/remote/dir")
  ##   for file in files:
  ##     echo "Name: ", file.name
  ##     echo "Size: ", file.attributes.filesize
  ##   ```
  checkGen(client)
  if (client.state != nil and client.state.closed) or client.sftp_session == nil:
    raise newException(SSHException, "sftp: session is closed")
  for item in client.items(path):
    result.add(item)
