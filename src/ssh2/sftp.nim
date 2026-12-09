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

import asyncdispatch, strformat, os
import asyncnet
import libssh2, private/[types, utils, session]

export SftpAttributes

proc closeHandle(handle: SftpHandle, session: Session, socket: AsyncSocket) =
  ## Best-effort SFTP handle close for all exit paths. Never raises.
  if handle == nil:
    return
  try:
    var guard = 0
    while guard < 50:
      let rc = handle.sftp_close()
      if rc != LIBSSH2_ERROR_EAGAIN:
        break
      discard waitsocket(session, socket)
      inc guard
  except CatchableError:
    discard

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

  while true:
    result.sftp_session = sftp_init(ssh.session)
    if result.sftp_session == nil and ssh.session.session_last_errno() == LIBSSH2_ERROR_EAGAIN:
      discard ssh.waitsocket()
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
  if client.sftp_session != nil:
    discard client.sftp_session.sftp_shutdown()
    client.sftp_session = nil

proc put*(client: SFTPClient, localPath, remotePath: string) {.async.} =
  var
    handle: SftpHandle = nil
    buffer: array[1024, char]
    bytesRead: int
    bytesWrite: cint
    f: File

  if not localPath.fileExists():
    raise newException(FileNotFoundException, &"{localPath}: No such file or directory")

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
        discard waitsocket(client.session, client.socket)
    while true:
      bytesRead = f.readBuffer(addr buffer, buffer.len)
      if bytesRead <= 0: break
      # sftp_write may write fewer bytes than requested, so advance
      # through the buffer until it is drained.
      var offset = 0
      while offset < bytesRead:
        bytesWrite = handle.sftp_write(addr buffer[offset], bytesRead - offset)
        if bytesWrite == LIBSSH2_ERROR_EAGAIN or bytesWrite == 0:
          discard waitsocket(client.session, client.socket)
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
  const blockSize = 1024
  var
    handle: SftpHandle = nil
    buffer: array[blockSize, char]
    bytesRead: int
    f: File
  # NB: see put(): libssh2's sftp_open wrapper drops flags, so call
  # sftp_open_ex directly.
  try:
    while true:
      handle = client.sftp_session.sftp_open_ex(
        remotePath, remotePath.len.uint, LIBSSH2_FXF_READ, 0,
        LIBSSH2_SFTP_OPENFILE)
      if handle != nil: break
      elif client.session.session_last_errno() == LIBSSH2_ERROR_EAGAIN:
        discard waitsocket(client.session, client.socket)
      else:
        let errmsg = client.session.getLastErrorMessage()
        raise newException(SSHException, &"sftp: {remotePath}: {errmsg}")

    f = open(localPath, fmWrite)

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
        discard waitsocket(client.session, client.socket)
      else:
        let errmsg = client.session.getLastErrorMessage()
        raise newException(SSHException, &"sftp: error reading {remotePath}: {errmsg} ({rc})")
  finally:
    if f != nil:
      try: f.close()
      except CatchableError: discard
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
  var mode = mode
  if mode == 0:
    mode = 0o755'u64

  while true:
    let rc = client.sftp_session.sftp_mkdir(path, mode)
    if rc == LIBSSH2_ERROR_EAGAIN:
      discard waitsocket(client.session, client.socket)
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
  while true:
    let rc = client.sftp_session.sftp_rmdir(path)
    if rc == LIBSSH2_ERROR_EAGAIN:
      discard waitsocket(client.session, client.socket)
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
  while true:
    let rc = client.sftp_session.sftp_unlink(path)
    if rc == LIBSSH2_ERROR_EAGAIN:
      discard waitsocket(client.session, client.socket)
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
  while true:
    let rc = client.sftp_session.sftp_rename(sourcefile, destfile)
    if rc == LIBSSH2_ERROR_EAGAIN:
      discard waitsocket(client.session, client.socket)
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
  var
    handle: SftpHandle
    rc: cint
  while true:
    handle = client.sftp_session.sftp_opendir(path, flags = 0, mode = 0)
    if handle != nil: break
    elif client.session.session_last_errno() == LIBSSH2_ERROR_EAGAIN:
      discard waitsocket(client.session, client.socket)
    else:
      let errmsg = client.session.getLastErrorMessage()
      raise newException(SSHException, &"sftp: {path}: {errmsg}")

  while true:
    const blockSize = 512
    var
      name: array[blockSize, char]
      attrs: SftpAttributes
    while true:
      rc = handle.sftp_readdir(cast[ptr cstring](addr name[0]), blockSize, addr attrs)
      if rc != LIBSSH2_ERROR_EAGAIN:
        break
      discard waitsocket(client.session, client.socket)
    if rc > 0:
      yield ($cast[cstring](addr name[0]), attrs)
    elif rc == 0:
      break # clean end of directory
    else:
      let errmsg = client.session.getLastErrorMessage()
      closeHandle(handle, client.session, client.socket)
      raise newException(SSHException, &"sftp: error listing {path}: {errmsg} ({rc})")
  closeHandle(handle, client.session, client.socket)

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
  for item in client.items(path):
    result.add(item)
