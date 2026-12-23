## SSH2 for Nim
## =============
##
## This module provides a high-level async API for SSH operations using libssh2.
## It supports SSH connections, command execution, and various authentication methods.
##
## Example
## -------
##
## ```nim
## import asyncdispatch
## import ssh2
##
## proc main() {.async.} =
##   let client = newSSHClient()
##   try:
##     # Connect with password authentication
##     await client.connect("example.com", "user", password = "pass")
##
##     # Execute a command
##     let (stdout, stderr, exitcode) = await client.execCommand("ls -la")
##     echo "Exit code: ", exitcode
##     echo "Output: ", stdout
##     if stderr.len > 0:
##       echo "Errors: ", stderr
##
##     # SCP file transfer (no extra import needed)
##     let scp = client.initSCPClient()
##     await scp.uploadFile("local.txt", "/remote/path/file.txt")
##
##     # SFTP operations (no extra import needed)
##     var sftp = client.initSFTPClient()
##     defer: sftp.close()
##     sftp.mkdir("/remote/new_dir")
##   finally:
##     client.disconnect()
##
## waitFor main()
## ```
##
## The `scp` and `sftp` submodules are re-exported, so no extra imports
## are needed for file transfers.
##
## Authentication
## --------------
## The module supports multiple authentication methods:
## * Password authentication
## * Public key authentication
## * SSH agent authentication
##
## Error Handling
## --------------
## The module uses custom exceptions:
## * SSHException: General SSH errors
## * AuthenticationException: Authentication-related errors

import asyncdispatch, asyncnet, nativesockets, strformat
import libssh2
import ssh2/private/[agent, channel, types, session, utils]
import ssh2/[scp, sftp]

export agent, channel, types, session
export scp, sftp
export SSHException, AuthenticationException
export sshIoTimeoutMs
export effectiveNewFileMode, openStageTempFile, currentUmask
export isGenValid
export sftpRemoteMode, freeChannelWithOwnership, drainPendingChannels

# libssh2 is dlopen()ed by bare filename on macOS; embed Homebrew and
# MacPorts library dirs so downstream consumers importing ssh2 work too.
when defined(macosx):
  {.passL: "-Wl,-rpath,/opt/homebrew/lib -Wl,-rpath,/usr/local/lib -Wl,-rpath,/opt/local/lib".}

proc newSSHClient*(): SSHClient =
  ## Creates a new SSH client and initializes the underlying libssh2 library.
  ## Raises SSHException if initialization fails.
  ##
  ## Returns:
  ##   A new SSHClient instance ready for connections
  if init(0) != 0:
    raise newException(SSHException, "libssh2 initialization failed")
  result = new SSHClient
  result.ownsLibRef = true

proc disconnect*(ssh: SSHClient) =
  ## Cleanly disconnects the SSH session and frees resources.
  ## Should be called when the client is no longer needed.
  ##
  ## It's recommended to use this in a `finally` block or with defer:
  ## ```nim
  ## let client = newSSHClient()
  ## defer: client.disconnect()
  ## ```
  ## Safe to call on a fresh or already-disconnected client.
  if ssh == nil:
    return
  if ssh.session != nil and ssh.socket != nil:
    forceCloseSftpDirHandles(ssh, onlyState = nil,
      ssh.session, ssh.socket, allowWait = true)
    drainPendingChannels(ssh, allowWait = true)
  for box in ssh.sftpDirHandles:
    box.handle = nil
    if box.state != nil:
      box.state.closed = true
  ssh.sftpDirHandles.setLen(0)
  ssh.pendingChannels.setLen(0)
  if ssh.session != nil:
    ssh.session.close_session()
    ssh.session = nil

  if ssh.socket != nil:
    try:
      ssh.socket.close()
    except CatchableError:
      discard
    ssh.socket = nil
  # Invalidates transfer clients snapshotting the freed session.
  inc(ssh.generation)
  # Release this client's libssh2 reference exactly once; a second
  # disconnect() must not decrement the process-wide count again.
  if ssh.ownsLibRef:
    libssh2.exit()
    ssh.ownsLibRef = false

proc resetConnection(s: SSHClient) =
  ## Frees the current session/socket without touching the libssh2
  ## reference count (used for reconnect and for failed connects).
  ## Bumps the generation so pre-existing transfer clients fail fast
  ## instead of touching the freed native session.
  if s.session != nil and s.socket != nil:
    forceCloseSftpDirHandles(s, onlyState = nil, s.session, s.socket,
      allowWait = false)
  drainPendingChannels(s, allowWait = false)
  for box in s.sftpDirHandles:
    box.handle = nil
    if box.state != nil:
      box.state.closed = true
  s.sftpDirHandles.setLen(0)
  s.pendingChannels.setLen(0)
  if s.session != nil:
    # session_free() cannot block on a broken socket, unlike the
    # disconnect handshake in disconnect().
    discard s.session.session_free()
    s.session = nil
  if s.socket != nil:
    try:
      s.socket.close()
    except CatchableError:
      discard
    s.socket = nil
  inc(s.generation)

proc connect*(s: SSHClient, hostname: string, username: string, port = Port(22), password = "", privKey = "", pubKey = "", useAgent = false) {.async.} =
  ## Establishes an SSH connection to a remote host with the specified authentication method.
  ##
  ## Parameters:
  ##   hostname: The remote host to connect to
  ##   username: The username for authentication
  ##   port: The SSH port (default: 22)
  ##   password: Optional password for password auth or private key passphrase
  ##   privKey: Path to private key file for public key authentication
  ##   pubKey: Path to public key file (optional with private key)
  ##   useAgent: Whether to attempt authentication using SSH agent
  ##
  ## Authentication Methods:
  ## * Password: Set `password` parameter
  ## * Public Key: Set `privKey` and optionally `pubKey`
  ## * SSH Agent: Set `useAgent` to true
  ##
  ## Raises:
  ##   SSHException: On connection or handshake failure
  ##   AuthenticationException: On authentication failure
  if s.session != nil or s.socket != nil:
    resetConnection(s)
  if not s.ownsLibRef:
    if init(0) != 0:
      raise newException(SSHException, "libssh2 initialization failed")
    s.ownsLibRef = true
  try:
    s.socket = newAsyncSocket()
    s.socket.setSockOpt(OptNoDelay, true, level = IPPROTO_TCP.cint)
    await s.socket.connect(hostname, port)
    s.session = initSession()
    s.session.setBlocking(false)
    s.session.handshake(s.socket.getFd())

    if useAgent:
      let agent = initAgent(s.session)
      try:
        agent.connect()
        agent.listIdentities()

        var authenticated = false
        for identity in agent.identities:
          try:
            if agent.authenticate(identity, username):
              authenticated = true
              break
          except AuthenticationException:
            continue
        if not authenticated:
          raise newException(AuthenticationException,
            &"Authentication with username {username} via ssh-agent failed!")
      finally:
        agent.close_agent()
    else:
      if privKey.len != 0:
        discard s.session.authPublicKey(username, privKey, pubKey, password)
      else:
        discard s.session.authPassword(username, password)
  except CatchableError:
    resetConnection(s)
    raise

proc execCommand*(s: SSHClient, command: string): Future[(string, string, int)] {.async.} =
  ## Executes a command on the remote host and returns its output.
  ##
  ## Parameters:
  ##   command: The shell command to execute
  ##
  ## Returns:
  ##   A tuple containing:
  ##   * stdout (string): Standard output from the command
  ##   * stderr (string): Standard error from the command
  ##   * exitcode (int): Exit code of the command
  ##
  ## Raises:
  ##   SSHException: If command execution fails
  var channel = initChannel(s)
  try:
    if not channel.exec(command):
      raise newException(SSHException, &"Error: {s.session.getLastErrorMessage()}")

    var
      stdout: string
      stderr: string
      exitcode = 127

    stdout = channel.read()
    stderr = channel.readError()

    if channel.close():
      exitcode = channel.getExitStatus()
    channel.free()
    result = (stdout, stderr, exitcode)
  finally:
    closeAndFree(channel)
