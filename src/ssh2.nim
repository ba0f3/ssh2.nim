import asyncdispatch, asyncnet, nativesockets, strformat
import libssh2
import ssh2/private/[agent, channel, types, session, utils]
import ssh2/[scp, sftp]

export agent, channel, types, session
export scp, sftp
export SSHException, AuthenticationException
export sshIoTimeoutMs
export effectiveNewFileMode, openStageTempFile, currentUmask
export channelFreeForTest, channelFreeImpl, drainPendingChannels
export isGenValid
export sftpRemoteMode, freeChannelWithOwnership, channelFreeImpl

when defined(macosx):
  {.passL: "-Wl,-rpath,/opt/homebrew/lib -Wl,-rpath,/usr/local/lib -Wl,-rpath,/opt/local/lib".}

proc newSSHClient*(): SSHClient =
  if init(0) != 0:
    raise newException(SSHException, "libssh2 initialization failed")
  result = new SSHClient
  result.ownsLibRef = true

proc disconnect*(ssh: SSHClient) =
  if ssh == nil:
    return
  if ssh.session != nil and ssh.socket != nil:
    forceCloseSftpDirHandles(ssh, onlyState = nil,
      ssh.session, ssh.socket)
    drainPendingChannels(ssh, allowWait = true)
  if ssh.session != nil:
    ssh.session.close_session()
    ssh.session = nil

  if ssh.socket != nil:
    try:
      ssh.socket.close()
    except CatchableError:
      discard
    ssh.socket = nil
  inc(ssh.generation)
  if ssh.ownsLibRef:
    libssh2.exit()
    ssh.ownsLibRef = false

proc resetConnection(s: SSHClient) =
  if s.session != nil and s.socket != nil:
    forceCloseSftpDirHandles(s, onlyState = nil, s.session, s.socket)
  drainPendingChannels(s, allowWait = false)
  s.pendingChannels.setLen(0)
  if s.session != nil:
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
