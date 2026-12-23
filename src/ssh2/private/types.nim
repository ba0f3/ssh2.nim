import libssh2
from asyncnet import AsyncSocket

var sshIoTimeoutMs* = 30_000
  ## Maximum time a socket may stay unready during EAGAIN retries.

type
  SftpState* = ref object
    closed*: bool

  SftpDirHandleBox* = ref object
    handle*: SftpHandle
    state*: SftpState

  SSHClient* = ref object of RootObj
    socket*: AsyncSocket
    session*: Session
    ownsLibRef*: bool
      ## True while this client holds a libssh2 init() reference.
      ## Cleared by the first disconnect(); makes repeat disconnects safe
      ## without unbalancing libssh2's process-wide reference count.
    generation*: uint64
      ## Bumped whenever the native session is freed (reconnect, failed
      ## connect cleanup, disconnect). Child transfer clients snapshot
      ## this at creation; a mismatch means they reference a freed
      ## session and must refuse to run.
    pendingChannels*: seq[libssh2.Channel]
      ## Channels that could not be channel_free()d yet (persistent EAGAIN).
    sftpDirHandles*: seq[SftpDirHandleBox]
      ## Live SFTP directory iterators; closed on disconnect / sftp.close.

  SCPClient* = object
    session*: Session
    socket*: AsyncSocket
    client*: SSHClient
      ## Owning client, for stale-generation checks. Nil only for
      ## zero-initialized values, which fail fast on first use.
    gen*: uint64
      ## Generation stamped at creation; must match client.generation.

  SFTPClient* = object
    session*: Session
    socket*: AsyncSocket
    sftp_session*: Sftp
    client*: SSHClient
    gen*: uint64
    state*: SftpState

  SSHChannel* = object
    impl*: libssh2.Channel
    client*: SSHClient

  SSHException* = object of IOError
  AuthenticationException* = object of SSHException
  FileNotFoundException* = object of SSHException
