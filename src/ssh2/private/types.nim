import libssh2
from asyncnet import AsyncSocket

type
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

  SSHChannel* = object
    impl*: libssh2.Channel
    client*: SSHClient

  SSHException* = object of IOError
  AuthenticationException* = object of SSHException
  FileNotFoundException* = object of SSHException

