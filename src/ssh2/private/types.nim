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

  SCPClient* = object
    session*: Session
    socket*: AsyncSocket

  SFTPClient* = object
    session*: Session
    socket*: AsyncSocket
    sftp_session*: Sftp

  SSHChannel* = object
    impl*: libssh2.Channel
    client*: SSHClient

  SSHException* = object of IOError
  AuthenticationException* = object of SSHException
  FileNotFoundException* = object of SSHException

