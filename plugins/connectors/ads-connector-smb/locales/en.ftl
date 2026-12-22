host = SMB host
    .description = Hostname or IP address of the SMB2/SMB3 server.

port = SMB port
    .description = TCP port of the SMB server (default: 445).

share = Share name
    .description = SMB share name to connect to.

base-path = Base path
    .description = Optional relative subdirectory inside the share to restrict discovery.

username = Username
    .description = SMB authentication username.

password = Password
    .description = SMB authentication password.

domain = Domain
    .description = Optional Windows/Active Directory domain or workgroup name.

require-signing = Require SMB signing
    .description = Require SMB2/SMB3 message signing for integrity protection.

require-encryption = Require SMB encryption
    .description = Require SMB3 transport encryption for confidentiality.

include-globs = Include globs
    .description = Optional glob patterns for relative share paths to include.

exclude-globs = Exclude globs
    .description = Optional glob patterns for relative share paths to exclude.

max-file-size-bytes = Maximum file size (bytes)
    .description = Skip files larger than this size in bytes (0 means unlimited).

connect-timeout-secs = Connect timeout (seconds)
    .description = Maximum seconds allowed to establish the SMB connection.

io-timeout-secs = I/O timeout (seconds)
    .description = Maximum seconds allowed for a single SMB I/O operation.
