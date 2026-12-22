//! NTSTATUS constants and exact mapping from SMB2/SMB3 errors to `ads-plugin-sdk` [`SdkError`].

use ads_plugin_sdk::SdkError;

/// `STATUS_ACCESS_DENIED`
pub const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
/// `STATUS_OBJECT_NAME_NOT_FOUND`
pub const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
/// `STATUS_OBJECT_NAME_COLLISION`
pub const STATUS_OBJECT_NAME_COLLISION: u32 = 0xC000_0035;
/// `STATUS_OBJECT_PATH_NOT_FOUND`
pub const STATUS_OBJECT_PATH_NOT_FOUND: u32 = 0xC000_003A;
/// `STATUS_SHARING_VIOLATION`
pub const STATUS_SHARING_VIOLATION: u32 = 0xC000_0043;
/// `STATUS_LOCK_VIOLATION`
pub const STATUS_LOCK_VIOLATION: u32 = 0xC000_0054;
/// `STATUS_WRONG_PASSWORD`
pub const STATUS_WRONG_PASSWORD: u32 = 0xC000_006A;
/// `STATUS_LOGON_FAILURE`
pub const STATUS_LOGON_FAILURE: u32 = 0xC000_006D;
/// `STATUS_MEDIA_WRITE_PROTECTED`
pub const STATUS_MEDIA_WRITE_PROTECTED: u32 = 0xC000_00A2;
/// `STATUS_NETWORK_NAME_DELETED` (tree disconnect / share reset)
pub const STATUS_NETWORK_NAME_DELETED: u32 = 0xC000_00C9;
/// `STATUS_USER_SESSION_DELETED` (session torn down on server)
pub const STATUS_USER_SESSION_DELETED: u32 = 0xC000_0203;
/// `STATUS_NETWORK_SESSION_EXPIRED` (session/credentials expired)
pub const STATUS_NETWORK_SESSION_EXPIRED: u32 = 0xC000_035C;
/// `STATUS_END_OF_FILE`
pub const STATUS_END_OF_FILE: u32 = 0xC000_0011;
/// `STATUS_NO_MORE_FILES`
pub const STATUS_NO_MORE_FILES: u32 = 0x8000_0006;

/// Windows `FILE_ATTRIBUTE_DIRECTORY` bitmask.
pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
/// Windows `FILE_ATTRIBUTE_REPARSE_POINT` bitmask (symlinks, junctions, mount points).
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// Returns `true` if raw Windows file attributes mark a symlink or reparse point.
#[must_use]
pub const fn is_reparse_point_attr(raw_attributes: u32) -> bool {
    (raw_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

/// Maps an SMB2/SMB3 `NTSTATUS` code into the exact `ads-plugin-sdk` [`SdkError`].
#[must_use]
pub fn map_ntstatus_to_sdk_error(status: u32, context: &str) -> SdkError {
    match status {
        STATUS_SHARING_VIOLATION | STATUS_LOCK_VIOLATION => {
            SdkError::locked(format!("{context} (NTSTATUS 0x{status:08X})"))
        }
        STATUS_ACCESS_DENIED | STATUS_MEDIA_WRITE_PROTECTED => {
            SdkError::permission_denied(format!("{context} (NTSTATUS 0x{status:08X})"))
        }
        STATUS_LOGON_FAILURE | STATUS_WRONG_PASSWORD => {
            SdkError::auth_failed(format!("{context} (NTSTATUS 0x{status:08X})"))
        }
        STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND => {
            SdkError::not_found(format!("{context} (NTSTATUS 0x{status:08X})"))
        }
        STATUS_OBJECT_NAME_COLLISION => {
            SdkError::already_exists(format!("{context} (NTSTATUS 0x{status:08X})"))
        }
        other => SdkError::io(format!("{context} (NTSTATUS 0x{other:08X})")),
    }
}

/// Maps an [`smb::Error`] to [`SdkError`], extracting NTSTATUS codes when present and redacting secrets.
#[must_use]
pub fn map_smb_error(
    err: &smb::Error,
    context: &str,
    sanitize: impl Fn(&str) -> String,
) -> SdkError {
    match err {
        smb::Error::ReceivedErrorMessage(status, _)
        | smb::Error::UnexpectedMessageStatus(status) => {
            map_ntstatus_to_sdk_error(*status, &sanitize(context))
        }
        smb::Error::MissingPermissions(msg) => {
            SdkError::permission_denied(sanitize(&format!("{context}: {msg}")))
        }
        smb::Error::NotFound(msg) => SdkError::not_found(sanitize(&format!("{context}: {msg}"))),
        smb::Error::Cancelled(msg) => SdkError::cancelled(sanitize(&format!("{context}: {msg}"))),
        smb::Error::SspiError(msg) => SdkError::auth_failed(sanitize(&format!(
            "{context}: SSPI authentication error: {msg}"
        ))),
        smb::Error::InvalidArgument(msg) | smb::Error::InvalidConfiguration(msg) => {
            SdkError::invalid_argument(sanitize(&format!("{context}: {msg}")))
        }
        smb::Error::UnsupportedOperation(msg)
        | smb::Error::UnsupportedAuthenticationMechanism(msg) => {
            SdkError::unsupported(sanitize(&format!("{context}: {msg}")))
        }
        other => SdkError::io(sanitize(&format!("{context}: {other}"))),
    }
}

/// Returns `true` if `status` indicates the SMB tree or user session is no longer valid and the
/// cached client connection should be invalidated for reconnection.
#[must_use]
pub const fn is_connection_invalidating_ntstatus(status: u32) -> bool {
    matches!(
        status,
        STATUS_NETWORK_NAME_DELETED | STATUS_USER_SESSION_DELETED | STATUS_NETWORK_SESSION_EXPIRED
    )
}

/// Returns `true` if `err` indicates transport failure, timeout, or invalidated tree/session.
#[must_use]
pub fn is_connection_invalidating_smb_error(err: &smb::Error) -> bool {
    match err {
        smb::Error::ConnectionStopped
        | smb::Error::IoError(_)
        | smb::Error::TransportError(_)
        | smb::Error::OperationTimeout(_, _) => true,
        smb::Error::ReceivedErrorMessage(status, _)
        | smb::Error::UnexpectedMessageStatus(status) => {
            is_connection_invalidating_ntstatus(*status)
        }
        smb::Error::InvalidState(msg) => msg.to_ascii_lowercase().contains("session is invalid"),
        _ => false,
    }
}

/// Returns `true` if an `std::io::Error` from `smb::resource::File` indicates transport failure,
/// timeout, or invalidated tree/session (including string-erased errors from `write_block`/`flush`).
#[must_use]
pub fn is_connection_invalidating_io_error(err: &std::io::Error) -> bool {
    if let Some(smb_err) = err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<smb::Error>())
    {
        return is_connection_invalidating_smb_error(smb_err);
    }
    if matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::TimedOut
    ) {
        return true;
    }
    let lower = err.to_string().to_ascii_lowercase();
    lower.contains("connection is stopped")
        || lower.contains("transport error:")
        || lower.contains("timed out")
        || lower.contains("broken pipe")
        || lower.contains("connection reset")
        || lower.contains("connection aborted")
        || lower.contains("not connected")
        || lower.contains("unexpected end of file")
        || lower.contains("unexpected eof")
        || lower.contains("session is invalid")
        || lower.contains("network session expired")
        || lower.contains("c000035c")
        || lower.contains("user session deleted")
        || lower.contains("c0000203")
        || lower.contains("network name deleted")
        || lower.contains("c00000c9")
}

/// Returns `true` if `err` represents `STATUS_END_OF_FILE`.
#[must_use]
pub const fn is_eof_error(err: &smb::Error) -> bool {
    matches!(
        err,
        smb::Error::ReceivedErrorMessage(STATUS_END_OF_FILE, _)
            | smb::Error::UnexpectedMessageStatus(STATUS_END_OF_FILE)
    )
}

/// Returns `true` if an `std::io::Error` returned by `smb::resource::File` represents EOF.
#[must_use]
pub fn is_eof_io_error(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::UnexpectedEof
        || err
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<smb::Error>())
            .is_some_and(is_eof_error)
    {
        return true;
    }
    let lower = err.to_string().to_ascii_lowercase();
    lower.contains("end of file") || lower.contains("c0000011")
}

/// Maps an `std::io::Error` from `smb::resource::File` I/O operations into [`SdkError`],
/// unwrapping any inner [`smb::Error`] and falling back to NTSTATUS string extraction when
/// `smb 0.13` erases the typed error via `std::io::Error::other(e.to_string())`.
#[must_use]
pub fn map_smb_io_error(
    err: &std::io::Error,
    context: &str,
    sanitize: impl Fn(&str) -> String,
) -> SdkError {
    if let Some(smb_err) = err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<smb::Error>())
    {
        return map_smb_error(smb_err, context, sanitize);
    }
    let msg = err.to_string();
    if let Some(status) = extract_ntstatus_from_message(&msg) {
        return map_ntstatus_to_sdk_error(status, &sanitize(context));
    }
    match err.kind() {
        std::io::ErrorKind::PermissionDenied => {
            SdkError::permission_denied(sanitize(&format!("{context}: {msg}")))
        }
        std::io::ErrorKind::NotFound => SdkError::not_found(sanitize(&format!("{context}: {msg}"))),
        std::io::ErrorKind::AlreadyExists => {
            SdkError::already_exists(sanitize(&format!("{context}: {msg}")))
        }
        _ => SdkError::io(sanitize(&format!("{context}: {msg}"))),
    }
}

/// Extracts known NTSTATUS codes from stringified `smb::Error` messages
/// (e.g., `File::write_block` / `File::flush` in `smb 0.13`).
#[must_use]
pub fn extract_ntstatus_from_message(msg: &str) -> Option<u32> {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("sharing violation") || lower.contains("c0000043") {
        return Some(STATUS_SHARING_VIOLATION);
    }
    if lower.contains("lock violation") || lower.contains("c0000054") {
        return Some(STATUS_LOCK_VIOLATION);
    }
    if lower.contains("access denied") || lower.contains("c0000022") {
        return Some(STATUS_ACCESS_DENIED);
    }
    if lower.contains("media write protected") || lower.contains("c00000a2") {
        return Some(STATUS_MEDIA_WRITE_PROTECTED);
    }
    if lower.contains("logon failure") || lower.contains("c000006d") {
        return Some(STATUS_LOGON_FAILURE);
    }
    if lower.contains("wrong password") || lower.contains("c000006a") {
        return Some(STATUS_WRONG_PASSWORD);
    }
    if lower.contains("object name not found") || lower.contains("c0000034") {
        return Some(STATUS_OBJECT_NAME_NOT_FOUND);
    }
    if lower.contains("object path not found") || lower.contains("c000003a") {
        return Some(STATUS_OBJECT_PATH_NOT_FOUND);
    }
    if lower.contains("object name collision") || lower.contains("c0000035") {
        return Some(STATUS_OBJECT_NAME_COLLISION);
    }
    None
}

#[cfg(test)]
mod tests {
    use ads_plugin_sdk::error::{
        ADS_ERR_ALREADY_EXISTS, ADS_ERR_AUTH_FAILED, ADS_ERR_IO, ADS_ERR_LOCKED, ADS_ERR_NOT_FOUND,
        ADS_ERR_PERMISSION_DENIED,
    };

    use super::*;

    #[test]
    fn maps_all_required_ntstatus_codes_accurately() {
        assert_eq!(
            map_ntstatus_to_sdk_error(STATUS_SHARING_VIOLATION, "open").status(),
            ADS_ERR_LOCKED
        );
        assert_eq!(
            map_ntstatus_to_sdk_error(STATUS_LOCK_VIOLATION, "read").status(),
            ADS_ERR_LOCKED
        );
        assert_eq!(
            map_ntstatus_to_sdk_error(STATUS_ACCESS_DENIED, "write").status(),
            ADS_ERR_PERMISSION_DENIED
        );
        assert_eq!(
            map_ntstatus_to_sdk_error(STATUS_MEDIA_WRITE_PROTECTED, "write").status(),
            ADS_ERR_PERMISSION_DENIED
        );
        assert_eq!(
            map_ntstatus_to_sdk_error(STATUS_LOGON_FAILURE, "login").status(),
            ADS_ERR_AUTH_FAILED
        );
        assert_eq!(
            map_ntstatus_to_sdk_error(STATUS_WRONG_PASSWORD, "login").status(),
            ADS_ERR_AUTH_FAILED
        );
        assert_eq!(
            map_ntstatus_to_sdk_error(STATUS_OBJECT_NAME_NOT_FOUND, "open").status(),
            ADS_ERR_NOT_FOUND
        );
        assert_eq!(
            map_ntstatus_to_sdk_error(STATUS_OBJECT_PATH_NOT_FOUND, "open").status(),
            ADS_ERR_NOT_FOUND
        );
        assert_eq!(
            map_ntstatus_to_sdk_error(STATUS_OBJECT_NAME_COLLISION, "backup").status(),
            ADS_ERR_ALREADY_EXISTS
        );
        assert_eq!(
            map_ntstatus_to_sdk_error(0xC000_0001, "other").status(),
            ADS_ERR_IO
        );
    }

    #[test]
    fn maps_string_erased_io_errors_from_smb_write_and_flush() {
        for (raw, expected) in [
            (
                "Server returned an error message with status: Sharing Violation.",
                ADS_ERR_LOCKED,
            ),
            (
                "Server returned an error message with status: 0xc0000054.",
                ADS_ERR_LOCKED,
            ),
            (
                "Server returned an error message with status: Access Denied.",
                ADS_ERR_PERMISSION_DENIED,
            ),
            (
                "Server returned an error message with status: 0xC00000A2.",
                ADS_ERR_PERMISSION_DENIED,
            ),
            (
                "Server returned an error message with status: Logon Failure.",
                ADS_ERR_AUTH_FAILED,
            ),
            (
                "Server returned an error message with status: Object Name Collision.",
                ADS_ERR_ALREADY_EXISTS,
            ),
            (
                "Server returned an error message with status: Object Name Not Found.",
                ADS_ERR_NOT_FOUND,
            ),
        ] {
            let io_err = std::io::Error::other(raw);
            let mapped = map_smb_io_error(&io_err, "write_block", str::to_owned);
            assert_eq!(mapped.status(), expected, "wrong mapping for: {raw}");
        }
        assert!(is_eof_io_error(&std::io::Error::other(
            "Server returned an error message with status: End of File."
        )));
    }

    #[test]
    fn connection_invalidation_predicates_cover_disconnect_and_session_expiry() {
        assert!(is_connection_invalidating_ntstatus(
            STATUS_NETWORK_SESSION_EXPIRED
        ));
        assert!(is_connection_invalidating_ntstatus(
            STATUS_USER_SESSION_DELETED
        ));
        assert!(is_connection_invalidating_ntstatus(
            STATUS_NETWORK_NAME_DELETED
        ));
        assert!(!is_connection_invalidating_ntstatus(STATUS_ACCESS_DENIED));
        assert!(!is_connection_invalidating_ntstatus(
            STATUS_OBJECT_NAME_NOT_FOUND
        ));

        assert!(is_connection_invalidating_smb_error(
            &smb::Error::ConnectionStopped
        ));
        assert!(is_connection_invalidating_smb_error(
            &smb::Error::UnexpectedMessageStatus(STATUS_NETWORK_SESSION_EXPIRED)
        ));
        assert!(is_connection_invalidating_smb_error(
            &smb::Error::UnexpectedMessageStatus(STATUS_USER_SESSION_DELETED)
        ));
        assert!(is_connection_invalidating_smb_error(
            &smb::Error::UnexpectedMessageStatus(STATUS_NETWORK_NAME_DELETED)
        ));
        assert!(is_connection_invalidating_smb_error(
            &smb::Error::InvalidState(String::from("Session is invalid"))
        ));
        assert!(!is_connection_invalidating_smb_error(
            &smb::Error::InvalidState(String::from("other state"))
        ));
        assert!(!is_connection_invalidating_smb_error(
            &smb::Error::UnexpectedMessageStatus(STATUS_ACCESS_DENIED)
        ));

        let conn_stopped_msg = smb::Error::ConnectionStopped.to_string();
        let broken_pipe_msg =
            smb::Error::IoError(std::io::Error::from(std::io::ErrorKind::BrokenPipe)).to_string();
        let conn_reset_msg =
            smb::Error::IoError(std::io::Error::from(std::io::ErrorKind::ConnectionReset))
                .to_string();
        let conn_aborted_msg =
            smb::Error::IoError(std::io::Error::from(std::io::ErrorKind::ConnectionAborted))
                .to_string();
        let not_connected_msg =
            smb::Error::IoError(std::io::Error::from(std::io::ErrorKind::NotConnected)).to_string();
        let unexpected_eof_msg =
            smb::Error::IoError(std::io::Error::from(std::io::ErrorKind::UnexpectedEof))
                .to_string();

        for msg in [
            "Server returned an error message with status: Network Session Expired.",
            "Server returned an error message with status: User Session Deleted.",
            "Server returned an error message with status: Network Name Deleted.",
            "Server returned an error message with status: 0xc000035c.",
            "Server returned an error message with status: 0xc0000203.",
            "Server returned an error message with status: 0xc00000c9.",
            "Operation timed out: ReceiveNextMessage, took >60s",
            "Transport error: Not connected",
            "Invalid state: Session is invalid",
            conn_stopped_msg.as_str(),
            broken_pipe_msg.as_str(),
            conn_reset_msg.as_str(),
            conn_aborted_msg.as_str(),
            not_connected_msg.as_str(),
            unexpected_eof_msg.as_str(),
        ] {
            assert!(
                is_connection_invalidating_io_error(&std::io::Error::other(msg)),
                "expected invalidation for: {msg}"
            );
        }
        assert!(is_connection_invalidating_io_error(&std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "broken"
        )));
        assert!(!is_connection_invalidating_io_error(
            &std::io::Error::other("Server returned an error message with status: Access Denied.")
        ));
    }

    #[test]
    fn detects_reparse_point_attribute_bit() {
        assert!(!is_reparse_point_attr(0));
        assert!(!is_reparse_point_attr(FILE_ATTRIBUTE_DIRECTORY));
        assert!(is_reparse_point_attr(FILE_ATTRIBUTE_REPARSE_POINT));
        assert!(is_reparse_point_attr(
            FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT
        ));
    }
}
