//! Pure-Rust Thrift `TBinaryProtocol` codec and `HiveServer2` SASL framing with `DoS` limits.

use ads_plugin_sdk::{SdkError, SdkResult};
use zeroize::Zeroizing;

/// Thrift `TBinaryProtocol` strict version mask.
pub const VERSION_1: u32 = 0x8001_0000;
/// Thrift message type: CALL.
pub const MSG_TYPE_CALL: u8 = 1;
/// Thrift message type: REPLY.
pub const MSG_TYPE_REPLY: u8 = 2;
/// Thrift message type: EXCEPTION.
pub const MSG_TYPE_EXCEPTION: u8 = 3;

/// Thrift field type tags.
pub const T_STOP: u8 = 0;
/// Boolean field type.
pub const T_BOOL: u8 = 2;
/// Byte (i8) field type.
pub const T_BYTE: u8 = 3;
/// Double (f64) field type.
pub const T_DOUBLE: u8 = 4;
/// 16-bit signed integer field type.
pub const T_I16: u8 = 6;
/// 32-bit signed integer field type.
pub const T_I32: u8 = 8;
/// 64-bit signed integer field type.
pub const T_I64: u8 = 10;
/// UTF-8 string or raw binary field type.
pub const T_STRING: u8 = 11;
/// Struct field type.
pub const T_STRUCT: u8 = 12;
/// Map field type.
pub const T_MAP: u8 = 13;
/// Set field type.
pub const T_SET: u8 = 14;
/// List field type.
pub const T_LIST: u8 = 15;

/// SASL negotiation status bytes used by `HiveServer2` binary transport.
pub const SASL_STATUS_START: u8 = 1;
/// SASL negotiation OK (continue).
pub const SASL_STATUS_OK: u8 = 2;
/// SASL negotiation BAD.
pub const SASL_STATUS_BAD: u8 = 3;
/// SASL negotiation ERROR.
pub const SASL_STATUS_ERROR: u8 = 4;
/// SASL negotiation COMPLETE.
pub const SASL_STATUS_COMPLETE: u8 = 5;

/// Maximum permitted Thrift frame payload size (32 MiB).
pub const MAX_THRIFT_FRAME_BYTES: usize = 32 * 1024 * 1024;
/// Maximum permitted Thrift string/binary field length (16 MiB).
pub const MAX_THRIFT_STRING_BYTES: usize = 16 * 1024 * 1024;
/// Maximum permitted items in a Thrift list, set, or map.
pub const MAX_THRIFT_ITEMS: usize = 1_000_000;
/// Maximum permitted recursion depth when skipping unknown Thrift fields.
pub const MAX_THRIFT_SKIP_DEPTH: usize = 32;

/// Encodes a `HiveServer2` SASL negotiation frame (`status: u8`, `len: u32 BE`, `payload`).
#[must_use]
pub fn encode_sasl_frame(status: u8, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(status);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Encodes a SASL PLAIN initial response payload (`\0username\0password`) inside [`Zeroizing`].
#[must_use]
pub fn encode_sasl_plain_payload(username: &str, password: &str) -> Zeroizing<Vec<u8>> {
    let mut out = Vec::with_capacity(2 + username.len() + password.len());
    out.push(0);
    out.extend_from_slice(username.as_bytes());
    out.push(0);
    out.extend_from_slice(password.as_bytes());
    Zeroizing::new(out)
}

/// Wraps a Thrift message payload in a 4-byte big-endian length-prefixed frame.
pub fn encode_thrift_frame(payload: &[u8]) -> SdkResult<Vec<u8>> {
    if payload.len() > MAX_THRIFT_FRAME_BYTES {
        return Err(SdkError::resource_limit(format!(
            "Thrift frame exceeds MAX_THRIFT_FRAME_BYTES ({} > {MAX_THRIFT_FRAME_BYTES})",
            payload.len()
        )));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| SdkError::resource_limit("Thrift frame length overflows u32"))?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Pure-Rust Thrift `TBinaryProtocol` writer.
#[derive(Debug, Default)]
pub struct ThriftWriter {
    buf: Vec<u8>,
}

impl ThriftWriter {
    /// Creates an empty writer.
    #[must_use]
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Consumes the writer and returns encoded bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// Writes a Thrift strict binary message header.
    pub fn write_message_begin(&mut self, name: &str, msg_type: u8, seq_id: i32) {
        let version_and_type = VERSION_1 | u32::from(msg_type);
        self.buf.extend_from_slice(&version_and_type.to_be_bytes());
        self.write_string(name);
        self.write_i32(seq_id);
    }

    /// Writes a struct field header.
    pub fn write_field_begin(&mut self, field_type: u8, field_id: i16) {
        self.buf.push(field_type);
        self.buf.extend_from_slice(&field_id.to_be_bytes());
    }

    /// Writes a struct `STOP` marker.
    pub fn write_field_stop(&mut self) {
        self.buf.push(T_STOP);
    }

    /// Writes a boolean value.
    pub fn write_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    /// Writes a signed 8-bit integer.
    pub fn write_byte(&mut self, v: i8) {
        self.buf.push(v.to_be_bytes()[0]);
    }

    /// Writes a signed 16-bit big-endian integer.
    pub fn write_i16(&mut self, v: i16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Writes a signed 32-bit big-endian integer.
    pub fn write_i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Writes a signed 64-bit big-endian integer.
    pub fn write_i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Writes an IEEE-754 64-bit float.
    pub fn write_double(&mut self, v: f64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Writes a length-prefixed byte slice.
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        let len = i32::try_from(bytes.len()).unwrap_or(i32::MAX);
        self.write_i32(len);
        self.buf.extend_from_slice(bytes);
    }

    /// Writes a length-prefixed UTF-8 string.
    pub fn write_string(&mut self, s: &str) {
        self.write_bytes(s.as_bytes());
    }

    /// Writes a list header.
    pub fn write_list_begin(&mut self, elem_type: u8, len: i32) {
        self.buf.push(elem_type);
        self.write_i32(len);
    }

    /// Writes a map header.
    pub fn write_map_begin(&mut self, key_type: u8, val_type: u8, len: i32) {
        self.buf.push(key_type);
        self.buf.push(val_type);
        self.write_i32(len);
    }
}

/// Pure-Rust Thrift `TBinaryProtocol` reader with strict `DoS` bounds.
#[derive(Debug)]
pub struct ThriftReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ThriftReader<'a> {
    /// Creates a new reader over `data`.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, n: usize) -> SdkResult<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| SdkError::io("Thrift reader offset overflow"))?;
        if end > self.data.len() {
            return Err(SdkError::io(format!(
                "unexpected EOF in Thrift stream: need {n} bytes, only {} remaining",
                self.data.len().saturating_sub(self.pos)
            )));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    /// Reads a Thrift message header `(name, msg_type, seq_id)`.
    pub fn read_message_begin(&mut self) -> SdkResult<(String, u8, i32)> {
        let size_or_version = self.read_i32()?;
        if size_or_version < 0 {
            let raw = u32::from_be_bytes(size_or_version.to_be_bytes());
            let version = raw & 0xffff_0000;
            if version != VERSION_1 {
                return Err(SdkError::io(format!(
                    "unsupported Thrift binary protocol version: 0x{version:08x}"
                )));
            }
            let msg_type = u8::try_from(raw & 0xff).unwrap_or(0);
            let name = self.read_string()?;
            let seq_id = self.read_i32()?;
            Ok((name, msg_type, seq_id))
        } else {
            // Non-strict older Thrift format: name_len (i32 >= 0), name bytes, msg_type (u8), seq_id (i32).
            let name_len = usize::try_from(size_or_version)
                .map_err(|_| SdkError::io("negative Thrift message name length"))?;
            if name_len > MAX_THRIFT_STRING_BYTES {
                return Err(SdkError::resource_limit(
                    "Thrift message name exceeds MAX_THRIFT_STRING_BYTES",
                ));
            }
            let name_bytes = self.take(name_len)?;
            let name = String::from_utf8(name_bytes.to_vec())
                .map_err(|_| SdkError::io("non-UTF-8 Thrift message name"))?;
            let msg_type = self.take(1)?[0];
            let seq_id = self.read_i32()?;
            Ok((name, msg_type, seq_id))
        }
    }

    /// Reads a struct field header, returning `None` on `T_STOP`.
    pub fn read_field_begin(&mut self) -> SdkResult<Option<(u8, i16)>> {
        let field_type = self.take(1)?[0];
        if field_type == T_STOP {
            return Ok(None);
        }
        let field_id = self.read_i16()?;
        Ok(Some((field_type, field_id)))
    }

    /// Reads a boolean value.
    pub fn read_bool(&mut self) -> SdkResult<bool> {
        Ok(self.take(1)?[0] != 0)
    }

    /// Reads a signed byte.
    pub fn read_byte(&mut self) -> SdkResult<i8> {
        Ok(i8::from_be_bytes([self.take(1)?[0]]))
    }

    /// Reads a big-endian `i16`.
    pub fn read_i16(&mut self) -> SdkResult<i16> {
        let b = self.take(2)?;
        Ok(i16::from_be_bytes([b[0], b[1]]))
    }

    /// Reads a big-endian `i32`.
    pub fn read_i32(&mut self) -> SdkResult<i32> {
        let b = self.take(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Reads a big-endian `i64`.
    pub fn read_i64(&mut self) -> SdkResult<i64> {
        let b = self.take(8)?;
        Ok(i64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    /// Reads a big-endian `f64`.
    pub fn read_double(&mut self) -> SdkResult<f64> {
        let b = self.take(8)?;
        Ok(f64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    /// Reads a length-prefixed binary slice with `MAX_THRIFT_STRING_BYTES` limit.
    pub fn read_bytes(&mut self) -> SdkResult<Vec<u8>> {
        let raw_len = self.read_i32()?;
        if raw_len < 0 {
            return Err(SdkError::io(format!(
                "negative Thrift binary length: {raw_len}"
            )));
        }
        let len = usize::try_from(raw_len)
            .map_err(|_| SdkError::io("Thrift binary length overflows usize"))?;
        if len > MAX_THRIFT_STRING_BYTES {
            return Err(SdkError::resource_limit(format!(
                "Thrift binary length exceeds MAX_THRIFT_STRING_BYTES ({len} > {MAX_THRIFT_STRING_BYTES})"
            )));
        }
        Ok(self.take(len)?.to_vec())
    }

    /// Reads a length-prefixed UTF-8 string.
    pub fn read_string(&mut self) -> SdkResult<String> {
        let bytes = self.read_bytes()?;
        String::from_utf8(bytes).map_err(|_| SdkError::io("Thrift string field is not valid UTF-8"))
    }

    /// Reads a list header `(elem_type, len)` with `MAX_THRIFT_ITEMS` limit.
    pub fn read_list_begin(&mut self) -> SdkResult<(u8, usize)> {
        let elem_type = self.take(1)?[0];
        let raw_len = self.read_i32()?;
        if raw_len < 0 {
            return Err(SdkError::io(format!(
                "negative Thrift list length: {raw_len}"
            )));
        }
        let len = usize::try_from(raw_len)
            .map_err(|_| SdkError::io("Thrift list length overflows usize"))?;
        if len > MAX_THRIFT_ITEMS {
            return Err(SdkError::resource_limit(format!(
                "Thrift list length exceeds MAX_THRIFT_ITEMS ({len} > {MAX_THRIFT_ITEMS})"
            )));
        }
        Ok((elem_type, len))
    }

    /// Reads a map header `(key_type, val_type, len)` with `MAX_THRIFT_ITEMS` limit.
    pub fn read_map_begin(&mut self) -> SdkResult<(u8, u8, usize)> {
        let key_type = self.take(1)?[0];
        let val_type = self.take(1)?[0];
        let raw_len = self.read_i32()?;
        if raw_len < 0 {
            return Err(SdkError::io(format!(
                "negative Thrift map length: {raw_len}"
            )));
        }
        let len = usize::try_from(raw_len)
            .map_err(|_| SdkError::io("Thrift map length overflows usize"))?;
        if len > MAX_THRIFT_ITEMS {
            return Err(SdkError::resource_limit(format!(
                "Thrift map length exceeds MAX_THRIFT_ITEMS ({len} > {MAX_THRIFT_ITEMS})"
            )));
        }
        Ok((key_type, val_type, len))
    }

    /// Skips an unknown field value up to `MAX_THRIFT_SKIP_DEPTH`.
    pub fn skip(&mut self, field_type: u8, depth: usize) -> SdkResult<()> {
        if depth >= MAX_THRIFT_SKIP_DEPTH {
            return Err(SdkError::resource_limit(format!(
                "Thrift skip recursion exceeded MAX_THRIFT_SKIP_DEPTH ({MAX_THRIFT_SKIP_DEPTH})"
            )));
        }
        match field_type {
            T_BOOL | T_BYTE => {
                let _ = self.take(1)?;
                Ok(())
            }
            T_I16 => {
                let _ = self.take(2)?;
                Ok(())
            }
            T_I32 => {
                let _ = self.take(4)?;
                Ok(())
            }
            T_I64 | T_DOUBLE => {
                let _ = self.take(8)?;
                Ok(())
            }
            T_STRING => {
                let _ = self.read_bytes()?;
                Ok(())
            }
            T_STRUCT => {
                while let Some((ft, _)) = self.read_field_begin()? {
                    self.skip(ft, depth + 1)?;
                }
                Ok(())
            }
            T_LIST | T_SET => {
                let (elem_type, len) = self.read_list_begin()?;
                for _ in 0..len {
                    self.skip(elem_type, depth + 1)?;
                }
                Ok(())
            }
            T_MAP => {
                let (kt, vt, len) = self.read_map_begin()?;
                for _ in 0..len {
                    self.skip(kt, depth + 1)?;
                    self.skip(vt, depth + 1)?;
                }
                Ok(())
            }
            other => Err(SdkError::io(format!(
                "unknown Thrift field type tag: {other}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_all_thrift_binary_types() {
        let mut w = ThriftWriter::new();
        w.write_message_begin("OpenSession", MSG_TYPE_CALL, 7);
        w.write_field_begin(T_BOOL, 1);
        w.write_bool(true);
        w.write_field_begin(T_BYTE, 2);
        w.write_byte(-5);
        w.write_field_begin(T_I16, 3);
        w.write_i16(1234);
        w.write_field_begin(T_I32, 4);
        w.write_i32(-987_654);
        w.write_field_begin(T_I64, 5);
        w.write_i64(9_000_000_001);
        w.write_field_begin(T_DOUBLE, 6);
        w.write_double(3.5);
        w.write_field_begin(T_STRING, 7);
        w.write_string("hello-hive");
        w.write_field_stop();

        let bytes = w.into_bytes();
        let mut r = ThriftReader::new(&bytes);
        let (name, mtype, seq) = r.read_message_begin().expect("msg begin");
        assert_eq!(name, "OpenSession");
        assert_eq!(mtype, MSG_TYPE_CALL);
        assert_eq!(seq, 7);

        assert_eq!(r.read_field_begin().unwrap(), Some((T_BOOL, 1)));
        assert!(r.read_bool().unwrap());
        assert_eq!(r.read_field_begin().unwrap(), Some((T_BYTE, 2)));
        assert_eq!(r.read_byte().unwrap(), -5);
        assert_eq!(r.read_field_begin().unwrap(), Some((T_I16, 3)));
        assert_eq!(r.read_i16().unwrap(), 1234);
        assert_eq!(r.read_field_begin().unwrap(), Some((T_I32, 4)));
        assert_eq!(r.read_i32().unwrap(), -987_654);
        assert_eq!(r.read_field_begin().unwrap(), Some((T_I64, 5)));
        assert_eq!(r.read_i64().unwrap(), 9_000_000_001);
        assert_eq!(r.read_field_begin().unwrap(), Some((T_DOUBLE, 6)));
        assert!((r.read_double().unwrap() - 3.5).abs() < f64::EPSILON);
        assert_eq!(r.read_field_begin().unwrap(), Some((T_STRING, 7)));
        assert_eq!(r.read_string().unwrap(), "hello-hive");
        assert_eq!(r.read_field_begin().unwrap(), None);
    }

    #[test]
    fn rejects_oversized_lengths_truncation_and_excessive_skip_depth() {
        // Oversized string length (i32::MAX)
        let huge_str = i32::MAX.to_be_bytes();
        let mut r = ThriftReader::new(&huge_str);
        assert!(r.read_string().is_err());

        // Truncated i64
        let mut r_trunc = ThriftReader::new(&[0x01, 0x02, 0x03]);
        assert!(r_trunc.read_i64().is_err());

        // Deeply nested structs exceeding MAX_THRIFT_SKIP_DEPTH
        let mut nested = Vec::new();
        for _ in 0..40 {
            nested.push(T_STRUCT);
            nested.extend_from_slice(&1_i16.to_be_bytes());
        }
        nested.extend(std::iter::repeat_n(T_STOP, 40));
        let mut r_deep = ThriftReader::new(&nested);
        assert!(r_deep.skip(T_STRUCT, 0).is_err());
    }

    #[test]
    fn encodes_sasl_plain_frame_correctly() {
        let payload = encode_sasl_plain_payload("alice", "s3cr3t");
        assert_eq!(payload.as_slice(), b"\0alice\0s3cr3t");

        let frame = encode_sasl_frame(SASL_STATUS_START, b"PLAIN");
        assert_eq!(frame, vec![1, 0, 0, 0, 5, b'P', b'L', b'A', b'I', b'N']);
    }
}
