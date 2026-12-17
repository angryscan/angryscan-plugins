//! Bounded Word97-2003 (`.doc`) FIB + `Clx`/`PlcPcd` piece-table text extractor.

use std::io::{Cursor, Read};

use ads_plugin::native_abi::ADS_SKIP_REASON_ENCRYPTED;
use ads_plugin_sdk::{SdkError, SdkResult};
use cfb::CompoundFile;
use encoding_rs::{UTF_16LE, WINDOWS_1252};

const WORD97_IDENT: u16 = 0xA5EC;
const FIB_FLAG_ENCRYPTED: u16 = 0x0100;
const FIB_FLAG_WHICH_TBL_STM: u16 = 0x0200;
const FIB_FC_CLX_OFFSET: usize = 0x01A2;
const FIB_LCB_CLX_OFFSET: usize = 0x01A6;
const MAX_CLX_GRPPRL_STEPS: usize = 4_096;
const MAX_PIECES: usize = 65_536;

/// Result of extracting pages from a Word97 `.doc` compound file.
pub enum DocExtractResult {
    /// Document is encrypted (`fEncrypted` flag set in FIB).
    Encrypted,
    /// Extracted 1-based logical pages (split on `\x0C`).
    Pages(Vec<String>),
}

/// Extracts logical pages from a Word97 `.doc` CFBF container.
pub fn extract_doc_pages(
    comp: &mut CompoundFile<Cursor<&[u8]>>,
    max_expanded_bytes: u64,
) -> SdkResult<DocExtractResult> {
    let word_doc = read_stream_bounded(comp, "/WordDocument", max_expanded_bytes)?;
    if word_doc.len() < FIB_LCB_CLX_OFFSET + 4 {
        return Err(SdkError::io(
            "WordDocument stream truncated before FIB fcClx",
        ));
    }

    let w_ident = read_u16_le(&word_doc, 0)?;
    if w_ident != WORD97_IDENT {
        return Err(SdkError::io(format!(
            "unsupported Word FIB wIdent: 0x{w_ident:04X}"
        )));
    }

    let flags = read_u16_le(&word_doc, 10)?;
    if (flags & FIB_FLAG_ENCRYPTED) != 0 {
        return Ok(DocExtractResult::Encrypted);
    }

    let table_name = if (flags & FIB_FLAG_WHICH_TBL_STM) != 0 {
        "/1Table"
    } else {
        "/0Table"
    };

    let fc_clx = usize::try_from(read_u32_le(&word_doc, FIB_FC_CLX_OFFSET)?).unwrap_or(usize::MAX);
    let lcb_clx =
        usize::try_from(read_u32_le(&word_doc, FIB_LCB_CLX_OFFSET)?).unwrap_or(usize::MAX);
    if lcb_clx == 0 {
        return Ok(DocExtractResult::Pages(Vec::new()));
    }

    let table_stream = read_stream_bounded(comp, table_name, max_expanded_bytes)?;
    let clx_end = fc_clx
        .checked_add(lcb_clx)
        .ok_or_else(|| SdkError::io("Word Clx range overflow"))?;
    if clx_end > table_stream.len() {
        return Err(SdkError::io("Word Clx range exceeds table stream length"));
    }
    let clx = &table_stream[fc_clx..clx_end];

    let raw_text = parse_clx_and_decode_pieces(&word_doc, clx, max_expanded_bytes)?;
    let pages = split_doc_pages(&raw_text);
    Ok(DocExtractResult::Pages(pages))
}

fn parse_clx_and_decode_pieces(
    word_doc: &[u8],
    clx: &[u8],
    max_expanded_bytes: u64,
) -> SdkResult<String> {
    let mut pos = 0usize;
    let mut grpprl_steps = 0usize;

    while pos < clx.len() {
        match clx[pos] {
            0x01 => {
                // Prc (Grpprl)
                grpprl_steps += 1;
                if grpprl_steps > MAX_CLX_GRPPRL_STEPS {
                    return Err(SdkError::resource_limit(
                        "Word Clx grpprl count limit exceeded",
                    ));
                }
                if pos + 3 > clx.len() {
                    return Err(SdkError::io("truncated Word Clx Prc entry"));
                }
                let cb_grpprl = usize::from(read_u16_le(clx, pos + 1)?);
                pos = pos
                    .checked_add(3 + cb_grpprl)
                    .ok_or_else(|| SdkError::io("Word Clx offset overflow"))?;
            }
            0x02 => {
                // Pcdt
                if pos + 5 > clx.len() {
                    return Err(SdkError::io("truncated Word Clx Pcdt header"));
                }
                let lcb = usize::try_from(read_u32_le(clx, pos + 1)?).unwrap_or(usize::MAX);
                let plc_start = pos + 5;
                let plc_end = plc_start
                    .checked_add(lcb)
                    .ok_or_else(|| SdkError::io("Word PlcPcd length overflow"))?;
                if plc_end > clx.len() || lcb < 4 || (lcb - 4) % 12 != 0 {
                    return Err(SdkError::io("invalid Word PlcPcd length"));
                }
                let piece_count = (lcb - 4) / 12;
                if piece_count > MAX_PIECES {
                    return Err(SdkError::resource_limit(
                        "Word piece table exceeds max pieces",
                    ));
                }
                let plc = &clx[plc_start..plc_end];
                return decode_plc_pcd(word_doc, plc, piece_count, max_expanded_bytes);
            }
            other => {
                return Err(SdkError::io(format!(
                    "unexpected Word Clx record type 0x{other:02X}"
                )));
            }
        }
    }

    Ok(String::new())
}

fn decode_plc_pcd(
    word_doc: &[u8],
    plc: &[u8],
    piece_count: usize,
    max_expanded_bytes: u64,
) -> SdkResult<String> {
    let pcd_array_offset = (piece_count + 1) * 4;
    let mut out = String::new();

    for i in 0..piece_count {
        let cp_start = read_u32_le(plc, i * 4)?;
        let cp_end = read_u32_le(plc, (i + 1) * 4)?;
        let char_count = usize::try_from(cp_end.saturating_sub(cp_start)).unwrap_or(0);
        if char_count == 0 {
            continue;
        }

        let pcd_off = pcd_array_offset + i * 8;
        let fc_raw = read_u32_le(plc, pcd_off + 2)?;
        let is_compressed = (fc_raw & 0x4000_0000) != 0;

        let decoded = if is_compressed {
            let byte_off = usize::try_from((fc_raw & 0x3FFF_FFFF) / 2).unwrap_or(usize::MAX);
            let byte_end = byte_off
                .checked_add(char_count)
                .ok_or_else(|| SdkError::io("Word compressed piece range overflow"))?;
            if byte_end > word_doc.len() {
                return Err(SdkError::io("Word compressed piece out of bounds"));
            }
            let (cow, _, _) = WINDOWS_1252.decode(&word_doc[byte_off..byte_end]);
            cow.into_owned()
        } else {
            let byte_off = usize::try_from(fc_raw & 0x3FFF_FFFF).unwrap_or(usize::MAX);
            let byte_len = char_count
                .checked_mul(2)
                .ok_or_else(|| SdkError::io("Word UTF-16 piece length overflow"))?;
            let byte_end = byte_off
                .checked_add(byte_len)
                .ok_or_else(|| SdkError::io("Word UTF-16 piece range overflow"))?;
            if byte_end > word_doc.len() {
                return Err(SdkError::io("Word UTF-16 piece out of bounds"));
            }
            let (cow, _, _) = UTF_16LE.decode(&word_doc[byte_off..byte_end]);
            cow.into_owned()
        };

        out.push_str(&decoded);
        if u64::try_from(out.len()).unwrap_or(u64::MAX) > max_expanded_bytes {
            return Err(SdkError::resource_limit(
                "extracted .doc text exceeds AntiBombLimits::max_expanded_bytes",
            ));
        }
    }

    Ok(out)
}

fn split_doc_pages(raw: &str) -> Vec<String> {
    let mut pages = Vec::new();
    for segment in raw.split('\x0C') {
        let mut cleaned = String::with_capacity(segment.len());
        for ch in segment.chars() {
            match ch {
                '\r' => cleaned.push('\n'),
                '\x07' => cleaned.push('\t'),
                '\t' | '\n' => cleaned.push(ch),
                c if (c as u32) < 0x20 => {}
                c => cleaned.push(c),
            }
        }
        pages.push(cleaned);
    }
    if pages.len() == 1 && pages[0].is_empty() {
        pages.clear();
    }
    pages
}

pub(crate) fn read_stream_bounded(
    comp: &mut CompoundFile<Cursor<&[u8]>>,
    path: &str,
    max_bytes: u64,
) -> SdkResult<Vec<u8>> {
    let mut stream = comp
        .open_stream(path)
        .map_err(|err| SdkError::io(format!("failed to open CFBF stream '{path}': {err}")))?;
    let stream_len = stream.len();
    if stream_len > max_bytes {
        return Err(SdkError::resource_limit(format!(
            "CFBF stream '{path}' ({stream_len} bytes) exceeds limit ({max_bytes} bytes)"
        )));
    }
    let cap = usize::try_from(stream_len)
        .unwrap_or(0)
        .min(4 * 1024 * 1024);
    let mut out = Vec::with_capacity(cap);
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|err| SdkError::io(format!("failed to read CFBF stream '{path}': {err}")))?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
        if u64::try_from(out.len()).unwrap_or(u64::MAX) > max_bytes {
            return Err(SdkError::resource_limit(format!(
                "CFBF stream '{path}' exceeds limit ({max_bytes} bytes)"
            )));
        }
    }
    Ok(out)
}

fn read_u16_le(buf: &[u8], offset: usize) -> SdkResult<u16> {
    let slice = buf
        .get(offset..offset + 2)
        .ok_or_else(|| SdkError::io("unexpected EOF reading u16"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], offset: usize) -> SdkResult<u32> {
    let slice = buf
        .get(offset..offset + 4)
        .ok_or_else(|| SdkError::io("unexpected EOF reading u32"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

pub(crate) const fn encrypted_skip_code() -> u32 {
    ADS_SKIP_REASON_ENCRYPTED
}
