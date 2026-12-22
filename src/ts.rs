use std::collections::HashMap;
use std::io::{self, Read, Write};

use crate::audio::{self, AudioCodec};
use crate::crypto::{KeyMap, SampleAes};
use crate::nal::{self, VideoCodec};

pub const TS_PACKET_SIZE: usize = 188;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamKind {
    Video(VideoCodec),
    Audio(AudioCodec),
}

#[derive(Default, Debug)]
pub struct TsStats {
    pub packets_in: usize,
    pub packets_out: usize,
    pub video_nals: usize,
    pub audio_frames: usize,
    pub pids: Vec<(u16, StreamKind)>,
}

struct PidState {
    kind: StreamKind,
    cc: u8,
    has_pes: bool,
    first_af: Vec<u8>,
    pes_buf: Vec<u8>,
}

impl PidState {
    fn new(kind: StreamKind) -> Self {
        Self {
            kind,
            cc: 0,
            has_pes: false,
            first_af: Vec::new(),
            pes_buf: Vec::with_capacity(64 * 1024),
        }
    }
}

/// MPEG-2 PSI CRC-32 (poly 0x04C11DB7, init 0xFFFFFFFF, MSB-first).
fn crc32_mpeg2(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= (b as u32) << 24;
        for _ in 0..8 {
            if (crc & 0x8000_0000) != 0 {
                crc = (crc << 1) ^ 0x04C1_1DB7;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn payload_offset(pkt: &[u8; TS_PACKET_SIZE]) -> Option<usize> {
    let afc = (pkt[3] >> 4) & 0x03;
    match afc {
        1 => Some(4),
        3 => {
            let af_len = pkt[4] as usize;
            let off = 5 + af_len;
            if off <= TS_PACKET_SIZE {
                Some(off)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn parse_pat(pkt: &[u8; TS_PACKET_SIZE], pmt_pids: &mut Vec<u16>) {
    let Some(mut off) = payload_offset(pkt) else {
        return;
    };
    let pusi = (pkt[1] & 0x40) != 0;
    if pusi {
        if off >= TS_PACKET_SIZE {
            return;
        }
        off += 1 + pkt[off] as usize;
    }
    if off + 8 > TS_PACKET_SIZE || pkt[off] != 0x00 {
        return;
    }
    let sec_len = (((pkt[off + 1] & 0x0F) as usize) << 8) | pkt[off + 2] as usize;
    let sec_end = (off + 3 + sec_len).min(TS_PACKET_SIZE);
    if sec_end < off + 12 {
        return;
    }
    let mut pos = off + 8;
    let entries_end = sec_end - 4; // exclude CRC-32
    while pos + 4 <= entries_end {
        let prog_num = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let pid = (((pkt[pos + 2] & 0x1F) as u16) << 8) | pkt[pos + 3] as u16;
        if prog_num != 0 && !pmt_pids.contains(&pid) {
            pmt_pids.push(pid);
        }
        pos += 4;
    }
}

fn detect_private_audio(descriptors: &[u8]) -> Option<AudioCodec> {
    let mut pos = 0;
    while pos + 2 <= descriptors.len() {
        let tag = descriptors[pos];
        let len = descriptors[pos + 1] as usize;
        let end = (pos + 2 + len).min(descriptors.len());
        let body = &descriptors[pos + 2..end];
        match tag {
            0x6A => return Some(AudioCodec::Ac3),
            0x7A => return Some(AudioCodec::Ec3),
            0x05 if body.len() >= 4 => {
                if &body[..4] == b"AC-3" {
                    return Some(AudioCodec::Ac3);
                } else if &body[..4] == b"EAC3" || &body[..4] == b"ec-3" {
                    return Some(AudioCodec::Ec3);
                }
            }
            _ => {}
        }
        pos = end;
    }
    None
}

/// Parses PMT, registers media PIDs that have a key in `keys`, and rewrites Apple
/// SAMPLE-AES private stream_types (`0xDB/0xCF/0xC1/0xC2`) back to standard MPEG-TS
/// stream_types with a valid CRC-32.
fn parse_and_rewrite_pmt(
    pkt: &mut [u8; TS_PACKET_SIZE],
    keys: &KeyMap,
    pids: &mut HashMap<u16, PidState>,
    stats: &mut TsStats,
) {
    let Some(mut off) = payload_offset(pkt) else {
        return;
    };
    let pusi = (pkt[1] & 0x40) != 0;
    if pusi {
        if off >= TS_PACKET_SIZE {
            return;
        }
        off += 1 + pkt[off] as usize;
    }
    if off + 12 > TS_PACKET_SIZE || pkt[off] != 0x02 {
        return;
    }
    let sec_len = (((pkt[off + 1] & 0x0F) as usize) << 8) | pkt[off + 2] as usize;
    let sec_end = off + 3 + sec_len;
    if sec_end > TS_PACKET_SIZE || sec_end < off + 16 {
        return;
    }

    let prog_info_len = (((pkt[off + 10] & 0x0F) as usize) << 8) | pkt[off + 11] as usize;
    let mut pos = off + 12 + prog_info_len;
    let crc_pos = sec_end - 4;
    let mut modified = false;

    while pos + 5 <= crc_pos {
        let stream_type = pkt[pos];
        let elem_pid = (((pkt[pos + 1] & 0x1F) as u16) << 8) | pkt[pos + 2] as u16;
        let es_info_len = (((pkt[pos + 3] & 0x0F) as usize) << 8) | pkt[pos + 4] as usize;
        let desc_end = (pos + 5 + es_info_len).min(crc_pos);
        let descriptors = &pkt[pos + 5..desc_end];

        let (kind, rewrite_to) = match stream_type {
            0x1B => (Some(StreamKind::Video(VideoCodec::H264)), None),
            0xDB => (Some(StreamKind::Video(VideoCodec::H264)), Some(0x1B)),
            0x24 => (Some(StreamKind::Video(VideoCodec::H265)), None),
            0x0F => (Some(StreamKind::Audio(AudioCodec::Aac)), None),
            0xCF => (Some(StreamKind::Audio(AudioCodec::Aac)), Some(0x0F)),
            0x81 => (Some(StreamKind::Audio(AudioCodec::Ac3)), None),
            0xC1 => (Some(StreamKind::Audio(AudioCodec::Ac3)), Some(0x81)),
            0x87 => (Some(StreamKind::Audio(AudioCodec::Ec3)), None),
            0xC2 => (Some(StreamKind::Audio(AudioCodec::Ec3)), Some(0x87)),
            0x06 => (
                detect_private_audio(descriptors).map(StreamKind::Audio),
                None,
            ),
            _ => (None, None),
        };

        if keys.get(elem_pid).is_some() {
            if let Some(new_st) = rewrite_to {
                pkt[pos] = new_st;
                modified = true;
            }
            if let Some(k) = kind {
                pids.entry(elem_pid).or_insert_with(|| {
                    stats.pids.push((elem_pid, k));
                    PidState::new(k)
                });
            }
        }

        pos = desc_end;
    }

    if modified {
        let crc = crc32_mpeg2(&pkt[off..crc_pos]);
        pkt[crc_pos..crc_pos + 4].copy_from_slice(&crc.to_be_bytes());
    }
}

fn flush_pes<W: Write>(
    pid: u16,
    state: &mut PidState,
    aes: &SampleAes,
    writer: &mut W,
    out_pes: &mut Vec<u8>,
    scratch: &mut Vec<u8>,
    stats: &mut TsStats,
) -> io::Result<()> {
    if !state.has_pes {
        return Ok(());
    }
    state.has_pes = false;

    out_pes.clear();
    let pes = &state.pes_buf;
    if pes.len() >= 9 && pes[0] == 0x00 && pes[1] == 0x00 && pes[2] == 0x01 {
        let hdr_data_len = pes[8] as usize;
        let es_offset = 9 + hdr_data_len;
        if es_offset <= pes.len() {
            out_pes.extend_from_slice(&pes[..es_offset]);
            let es = &pes[es_offset..];
            match state.kind {
                StreamKind::Video(codec) => {
                    stats.video_nals += nal::decrypt_annex_b(codec, aes, es, out_pes, scratch);
                }
                StreamKind::Audio(codec) => {
                    let s = audio::decrypt_audio(codec, aes, es, out_pes, true);
                    stats.audio_frames += s.frames;
                }
            }
            // Update PES_packet_length if it was bounded (non-zero)
            let orig_len = u16::from_be_bytes([out_pes[4], out_pes[5]]);
            if orig_len != 0 {
                let new_len = out_pes.len().saturating_sub(6);
                let encoded = if new_len <= u16::MAX as usize {
                    new_len as u16
                } else {
                    0
                };
                out_pes[4..6].copy_from_slice(&encoded.to_be_bytes());
            }
        } else {
            out_pes.extend_from_slice(pes);
        }
    } else {
        out_pes.extend_from_slice(pes);
    }

    // Re-packetize out_pes into 188-byte TS packets
    let mut offset = 0usize;
    let mut is_first = true;
    let mut pkt = [0u8; TS_PACKET_SIZE];

    while offset < out_pes.len() || is_first {
        pkt[0] = 0x47;
        pkt[1] = (if is_first { 0x40 } else { 0x00 }) | ((pid >> 8) as u8 & 0x1F);
        pkt[2] = (pid & 0xFF) as u8;

        let remaining = out_pes.len() - offset;
        let (afc, take) = if is_first && !state.first_af.is_empty() && state.first_af.len() < 183 {
            let af_content = &state.first_af;
            let max_payload = 183 - af_content.len();
            let take = remaining.min(max_payload);
            let pad = max_payload - take;
            pkt[4] = (af_content.len() + pad) as u8;
            pkt[5..5 + af_content.len()].copy_from_slice(af_content);
            pkt[5 + af_content.len()..5 + af_content.len() + pad].fill(0xFF);
            let payload_start = 5 + af_content.len() + pad;
            pkt[payload_start..payload_start + take]
                .copy_from_slice(&out_pes[offset..offset + take]);
            (3u8, take)
        } else if remaining < 184 {
            let pad = 184 - remaining;
            if pad == 1 {
                pkt[4] = 0;
            } else {
                pkt[4] = (pad - 1) as u8;
                pkt[5] = 0x00;
                pkt[6..4 + pad].fill(0xFF);
            }
            pkt[4 + pad..TS_PACKET_SIZE].copy_from_slice(&out_pes[offset..offset + remaining]);
            (3u8, remaining)
        } else {
            pkt[4..TS_PACKET_SIZE].copy_from_slice(&out_pes[offset..offset + 184]);
            (1u8, 184)
        };

        pkt[3] = (afc << 4) | (state.cc & 0x0F);
        state.cc = (state.cc + 1) & 0x0F;
        writer.write_all(&pkt)?;
        stats.packets_out += 1;
        offset += take;
        is_first = false;
    }

    state.pes_buf.clear();
    state.first_af.clear();
    Ok(())
}

/// Streams a 188-byte MPEG-2 TS from `reader`, decrypts all matching SAMPLE-AES media PIDs,
/// and writes a valid decrypted MPEG-2 TS to `writer`.
pub fn decrypt_ts<R: Read, W: Write>(
    keys: &KeyMap,
    mut reader: R,
    mut writer: W,
) -> io::Result<TsStats> {
    let mut stats = TsStats::default();
    let mut pmt_pids: Vec<u16> = Vec::new();
    let mut pids: HashMap<u16, PidState> = HashMap::new();
    let mut pkt = [0u8; TS_PACKET_SIZE];
    let mut out_pes = Vec::with_capacity(64 * 1024);
    let mut scratch = Vec::with_capacity(64 * 1024);

    loop {
        match reader.read_exact(&mut pkt) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e),
        }
        if pkt[0] != 0x47 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "MPEG-TS sync byte 0x47 missing at packet {} (got 0x{:02X})",
                    stats.packets_in, pkt[0]
                ),
            ));
        }
        stats.packets_in += 1;

        let pid = (((pkt[1] & 0x1F) as u16) << 8) | pkt[2] as u16;
        if pid == 0x0000 {
            parse_pat(&pkt, &mut pmt_pids);
            writer.write_all(&pkt)?;
            stats.packets_out += 1;
            continue;
        }
        if pmt_pids.contains(&pid) {
            parse_and_rewrite_pmt(&mut pkt, keys, &mut pids, &mut stats);
            writer.write_all(&pkt)?;
            stats.packets_out += 1;
            continue;
        }

        let Some(state) = pids.get_mut(&pid) else {
            writer.write_all(&pkt)?;
            stats.packets_out += 1;
            continue;
        };

        let pusi = (pkt[1] & 0x40) != 0;
        let afc = (pkt[3] >> 4) & 0x03;

        if afc == 2 {
            // Adaptation-only packet: preserve verbatim without advancing CC
            pkt[3] = (2 << 4) | (state.cc.wrapping_sub(1) & 0x0F);
            writer.write_all(&pkt)?;
            stats.packets_out += 1;
            continue;
        }

        let Some(pay_off) = payload_offset(&pkt) else {
            writer.write_all(&pkt)?;
            stats.packets_out += 1;
            continue;
        };
        let payload = &pkt[pay_off..TS_PACKET_SIZE];

        if pusi {
            if state.has_pes {
                let aes = keys.get(pid).expect("registered PID always has a key");
                flush_pes(
                    pid,
                    state,
                    aes,
                    &mut writer,
                    &mut out_pes,
                    &mut scratch,
                    &mut stats,
                )?;
            }
            state.first_af.clear();
            if afc == 3 {
                let af_len = pkt[4] as usize;
                // Only preserve adaptation fields that actually carry flags (PCR, RAI, etc.)
                if af_len > 0 && 5 + af_len <= TS_PACKET_SIZE && pkt[5] != 0 {
                    // Trim trailing 0xFF stuffing bytes from AF only if safe; keeping exact AF
                    // preserves PCR/OPCR/splicing fields verbatim without parsing every flag.
                    state.first_af.extend_from_slice(&pkt[5..5 + af_len]);
                }
            }
            state.pes_buf.clear();
            state.pes_buf.extend_from_slice(payload);
            state.has_pes = true;
        } else if state.has_pes {
            // If a mid-PES packet carries a PCR/flag in its adaptation field, emit an
            // adaptation-only packet so timing metadata is never dropped.
            if afc == 3 {
                let af_len = pkt[4] as usize;
                if af_len > 0 && 5 + af_len <= TS_PACKET_SIZE && pkt[5] != 0 {
                    let mut af_pkt = [0xFFu8; TS_PACKET_SIZE];
                    af_pkt[0] = 0x47;
                    af_pkt[1] = (pid >> 8) as u8 & 0x1F;
                    af_pkt[2] = (pid & 0xFF) as u8;
                    af_pkt[3] = (2 << 4) | (state.cc.wrapping_sub(1) & 0x0F);
                    af_pkt[4] = 183;
                    af_pkt[5..5 + af_len].copy_from_slice(&pkt[5..5 + af_len]);
                    writer.write_all(&af_pkt)?;
                    stats.packets_out += 1;
                }
            }
            state.pes_buf.extend_from_slice(payload);
        } else {
            writer.write_all(&pkt)?;
            stats.packets_out += 1;
        }
    }

    // Flush remaining buffered PES packets in deterministic PID order
    let mut remaining_pids: Vec<u16> = pids.keys().copied().collect();
    remaining_pids.sort_unstable();
    for pid in remaining_pids {
        if let Some(state) = pids.get_mut(&pid) {
            let aes = keys.get(pid).expect("registered PID always has a key");
            flush_pes(
                pid,
                state,
                aes,
                &mut writer,
                &mut out_pes,
                &mut scratch,
                &mut stats,
            )?;
        }
    }

    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_pat_packet(pmt_pid: u16) -> [u8; TS_PACKET_SIZE] {
        let mut pkt = [0xFFu8; TS_PACKET_SIZE];
        pkt[0] = 0x47;
        pkt[1] = 0x40; // PUSI, PID 0
        pkt[2] = 0x00;
        pkt[3] = 0x10; // payload only, CC 0
        pkt[4] = 0x00; // pointer_field
        let sec = &mut pkt[5..];
        sec[0] = 0x00; // table_id PAT
        sec[1] = 0xB0;
        sec[2] = 13; // section_length (5 + 4 + 4)
        sec[3] = 0x00;
        sec[4] = 0x01;
        sec[5] = 0xC1;
        sec[6] = 0x00;
        sec[7] = 0x00;
        // Program 1 -> pmt_pid
        sec[8] = 0x00;
        sec[9] = 0x01;
        sec[10] = 0xE0 | ((pmt_pid >> 8) as u8 & 0x1F);
        sec[11] = (pmt_pid & 0xFF) as u8;
        let crc = crc32_mpeg2(&sec[..12]);
        sec[12..16].copy_from_slice(&crc.to_be_bytes());
        pkt
    }

    fn make_pmt_packet(pmt_pid: u16, stream_type: u8, elem_pid: u16) -> [u8; TS_PACKET_SIZE] {
        let mut pkt = [0xFFu8; TS_PACKET_SIZE];
        pkt[0] = 0x47;
        pkt[1] = 0x40 | ((pmt_pid >> 8) as u8 & 0x1F);
        pkt[2] = (pmt_pid & 0xFF) as u8;
        pkt[3] = 0x10;
        pkt[4] = 0x00;
        let sec = &mut pkt[5..];
        sec[0] = 0x02; // table_id PMT
        sec[1] = 0xB0;
        sec[2] = 18; // section_length (9 + 5 + 4)
        sec[3] = 0x00;
        sec[4] = 0x01;
        sec[5] = 0xC1;
        sec[6] = 0x00;
        sec[7] = 0x00;
        sec[8] = 0xE0 | ((elem_pid >> 8) as u8 & 0x1F);
        sec[9] = (elem_pid & 0xFF) as u8;
        sec[10] = 0xF0;
        sec[11] = 0x00; // program_info_length = 0
        sec[12] = stream_type;
        sec[13] = 0xE0 | ((elem_pid >> 8) as u8 & 0x1F);
        sec[14] = (elem_pid & 0xFF) as u8;
        sec[15] = 0xF0;
        sec[16] = 0x00; // es_info_length = 0
        let crc = crc32_mpeg2(&sec[..17]);
        sec[17..21].copy_from_slice(&crc.to_be_bytes());
        pkt
    }

    #[test]
    fn pmt_rewrites_apple_private_stream_types_and_crc() {
        let mut input = Vec::new();
        input.extend_from_slice(&make_pat_packet(0x0100));
        input.extend_from_slice(&make_pmt_packet(0x0100, 0xDB, 0x0101));

        let keys = KeyMap::new(Some(SampleAes::new([0u8; 16], [0u8; 16])), HashMap::new());
        let mut out = Vec::new();
        let stats = decrypt_ts(&keys, &input[..], &mut out).unwrap();
        assert_eq!(
            stats.pids,
            vec![(0x0101, StreamKind::Video(VideoCodec::H264))]
        );
        assert_eq!(out.len(), 2 * TS_PACKET_SIZE);

        let pmt_out = &out[TS_PACKET_SIZE..];
        assert_eq!(pmt_out[5 + 12], 0x1B); // 0xDB rewritten to standard H.264 0x1B
        let expected_crc = crc32_mpeg2(&pmt_out[5..5 + 17]);
        assert_eq!(&pmt_out[5 + 17..5 + 21], &expected_crc.to_be_bytes());
    }

    #[test]
    fn pmt_skips_pids_without_assigned_key() {
        let mut input = Vec::new();
        input.extend_from_slice(&make_pat_packet(0x0100));
        input.extend_from_slice(&make_pmt_packet(0x0100, 0xDB, 0x0101));

        // Only provide a key for PID 0x0102, not 0x0101
        let mut by_pid = HashMap::new();
        by_pid.insert(0x0102, SampleAes::new([0u8; 16], [0u8; 16]));
        let keys = KeyMap::new(None, by_pid);

        let mut out = Vec::new();
        let stats = decrypt_ts(&keys, &input[..], &mut out).unwrap();
        assert!(stats.pids.is_empty());
        assert_eq!(out[TS_PACKET_SIZE + 5 + 12], 0xDB); // untouched
    }
}
