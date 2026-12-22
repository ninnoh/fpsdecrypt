use crate::crypto::SampleAes;
use memchr::memchr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VideoCodec {
    H264,
    H265,
}

#[inline]
fn is_encrypted_nal(codec: VideoCodec, nal: &[u8]) -> bool {
    if nal.len() <= 48 {
        return false;
    }
    match codec {
        VideoCodec::H264 => {
            let nal_type = nal[0] & 0x1F;
            nal_type == 1 || nal_type == 5
        }
        VideoCodec::H265 => {
            let nal_type = (nal[0] >> 1) & 0x3F;
            (0..=9).contains(&nal_type) || (16..=21).contains(&nal_type)
        }
    }
}

/// Strips one layer of Annex-B emulation prevention bytes (`00 00 03` -> `00 00`) into `dst`.
/// Apple SAMPLE-AES escapes encrypted NALs after encryption, so stripping once restores the
/// pre-encryption Annex-B NAL (including the encoder's original EPBs).
#[inline]
fn strip_epb(src: &[u8], dst: &mut Vec<u8>) {
    dst.clear();
    dst.reserve(src.len());
    let mut zeros = 0u32;
    for &b in src {
        if zeros >= 2 && b == 0x03 {
            zeros = 0;
            continue;
        }
        dst.push(b);
        if b == 0x00 {
            zeros += 1;
        } else {
            zeros = 0;
        }
    }
}

/// Finds the next Annex-B start code (`00 00 01` or `00 00 00 01`) in `data[from..]`.
/// Returns `(start_code_begin, payload_begin)`.
#[inline]
fn find_start_code(data: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut search = from;
    while let Some(rel) = memchr(0x01, &data[search..]) {
        let idx = search + rel;
        if idx >= from + 2 && data[idx - 1] == 0x00 && data[idx - 2] == 0x00 {
            let sc_start = if idx >= from + 3 && data[idx - 3] == 0x00 {
                idx - 3
            } else {
                idx - 2
            };
            return Some((sc_start, idx + 1));
        }
        search = idx + 1;
    }
    None
}

/// Decrypts an Annex-B H.264/H.265 byte stream in one pass, appending to `out`.
/// Returns the number of decrypted NAL units.
pub fn decrypt_annex_b(
    codec: VideoCodec,
    aes: &SampleAes,
    input: &[u8],
    out: &mut Vec<u8>,
    scratch: &mut Vec<u8>,
) -> usize {
    let Some((first_sc, mut nal_start)) = find_start_code(input, 0) else {
        out.extend_from_slice(input);
        return 0;
    };

    out.extend_from_slice(&input[..nal_start]);
    let _ = first_sc;
    let mut decrypted = 0usize;

    loop {
        let next = find_start_code(input, nal_start);
        let nal_end = next.map_or(input.len(), |(sc_start, _)| sc_start);
        let nal = &input[nal_start..nal_end];

        if is_encrypted_nal(codec, nal) {
            strip_epb(nal, scratch);
            if scratch.len() > 48 {
                aes.decrypt_cbc_1_9_inplace(&mut scratch[32..]);
                out.extend_from_slice(scratch);
                decrypted += 1;
            } else {
                out.extend_from_slice(nal);
            }
        } else {
            out.extend_from_slice(nal);
        }

        match next {
            Some((sc_start, next_nal_start)) => {
                out.extend_from_slice(&input[sc_start..next_nal_start]);
                nal_start = next_nal_start;
            }
            None => break,
        }
    }

    decrypted
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
    use aes::Aes128;

    fn write_with_epb(src: &[u8], dst: &mut Vec<u8>) {
        let mut zeros = 0u32;
        for &b in src {
            if zeros >= 2 && b <= 0x03 {
                dst.push(0x03);
                zeros = 0;
            }
            dst.push(b);
            if b == 0x00 {
                zeros += 1;
            } else {
                zeros = 0;
            }
        }
    }

    fn encrypt_nal_1_9(key: [u8; 16], iv: [u8; 16], annex_b_nal: &[u8]) -> Vec<u8> {
        let mut buf = annex_b_nal.to_vec();
        let cipher = Aes128::new_from_slice(&key).unwrap();
        let mut cur_iv = iv;
        let mut pos = 32;
        while pos + 16 < buf.len() {
            let blk = &mut buf[pos..pos + 16];
            for (b, iv_b) in blk.iter_mut().zip(cur_iv.iter()) {
                *b ^= *iv_b;
            }
            cipher.encrypt_block(GenericArray::from_mut_slice(blk));
            cur_iv.copy_from_slice(blk);
            pos += 160;
        }
        let mut escaped = Vec::new();
        write_with_epb(&buf, &mut escaped);
        escaped
    }

    #[test]
    fn h264_sps_bypass_short_bypass_and_epb_roundtrip() {
        let key = [0xAA; 16];
        let iv = [0xBB; 16];
        let aes = SampleAes::new(key, iv);

        // SPS (type 7) - untouched even if > 48 bytes
        let sps = vec![0x67; 64];
        // Short IDR (type 5) - <= 48 bytes, untouched
        let short_idr = vec![0x65; 48];
        // Long IDR (type 5) containing an original encoder EPB (00 00 03 01)
        let mut long_idr = vec![0x65; 220];
        long_idr[40] = 0x00;
        long_idr[41] = 0x00;
        long_idr[42] = 0x03;
        long_idr[43] = 0x01;

        let mut stream = Vec::new();
        stream.extend_from_slice(&[0, 0, 0, 1]);
        stream.extend_from_slice(&sps);
        stream.extend_from_slice(&[0, 0, 1]);
        stream.extend_from_slice(&short_idr);
        stream.extend_from_slice(&[0, 0, 0, 1]);
        stream.extend_from_slice(&encrypt_nal_1_9(key, iv, &long_idr));

        let mut out = Vec::new();
        let mut scratch = Vec::new();
        let count = decrypt_annex_b(VideoCodec::H264, &aes, &stream, &mut out, &mut scratch);
        assert_eq!(count, 1);

        let mut expected = Vec::new();
        expected.extend_from_slice(&[0, 0, 0, 1]);
        expected.extend_from_slice(&sps);
        expected.extend_from_slice(&[0, 0, 1]);
        expected.extend_from_slice(&short_idr);
        expected.extend_from_slice(&[0, 0, 0, 1]);
        expected.extend_from_slice(&long_idr);
        assert_eq!(out, expected);
    }

    #[test]
    fn h265_vcl_vs_non_vcl() {
        let key = [0x55; 16];
        let iv = [0x66; 16];
        let aes = SampleAes::new(key, iv);

        // VPS (nal_type = 32 -> byte0 = 32 << 1 = 0x40), untouched
        let vps = vec![0x40; 80];
        // IDR_W_RADL (nal_type = 19 -> byte0 = 19 << 1 = 0x26), decrypted
        let mut idr = vec![0x26; 100];
        idr[1] = 0x01;

        let mut stream = Vec::new();
        stream.extend_from_slice(&[0, 0, 0, 1]);
        stream.extend_from_slice(&vps);
        stream.extend_from_slice(&[0, 0, 0, 1]);
        stream.extend_from_slice(&encrypt_nal_1_9(key, iv, &idr));

        let mut out = Vec::new();
        let mut scratch = Vec::new();
        let count = decrypt_annex_b(VideoCodec::H265, &aes, &stream, &mut out, &mut scratch);
        assert_eq!(count, 1);

        let mut expected = Vec::new();
        expected.extend_from_slice(&[0, 0, 0, 1]);
        expected.extend_from_slice(&vps);
        expected.extend_from_slice(&[0, 0, 0, 1]);
        expected.extend_from_slice(&idr);
        assert_eq!(out, expected);
    }
}
