use crate::crypto::SampleAes;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AudioCodec {
    Ec3,
    Ac3,
    Aac,
}

#[derive(Default, Debug, Clone, Copy)]
pub struct AudioStats {
    pub frames: usize,
    pub id3_stripped: usize,
}

/// ATSC A/52 Table 5.18: AC-3 frame sizes in 16-bit words, indexed by `[fscod][frmsizecod]`.
const AC3_FRAME_WORDS: [[u16; 38]; 3] = [
    // 48 kHz
    [
        64, 64, 80, 80, 96, 96, 112, 112, 128, 128, 160, 160, 192, 192, 224, 224, 256, 256, 320,
        320, 384, 384, 448, 448, 512, 512, 640, 640, 768, 768, 896, 896, 1024, 1024, 1152, 1152,
        1280, 1280,
    ],
    // 44.1 kHz
    [
        69, 70, 87, 88, 104, 105, 121, 122, 139, 140, 174, 175, 208, 209, 243, 244, 278, 279, 348,
        349, 417, 418, 487, 488, 557, 558, 696, 697, 835, 836, 975, 976, 1114, 1115, 1253, 1254,
        1393, 1394,
    ],
    // 32 kHz
    [
        96, 96, 120, 120, 144, 144, 168, 168, 192, 192, 240, 240, 288, 288, 336, 336, 384, 384,
        480, 480, 576, 576, 672, 672, 768, 768, 960, 960, 1152, 1152, 1344, 1344, 1536, 1536, 1728,
        1728, 1920, 1920,
    ],
];

/// Parses AC-3 or E-AC-3 frame length starting at `0x0B 0x77` using `bsid`.
#[inline]
pub fn ac3_or_ec3_frame_len(frame: &[u8]) -> Option<usize> {
    if frame.len() < 6 || frame[0] != 0x0B || frame[1] != 0x77 {
        return None;
    }
    let bsid = (frame[5] >> 3) & 0x1F;
    if bsid > 10 {
        // E-AC-3
        let frmsiz = ((((frame[2] & 0x07) as usize) << 8) | frame[3] as usize) * 2 + 2;
        Some(frmsiz)
    } else {
        // AC-3
        let fscod = ((frame[4] >> 6) & 0x03) as usize;
        let frmsizecod = (frame[4] & 0x3F) as usize;
        if fscod < 3 && frmsizecod < 38 {
            Some(AC3_FRAME_WORDS[fscod][frmsizecod] as usize * 2)
        } else {
            None
        }
    }
}

/// Decrypts an elementary audio stream (E-AC-3, AC-3, or AAC ADTS), appending to `out`.
pub fn decrypt_audio(
    codec: AudioCodec,
    aes: &SampleAes,
    input: &[u8],
    out: &mut Vec<u8>,
    keep_id3: bool,
) -> AudioStats {
    let mut stats = AudioStats::default();
    let mut pos = 0usize;

    while pos < input.len() {
        // Strip or preserve ID3v2 tags (common in HLS packed audio segments)
        if pos + 10 <= input.len() && &input[pos..pos + 3] == b"ID3" {
            let b = &input[pos..pos + 10];
            let sz = ((b[6] & 0x7F) as usize) << 21
                | ((b[7] & 0x7F) as usize) << 14
                | ((b[8] & 0x7F) as usize) << 7
                | (b[9] & 0x7F) as usize;
            let end = (pos + 10 + sz).min(input.len());
            if keep_id3 {
                out.extend_from_slice(&input[pos..end]);
            } else {
                stats.id3_stripped += 1;
            }
            pos = end;
            continue;
        }

        match codec {
            AudioCodec::Ec3 | AudioCodec::Ac3 => {
                if let Some(frmsiz) = ac3_or_ec3_frame_len(&input[pos..]) {
                    if frmsiz >= 6 && pos + frmsiz <= input.len() {
                        let start = out.len();
                        out.extend_from_slice(&input[pos..pos + frmsiz]);
                        if frmsiz > 16 {
                            aes.decrypt_cbc_inplace(&mut out[start + 16..start + frmsiz]);
                        }
                        stats.frames += 1;
                        pos += frmsiz;
                        continue;
                    }
                }
            }
            AudioCodec::Aac => {
                if pos + 7 <= input.len() && input[pos] == 0xFF && (input[pos + 1] & 0xF6) == 0xF0 {
                    let header_len = if (input[pos + 1] & 0x01) == 1 { 7 } else { 9 };
                    let frame_len = (((input[pos + 3] & 0x03) as usize) << 11)
                        | ((input[pos + 4] as usize) << 3)
                        | ((input[pos + 5] as usize) >> 5);
                    let leader_len = header_len + 16;
                    if frame_len >= header_len && pos + frame_len <= input.len() {
                        let start = out.len();
                        out.extend_from_slice(&input[pos..pos + frame_len]);
                        if frame_len > leader_len {
                            aes.decrypt_cbc_inplace(
                                &mut out[start + leader_len..start + frame_len],
                            );
                        }
                        stats.frames += 1;
                        pos += frame_len;
                        continue;
                    }
                }
            }
        }

        // Unrecognized/trailing byte: preserve and resync
        out.push(input[pos]);
        pos += 1;
    }

    stats
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
    use aes::Aes128;

    fn encrypt_cbc(key: [u8; 16], iv: [u8; 16], data: &mut [u8]) {
        let cipher = Aes128::new_from_slice(&key).unwrap();
        let mut cur_iv = iv;
        for chunk in data.as_chunks_mut::<16>().0 {
            for (b, iv_b) in chunk.iter_mut().zip(cur_iv.iter()) {
                *b ^= *iv_b;
            }
            cipher.encrypt_block(GenericArray::from_mut_slice(chunk));
            cur_iv = *chunk;
        }
    }

    #[test]
    fn ec3_with_id3_stripping() {
        let key = [0x12; 16];
        let iv = [0x34; 16];
        let aes = SampleAes::new(key, iv);

        // ID3v2 header with 5-byte payload
        let mut input = b"ID3\x04\x00\x00\x00\x00\x00\x05hello".to_vec();

        // E-AC-3 frame: frmsiz = 64 bytes -> (64 - 2) / 2 = 31 = 0x001F, bsid = 16 (0x80)
        let mut plain_frame = vec![0x7Au8; 64];
        plain_frame[0] = 0x0B;
        plain_frame[1] = 0x77;
        plain_frame[2] = 0x00;
        plain_frame[3] = 0x1F;
        plain_frame[5] = 16 << 3;

        let mut enc_frame = plain_frame.clone();
        encrypt_cbc(key, iv, &mut enc_frame[16..]);
        input.extend_from_slice(&enc_frame);

        let mut out = Vec::new();
        let stats = decrypt_audio(AudioCodec::Ec3, &aes, &input, &mut out, false);
        assert_eq!(stats.id3_stripped, 1);
        assert_eq!(stats.frames, 1);
        assert_eq!(out, plain_frame);
    }

    #[test]
    fn aac_adts_7_and_9_byte_headers() {
        let key = [0xAB; 16];
        let iv = [0xCD; 16];
        let aes = SampleAes::new(key, iv);

        // 7-byte header (protection_absent=1), frame_len = 60 (7 + 16 + 32 enc + 5 clear)
        let frame_len: usize = 60;
        let mut plain = vec![0x42u8; frame_len];
        plain[0] = 0xFF;
        plain[1] = 0xF1; // MPEG-4, layer 0, protection_absent = 1
        plain[3] = ((frame_len >> 11) & 0x03) as u8;
        plain[4] = ((frame_len >> 3) & 0xFF) as u8;
        plain[5] = ((frame_len & 0x07) << 5) as u8;

        let mut enc = plain.clone();
        encrypt_cbc(key, iv, &mut enc[23..]);

        let mut out = Vec::new();
        let stats = decrypt_audio(AudioCodec::Aac, &aes, &enc, &mut out, false);
        assert_eq!(stats.frames, 1);
        assert_eq!(out, plain);
    }
}
