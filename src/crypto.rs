use std::collections::HashMap;

use aes::cipher::{generic_array::GenericArray, BlockDecrypt, KeyInit};
use aes::Aes128;

/// Pre-expanded AES-128 key schedule and base IV for HLS SAMPLE-AES decryption.
pub struct SampleAes {
    cipher: Aes128,
    iv: [u8; 16],
}

/// Maps MPEG-TS PIDs to their `SampleAes` context, with an optional default fallback.
pub struct KeyMap {
    default: Option<SampleAes>,
    by_pid: HashMap<u16, SampleAes>,
}

impl KeyMap {
    pub fn new(default: Option<SampleAes>, by_pid: HashMap<u16, SampleAes>) -> Self {
        Self { default, by_pid }
    }

    #[inline]
    pub fn get(&self, pid: u16) -> Option<&SampleAes> {
        self.by_pid.get(&pid).or(self.default.as_ref())
    }

    #[inline]
    pub fn default_aes(&self) -> Option<&SampleAes> {
        self.default.as_ref()
    }
}

impl SampleAes {
    pub fn new(key: [u8; 16], iv: [u8; 16]) -> Self {
        Self {
            cipher: Aes128::new_from_slice(&key).expect("16-byte AES-128 key"),
            iv,
        }
    }

    /// Decrypts contiguous 16-byte blocks in-place using AES-128-CBC with base IV.
    /// Trailing `< 16` bytes are left untouched.
    #[inline]
    pub fn decrypt_cbc_inplace(&self, buf: &mut [u8]) {
        let mut cur_iv = self.iv;
        for chunk in buf.as_chunks_mut::<16>().0 {
            let ct = *chunk;
            self.cipher
                .decrypt_block(GenericArray::from_mut_slice(chunk));
            for (b, iv_b) in chunk.iter_mut().zip(cur_iv.iter()) {
                *b ^= *iv_b;
            }
            cur_iv = ct;
        }
    }

    /// Decrypts a 1:9 (16B encrypted, 144B clear) pattern in-place using AES-128-CBC.
    /// Caller passes the slice starting immediately after the 32-byte unencrypted leader.
    /// Per Apple HLS SAMPLE-AES spec, a 16-byte block is only encrypted when strictly
    /// more than 16 bytes remain (`pos + 16 < buf.len()`), leaving at least 1 trailing byte clear.
    #[inline]
    pub fn decrypt_cbc_1_9_inplace(&self, buf: &mut [u8]) {
        let mut cur_iv = self.iv;
        let mut pos = 0;
        while pos + 16 < buf.len() {
            let chunk = &mut buf[pos..pos + 16];
            let mut ct = [0u8; 16];
            ct.copy_from_slice(chunk);
            self.cipher
                .decrypt_block(GenericArray::from_mut_slice(chunk));
            for (b, iv_b) in chunk.iter_mut().zip(cur_iv.iter()) {
                *b ^= *iv_b;
            }
            cur_iv = ct;
            pos += 160; // 16 encrypted + 144 (9 * 16) clear
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::BlockEncrypt;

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
    fn cbc_roundtrip_and_trailing_clear() {
        let key = [0x11; 16];
        let iv = [0x22; 16];
        let orig: Vec<u8> = (0u8..42).collect(); // 2 full blocks + 10 trailing bytes
        let mut buf = orig.clone();
        encrypt_cbc(key, iv, &mut buf);
        assert_ne!(&buf[..32], &orig[..32]);
        assert_eq!(&buf[32..], &orig[32..]);

        let aes = SampleAes::new(key, iv);
        aes.decrypt_cbc_inplace(&mut buf);
        assert_eq!(buf, orig);
    }

    #[test]
    fn cbc_1_9_roundtrip() {
        let key = [0x33; 16];
        let iv = [0x44; 16];
        let orig: Vec<u8> = (0..350).map(|i| (i & 0xFF) as u8).collect();
        let mut buf = orig.clone();

        // Encrypt blocks at offsets 0, 160, 320 chained via CBC
        let cipher = Aes128::new_from_slice(&key).unwrap();
        let mut cur_iv = iv;
        for off in [0, 160, 320] {
            let blk = &mut buf[off..off + 16];
            for (b, iv_b) in blk.iter_mut().zip(cur_iv.iter()) {
                *b ^= *iv_b;
            }
            cipher.encrypt_block(GenericArray::from_mut_slice(blk));
            cur_iv.copy_from_slice(blk);
        }
        // Clear regions untouched
        assert_eq!(&buf[16..160], &orig[16..160]);
        assert_eq!(&buf[336..], &orig[336..]);

        let aes = SampleAes::new(key, iv);
        aes.decrypt_cbc_1_9_inplace(&mut buf);
        assert_eq!(buf, orig);
    }

    #[test]
    fn cbc_1_9_skips_exact_16b_trailing_block() {
        let aes = SampleAes::new([0x33; 16], [0x44; 16]);
        // 176 bytes = 16 enc + 144 clear + exact 16 trailing (must stay untouched)
        let orig = vec![0x99u8; 176];
        let mut buf = orig.clone();
        aes.decrypt_cbc_1_9_inplace(&mut buf);
        assert_ne!(&buf[..16], &orig[..16]);
        assert_eq!(&buf[16..], &orig[16..]);
    }
}
