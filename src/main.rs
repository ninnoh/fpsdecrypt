mod audio;
mod crypto;
mod nal;
mod ts;

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use audio::AudioCodec;
use crypto::{KeyMap, SampleAes};
use nal::VideoCodec;

const IO_BUF_SIZE: usize = 2 * 1024 * 1024;
const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "\
fpsdecrypt - Fast HLS SAMPLE-AES (Apple FairPlay) decryptor

USAGE:
    fpsdecrypt [OPTIONS] --key <[PID:]HEX> --iv <[PID:]HEX> <INPUT> [OUTPUT]

OPTIONS:
    --key <[PID:]HEX>  32-char hex AES-128 key (repeatable; optional PID or KID prefix)
    --iv <[PID:]HEX>   32-char hex 16-byte IV (repeatable; optional PID prefix, optional 0x)
    --format <FMT>     auto | ts | ec3 | ac3 | aac | h264 | h265 [default: auto]
    --keep-id3         Preserve ID3v2 tags in elementary audio output
    --in-place         Atomically replace INPUT in place
    --show-progress    Show decryption progress on stderr
    -q, --quiet        Suppress informational stderr output
    -v, --verbose      Print stream stats and throughput to stderr
    -V, --version      Print version
    -h, --help         Print help
";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    Auto,
    Ts,
    Ec3,
    Ac3,
    Aac,
    H264,
    H265,
}

struct Args {
    keys: KeyMap,
    format: Format,
    keep_id3: bool,
    in_place: bool,
    show_progress: bool,
    quiet: bool,
    verbose: bool,
    input: PathBuf,
    output: Option<PathBuf>,
}

struct ProgressReader<R> {
    inner: R,
    read: u64,
    total: u64,
    last_reported: u64,
    enabled: bool,
}

impl<R: Read> ProgressReader<R> {
    fn new(inner: R, total: u64, enabled: bool) -> Self {
        Self {
            inner,
            read: 0,
            total: total.max(1),
            last_reported: 0,
            enabled,
        }
    }

    fn finish(&self) {
        if self.enabled {
            let mb = self.total as f64 / (1024.0 * 1024.0);
            eprintln!("\rProgress: 100.0% ({mb:.1}/{mb:.1} MB)");
        }
    }
}

impl<R: Read> Read for ProgressReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if self.enabled && n > 0 {
            self.read += n as u64;
            if self.read - self.last_reported >= 4 * 1024 * 1024 || self.read >= self.total {
                self.last_reported = self.read;
                let pct = (self.read as f64 / self.total as f64 * 100.0).min(100.0);
                let cur_mb = self.read as f64 / (1024.0 * 1024.0);
                let tot_mb = self.total as f64 / (1024.0 * 1024.0);
                eprint!("\rProgress: {pct:5.1}% ({cur_mb:.1}/{tot_mb:.1} MB)");
                let _ = io::stderr().flush();
            }
        }
        Ok(n)
    }
}

fn parse_hex_16(s: &str, label: &str) -> Result<[u8; 16], String> {
    let s = s.trim();
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if s.len() != 32 {
        return Err(format!(
            "{label} must be 32 hex chars (16 bytes), got {}",
            s.len()
        ));
    }
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("invalid hex in {label}"))?;
    }
    Ok(out)
}

fn parse_pid(s: &str) -> Option<u16> {
    let pid = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u16::from_str_radix(hex, 16).ok()?
    } else {
        s.parse::<u16>().ok()?
    };
    (pid <= 0x1FFF).then_some(pid)
}

fn parse_scoped_hex(
    raw: &str,
    label: &str,
    allow_kid: bool,
) -> Result<(Option<u16>, [u8; 16]), String> {
    if let Some((prefix, val)) = raw.split_once(':') {
        let bytes = parse_hex_16(val, label)?;
        if let Some(pid) = parse_pid(prefix) {
            return Ok((Some(pid), bytes));
        }
        if allow_kid && prefix.len() == 32 && prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok((None, bytes));
        }
        return Err(format!("invalid PID prefix '{prefix}' in {label}"));
    }
    Ok((None, parse_hex_16(raw, label)?))
}

fn parse_args() -> Result<Option<Args>, String> {
    let mut p = pico_args::Arguments::from_env();
    if p.contains(["-h", "--help"]) {
        print!("{USAGE}");
        return Ok(None);
    }
    if p.contains(["-V", "--version"]) {
        println!("fpsdecrypt {VERSION}");
        return Ok(None);
    }

    let key_raws: Vec<String> = p.values_from_str("--key").map_err(|e| e.to_string())?;
    let iv_raws: Vec<String> = p.values_from_str("--iv").map_err(|e| e.to_string())?;
    if key_raws.is_empty() {
        return Err("missing required --key <[PID:]HEX>".to_string());
    }
    if iv_raws.is_empty() {
        return Err("missing required --iv <[PID:]HEX>".to_string());
    }

    let mut default_key: Option<[u8; 16]> = None;
    let mut pid_keys: HashMap<u16, [u8; 16]> = HashMap::new();
    for raw in &key_raws {
        match parse_scoped_hex(raw, "--key", true)? {
            (Some(pid), k) => {
                pid_keys.insert(pid, k);
            }
            (None, k) => default_key = Some(k),
        }
    }

    let mut default_iv: Option<[u8; 16]> = None;
    let mut pid_ivs: HashMap<u16, [u8; 16]> = HashMap::new();
    for raw in &iv_raws {
        match parse_scoped_hex(raw, "--iv", false)? {
            (Some(pid), v) => {
                pid_ivs.insert(pid, v);
            }
            (None, v) => default_iv = Some(v),
        }
    }

    let default_aes = match (default_key, default_iv) {
        (Some(k), Some(v)) => Some(SampleAes::new(k, v)),
        _ => None,
    };

    let all_pids: HashSet<u16> = pid_keys.keys().chain(pid_ivs.keys()).copied().collect();
    let mut by_pid = HashMap::with_capacity(all_pids.len());
    for pid in all_pids {
        let k = pid_keys
            .get(&pid)
            .copied()
            .or(default_key)
            .ok_or_else(|| format!("missing --key for PID {pid}"))?;
        let v = pid_ivs
            .get(&pid)
            .copied()
            .or(default_iv)
            .ok_or_else(|| format!("missing --iv for PID {pid}"))?;
        by_pid.insert(pid, SampleAes::new(k, v));
    }

    if default_aes.is_none() && by_pid.is_empty() {
        return Err("provide both --key and --iv (globally or per PID)".to_string());
    }
    let keys = KeyMap::new(default_aes, by_pid);

    let fmt_str: String = p
        .opt_value_from_str("--format")
        .map_err(|e| e.to_string())?
        .unwrap_or_else(|| "auto".to_string());
    let format = match fmt_str.to_ascii_lowercase().as_str() {
        "auto" => Format::Auto,
        "ts" => Format::Ts,
        "ec3" | "eac3" => Format::Ec3,
        "ac3" => Format::Ac3,
        "aac" => Format::Aac,
        "h264" | "264" => Format::H264,
        "h265" | "265" | "hevc" => Format::H265,
        other => return Err(format!("unsupported --format '{other}'")),
    };

    let keep_id3 = p.contains("--keep-id3");
    let in_place = p.contains("--in-place");
    let show_progress = p.contains("--show-progress");
    let quiet = p.contains(["-q", "--quiet"]);
    let verbose = p.contains(["-v", "--verbose"]);

    let input: PathBuf = p
        .free_from_str()
        .map_err(|_| "missing required <INPUT> path".to_string())?;
    let output: Option<PathBuf> = p.opt_free_from_str().map_err(|e| e.to_string())?;

    let leftover = p.finish();
    if !leftover.is_empty() {
        return Err(format!("unexpected arguments: {:?}", leftover));
    }
    if !in_place && output.is_none() {
        return Err("specify <OUTPUT> or pass --in-place".to_string());
    }
    if in_place && output.is_some() {
        return Err("cannot use both --in-place and <OUTPUT>".to_string());
    }

    Ok(Some(Args {
        keys,
        format,
        keep_id3,
        in_place,
        show_progress,
        quiet,
        verbose,
        input,
        output,
    }))
}

fn detect_format(path: &Path) -> io::Result<Format> {
    let mut f = File::open(path)?;
    let mut head = [0u8; 564];
    let n = f.read(&mut head)?;
    let buf = &head[..n];

    if (n >= 377 && buf[0] == 0x47 && buf[188] == 0x47 && buf[376] == 0x47)
        || (n >= 189 && buf[0] == 0x47 && buf[188] == 0x47)
        || (n == 188 && buf[0] == 0x47)
    {
        return Ok(Format::Ts);
    }

    // Skip leading ID3v2 tag if present to inspect elementary audio syncword
    let mut probe = buf;
    if probe.len() >= 10 && &probe[..3] == b"ID3" {
        let sz = ((probe[6] & 0x7F) as usize) << 21
            | ((probe[7] & 0x7F) as usize) << 14
            | ((probe[8] & 0x7F) as usize) << 7
            | (probe[9] & 0x7F) as usize;
        if 10 + sz < probe.len() {
            probe = &probe[10 + sz..];
        } else {
            // Read past ID3 tag from file
            let mut f2 = File::open(path)?;
            use io::Seek;
            if f2.seek(io::SeekFrom::Start((10 + sz) as u64)).is_ok() {
                let mut tmp = [0u8; 16];
                if let Ok(m) = f2.read(&mut tmp) {
                    if let Some(fmt) = detect_audio_magic(&tmp[..m]) {
                        return Ok(fmt);
                    }
                }
            }
        }
    }

    if let Some(fmt) = detect_audio_magic(probe) {
        return Ok(fmt);
    }

    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("ts" | "m2ts") => Ok(Format::Ts),
        Some("ec3" | "eac3") => Ok(Format::Ec3),
        Some("ac3") => Ok(Format::Ac3),
        Some("aac") => Ok(Format::Aac),
        Some("h264" | "264") => Ok(Format::H264),
        Some("h265" | "265" | "hevc") => Ok(Format::H265),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "could not auto-detect input format; pass --format <ts|ec3|ac3|aac|h264|h265>",
        )),
    }
}

fn detect_audio_magic(buf: &[u8]) -> Option<Format> {
    if buf.len() >= 6 && buf[0] == 0x0B && buf[1] == 0x77 {
        let bsid = (buf[5] >> 3) & 0x1F;
        return Some(if bsid > 10 { Format::Ec3 } else { Format::Ac3 });
    }
    if buf.len() >= 2 && buf[0] == 0xFF && (buf[1] & 0xF6) == 0xF0 {
        return Some(Format::Aac);
    }
    None
}

fn replace_file(tmp: &Path, dst: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        fs::rename(tmp, dst)
    }
    #[cfg(windows)]
    {
        let mut bak = dst.as_os_str().to_os_string();
        bak.push(".orig.bak");
        let bak = PathBuf::from(bak);
        let _ = fs::remove_file(&bak);
        fs::rename(dst, &bak)?;
        if let Err(e) = fs::rename(tmp, dst) {
            let _ = fs::rename(&bak, dst);
            return Err(e);
        }
        let _ = fs::remove_file(&bak);
        Ok(())
    }
}

fn run(args: &Args) -> io::Result<()> {
    let start = Instant::now();
    let fmt = match args.format {
        Format::Auto => detect_format(&args.input)?,
        other => other,
    };

    let in_bytes = fs::metadata(&args.input)?.len();

    let (out_path, tmp_path) = if args.in_place {
        let mut tmp = args.input.as_os_str().to_os_string();
        tmp.push(".dec.tmp");
        let tmp = PathBuf::from(tmp);
        (tmp.clone(), Some(tmp))
    } else {
        (args.output.clone().unwrap(), None)
    };

    let show_progress = args.show_progress && !args.quiet;
    let res = (|| -> io::Result<String> {
        match fmt {
            Format::Ts => {
                let mut reader = ProgressReader::new(
                    BufReader::with_capacity(IO_BUF_SIZE, File::open(&args.input)?),
                    in_bytes,
                    show_progress,
                );
                let mut writer = BufWriter::with_capacity(IO_BUF_SIZE, File::create(&out_path)?);
                let stats = ts::decrypt_ts(&args.keys, &mut reader, &mut writer)?;
                writer.flush()?;
                reader.finish();
                Ok(format!(
                    "ts: {} -> {} pkts, {} video NALs, {} audio frames, pids={:?}",
                    stats.packets_in,
                    stats.packets_out,
                    stats.video_nals,
                    stats.audio_frames,
                    stats.pids
                ))
            }
            Format::Ec3 | Format::Ac3 | Format::Aac => {
                let aes = args.keys.default_aes().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "elementary stream requires a default --key and --iv without PID prefix",
                    )
                })?;
                let codec = match fmt {
                    Format::Ec3 => AudioCodec::Ec3,
                    Format::Ac3 => AudioCodec::Ac3,
                    Format::Aac => AudioCodec::Aac,
                    _ => unreachable!(),
                };
                let data = fs::read(&args.input)?;
                let mut out = Vec::with_capacity(data.len());
                let stats = audio::decrypt_audio(codec, aes, &data, &mut out, args.keep_id3);
                let mut writer = BufWriter::with_capacity(IO_BUF_SIZE, File::create(&out_path)?);
                writer.write_all(&out)?;
                writer.flush()?;
                if show_progress {
                    let mb = in_bytes as f64 / (1024.0 * 1024.0);
                    eprintln!("Progress: 100.0% ({mb:.1}/{mb:.1} MB)");
                }
                Ok(format!(
                    "{codec:?}: {} frames, {} ID3 stripped",
                    stats.frames, stats.id3_stripped
                ))
            }
            Format::H264 | Format::H265 => {
                let aes = args.keys.default_aes().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "elementary stream requires a default --key and --iv without PID prefix",
                    )
                })?;
                let codec = if fmt == Format::H264 {
                    VideoCodec::H264
                } else {
                    VideoCodec::H265
                };
                let data = fs::read(&args.input)?;
                let mut out = Vec::with_capacity(data.len() + 1024);
                let mut scratch = Vec::with_capacity(64 * 1024);
                let nals = nal::decrypt_annex_b(codec, aes, &data, &mut out, &mut scratch);
                let mut writer = BufWriter::with_capacity(IO_BUF_SIZE, File::create(&out_path)?);
                writer.write_all(&out)?;
                writer.flush()?;
                if show_progress {
                    let mb = in_bytes as f64 / (1024.0 * 1024.0);
                    eprintln!("Progress: 100.0% ({mb:.1}/{mb:.1} MB)");
                }
                Ok(format!("{codec:?}: {nals} NALs decrypted"))
            }
            Format::Auto => unreachable!(),
        }
    })();

    match res {
        Ok(summary) => {
            if let Some(ref tmp) = tmp_path {
                if let Err(e) = replace_file(tmp, &args.input) {
                    let _ = fs::remove_file(tmp);
                    return Err(e);
                }
            }
            if args.verbose && !args.quiet {
                let elapsed = start.elapsed().as_secs_f64().max(1e-6);
                let mb_s = (in_bytes as f64 / (1024.0 * 1024.0)) / elapsed;
                eprintln!("{summary} ({:.2} MB/s, {:.1} ms)", mb_s, elapsed * 1000.0);
            }
            Ok(())
        }
        Err(e) => {
            if let Some(ref tmp) = tmp_path {
                let _ = fs::remove_file(tmp);
            }
            Err(e)
        }
    }
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(Some(a)) => a,
        Ok(None) => return ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}\nRun with --help for usage.");
            return ExitCode::from(2);
        }
    };

    if let Err(e) = run(&args) {
        if !args.quiet {
            eprintln!("error: {e}");
        }
        return ExitCode::from(1);
    }

    ExitCode::SUCCESS
}
