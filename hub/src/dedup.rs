use std::collections::{HashSet, VecDeque};
use std::sync::Mutex;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::agent::sha256_hex;

pub const MIN_BLOB: usize = 128;
pub const STORE_LIMIT: usize = 64 * 1024 * 1024;
pub const MAX_SPEC: usize = 48 * 1024;
pub const RECENT_ZIPS: usize = 16;
pub const RECENT_BYTES: usize = 4 * 1024 * 1024;

pub static RECENT: Mutex<Recent> = Mutex::new(Recent::new());

pub struct Recent {
    zips: VecDeque<(Zeroizing<Vec<u8>>, String)>,
    bytes: usize,
}

impl std::fmt::Debug for Recent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recent")
            .field("zips", &self.zips.len())
            .field("bytes", &self.bytes)
            .finish()
    }
}

impl Default for Recent {
    fn default() -> Self {
        Self::new()
    }
}

impl Recent {
    pub const fn new() -> Self {
        Self {
            zips: VecDeque::new(),
            bytes: 0,
        }
    }

    fn hash_of(&mut self, text: &[u8]) -> Option<String> {
        let at = self
            .zips
            .iter()
            .position(|(seen, _)| seen.as_slice() == text)?;
        let entry = self.zips.remove(at)?;
        let hash = entry.1.clone();
        self.zips.push_front(entry);
        Some(hash)
    }

    fn remember(&mut self, text: &[u8], hash: String) {
        if text.len() > RECENT_BYTES || self.zips.iter().any(|(seen, _)| seen.as_slice() == text) {
            return;
        }
        while self.zips.len() >= RECENT_ZIPS || self.bytes + text.len() > RECENT_BYTES {
            match self.zips.pop_back() {
                Some((old, _)) => self.bytes -= old.len(),
                None => break,
            }
        }
        self.bytes += text.len();
        self.zips.push_front((Zeroizing::new(text.to_vec()), hash));
    }
}

const EOCD_SIG: u32 = 0x0605_4b50;
const CENTRAL_SIG: u32 = 0x0201_4b50;
const LOCAL_SIG: u32 = 0x0403_4b50;
const EOCD_LEN: usize = 22;
const CENTRAL_LEN: usize = 46;
const LOCAL_LEN: usize = 30;

const LINE_FORMS: &[(&[u8], &[u8])] = &[
    (b"zip_data='", b"',"),
    (b"    ZIPDATA = \"\"\"", b"\"\"\""),
    (b"    ZIPDATA = '", b"'"),
];

#[derive(Debug, PartialEq, Eq)]
pub struct Located {
    pub start: usize,
    pub end: usize,
}

fn is_base64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
}

pub fn locate_zip(payload: &[u8]) -> Option<Located> {
    let mut found = None;
    let mut line_start = 0;
    for line in payload.split(|b| *b == b'\n') {
        for (head, tail) in LINE_FORMS {
            if line.len() > head.len() + tail.len()
                && line.starts_with(head)
                && line.ends_with(tail)
            {
                let body = line.get(head.len()..line.len() - tail.len())?;
                if body.iter().fold(true, |ok, b| ok & is_base64(*b)) {
                    if found.is_some() {
                        return None;
                    }
                    let start = line_start + head.len();
                    found = Some(Located {
                        start,
                        end: start + body.len(),
                    });
                }
            }
        }
        line_start += line.len() + 1;
    }
    found
}

fn u16_at(buf: &[u8], at: usize) -> Option<usize> {
    let b = buf.get(at..at.checked_add(2)?)?;
    Some(usize::from(u16::from_le_bytes([*b.first()?, *b.get(1)?])))
}

fn u32_at(buf: &[u8], at: usize) -> Option<u32> {
    let b = buf.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(b.try_into().ok()?))
}

fn usize_at(buf: &[u8], at: usize) -> Option<usize> {
    usize::try_from(u32_at(buf, at)?).ok()
}

pub fn data_regions(zip: &[u8]) -> Option<Vec<(usize, usize)>> {
    let search_from = zip.len().saturating_sub(EOCD_LEN + 0xFFFF);
    let eocd = (search_from..=zip.len().checked_sub(EOCD_LEN)?)
        .rev()
        .find(|&i| u32_at(zip, i) == Some(EOCD_SIG))?;
    let entries = u16_at(zip, eocd + 10)?;
    let cd_size = usize_at(zip, eocd + 12)?;
    let cd_offset = usize_at(zip, eocd + 16)?;
    let comment = u16_at(zip, eocd + 20)?;
    if u16_at(zip, eocd + 8)? != entries
        || cd_offset.checked_add(cd_size)? != eocd
        || eocd + EOCD_LEN + comment != zip.len()
        || entries == 0xFFFF
    {
        return None;
    }
    let mut regions = Vec::with_capacity(entries);
    let mut at = cd_offset;
    for _ in 0..entries {
        if u32_at(zip, at)? != CENTRAL_SIG {
            return None;
        }
        let compressed = usize_at(zip, at + 20)?;
        let name_len = u16_at(zip, at + 28)?;
        let extra_len = u16_at(zip, at + 30)?;
        let comment_len = u16_at(zip, at + 32)?;
        let local = usize_at(zip, at + 42)?;
        if compressed == 0xFFFF_FFFF || local == 0xFFFF_FFFF {
            return None;
        }
        if u32_at(zip, local)? != LOCAL_SIG {
            return None;
        }
        let data = local + LOCAL_LEN + u16_at(zip, local + 26)? + u16_at(zip, local + 28)?;
        let end = data.checked_add(compressed)?;
        if end > cd_offset {
            return None;
        }
        regions.push((data, end));
        at += CENTRAL_LEN + name_len + extra_len + comment_len;
    }
    if at != eocd {
        return None;
    }
    regions.sort_unstable();
    if regions.windows(2).any(|w| matches!(w, [a, b] if a.1 > b.0)) {
        return None;
    }
    Some(regions)
}

#[derive(Debug)]
pub struct Encoded {
    pub spec: Value,
    pub stdin: Zeroizing<Vec<u8>>,
    pub new_blobs: Vec<(String, usize)>,
}

fn reference(payload: &[u8], loc: &Located, zip_hash: String) -> Option<Encoded> {
    let mut stdin = Zeroizing::new(Vec::with_capacity(payload.len() - (loc.end - loc.start)));
    stdin.extend_from_slice(payload.get(..loc.start)?);
    stdin.extend_from_slice(payload.get(loc.end..)?);
    let spec = json!({
        "sha256": sha256_hex(payload),
        "prefix": loc.start,
        "suffix": payload.len() - loc.end,
        "parts": [["r", zip_hash]],
    });
    Some(Encoded {
        spec,
        stdin,
        new_blobs: Vec::new(),
    })
}

pub fn encode(
    payload: &[u8],
    known: &HashSet<String>,
    mut budget: usize,
    recent: &Mutex<Recent>,
) -> Option<Encoded> {
    let loc = locate_zip(payload)?;
    let text = payload.get(loc.start..loc.end)?;
    let seen = recent.lock().ok().and_then(|mut r| r.hash_of(text));
    if let Some(zip_hash) = seen.filter(|h| known.contains(h)) {
        return reference(payload, &loc, zip_hash);
    }
    let zip = Zeroizing::new(STANDARD.decode(text).ok()?);
    if Zeroizing::new(STANDARD.encode(&*zip)).as_bytes() != text {
        return None;
    }
    let zip_hash = sha256_hex(&zip);
    if let Ok(mut r) = recent.lock() {
        r.remember(text, zip_hash.clone());
    }
    if known.contains(&zip_hash) {
        return reference(payload, &loc, zip_hash);
    }
    let mut stdin = Zeroizing::new(Vec::with_capacity(payload.len()));
    stdin.extend_from_slice(payload.get(..loc.start)?);
    let regions = data_regions(&zip)?;
    let mut parts: Vec<Value> = Vec::new();
    let mut inline = 0usize;
    let mut new_blobs = Vec::new();
    let flush = |parts: &mut Vec<Value>, inline: &mut usize| {
        if *inline > 0 {
            parts.push(json!(["i", *inline]));
            *inline = 0;
        }
    };
    let mut pos = 0;
    for (start, end) in regions
        .into_iter()
        .chain(std::iter::once((zip.len(), zip.len())))
    {
        let gap = zip.get(pos..start)?;
        stdin.extend_from_slice(gap);
        inline += gap.len();
        let blob = zip.get(start..end)?;
        pos = end;
        if blob.is_empty() {
            continue;
        }
        if blob.len() < MIN_BLOB {
            stdin.extend_from_slice(blob);
            inline += blob.len();
            continue;
        }
        let hash = sha256_hex(blob);
        if known.contains(&hash) {
            flush(&mut parts, &mut inline);
            parts.push(json!(["r", hash]));
        } else if blob.len() <= budget && !new_blobs.iter().any(|(h, _)| h == &hash) {
            flush(&mut parts, &mut inline);
            budget -= blob.len();
            stdin.extend_from_slice(blob);
            parts.push(json!(["n", hash, blob.len()]));
            new_blobs.push((hash, blob.len()));
        } else {
            stdin.extend_from_slice(blob);
            inline += blob.len();
        }
    }
    flush(&mut parts, &mut inline);
    stdin.extend_from_slice(payload.get(loc.end..)?);
    let mut spec = json!({
        "sha256": sha256_hex(payload),
        "prefix": loc.start,
        "suffix": payload.len() - loc.end,
        "parts": parts,
    });
    if zip.len() <= budget {
        if let Some(s) = spec.as_object_mut() {
            s.insert("keep".into(), json!(zip_hash));
        }
        new_blobs.push((zip_hash, zip.len()));
    }
    if serde_json::to_vec(&spec).ok()?.len() > MAX_SPEC {
        return None;
    }
    Some(Encoded {
        spec,
        stdin,
        new_blobs,
    })
}

#[cfg(test)]
pub(crate) fn python_payload(value: &str) -> Vec<u8> {
    let script = r##"
import base64, hashlib, io, sys, zipfile
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("ansible/__init__.py", "")
    noise = lambda seed: "".join(hashlib.sha256(("%s%d" % (seed, i)).encode()).hexdigest() + "\n" for i in range(100))
    z.writestr("ansible/module_utils/basic.py", noise("basic"))
    z.writestr("ansible/modules/probe.py", noise(sys.argv[1]))
sys.stdout.write("#!/usr/bin/python3\nprefix\n_ansiballz_main(\nzip_data='%s',\n)\n" % base64.b64encode(buf.getvalue()).decode())
"##;
    let out = std::process::Command::new("python3")
        .args(["-c", script, value])
        .output()
        .unwrap();
    assert!(out.status.success());
    out.stdout
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locate_needs_exactly_one_zip_line() {
        let p = python_payload("a");
        let loc = locate_zip(&p).unwrap();
        assert!(p[..loc.start].ends_with(b"zip_data='"));
        let mut twice = p.clone();
        twice.extend_from_slice(b"zip_data='QUJD',\n");
        assert_eq!(locate_zip(&twice), None);
        assert_eq!(locate_zip(b"zip_data='!!',\n"), None);
        assert!(locate_zip(b"    ZIPDATA = \"\"\"QUJD\"\"\"\n").is_some());
        assert!(locate_zip(b"    ZIPDATA = 'QUJD'\n").is_some());
        assert_eq!(locate_zip(b"    ZIPDATA = 'QUJD\"\n"), None);
    }

    #[test]
    fn regions_cover_each_entry_once() {
        let p = python_payload("a");
        let loc = locate_zip(&p).unwrap();
        let zip = STANDARD.decode(&p[loc.start..loc.end]).unwrap();
        let regions = data_regions(&zip).unwrap();
        assert_eq!(regions.len(), 3);
        assert!(data_regions(&zip[..zip.len() - 1]).is_none());
        let mut broken = zip.clone();
        let cd = regions.last().unwrap().1;
        broken[cd] ^= 0xff;
        assert!(data_regions(&broken).is_none());
    }

    #[test]
    fn second_payload_references_shared_blobs() {
        let first = encode(&python_payload("a"), &HashSet::new(), STORE_LIMIT, &fresh()).unwrap();
        assert_eq!(first.new_blobs.len(), 3);
        let known: HashSet<String> = first.new_blobs.iter().map(|(h, _)| h.clone()).collect();
        let second_payload = python_payload("b");
        let second = encode(&second_payload, &known, STORE_LIMIT, &fresh()).unwrap();
        let refs = second.spec["parts"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| p[0] == "r")
            .count();
        assert_eq!(refs, 1);
        assert_eq!(second.new_blobs.len(), 2);
        assert!(second.stdin.len() < second_payload.len());
    }

    #[test]
    fn known_zip_is_sent_as_one_reference() {
        let payload = python_payload("a");
        let recent = fresh();
        let first = encode(&payload, &HashSet::new(), STORE_LIMIT, &recent).unwrap();
        assert!(first.spec["keep"].is_string());
        let known: HashSet<String> = first.new_blobs.iter().map(|(h, _)| h.clone()).collect();
        let again = encode(&payload, &known, STORE_LIMIT, &recent).unwrap();
        assert_eq!(again.spec["parts"].as_array().unwrap().len(), 1);
        assert_eq!(again.spec["parts"][0][1], first.spec["keep"]);
        let loc = locate_zip(&payload).unwrap();
        assert_eq!(again.stdin.len(), payload.len() - (loc.end - loc.start));
    }

    fn fresh() -> Mutex<Recent> {
        Mutex::new(Recent::new())
    }

    #[test]
    fn a_recent_zip_gives_the_same_encoding_as_a_fresh_look() {
        let payload = python_payload("a");
        let first = encode(&payload, &HashSet::new(), STORE_LIMIT, &fresh()).unwrap();
        let known: HashSet<String> = first.new_blobs.iter().map(|(h, _)| h.clone()).collect();
        let recent = fresh();
        encode(&payload, &HashSet::new(), STORE_LIMIT, &recent).unwrap();
        let cached = encode(&payload, &known, STORE_LIMIT, &recent).unwrap();
        let uncached = encode(&payload, &known, STORE_LIMIT, &fresh()).unwrap();
        assert_eq!(cached.spec, uncached.spec);
        assert_eq!(*cached.stdin, *uncached.stdin);
        let other = python_payload("b");
        let loc = locate_zip(&other).unwrap();
        assert!(
            recent
                .lock()
                .unwrap()
                .hash_of(&other[loc.start..loc.end])
                .is_none()
        );
    }

    #[test]
    fn the_recent_zips_stay_within_their_limits() {
        let mut recent = Recent::new();
        for i in 0..RECENT_ZIPS + 4 {
            recent.remember(format!("zip {i}").as_bytes(), format!("hash {i}"));
        }
        assert_eq!(recent.zips.len(), RECENT_ZIPS);
        assert_eq!(recent.hash_of(b"zip 3"), None);
        assert_eq!(recent.hash_of(b"zip 4").as_deref(), Some("hash 4"));
        recent.remember(&vec![b'A'; RECENT_BYTES], "big".into());
        assert_eq!(recent.zips.len(), 1);
        assert_eq!(recent.bytes, RECENT_BYTES);
        recent.remember(b"small", "small".into());
        assert_eq!(recent.zips.len(), 1);
        assert_eq!(recent.hash_of(b"small").as_deref(), Some("small"));
        recent.remember(&vec![b'A'; RECENT_BYTES + 1], "too big".into());
        assert_eq!(recent.hash_of(b"small").as_deref(), Some("small"));
    }

    #[test]
    fn budget_limits_new_blobs() {
        let e = encode(&python_payload("a"), &HashSet::new(), 0, &fresh()).unwrap();
        assert!(e.new_blobs.is_empty());
        assert!(
            e.spec["parts"]
                .as_array()
                .unwrap()
                .iter()
                .all(|p| p[0] == "i")
        );
    }

    #[test]
    fn non_ansiballz_input_is_not_encoded() {
        assert!(
            encode(
                b"#!/usr/bin/python3\nprint(1)\n",
                &HashSet::new(),
                STORE_LIMIT,
                &fresh()
            )
            .is_none()
        );
    }
}
