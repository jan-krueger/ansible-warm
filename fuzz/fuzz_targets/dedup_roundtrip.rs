#![no_main]

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use ansible_warm_hub::agent::sha256_hex;
use ansible_warm_hub::dedup;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fn payload(prefix: &[u8], zip: &[u8], suffix: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(prefix);
    p.extend_from_slice(b"\nzip_data='");
    p.extend_from_slice(STANDARD.encode(zip).as_bytes());
    p.extend_from_slice(b"',\n");
    p.extend_from_slice(suffix);
    p
}

fn rebuild(store: &mut HashMap<String, Vec<u8>>, spec: &Value, data: &[u8]) -> Vec<u8> {
    let mut pos = spec["prefix"].as_u64().expect("prefix") as usize;
    let prefix = &data[..pos];
    let mut raw = Vec::new();
    for part in spec["parts"].as_array().expect("parts") {
        let part = part.as_array().expect("part");
        match part[0].as_str().expect("kind") {
            "i" => {
                let n = part[1].as_u64().expect("len") as usize;
                raw.extend_from_slice(&data[pos..pos + n]);
                pos += n;
            }
            "n" => {
                let hash = part[1].as_str().expect("hash");
                let n = part[2].as_u64().expect("len") as usize;
                let blob = &data[pos..pos + n];
                pos += n;
                assert_eq!(sha256_hex(blob), hash, "blob hash");
                store
                    .entry(hash.to_owned())
                    .or_insert_with(|| blob.to_vec());
                raw.extend_from_slice(blob);
            }
            "r" => {
                let hash = part[1].as_str().expect("hash");
                raw.extend_from_slice(
                    store
                        .get(hash)
                        .expect("the agent knows every referenced blob"),
                );
            }
            other => panic!("unknown part {other}"),
        }
    }
    let suffix = &data[pos..];
    assert_eq!(
        suffix.len() as u64,
        spec["suffix"].as_u64().expect("suffix")
    );
    if let Some(keep) = spec.get("keep").and_then(Value::as_str) {
        assert_eq!(sha256_hex(&raw), keep, "zip hash");
        store.entry(keep.to_owned()).or_insert_with(|| raw.clone());
    }
    let mut out = prefix.to_vec();
    out.extend_from_slice(STANDARD.encode(&raw).as_bytes());
    out.extend_from_slice(suffix);
    assert_eq!(sha256_hex(&out), spec["sha256"].as_str().expect("sha256"));
    out
}

fuzz_target!(|data: &[u8]| {
    let Some((&[flags, budget], zip)) = data.split_first_chunk::<2>().map(|(a, b)| (a, b)) else {
        return;
    };
    let _ = dedup::data_regions(zip);
    let budget = if budget == 0 {
        usize::MAX
    } else {
        usize::from(budget) * 64
    };
    let prefix: &[u8] = if flags & 1 == 0 {
        b"#!/usr/bin/python3"
    } else {
        b""
    };
    let mut store = HashMap::new();
    let mut known = HashSet::new();
    let recent = Mutex::new(dedup::Recent::new());
    for (round, suffix) in [b")\n".as_slice(), b"# second\n".as_slice()]
        .into_iter()
        .enumerate()
    {
        let p = payload(prefix, zip, suffix);
        let Some(enc) = dedup::encode(&p, &known, budget, &recent) else {
            let fresh = Mutex::new(dedup::Recent::new());
            assert!(round == 0 || dedup::encode(&p, &HashSet::new(), budget, &fresh).is_none());
            return;
        };
        let rebuilt = rebuild(&mut store, &enc.spec, &enc.stdin);
        assert_eq!(rebuilt, p, "round {round}");
        for (hash, _) in enc.new_blobs {
            assert!(
                store.contains_key(&hash),
                "the hub thinks the agent keeps {hash}"
            );
            known.insert(hash);
        }
    }
});
