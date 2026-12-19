#![no_main]

use ansible_warm_hub::router::fuzz;
use libfuzzer_sys::fuzz_target;

const WHITESPACE: &[u8] = b" \t\r\n";

fn strdelim(buf: &mut Vec<u8>, at: &mut Option<usize>) -> Option<Vec<u8>> {
    let start = (*at)?;
    if start >= buf.len() {
        return None;
    }
    let Some(rel) = buf[start..]
        .iter()
        .position(|c| WHITESPACE.contains(c) || *c == b'"' || *c == b'=')
    else {
        *at = None;
        return Some(buf[start..].to_vec());
    };
    let p = start + rel;
    let skip = |buf: &Vec<u8>, mut n: usize| {
        while n < buf.len() && WHITESPACE.contains(&buf[n]) {
            n += 1;
        }
        n
    };
    if buf[p] == b'"' {
        buf.remove(p);
        let q = p + buf[p..].iter().position(|c| *c == b'"')?;
        let token = buf[start..q].to_vec();
        *at = Some(skip(buf, q + 1));
        return Some(token);
    }
    let equals = buf[p] == b'=';
    let token = buf[start..p].to_vec();
    let mut n = skip(buf, p + 1);
    if !equals && n < buf.len() && buf[n] == b'=' {
        n = skip(buf, n + 1);
    }
    *at = Some(n);
    Some(token)
}

fn ssh_keyword(value: &str) -> Option<String> {
    let mut buf: Vec<u8> = value.bytes().take_while(|b| *b != 0).collect();
    let mut at = Some(0);
    let mut keyword = strdelim(&mut buf, &mut at)?;
    if keyword.is_empty() {
        keyword = strdelim(&mut buf, &mut at)?;
    }
    Some(String::from_utf8_lossy(&keyword).to_ascii_lowercase())
}

fuzz_target!(|args: Vec<String>| {
    let Ok(kept) = fuzz::session_args(&args) else {
        return;
    };
    assert_eq!(fuzz::session_args(&kept).as_ref(), Ok(&kept), "not stable");
    let mut it = kept.iter();
    while let Some(flag) = it.next() {
        let mut chars = flag.chars();
        assert_eq!(chars.next(), Some('-'), "{flag:?}");
        let c = chars.next().expect("a flag letter");
        assert!(chars.next().is_none(), "{flag:?}");
        assert!(
            fuzz::SSH_FLAGS.contains(c) || fuzz::SSH_ARG_OPTIONS.contains(c),
            "{flag:?} is not an ssh option"
        );
        assert!(!fuzz::SESSION_FLAGS_DROPPED.contains(c), "{flag:?} kept");
        assert!(!fuzz::SESSION_OPTIONS_DROPPED.contains(c), "{flag:?} kept");
        if !fuzz::SSH_ARG_OPTIONS.contains(c) {
            continue;
        }
        let value = it.next().expect("a value");
        if c == 'o' {
            if let Some(k) = ssh_keyword(value) {
                assert!(
                    !fuzz::SESSION_CONFIG_DROPPED.contains(&k.as_str()),
                    "ssh reads {value:?} as {k}, which should have been dropped"
                );
            }
        }
    }
});
