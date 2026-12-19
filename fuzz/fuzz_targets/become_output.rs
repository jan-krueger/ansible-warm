#![no_main]

use ansible_warm_hub::agent::fuzz::{BecomeDriver, Event};
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    success: String,
    prompt: Option<String>,
    fail: Vec<String>,
    missing: Vec<String>,
    chunks: Vec<(bool, Vec<u8>)>,
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || haystack.windows(needle.len()).any(|w| w == needle)
}

fuzz_target!(|input: Input| {
    let prompt = input
        .prompt
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_owned);
    let mut d = BecomeDriver::new(
        input.success.clone(),
        input.prompt.clone(),
        input.fail.clone(),
        input.missing.clone(),
    );
    let mut answered = false;
    for (to_stderr, chunk) in &input.chunks {
        match d.push(*to_stderr, chunk) {
            Event::Wait => {}
            Event::Answer => {
                assert!(!answered, "answered twice");
                answered = true;
                let p = prompt.as_deref().expect("an answer needs a prompt");
                assert!(contains(d.stdout(), p.as_bytes()) || contains(d.stderr(), p.as_bytes()));
            }
            Event::Done => {
                assert!(!input.success.is_empty());
                let out = d.stdout();
                let body = out.strip_suffix(b"\n").expect("the marker ends a line");
                let start = body.iter().rposition(|c| *c == b'\n').map_or(0, |i| i + 1);
                assert_eq!(body[start..].trim_ascii(), input.success.as_bytes());
                for needle in input.fail.iter().chain(&input.missing) {
                    if needle.is_empty() {
                        continue;
                    }
                    assert!(
                        !contains(&out[..start], needle.as_bytes())
                            && !contains(d.stderr(), needle.as_bytes()),
                        "done although {needle:?} was seen"
                    );
                }
                return;
            }
            Event::Failed => return,
        }
    }
});
