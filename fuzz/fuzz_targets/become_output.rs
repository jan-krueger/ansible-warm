#![no_main]

use ansible_warm_hub::agent::fuzz::{become_answer, become_marker};
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    success: String,
    out: Vec<u8>,
    answer: Vec<u8>,
    password: String,
}

fuzz_target!(|input: Input| {
    if let Some(complete) = become_marker(&input.success, &input.out) {
        assert!(!input.success.is_empty());
        let body = input.out.strip_suffix(b"\n").unwrap_or(&input.out);
        assert_eq!(complete, input.out.ends_with(b"\n"));
        let start = body.iter().rposition(|c| *c == b'\n').map_or(0, |i| i + 1);
        assert_eq!(body[start..].trim_ascii(), input.success.as_bytes());
    }
    let _ = become_answer(&input.answer);
    let body = serde_json::json!({"become": "password", "password": input.password}).to_string();
    match become_answer(body.as_bytes()) {
        Some(shown) => {
            assert!(!input.password.contains('\n'));
            assert_eq!(shown, "Password(Secret(<redacted>))");
        }
        None => assert!(input.password.contains('\n')),
    }
});
