#![no_main]

use ansible_warm_hub::json;
use ansible_warm_hub::messages::ClientHello;
use ansible_warm_hub::router::{ClientRequest, check_target};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = json::parse::<ClientHello>(data);
    let Ok(request) = json::parse::<ClientRequest>(data) else {
        return;
    };
    let _ = request.takes_stdin();
    let _ = format!("{request:?}");
    match &request {
        ClientRequest::Launch { target, .. } | ClientRequest::Put { target, .. } => {
            let _ = check_target(target);
        }
        ClientRequest::Exec(exec) => {
            let _ = check_target(&exec.target);
        }
        _ => {}
    }
});
