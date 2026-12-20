#![no_main]

use std::io;
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};

use ansible_warm_hub::agent::fuzz;
use ansible_warm_hub::frame::{self, FrameType, Limits};
use libfuzzer_sys::fuzz_target;
use tokio::io::{AsyncRead, ReadBuf};

struct Drip<'a> {
    data: &'a [u8],
    step: usize,
}

impl AsyncRead for Drip<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let n = self.step.min(self.data.len()).min(buf.remaining());
        let (head, tail) = self.data.split_at(n);
        buf.put_slice(head);
        self.data = tail;
        Poll::Ready(Ok(()))
    }
}

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime")
    })
}

fn plain(text: &str, max: usize) -> bool {
    !text.is_empty() && text.len() <= max && text.bytes().all(|b| (0x20..0x7f).contains(&b))
}

fn check_body(kind: FrameType, body: &[u8]) {
    match kind {
        FrameType::Hello => {
            let _ = fuzz::hello(body);
        }
        FrameType::Error => {
            let _ = fuzz::remote_error(body);
        }
        FrameType::Result => {
            let Some(r) = fuzz::result(body) else { return };
            if let Some(m) = &r.mode {
                assert!(plain(m, fuzz::TIMING_NAME), "{m:?}");
            }
            if let Some(m) = &r.reason {
                assert!(plain(m, fuzz::MAX_REASON), "{m:?}");
            }
            if let Some(t) = &r.timing {
                assert!(!t.is_empty() && t.len() <= fuzz::TIMING_ENTRIES);
                for (name, ms) in t {
                    assert!(!name.is_empty() && name.len() <= fuzz::TIMING_NAME);
                    assert!(name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
                    assert!(ms.is_finite() && *ms >= 0.0);
                }
            }
        }
        _ => {}
    }
}

fuzz_target!(|data: &[u8]| {
    let limits = Limits {
        json: 4096,
        data: 8192,
    };
    runtime().block_on(async {
        let mut rest = data;
        let mut frames = Vec::new();
        let clean_end = loop {
            let before = rest;
            let frame = match frame::read_frame(&mut rest, &limits).await {
                Ok(Some(f)) => f,
                Ok(None) => break true,
                Err(_) => break false,
            };
            let consumed = &before[..before.len() - rest.len()];
            let mut again = Vec::new();
            frame::write_frame(&mut again, frame.kind, frame.request, &frame.body, &limits)
                .await
                .expect("a frame that was read can be written");
            assert_eq!(again, consumed);
            check_body(frame.kind, &frame.body);
            frames.push(frame);
        };
        let step = usize::from(data.first().copied().unwrap_or(0) % 13) + 1;
        let mut reader = frame::FrameReader::new(Drip { data, step });
        for expected in &frames {
            let f = reader
                .next(&limits)
                .await
                .expect("the buffered reader reads what read_frame read")
                .expect("the buffered reader does not end early");
            assert_eq!(
                (f.kind, f.request, f.body.as_slice()),
                (expected.kind, expected.request, expected.body.as_slice())
            );
        }
        match reader.next(&limits).await {
            Ok(None) => assert!(clean_end, "the buffered reader ended cleanly on an error"),
            Ok(Some(_)) => panic!("the buffered reader read a frame read_frame refused"),
            Err(_) => assert!(!clean_end, "the buffered reader failed on a clean end"),
        }
    });
});
