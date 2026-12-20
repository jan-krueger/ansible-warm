use std::fmt;
use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

const PREFIX_LEN: u32 = 5;
pub const HEADER_LEN: usize = 9;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameType {
    Hello,
    Request,
    Stdin,
    StdinEnd,
    Stdout,
    Stderr,
    Result,
    Error,
    Ping,
    Pong,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyKind {
    Json,
    Data,
    Empty,
}

impl FrameType {
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            1 => Self::Hello,
            2 => Self::Request,
            3 => Self::Stdin,
            4 => Self::StdinEnd,
            5 => Self::Stdout,
            6 => Self::Stderr,
            7 => Self::Result,
            8 => Self::Error,
            10 => Self::Ping,
            11 => Self::Pong,
            _ => return None,
        })
    }

    pub fn as_u8(self) -> u8 {
        match self {
            Self::Hello => 1,
            Self::Request => 2,
            Self::Stdin => 3,
            Self::StdinEnd => 4,
            Self::Stdout => 5,
            Self::Stderr => 6,
            Self::Result => 7,
            Self::Error => 8,
            Self::Ping => 10,
            Self::Pong => 11,
        }
    }

    pub fn body_kind(self) -> BodyKind {
        match self {
            Self::Hello | Self::Request | Self::Result | Self::Error => BodyKind::Json,
            Self::Stdin | Self::Stdout | Self::Stderr => BodyKind::Data,
            Self::StdinEnd | Self::Ping | Self::Pong => BodyKind::Empty,
        }
    }

    pub fn is_connection_level(self) -> bool {
        matches!(self, Self::Hello | Self::Ping | Self::Pong)
    }

    fn request_allowed(self, request: u32) -> bool {
        match self {
            Self::Hello | Self::Ping | Self::Pong => request == 0,
            Self::Error => true,
            _ => request != 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub json: u32,
    pub data: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            json: 64 * 1024,
            data: 1024 * 1024,
        }
    }
}

pub struct Frame {
    pub kind: FrameType,
    pub request: u32,
    pub body: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Frame")
            .field("kind", &self.kind)
            .field("request", &self.request)
            .field("body_len", &self.body.len())
            .finish()
    }
}

#[derive(Debug)]
pub enum FrameError {
    Io(io::Error),
    Truncated,
    Length(u32),
    UnknownType(u8),
    TooLarge { kind: FrameType, len: u32, max: u32 },
    NotEmpty(FrameType),
    RequestId { kind: FrameType, request: u32 },
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "i/o error: {e}"),
            Self::Truncated => write!(f, "stream ended inside a frame"),
            Self::Length(len) => write!(f, "frame length {len} is shorter than the frame prefix"),
            Self::UnknownType(t) => write!(f, "unknown frame type {t}"),
            Self::TooLarge { kind, len, max } => {
                write!(
                    f,
                    "{kind:?} frame body of {len} bytes exceeds the limit of {max}"
                )
            }
            Self::NotEmpty(kind) => write!(f, "{kind:?} frame must have an empty body"),
            Self::RequestId { kind, request } => {
                write!(f, "{kind:?} frame with invalid request id {request}")
            }
        }
    }
}

impl std::error::Error for FrameError {}

impl From<io::Error> for FrameError {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            Self::Truncated
        } else {
            Self::Io(e)
        }
    }
}

pub fn check(
    kind: FrameType,
    request: u32,
    body_len: u32,
    limits: &Limits,
) -> Result<(), FrameError> {
    if !kind.request_allowed(request) {
        return Err(FrameError::RequestId { kind, request });
    }
    let max = match kind.body_kind() {
        BodyKind::Json => limits.json,
        BodyKind::Data => limits.data,
        BodyKind::Empty if body_len == 0 => return Ok(()),
        BodyKind::Empty => return Err(FrameError::NotEmpty(kind)),
    };
    if body_len > max {
        return Err(FrameError::TooLarge {
            kind,
            len: body_len,
            max,
        });
    }
    Ok(())
}

async fn read_len_or_eof<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<u32>, FrameError> {
    let mut buf = [0u8; 4];
    let mut filled = 0;
    while filled < buf.len() {
        let Some(rest) = buf.get_mut(filled..) else {
            return Err(FrameError::Truncated);
        };
        let n = reader.read(rest).await?;
        if n == 0 {
            return if filled == 0 {
                Ok(None)
            } else {
                Err(FrameError::Truncated)
            };
        }
        filled += n;
    }
    Ok(Some(u32::from_be_bytes(buf)))
}

pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    limits: &Limits,
) -> Result<Option<Frame>, FrameError> {
    let Some(len) = read_len_or_eof(reader).await? else {
        return Ok(None);
    };
    if len < PREFIX_LEN {
        return Err(FrameError::Length(len));
    }
    let kind_byte = reader.read_u8().await?;
    let kind = FrameType::from_u8(kind_byte).ok_or(FrameError::UnknownType(kind_byte))?;
    let request = reader.read_u32().await?;
    let body_len = len - PREFIX_LEN;
    check(kind, request, body_len, limits)?;
    let size = usize::try_from(body_len).map_err(|_| FrameError::Length(len))?;
    let mut body = Zeroizing::new(vec![0u8; size]);
    reader.read_exact(&mut body).await?;
    Ok(Some(Frame {
        kind,
        request,
        body,
    }))
}

enum Decoded {
    Frame(Frame, usize),
    Need(usize),
}

fn decode(buf: &[u8], limits: &Limits) -> Result<Decoded, FrameError> {
    let Some(header) = buf.first_chunk::<HEADER_LEN>() else {
        return Ok(Decoded::Need(HEADER_LEN));
    };
    let [l0, l1, l2, l3, kind_byte, r0, r1, r2, r3] = *header;
    let len = u32::from_be_bytes([l0, l1, l2, l3]);
    if len < PREFIX_LEN {
        return Err(FrameError::Length(len));
    }
    let kind = FrameType::from_u8(kind_byte).ok_or(FrameError::UnknownType(kind_byte))?;
    let request = u32::from_be_bytes([r0, r1, r2, r3]);
    let body_len = len - PREFIX_LEN;
    check(kind, request, body_len, limits)?;
    let size = usize::try_from(body_len).map_err(|_| FrameError::Length(len))?;
    let total = HEADER_LEN + size;
    let Some(body) = buf.get(HEADER_LEN..total) else {
        return Ok(Decoded::Need(total));
    };
    let frame = Frame {
        kind,
        request,
        body: Zeroizing::new(body.to_vec()),
    };
    Ok(Decoded::Frame(frame, total))
}

pub struct FrameReader<R> {
    inner: R,
    buf: Zeroizing<Vec<u8>>,
}

impl<R> fmt::Debug for FrameReader<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrameReader")
            .field("buffered", &self.buf.len())
            .finish()
    }
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            buf: Zeroizing::new(Vec::new()),
        }
    }

    pub async fn next(&mut self, limits: &Limits) -> Result<Option<Frame>, FrameError> {
        loop {
            let need = match decode(&self.buf, limits)? {
                Decoded::Frame(frame, used) => {
                    self.buf = Zeroizing::new(self.buf.get(used..).unwrap_or_default().to_vec());
                    return Ok(Some(frame));
                }
                Decoded::Need(total) => total.max(self.buf.len() + READ_CHUNK),
            };
            if self.buf.capacity() < need {
                let mut grown = Zeroizing::new(Vec::with_capacity(need));
                grown.extend_from_slice(&self.buf);
                self.buf = grown;
            }
            if self.inner.read_buf(&mut *self.buf).await? == 0 {
                return if self.buf.is_empty() {
                    Ok(None)
                } else {
                    Err(FrameError::Truncated)
                };
            }
        }
    }
}

const READ_CHUNK: usize = 8 * 1024;

pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: FrameType,
    request: u32,
    body: &[u8],
    limits: &Limits,
) -> Result<(), FrameError> {
    queue_frame(writer, kind, request, body, limits).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn queue_chunks<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: FrameType,
    request: u32,
    data: &[u8],
    limits: &Limits,
) -> Result<(), FrameError> {
    let chunk = usize::try_from(limits.data).unwrap_or(usize::MAX).max(1);
    for part in data.chunks(chunk) {
        queue_frame(writer, kind, request, part, limits).await?;
    }
    Ok(())
}

pub async fn queue_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: FrameType,
    request: u32,
    body: &[u8],
    limits: &Limits,
) -> Result<(), FrameError> {
    let body_len = u32::try_from(body.len()).unwrap_or(u32::MAX);
    check(kind, request, body_len, limits)?;
    let len = body_len
        .checked_add(PREFIX_LEN)
        .ok_or(FrameError::TooLarge {
            kind,
            len: body_len,
            max: u32::MAX - PREFIX_LEN,
        })?;
    let mut prefix = [0u8; HEADER_LEN];
    let (len_part, rest) = prefix.split_at_mut(4);
    len_part.copy_from_slice(&len.to_be_bytes());
    let (kind_part, request_part) = rest.split_at_mut(1);
    kind_part.copy_from_slice(&[kind.as_u8()]);
    request_part.copy_from_slice(&request.to_be_bytes());
    writer.write_all(&prefix).await?;
    writer.write_all(body).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::ReadBuf;

    fn raw(len: u32, kind: u8, request: u32, body: &[u8]) -> Vec<u8> {
        let mut v = len.to_be_bytes().to_vec();
        v.push(kind);
        v.extend_from_slice(&request.to_be_bytes());
        v.extend_from_slice(body);
        v
    }

    async fn read(bytes: &[u8]) -> Result<Option<Frame>, FrameError> {
        let mut r = bytes;
        read_frame(&mut r, &Limits::default()).await
    }

    #[tokio::test]
    async fn roundtrip_every_type() {
        let limits = Limits::default();
        assert!(FrameType::from_u8(9).is_none());
        for t in (1..=8u8).chain(10..=11) {
            let kind = FrameType::from_u8(t).unwrap();
            let request = if kind.is_connection_level() { 0 } else { 7 };
            let body: &[u8] = match kind.body_kind() {
                BodyKind::Json => b"{\"a\":1}",
                BodyKind::Data => b"\x00\xffdata",
                BodyKind::Empty => b"",
            };
            let mut buf = Vec::new();
            write_frame(&mut buf, kind, request, body, &limits)
                .await
                .unwrap();
            let frame = read(&buf).await.unwrap().unwrap();
            assert_eq!(frame.kind, kind);
            assert_eq!(frame.request, request);
            assert_eq!(&frame.body[..], body);
        }
    }

    #[tokio::test]
    async fn clean_eof_between_frames() {
        assert!(read(b"").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn eof_inside_length_or_body_is_an_error() {
        assert!(matches!(read(&[0, 0]).await, Err(FrameError::Truncated)));
        let mut b = raw(5 + 10, 2, 1, b"{}");
        b.truncate(b.len() - 1);
        assert!(matches!(read(&b).await, Err(FrameError::Truncated)));
    }

    #[tokio::test]
    async fn length_shorter_than_prefix() {
        assert!(matches!(
            read(&raw(4, 10, 0, b"")).await,
            Err(FrameError::Length(4))
        ));
    }

    #[tokio::test]
    async fn unknown_type() {
        assert!(matches!(
            read(&raw(5, 0, 0, b"")).await,
            Err(FrameError::UnknownType(0))
        ));
        assert!(matches!(
            read(&raw(5, 12, 0, b"")).await,
            Err(FrameError::UnknownType(12))
        ));
    }

    #[tokio::test]
    async fn empty_types_must_be_empty() {
        assert!(matches!(
            read(&raw(6, 10, 0, b"x")).await,
            Err(FrameError::NotEmpty(FrameType::Ping))
        ));
    }

    #[tokio::test]
    async fn request_id_rules() {
        assert!(matches!(
            read(&raw(5, 10, 3, b"")).await,
            Err(FrameError::RequestId { .. })
        ));
        assert!(matches!(
            read(&raw(7, 2, 0, b"{}")).await,
            Err(FrameError::RequestId { .. })
        ));
        assert!(read(&raw(7, 8, 0, b"{}")).await.unwrap().is_some());
        assert!(read(&raw(7, 8, 9, b"{}")).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn limits_on_json_and_data() {
        let limits = Limits { json: 4, data: 8 };
        let mut r: &[u8] = &raw(5 + 5, 2, 1, b"{\"a\"}");
        assert!(matches!(
            read_frame(&mut r, &limits).await,
            Err(FrameError::TooLarge { .. })
        ));
        let mut r: &[u8] = &raw(5 + 8, 3, 1, b"12345678");
        assert!(read_frame(&mut r, &limits).await.unwrap().is_some());
        let mut r: &[u8] = &raw(5 + 9, 3, 1, b"123456789");
        assert!(matches!(
            read_frame(&mut r, &limits).await,
            Err(FrameError::TooLarge { .. })
        ));
    }

    struct HeaderThenPanic {
        header: Vec<u8>,
        pos: usize,
    }

    impl AsyncRead for HeaderThenPanic {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let pos = self.pos;
            let rest = &self.header[pos..];
            assert!(
                !rest.is_empty(),
                "reader asked for body bytes after an oversized length"
            );
            let n = rest.len().min(buf.remaining());
            buf.put_slice(&rest[..n]);
            self.pos += n;
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn oversized_length_is_rejected_before_reading_or_allocating_the_body() {
        let mut r = HeaderThenPanic {
            header: raw(u32::MAX, 3, 1, b""),
            pos: 0,
        };
        let err = read_frame(&mut r, &Limits::default()).await.unwrap_err();
        assert!(matches!(err, FrameError::TooLarge { len, .. } if len == u32::MAX - 5));
    }

    #[tokio::test]
    async fn writer_refuses_frames_it_could_not_read() {
        let mut buf = Vec::new();
        let big = vec![0u8; 64 * 1024 + 1];
        let r = write_frame(&mut buf, FrameType::Request, 1, &big, &Limits::default()).await;
        assert!(matches!(r, Err(FrameError::TooLarge { .. })));
        assert!(buf.is_empty());
    }

    #[test]
    fn debug_does_not_show_the_body() {
        let frame = Frame {
            kind: FrameType::Request,
            request: 1,
            body: Zeroizing::new(b"secret".to_vec()),
        };
        let s = format!("{frame:?}");
        assert!(!s.contains("secret"));
        assert!(s.contains("body_len: 6"));
    }
}
