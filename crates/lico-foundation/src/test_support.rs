//! Helpers shared by loopback HTTP fixtures.

use std::io::{self, BufRead, BufReader};
use std::net::TcpStream;
use std::time::Duration;

/// Drain a single request with a known content length before replying. Closing
/// a socket with unread POST data can reset it while the client reads the reply.
pub fn read_http_request_line(stream: &mut TcpStream) -> io::Result<String> {
    // macOS can inherit nonblocking mode from the polling listener. The
    // accepted connection needs blocking reads even before its first byte.
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    read_request(BufReader::new(stream))
}

fn read_request(mut reader: impl BufRead) -> io::Result<String> {
    let mut lines = reader.by_ref().lines();
    let request = lines.next().ok_or(io::ErrorKind::UnexpectedEof)??;
    let mut length = None;
    loop {
        let line = lines.next().ok_or(io::ErrorKind::UnexpectedEof)??;
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = Some(
                value
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| io::ErrorKind::InvalidData)?,
            );
        }
    }
    if request.starts_with("POST ") && length.is_none() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let length = length.unwrap_or_default();
    if io::copy(&mut reader.take(length), &mut io::sink())? != length {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(request)
}

#[test]
fn request_body_can_span_reads_and_must_be_complete() {
    let head = "POST /epochs HTTP/1.1\r\ncontent-length: 5\r\n\r\n";
    let data = format!("{head}abcde");
    let mut reader = io::BufReader::with_capacity(3, data.as_bytes());
    assert_eq!(read_request(&mut reader).unwrap(), "POST /epochs HTTP/1.1");
    assert!(reader.fill_buf().unwrap().is_empty());
    assert_eq!(
        read_request(head.as_bytes()).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
}
