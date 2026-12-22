// SPDX-License-Identifier: BSD-3-Clause

//! Server-sent events, the form in which models stream: what arrives in
//! pieces of any size is cut into whole events, which are passed on byte for
//! byte.

use bytes::{Bytes, BytesMut};

/// An event longer than this is not one a model sends.
const LONGEST: usize = 16 * 1024 * 1024;

#[derive(Debug)]
pub struct TooLong;

/// Takes pieces, gives events.
#[derive(Default)]
pub struct Splitter {
    waiting: BytesMut,
    /// Where the last line not yet looked at begins.
    line: usize,
}

impl Splitter {
    pub fn push(&mut self, piece: &[u8]) -> Result<(), TooLong> {
        if self.waiting.len() + piece.len() > LONGEST {
            return Err(TooLong);
        }
        self.waiting.extend_from_slice(piece);
        Ok(())
    }

    /// The next whole event, with the empty line that ends it.
    pub fn next_event(&mut self) -> Option<Bytes> {
        while let Some(end) = memchr::memchr(b'\n', &self.waiting[self.line..]) {
            let line = &self.waiting[self.line..self.line + end];
            let empty = line.is_empty() || line == b"\r";
            self.line += end + 1;
            if empty {
                let event = self.waiting.split_to(self.line).freeze();
                self.line = 0;
                return Some(event);
            }
        }
        None
    }

    /// What is left when the stream has ended: an event without its end, or
    /// nothing.
    pub fn rest(&mut self) -> Option<Bytes> {
        self.line = 0;
        Some(self.waiting.split().freeze()).filter(|rest| !rest.is_empty())
    }
}

/// What an event says: its `data` lines, joined as the standard has it.
pub fn data(event: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    let mut first = true;
    for line in event.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(value) = line.strip_prefix(b"data:") else {
            continue;
        };
        if !std::mem::take(&mut first) {
            data.push(b'\n');
        }
        data.extend_from_slice(value.strip_prefix(b" ").unwrap_or(value));
    }
    data
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(pieces: &[&[u8]]) -> (Vec<Bytes>, Option<Bytes>) {
        let mut s = Splitter::default();
        let mut events = Vec::new();
        for piece in pieces {
            s.push(piece).unwrap();
            while let Some(e) = s.next_event() {
                events.push(e);
            }
        }
        (events, s.rest())
    }

    #[test]
    fn events_are_whole_however_they_arrive() {
        let stream = "event: a\ndata: {\"x\":1}\n\ndata: 二\r\n\r\n: note\n\ndata: [DONE]\n\n";
        let whole = split(&[stream.as_bytes()]);
        assert_eq!(whole.0.len(), 4);
        assert_eq!(whole.1, None);
        assert_eq!(whole.0.concat(), stream.as_bytes(), "byte for byte");
        let bytes: Vec<&[u8]> = stream.as_bytes().chunks(1).collect();
        assert_eq!(split(&bytes), whole);
        let threes: Vec<&[u8]> = stream.as_bytes().chunks(3).collect();
        assert_eq!(split(&threes), whole);
    }

    #[test]
    fn a_stream_that_breaks_off_leaves_a_rest() {
        let (events, rest) = split(&[b"data: 1\n\ndata: 2\n"]);
        assert_eq!(events.len(), 1);
        assert_eq!(rest.unwrap(), "data: 2\n");
    }

    #[test]
    fn data_lines_are_joined() {
        assert_eq!(
            data(b"event: x\ndata: a\ndata:b\r\nid: 3\n\n"),
            b"a\nb".to_vec()
        );
        assert_eq!(data(b": a comment\n\n"), b"".to_vec());
        assert_eq!(data(b"data:\ndata: b\n\n"), b"\nb".to_vec());
    }

    #[test]
    fn an_endless_event_is_refused() {
        let mut s = Splitter::default();
        let piece = vec![b'x'; LONGEST];
        s.push(&piece).unwrap();
        assert!(s.push(b"x").is_err());
    }
}
