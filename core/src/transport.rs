//! Request/response transport over any byte stream

use std::borrow::Cow;
use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::sync::OnceLock;

use crate::error::{Error, Result};

use crate::demux::{Demuxer, Event};
use crate::frame::{self, Frame};
use crate::protocol::{ERR_OK, PKT_ERROR, PKT_EVENT, PKT_RESPONSE, RESP_MORE};
use crate::response::{ResponseHeader, parse_response_header};

fn debug_serial() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("ISHARK_DEBUG_SERIAL").is_some())
}

/// reassembled device response (the data after the 4-byte response header)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub cmd: u16,
    pub error: u8,
    pub body: Vec<u8>,
}

impl Response {
    pub fn is_ok(&self) -> bool {
        self.error == ERR_OK
    }
    pub fn json(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.body)
    }
}

// A stuck stream must not grow without bound.
const MAX_REASSEMBLY: usize = 4 * 1024 * 1024;
const MAX_BUFFERED_EVENTS: usize = 1024;

#[derive(Clone, Copy)]
enum ResponseMode {
    Whole,
    FirstChunk,
}

struct ResponseChunks {
    header: ResponseHeader,
    packet_type: u8,
    body: Vec<u8>,
}

enum ResponsePhase {
    Awaiting,
    Receiving(ResponseChunks),
    Complete,
}

struct ResponseAssembler {
    opcode: u16,
    mode: ResponseMode,
    phase: ResponsePhase,
}

impl ResponseAssembler {
    fn new(opcode: u16, mode: ResponseMode) -> Self {
        Self {
            opcode,
            mode,
            phase: ResponsePhase::Awaiting,
        }
    }

    fn push(&mut self, frame: &Frame) -> Result<Option<(ResponseHeader, Vec<u8>)>> {
        let Some((header, body)) = parse_response_header(&frame.payload) else {
            bail!("malformed response header (seq {})", frame.seq);
        };
        if header.cmd != self.opcode {
            bail!(
                "response opcode mismatch: expected {:#06x}, got {:#06x}",
                self.opcode,
                header.cmd
            );
        }
        match &mut self.phase {
            ResponsePhase::Awaiting => {
                self.phase = ResponsePhase::Receiving(ResponseChunks {
                    header,
                    packet_type: frame.typ,
                    body: Vec::new(),
                });
            }
            ResponsePhase::Receiving(chunks) => {
                if header.error != chunks.header.error
                    || header.flags & !RESP_MORE != chunks.header.flags & !RESP_MORE
                    || frame.typ != chunks.packet_type
                {
                    bail!("response chunk metadata changed (seq {})", frame.seq);
                }
            }
            ResponsePhase::Complete => bail!("response already complete"),
        }
        let ResponsePhase::Receiving(chunks) = &mut self.phase else {
            unreachable!("a valid response starts receiving");
        };
        if chunks.body.len() + body.len() > MAX_REASSEMBLY {
            bail!("response reassembly exceeded {MAX_REASSEMBLY} bytes");
        }
        chunks.body.extend_from_slice(body);
        chunks.header.flags = header.flags;
        if matches!(self.mode, ResponseMode::FirstChunk) || !header.has_more() {
            let ResponsePhase::Receiving(chunks) =
                std::mem::replace(&mut self.phase, ResponsePhase::Complete)
            else {
                unreachable!("only receiving responses can complete");
            };
            return Ok(Some((chunks.header, chunks.body)));
        }
        Ok(None)
    }
}

pub struct Transport<S> {
    stream: S,
    flush_writes: bool,
    demux: Demuxer,
    seq: u16,
    events: Vec<Frame>,
    inbox: VecDeque<Frame>,
    ev_acc: Vec<u8>,
    ev_id: Option<u16>,
}

impl<S: Read + Write> Transport<S> {
    /// Serial writes already go straight to the driver. Its flush may call
    /// tcdrain/FlushFileBuffers, which can block outside the read/write timeout
    /// when a USB endpoint is occupied or no longer consuming data.
    pub(crate) fn new_unbuffered(stream: S) -> Self {
        Self {
            flush_writes: false,
            ..Self::new(stream)
        }
    }

    /// Construct a transport that flushes its writer after each command, so
    /// buffered streams deliver the command before waiting for a response.
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            flush_writes: true,
            demux: Demuxer::new(),
            seq: 0,
            events: Vec::new(),
            inbox: VecDeque::new(),
            ev_acc: Vec::new(),
            ev_id: None,
        }
    }

    /// Consume the transport and return the underlying byte stream. Used by the
    /// Wi-Fi adapter, which takes the raw serial port to run SLIP directly once
    /// the device has switched the link out of framed-CLI mode.
    pub fn into_stream(self) -> S {
        self.stream
    }

    /// Mutable access to the underlying stream (e.g. to change the read
    /// timeout).
    pub fn stream_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    /// Buffered EVENT frames seen while awaiting responses (oldest first).
    pub fn drain_events(&mut self) -> Vec<Frame> {
        std::mem::take(&mut self.events)
    }

    /// Block for the next complete event, reassembling multi-frame chunks.
    /// returns (event_id, json_bytes)
    pub fn next_event(&mut self) -> Result<(u16, Vec<u8>)> {
        let mut parked = Vec::new();
        loop {
            let f = if self.events.is_empty() {
                match self.next_inbound() {
                    Ok(f) => f,
                    Err(e) => {
                        self.restore_events(parked);
                        return Err(e);
                    }
                }
            } else {
                self.events.remove(0)
            };
            if f.typ != PKT_EVENT || f.payload.len() < 3 {
                continue;
            }
            let fid = u16::from_le_bytes([f.payload[0], f.payload[1]]);
            if let Some(want) = self.ev_id {
                if fid != want {
                    if parked.len() + self.events.len() >= MAX_BUFFERED_EVENTS {
                        self.ev_acc.clear();
                        self.ev_id = None;
                        self.inbox.push_front(f);
                        self.restore_events(parked);
                        return Err(Error::msg("too many buffered events"));
                    }
                    parked.push(f);
                    continue;
                }
            } else {
                self.ev_id = Some(fid);
            }
            self.ev_acc.extend_from_slice(&f.payload[3..]);
            if self.ev_acc.len() > MAX_REASSEMBLY {
                self.ev_acc.clear();
                self.ev_id = None;
                self.restore_events(parked);
                return Err(Error::msg(format!(
                    "event reassembly exceeded {MAX_REASSEMBLY} bytes"
                )));
            }
            if f.payload[2] & RESP_MORE == 0 {
                let id = self.ev_id.take().unwrap();
                let body = std::mem::take(&mut self.ev_acc);
                self.restore_events(parked);
                return Ok((id, body));
            }
        }
    }

    fn restore_events(&mut self, mut parked: Vec<Frame>) {
        parked.append(&mut self.events);
        self.events = parked;
    }

    fn buffer_event(&mut self, frame: Frame) -> Result<()> {
        if self.events.len() >= MAX_BUFFERED_EVENTS {
            self.inbox.push_front(frame);
            bail!("too many buffered events");
        }
        self.events.push(frame);
        Ok(())
    }

    fn next_seq(&mut self) -> u16 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1);
        s
    }

    fn send_command(&mut self, opcode: u16, args: &[u8]) -> Result<u16> {
        let seq = self.next_seq();
        self.stream
            .write_all(&frame::encode_command(seq, opcode, args))?;
        if self.flush_writes {
            self.stream.flush()?;
        }
        Ok(seq)
    }

    /// Return the next inbound control frame, reading + demuxing as needed.
    /// Frames are queued, so a read that yields several (e.g. a response plus a
    /// trailing frame) loses none.
    fn next_inbound(&mut self) -> Result<Frame> {
        let mut buf = [0u8; 512];
        loop {
            if let Some(f) = self.inbox.pop_front() {
                return Ok(f);
            }
            let n = match self.stream.read(&mut buf) {
                Ok(0) => return Err(Error::Closed),
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::TimedOut => {
                    return Err(Error::Timeout);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {
                    return Err(Error::Interrupted);
                }
                Err(e) => return Err(e.into()),
            };
            for ev in self.demux.feed(&buf[..n]) {
                match ev {
                    Event::Cli(f) => self.inbox.push_back(f),
                    // Device debug text: surfaced to stderr with ISHARK_DEBUG_SERIAL set.
                    Event::Log(bytes) => {
                        if debug_serial() {
                            let _ = std::io::stderr().write_all(&bytes);
                        }
                    }
                }
            }
        }
    }

    /// Send a command (opcode + raw arg bytes) and return the correlated,
    /// reassembled response.
    pub fn transact(&mut self, opcode: u16, args: &[u8]) -> Result<Response> {
        let seq = self.send_command(opcode, args)?;
        let mut response = ResponseAssembler::new(opcode, ResponseMode::Whole);
        loop {
            let frame = self.next_inbound()?;
            if (frame.typ == PKT_RESPONSE || frame.typ == PKT_ERROR) && frame.seq == seq {
                if let Some((header, body)) = response.push(&frame)? {
                    return Ok(Response {
                        cmd: header.cmd,
                        error: header.error,
                        body,
                    });
                }
            } else {
                self.buffer_event(frame)?;
            }
        }
    }

    /// Like [`Self::transact`], but delivers EVENT frames to `on_event` as they
    /// arrive instead of buffering them. Used by long commands (BLE MITM) that
    /// emit progress while the response is still outstanding.
    pub fn transact_with_events(
        &mut self,
        opcode: u16,
        args: &[u8],
        mut on_event: impl FnMut(u16, &[u8]),
    ) -> Result<Response> {
        self.transact_with_selective_events(opcode, args, |id, payload| {
            on_event(id, payload);
            true
        })
    }

    /// Deliver events while waiting for a response. The callback returns true
    /// for consumed frames; false retains the original frame for `next_event`,
    /// including its chunk flags for later reassembly.
    pub(crate) fn transact_with_selective_events(
        &mut self,
        opcode: u16,
        args: &[u8],
        mut on_event: impl FnMut(u16, &[u8]) -> bool,
    ) -> Result<Response> {
        let seq = self.send_command(opcode, args)?;
        let mut response = ResponseAssembler::new(opcode, ResponseMode::Whole);
        loop {
            let frame = self.next_inbound()?;
            if (frame.typ == PKT_RESPONSE || frame.typ == PKT_ERROR) && frame.seq == seq {
                if let Some((header, body)) = response.push(&frame)? {
                    return Ok(Response {
                        cmd: header.cmd,
                        error: header.error,
                        body,
                    });
                }
            } else if frame.typ == PKT_EVENT && frame.payload.len() >= 3 {
                let id = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                if !on_event(id, &frame.payload[3..]) {
                    self.buffer_event(frame)?;
                }
            } else {
                self.buffer_event(frame)?;
            }
        }
    }

    /// Send a command and return the first correlated response frame.
    pub fn transact_chunk(
        &mut self,
        opcode: u16,
        args: &[u8],
    ) -> Result<(ResponseHeader, Vec<u8>)> {
        let seq = self.send_command(opcode, args)?;
        let mut response = ResponseAssembler::new(opcode, ResponseMode::FirstChunk);
        loop {
            let frame = self.next_inbound()?;
            if (frame.typ == PKT_RESPONSE || frame.typ == PKT_ERROR) && frame.seq == seq {
                if let Some(complete) = response.push(&frame)? {
                    return Ok(complete);
                }
            } else {
                self.buffer_event(frame)?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        CMD_DEVICE_INFO, CMD_WIFI_SCAN, ERR_BUSY, EVT_SCAN_DONE, PKT_EVENT, RESP_JSON, RESP_MORE,
    };
    use std::io::Cursor;

    struct MockStream {
        written: Vec<u8>,
        to_read: Cursor<Vec<u8>>,
        flushes: usize,
        fail_flush: bool,
    }
    impl MockStream {
        fn new(to_read: Vec<u8>) -> Self {
            Self {
                written: Vec::new(),
                to_read: Cursor::new(to_read),
                flushes: 0,
                fail_flush: false,
            }
        }
    }
    impl Read for MockStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.to_read.read(buf)
        }
    }
    impl Write for MockStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.flushes += 1;
            if self.fail_flush {
                return Err(std::io::Error::new(
                    ErrorKind::TimedOut,
                    "serial drain stalled",
                ));
            }
            Ok(())
        }
    }

    fn resp(seq: u16, cmd: u16, error: u8, flags: u8, body: &[u8]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&cmd.to_le_bytes());
        payload.push(error);
        payload.push(flags);
        payload.extend_from_slice(body);
        frame::encode(PKT_RESPONSE, seq, &payload)
    }

    #[test]
    fn unbuffered_serial_commands_do_not_drain_before_waiting_for_response() {
        for method in 0..3 {
            let wire = resp(
                0,
                CMD_DEVICE_INFO,
                ERR_OK,
                RESP_JSON,
                b"{\"serial\":\"test\"}",
            );
            let mut stream = MockStream::new(wire);
            stream.fail_flush = true;
            let mut transport = Transport::new_unbuffered(stream);
            let body = match method {
                0 => transport.transact(CMD_DEVICE_INFO, b"").unwrap().body,
                1 => {
                    transport
                        .transact_with_events(CMD_DEVICE_INFO, b"", |_, _| {})
                        .unwrap()
                        .body
                }
                _ => transport.transact_chunk(CMD_DEVICE_INFO, b"").unwrap().1,
            };
            assert_eq!(body, b"{\"serial\":\"test\"}");
            assert_eq!(transport.stream.flushes, 0);
            assert_eq!(
                transport.stream.written,
                frame::encode_command(0, CMD_DEVICE_INFO, b"")
            );
        }
    }

    #[test]
    fn transact_returns_single_frame_json_and_sends_the_command() {
        let wire = resp(0, CMD_DEVICE_INFO, ERR_OK, RESP_JSON, b"{\"a\":1}");
        let mut t = Transport::new(MockStream::new(wire));
        let r = t.transact(CMD_DEVICE_INFO, b"").unwrap();
        assert_eq!(r.cmd, CMD_DEVICE_INFO);
        assert!(r.is_ok());
        assert_eq!(r.json(), "{\"a\":1}");
        assert_eq!(t.stream.flushes, 1);
        // The command we sent is exactly encode_command(seq=0, DEVICE_INFO, "").
        assert_eq!(
            t.stream.written,
            frame::encode_command(0, CMD_DEVICE_INFO, b"")
        );
    }

    #[test]
    fn transact_reassembles_resp_more_chunks() {
        let mut wire = resp(
            0,
            CMD_WIFI_SCAN,
            ERR_OK,
            RESP_JSON | RESP_MORE,
            b"{\"count\"",
        );
        wire.extend(resp(0, CMD_WIFI_SCAN, ERR_OK, RESP_JSON, b":2}"));
        let mut t = Transport::new(MockStream::new(wire));
        let r = t.transact(CMD_WIFI_SCAN, b"").unwrap();
        assert_eq!(r.json(), "{\"count\":2}");
    }

    #[test]
    fn transact_with_events_delivers_progress_before_response() {
        let mut ev_payload = Vec::new();
        ev_payload.extend_from_slice(&EVT_SCAN_DONE.to_le_bytes());
        ev_payload.push(RESP_JSON);
        ev_payload.extend_from_slice(b"{\"step\":\"connect\"}");
        let mut wire = frame::encode(PKT_EVENT, 99, &ev_payload);
        wire.extend(resp(0, CMD_WIFI_SCAN, ERR_OK, RESP_JSON, b"{\"ok\":true}"));
        let mut t = Transport::new(MockStream::new(wire));
        let mut seen = Vec::new();
        let r = t
            .transact_with_events(CMD_WIFI_SCAN, b"", |id, body| {
                seen.push((id, body.to_vec()));
            })
            .unwrap();
        assert_eq!(r.json(), "{\"ok\":true}");
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, EVT_SCAN_DONE);
        assert_eq!(seen[0].1, b"{\"step\":\"connect\"}");
        assert!(t.drain_events().is_empty());
    }

    #[test]
    fn transact_buffers_interleaved_event_and_still_correlates() {
        // An unsolicited EVENT (different seq) arrives before the response.
        let mut ev_payload = Vec::new();
        ev_payload.extend_from_slice(&EVT_SCAN_DONE.to_le_bytes());
        ev_payload.push(RESP_JSON);
        ev_payload.extend_from_slice(b"{\"kind\":\"wifi\"}");
        let mut wire = frame::encode(PKT_EVENT, 99, &ev_payload);
        wire.extend(resp(0, CMD_WIFI_SCAN, ERR_OK, RESP_JSON, b"{\"count\":0}"));
        let mut t = Transport::new(MockStream::new(wire));
        let r = t.transact(CMD_WIFI_SCAN, b"").unwrap();
        assert_eq!(r.json(), "{\"count\":0}");
        assert_eq!(
            t.drain_events().len(),
            1,
            "the event was buffered, not dropped"
        );
    }

    #[test]
    fn transact_surfaces_device_error_code() {
        let wire = resp(
            0,
            CMD_WIFI_SCAN,
            ERR_BUSY,
            RESP_JSON,
            b"{\"error\":\"busy\"}",
        );
        let mut t = Transport::new(MockStream::new(wire));
        let r = t.transact(CMD_WIFI_SCAN, b"").unwrap();
        assert!(!r.is_ok());
        assert_eq!(r.error, ERR_BUSY);
    }

    #[test]
    fn seq_increments_across_transactions() {
        let mut wire = resp(0, CMD_DEVICE_INFO, ERR_OK, RESP_JSON, b"{}");
        wire.extend(resp(1, CMD_DEVICE_INFO, ERR_OK, RESP_JSON, b"{}"));
        let mut t = Transport::new(MockStream::new(wire));
        t.transact(CMD_DEVICE_INFO, b"").unwrap();
        t.transact(CMD_DEVICE_INFO, b"").unwrap();
        let first = frame::encode_command(0, CMD_DEVICE_INFO, b"");
        let second = frame::encode_command(1, CMD_DEVICE_INFO, b"");
        let mut expect = first;
        expect.extend(second);
        assert_eq!(t.stream.written, expect);
    }

    #[test]
    fn transact_errors_when_stream_closes_before_response() {
        let mut t = Transport::new(MockStream::new(Vec::new()));
        assert!(t.transact(CMD_DEVICE_INFO, b"").is_err());
    }

    fn event(id: u16, flags: u8, body: &[u8]) -> Vec<u8> {
        let mut payload = id.to_le_bytes().to_vec();
        payload.push(flags);
        payload.extend_from_slice(body);
        frame::encode(PKT_EVENT, 0, &payload)
    }

    #[test]
    fn selective_event_watch_preserves_unconsumed_chunks_before_ack() {
        use crate::protocol::{CMD_BLE_GATT_WRITE, EVT_BLE_NOTIFY, EVT_BLE_PAIR};

        let mut wire = event(EVT_BLE_NOTIFY, RESP_MORE, b"{");
        wire.extend(event(EVT_BLE_PAIR, RESP_JSON, b"pairing"));
        wire.extend(event(EVT_BLE_NOTIFY, RESP_JSON, b"}"));
        wire.extend(resp(0, CMD_BLE_GATT_WRITE, ERR_OK, 0, b""));
        let mut transport = Transport::new(MockStream::new(wire));
        let mut pairing = Vec::new();
        transport
            .transact_with_selective_events(CMD_BLE_GATT_WRITE, b"", |id, body| {
                if id != EVT_BLE_PAIR {
                    return false;
                }
                pairing.push(body.to_vec());
                true
            })
            .unwrap();
        assert_eq!(pairing, vec![b"pairing".to_vec()]);
        assert_eq!(
            transport.next_event().unwrap(),
            (EVT_BLE_NOTIFY, b"{}".to_vec())
        );
    }

    #[test]
    fn event_reassembly_bounds_parked_frames() {
        let mut wire = event(1, RESP_MORE, b"{");
        for _ in 0..MAX_BUFFERED_EVENTS + 1 {
            wire.extend(event(2, RESP_JSON, b"{}"));
        }
        let mut t = Transport::new(MockStream::new(wire));
        let err = t.next_event().unwrap_err().to_string();
        assert!(err.contains("too many buffered events"), "{err}");
        assert_eq!(t.events.len(), MAX_BUFFERED_EVENTS);
        assert!(t.ev_acc.is_empty());
        assert!(t.ev_id.is_none());
        for _ in 0..MAX_BUFFERED_EVENTS + 1 {
            assert_eq!(t.next_event().unwrap(), (2, b"{}".to_vec()));
        }
    }

    #[test]
    fn command_retries_cannot_grow_a_full_event_queue() {
        let mut wire = Vec::new();
        for _ in 0..MAX_BUFFERED_EVENTS + 1 {
            wire.extend(event(2, RESP_JSON, b"{}"));
        }
        let mut t = Transport::new(MockStream::new(wire));
        for _ in 0..3 {
            let err = t.transact(CMD_DEVICE_INFO, b"").unwrap_err();
            assert!(err.to_string().contains("too many buffered events"));
            assert_eq!(t.events.len(), MAX_BUFFERED_EVENTS);
        }
        t.drain_events();
        assert_eq!(t.next_event().unwrap(), (2, b"{}".to_vec()));
    }

    #[test]
    fn oversized_event_preserves_parked_frames() {
        let mut wire = event(1, RESP_MORE, b"{");
        wire.extend(event(2, RESP_JSON, b"{}"));
        let chunk = vec![b'x'; crate::protocol::MAX_PAYLOAD - 3];
        for _ in 0..MAX_REASSEMBLY / chunk.len() + 1 {
            wire.extend(event(1, RESP_MORE, &chunk));
        }
        let mut t = Transport::new(MockStream::new(wire));
        let err = t.next_event().unwrap_err().to_string();
        assert!(err.contains("event reassembly exceeded"), "{err}");
        assert_eq!(t.next_event().unwrap(), (2, b"{}".to_vec()));
    }

    #[test]
    fn fragmented_event_keeps_other_events_in_order() {
        let mut wire = event(1, RESP_MORE, b"{");
        wire.extend(event(2, RESP_JSON, b"2"));
        wire.extend(event(3, RESP_JSON, b"3"));
        wire.extend(event(1, RESP_JSON, b"}"));
        let mut t = Transport::new(MockStream::new(wire));
        assert_eq!(t.next_event().unwrap(), (1, b"{}".to_vec()));
        assert_eq!(t.next_event().unwrap(), (2, b"2".to_vec()));
        assert_eq!(t.next_event().unwrap(), (3, b"3".to_vec()));
    }

    #[test]
    fn interrupted_read_is_not_retried() {
        struct OnceThenTimeout {
            hit: bool,
        }
        impl Read for OnceThenTimeout {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                if !self.hit {
                    self.hit = true;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "interrupted",
                    ));
                }
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "timed out",
                ))
            }
        }
        impl Write for OnceThenTimeout {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut t = Transport::new(OnceThenTimeout { hit: false });
        assert!(matches!(t.next_inbound(), Err(Error::Interrupted)));
    }

    #[test]
    fn response_assembly_rejects_wrong_opcode_or_changed_chunk_metadata() {
        for watched in [false, true] {
            for (cmd, error, flags, packet_type) in [
                (CMD_WIFI_SCAN, ERR_OK, RESP_JSON, PKT_RESPONSE),
                (CMD_DEVICE_INFO, ERR_BUSY, RESP_JSON, PKT_RESPONSE),
                (
                    CMD_DEVICE_INFO,
                    ERR_OK,
                    crate::protocol::RESP_BINARY,
                    PKT_RESPONSE,
                ),
                (CMD_DEVICE_INFO, ERR_OK, RESP_JSON, PKT_ERROR),
            ] {
                let mut wire = resp(0, CMD_DEVICE_INFO, ERR_OK, RESP_JSON | RESP_MORE, b"{");
                let mut payload = cmd.to_le_bytes().to_vec();
                payload.extend([error, flags, b'}']);
                wire.extend(frame::encode(packet_type, 0, &payload));
                let mut transport = Transport::new(MockStream::new(wire));
                let result = if watched {
                    transport.transact_with_events(CMD_DEVICE_INFO, b"", |_, _| {})
                } else {
                    transport.transact(CMD_DEVICE_INFO, b"")
                };
                assert!(result.is_err(), "mismatched response metadata was accepted");
            }
        }
    }

    #[test]
    fn first_response_opcode_is_validated_in_every_transaction_mode() {
        for mode in 0..3 {
            let wire = resp(0, CMD_WIFI_SCAN, ERR_OK, RESP_JSON, b"{}");
            let mut transport = Transport::new(MockStream::new(wire));
            let error = match mode {
                0 => transport.transact(CMD_DEVICE_INFO, b"").unwrap_err(),
                1 => transport
                    .transact_with_events(CMD_DEVICE_INFO, b"", |_, _| {})
                    .unwrap_err(),
                _ => transport.transact_chunk(CMD_DEVICE_INFO, b"").unwrap_err(),
            };
            assert!(error.to_string().contains("opcode mismatch"));
        }
    }
}
