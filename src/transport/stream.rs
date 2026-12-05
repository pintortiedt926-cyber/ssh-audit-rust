// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)
// Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)

//! Buffered async SSHv2 session wrapper over TCP, Unix sockets, or in-memory test streams.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;

use crate::error::{AuditError, ProtocolError};
use crate::protocol::banner::Banner;
use crate::protocol::buffer::WriteBuf;
use crate::protocol::dh::fill_random;
use crate::protocol::kex::{Ssh2Kex, Ssh2KexParty};
use crate::protocol::limits::{
    CLIENT_BANNER, MAX_BANNER_LINE_LEN, MAX_DEBUG_PACKETS, MAX_HEADER_LINES, MAX_PACKET_LEN,
    MAX_PLAINTEXT_ERROR_BYTES,
};
use crate::protocol::msg;
use crate::protocol::packet::{encode_packet, format_unexpected_bytes, validate_packet_header};
use crate::report::output_buffer::OutputBuffer;
use crate::transport::run_with_timeout_and_cancel;

/// Combined async read/write stream trait object for transport abstraction and unit testing.
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncReadWrite for T {}

/// Outcome of reading a single unencrypted SSHv2 binary packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacketRead {
    /// Successfully framed packet: `(packet_type, payload_without_type_byte)`.
    Packet(u8, Vec<u8>),
    /// Premature EOF or I/O error with upstream-compatible diagnostic payload.
    StreamError(String),
    /// Strictly malformed SSH framing (block size violation or packet exceeding limit).
    ProtocolViolation(ProtocolError),
    /// Cancelled via shutdown signal.
    Cancelled,
}

/// Active buffered SSHv2 transport session.
pub struct SshSession {
    stream: Box<dyn AsyncReadWrite>,
    timeout: Duration,
    buf: Vec<u8>,
    pos: usize,
    banner_sent: bool,
    cached_banner: Option<Banner>,
    header: Vec<String>,
    eof: bool,
}

impl SshSession {
    /// Wraps an already connected async byte stream.
    #[must_use]
    pub fn from_stream(stream: Box<dyn AsyncReadWrite>, timeout: Duration) -> Self {
        Self {
            stream,
            timeout,
            buf: Vec::with_capacity(4096),
            pos: 0,
            banner_sent: false,
            cached_banner: None,
            header: Vec::new(),
            eof: false,
        }
    }

    fn unread(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    fn compact_if_needed(&mut self) {
        if self.pos > 0 {
            if self.pos >= self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            } else if self.pos >= 4096 {
                self.buf.drain(..self.pos);
                self.pos = 0;
            }
        }
    }

    async fn read_more(&mut self, cancel: &mut watch::Receiver<bool>) -> Result<usize, AuditError> {
        if self.eof {
            return Ok(0);
        }
        self.compact_if_needed();
        let mut chunk = [0u8; 4096];
        loop {
            match run_with_timeout_and_cancel(self.stream.read(&mut chunk), self.timeout, cancel)
                .await
            {
                Ok(Ok(0)) => {
                    self.eof = true;
                    return Ok(0);
                }
                Ok(Ok(n)) => {
                    self.buf.extend_from_slice(&chunk[..n]);
                    return Ok(n);
                }
                Ok(Err(e))
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::Interrupted =>
                {
                    continue;
                }
                Ok(Err(e)) => return Err(AuditError::Io(e)),
                Err(e) => return Err(e),
            }
        }
    }

    /// Sends raw bytes over the underlying stream bounded by `timeout`.
    pub async fn send_raw(
        &mut self,
        data: &[u8],
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<(), AuditError> {
        run_with_timeout_and_cancel(self.stream.write_all(data), self.timeout, cancel)
            .await?
            .map_err(AuditError::Io)?;
        run_with_timeout_and_cancel(self.stream.flush(), self.timeout, cancel)
            .await?
            .map_err(AuditError::Io)?;
        Ok(())
    }

    /// Sends the SSH identification string with CRLF.
    pub async fn send_banner(
        &mut self,
        banner: &str,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<(), AuditError> {
        let mut line = Vec::with_capacity(banner.len() + 2);
        line.extend_from_slice(banner.as_bytes());
        line.extend_from_slice(b"\r\n");
        let _ = self.send_raw(&line, cancel).await;
        self.banner_sent = true;
        Ok(())
    }

    /// Sends an unencrypted SSH binary packet with the provided payload (starting with `msg_type`).
    pub async fn send_packet(
        &mut self,
        payload: &[u8],
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<(), AuditError> {
        let framed = encode_packet(payload)?;
        self.send_raw(&framed, cancel).await
    }

    /// Sends the default `SSH_MSG_KEXINIT` offer matching upstream `SSH_Socket.send_kexinit`.
    pub async fn send_default_kexinit(
        &mut self,
        out: &mut OutputBuffer,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<(), AuditError> {
        out.d("KEX initialisation...", true);
        let mut cookie = [0u8; 16];
        fill_random(&mut cookie)?;
        let kex = Ssh2Kex::default_client_offer(cookie);
        let mut w = WriteBuf::new();
        w.write_u8(msg::MSG_KEXINIT);
        kex.write(&mut w)?;
        self.send_packet(w.as_slice(), cancel).await
    }

    /// Sends a customized `SSH_MSG_KEXINIT` for targeted host-key or DH GEX probing.
    pub async fn send_custom_kexinit(
        &mut self,
        out: &mut OutputBuffer,
        key_exchanges: Vec<String>,
        hostkeys: Vec<String>,
        party: Ssh2KexParty,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<(), AuditError> {
        out.d("KEX initialisation...", true);
        let mut cookie = [0u8; 16];
        fill_random(&mut cookie)?;
        let kex = Ssh2Kex::new(
            cookie,
            key_exchanges,
            hostkeys,
            party.clone(),
            party,
            false,
            0,
        );
        let mut w = WriteBuf::new();
        w.write_u8(msg::MSG_KEXINIT);
        kex.write(&mut w)?;
        self.send_packet(w.as_slice(), cancel).await
    }

    /// Exchanges identification banners and captures any pre-banner header lines.
    ///
    /// Returns `(banner, header_lines, optional_error_string)`.
    pub async fn get_banner(
        &mut self,
        out: &mut OutputBuffer,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<(Option<Banner>, Vec<String>, Option<String>), AuditError> {
        out.d("Getting banner...", true);
        if self.cached_banner.is_some() {
            return Ok((self.cached_banner.clone(), self.header.clone(), None));
        }

        if !self.banner_sent {
            self.send_banner(CLIENT_BANNER, cancel).await?;
        }

        loop {
            while let Some(line_bytes) = self.take_line_if_ready()? {
                let decoded = String::from_utf8_lossy(&line_bytes);
                let line = decoded.trim_end().to_owned();
                if line.trim().is_empty() {
                    continue;
                }
                if let Some(banner) = Banner::parse(&line) {
                    self.cached_banner = Some(banner.clone());
                    return Ok((Some(banner), self.header.clone(), None));
                }
                if self.header.len() >= MAX_HEADER_LINES {
                    return Ok((
                        None,
                        self.header.clone(),
                        Some(
                            ProtocolError::TooManyHeaderLines {
                                max: MAX_HEADER_LINES,
                            }
                            .to_string(),
                        ),
                    ));
                }
                self.header.push(line);
            }

            match self.read_more(cancel).await {
                Ok(0) => {
                    // Process any final unterminated line at EOF.
                    if !self.unread().is_empty() {
                        let tail = self.unread().to_vec();
                        self.pos = self.buf.len();
                        let decoded = String::from_utf8_lossy(&tail);
                        let line = decoded.trim_end().to_owned();
                        if !line.trim().is_empty() {
                            if let Some(banner) = Banner::parse(&line) {
                                self.cached_banner = Some(banner.clone());
                                return Ok((Some(banner), self.header.clone(), None));
                            }
                            if self.header.len() < MAX_HEADER_LINES {
                                self.header.push(line);
                            }
                        }
                    }
                    return Ok((None, self.header.clone(), None));
                }
                Ok(_) => {}
                Err(AuditError::Cancelled) => return Err(AuditError::Cancelled),
                Err(AuditError::Timeout) => {
                    return Ok((None, self.header.clone(), Some("timed out".to_owned())));
                }
                Err(AuditError::Io(e)) => {
                    return Ok((None, self.header.clone(), Some(e.to_string())));
                }
                Err(other) => {
                    return Ok((None, self.header.clone(), Some(other.to_string())));
                }
            }
        }
    }

    fn take_line_if_ready(&mut self) -> Result<Option<Vec<u8>>, AuditError> {
        let unread = self.unread();
        if let Some(nl_idx) = unread.iter().position(|&b| b == b'\n') {
            if nl_idx > MAX_BANNER_LINE_LEN {
                return Err(AuditError::Protocol(ProtocolError::BannerLineTooLong {
                    max: MAX_BANNER_LINE_LEN,
                }));
            }
            let line = unread[..=nl_idx].to_vec();
            self.pos += nl_idx + 1;
            return Ok(Some(line));
        }
        if unread.len() > MAX_BANNER_LINE_LEN {
            return Err(AuditError::Protocol(ProtocolError::BannerLineTooLong {
                max: MAX_BANNER_LINE_LEN,
            }));
        }
        Ok(None)
    }

    async fn ensure_bytes(
        &mut self,
        needed: usize,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<bool, AuditError> {
        while self.unread().len() < needed {
            if self.read_more(cancel).await? == 0 {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Reads one unencrypted SSHv2 binary packet with strict bounds enforcement.
    pub async fn read_packet(&mut self, cancel: &mut watch::Receiver<bool>) -> PacketRead {
        let mut seen = Vec::new();

        match self.ensure_bytes(4, cancel).await {
            Ok(true) => {}
            Ok(false) => {
                seen.extend_from_slice(self.unread());
                self.pos = self.buf.len();
                return PacketRead::StreamError(format_unexpected_bytes(&seen));
            }
            Err(AuditError::Cancelled) => return PacketRead::Cancelled,
            Err(AuditError::Timeout) => return PacketRead::StreamError("timed out".to_owned()),
            Err(AuditError::Io(e)) => return PacketRead::StreamError(e.to_string()),
            Err(other) => return PacketRead::StreamError(other.to_string()),
        }

        let len_bytes = [
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
        ];
        self.pos += 4;
        seen.extend_from_slice(&len_bytes);
        let packet_len = u32::from_be_bytes(len_bytes);

        // If the length looks huge, handle plaintext peer messages (e.g. "Protocol major versions differ.\n")
        // without ever allocating packet_len bytes.
        if packet_len > MAX_PACKET_LEN {
            let looks_plaintext = len_bytes
                .iter()
                .all(|&b| (0x20..=0x7e).contains(&b) || b.is_ascii_whitespace());
            if looks_plaintext {
                seen.extend_from_slice(self.unread());
                self.pos = self.buf.len();
                while seen.len() <= MAX_PLAINTEXT_ERROR_BYTES && !self.eof {
                    match self.read_more(cancel).await {
                        Ok(0) => break,
                        Ok(_) => {
                            let take = (MAX_PLAINTEXT_ERROR_BYTES + 1 - seen.len())
                                .min(self.unread().len());
                            seen.extend_from_slice(&self.unread()[..take]);
                            self.pos += take;
                        }
                        Err(AuditError::Cancelled) => return PacketRead::Cancelled,
                        Err(_) => break,
                    }
                }
                if self.eof && seen.len() <= MAX_PLAINTEXT_ERROR_BYTES {
                    return PacketRead::StreamError(format_unexpected_bytes(&seen));
                }
            }
            return PacketRead::ProtocolViolation(ProtocolError::PacketTooLarge {
                len: packet_len,
                max: MAX_PACKET_LEN,
            });
        }

        match self.ensure_bytes(1, cancel).await {
            Ok(true) => {}
            Ok(false) => {
                seen.extend_from_slice(self.unread());
                self.pos = self.buf.len();
                return PacketRead::StreamError(format_unexpected_bytes(&seen));
            }
            Err(AuditError::Cancelled) => return PacketRead::Cancelled,
            Err(AuditError::Timeout) => return PacketRead::StreamError("timed out".to_owned()),
            Err(AuditError::Io(e)) => return PacketRead::StreamError(e.to_string()),
            Err(other) => return PacketRead::StreamError(other.to_string()),
        }

        let padding_len = self.buf[self.pos];
        self.pos += 1;
        seen.push(padding_len);

        let (payload_len, pad_len) = match validate_packet_header(packet_len, padding_len) {
            Ok(v) => v,
            Err(e) => return PacketRead::ProtocolViolation(e),
        };

        let body_and_pad = payload_len + pad_len;
        match self.ensure_bytes(body_and_pad, cancel).await {
            Ok(true) => {}
            Ok(false) => {
                seen.extend_from_slice(self.unread());
                self.pos = self.buf.len();
                return PacketRead::StreamError(format_unexpected_bytes(&seen));
            }
            Err(AuditError::Cancelled) => return PacketRead::Cancelled,
            Err(AuditError::Timeout) => return PacketRead::StreamError("timed out".to_owned()),
            Err(AuditError::Io(e)) => return PacketRead::StreamError(e.to_string()),
            Err(other) => return PacketRead::StreamError(other.to_string()),
        }

        let msg_type = self.buf[self.pos];
        let payload = self.buf[self.pos + 1..self.pos + payload_len].to_vec();
        self.pos += body_and_pad;
        self.compact_if_needed();
        PacketRead::Packet(msg_type, payload)
    }

    /// Reads the next non-`SSH_MSG_DEBUG` packet, stopping after `MAX_DEBUG_PACKETS` skipped messages.
    pub async fn read_packet_skip_debug(
        &mut self,
        cancel: &mut watch::Receiver<bool>,
    ) -> PacketRead {
        for _ in 0..=MAX_DEBUG_PACKETS {
            match self.read_packet(cancel).await {
                PacketRead::Packet(msg::MSG_DEBUG, _) => continue,
                other => return other,
            }
        }
        PacketRead::ProtocolViolation(ProtocolError::TooManyDebugPackets {
            max: MAX_DEBUG_PACKETS,
        })
    }

    /// Gracefully shuts down the underlying socket.
    pub async fn close(mut self) {
        let _ = self.stream.shutdown().await;
    }
}
