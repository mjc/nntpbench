use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientConnectionData, UnbufferedClientConnection};
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, ring as ring_provider, verify_tls12_signature,
    verify_tls13_signature,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::{ServerConnectionData, UnbufferedServerConnection};
use rustls::unbuffered::{
    ConnectionState, EncodeError, EncodeTlsData, EncryptError, InsufficientSizeError,
    UnbufferedStatus, WriteTraffic,
};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, ServerConfig,
    SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

const TLS_RX_CAPACITY: usize = 256 * 1024;
const TLS_TX_CAPACITY: usize = 256 * 1024;
const MAX_TLS_PLAINTEXT_RECORD: usize = 16 * 1024;
const MAX_TLS_RECORD_OVERHEAD: usize = 64;
const TLS_TX_INITIAL_CAPACITY: usize =
    TLS_TX_CAPACITY + (TLS_TX_CAPACITY / MAX_TLS_PLAINTEXT_RECORD + 2) * MAX_TLS_RECORD_OVERHEAD;
const MAX_HANDSHAKE_RX_BYTES: usize = 128 * 1024;
const RX_COMPACT_HEADROOM: usize = 32 * 1024;

/// Pure-Rust (`rustls::unbuffered`) server TLS acceptor.
#[derive(Debug, Clone)]
pub struct TlsAcceptor {
    config: Arc<ServerConfig>,
}

impl TlsAcceptor {
    /// Accepts a TLS connection using `UnbufferedServerConnection`.
    pub async fn accept(&self, stream: TcpStream) -> io::Result<ServerTlsStream> {
        let conn = UnbufferedServerConnection::new(Arc::clone(&self.config))
            .map_err(|err| io::Error::other(format!("failed to create TLS server state: {err}")))?;
        let mut tls = UnbufferedTlsStream::new(stream, conn);
        tls.complete_handshake().await?;
        Ok(tls)
    }
}

/// Pure-Rust (`rustls::unbuffered`) client TLS stream.
pub type ClientTlsStream = UnbufferedTlsStream<UnbufferedClientConnection>;

/// Pure-Rust (`rustls::unbuffered`) server TLS stream.
pub type ServerTlsStream = UnbufferedTlsStream<UnbufferedServerConnection>;

/// Connects a client TLS session using `UnbufferedClientConnection`.
pub async fn connect_client_tls(
    stream: TcpStream,
    tls: &ClientTlsConfig,
) -> io::Result<ClientTlsStream> {
    let conn = UnbufferedClientConnection::new(Arc::clone(&tls.config), tls.server_name.clone())
        .map_err(|err| io::Error::other(format!("failed to create TLS client state: {err}")))?;
    let mut tls_stream = UnbufferedTlsStream::new(stream, conn);
    tls_stream.complete_handshake().await?;
    Ok(tls_stream)
}

pub trait UnbufferedTlsConn {
    type Data;

    fn process_records<'c, 'i>(
        &'c mut self,
        incoming_tls: &'i mut [u8],
    ) -> UnbufferedStatus<'c, 'i, Self::Data>;
}

impl UnbufferedTlsConn for UnbufferedClientConnection {
    type Data = ClientConnectionData;

    fn process_records<'c, 'i>(
        &'c mut self,
        incoming_tls: &'i mut [u8],
    ) -> UnbufferedStatus<'c, 'i, Self::Data> {
        self.process_tls_records(incoming_tls)
    }
}

impl UnbufferedTlsConn for UnbufferedServerConnection {
    type Data = ServerConnectionData;

    fn process_records<'c, 'i>(
        &'c mut self,
        incoming_tls: &'i mut [u8],
    ) -> UnbufferedStatus<'c, 'i, Self::Data> {
        self.process_tls_records(incoming_tls)
    }
}

/// Pure-Rust TLS stream backed by `rustls::unbuffered` with bulk 256 KiB I/O
/// buffers so ciphertext reads and encrypted writes avoid `DeframerVecBuffer`
/// resizing and per-record heap churn.
pub struct UnbufferedTlsStream<C> {
    io: TcpStream,
    conn: C,
    rx_buf: Vec<u8>,
    rx_pos: usize,
    plain_buf: Vec<u8>,
    plain_pos: usize,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    tx_len: usize,
    peer_closed: bool,
    sent_close_notify: bool,
}

impl<C: UnbufferedTlsConn> UnbufferedTlsStream<C> {
    fn new(io: TcpStream, conn: C) -> Self {
        Self {
            io,
            conn,
            rx_buf: Vec::with_capacity(TLS_RX_CAPACITY),
            rx_pos: 0,
            plain_buf: Vec::new(),
            plain_pos: 0,
            tx_buf: vec![0_u8; TLS_TX_INITIAL_CAPACITY],
            tx_pos: 0,
            tx_len: 0,
            peer_closed: false,
            sent_close_notify: false,
        }
    }

    fn advance_rx(&mut self, discard: usize) {
        self.rx_pos = (self.rx_pos + discard).min(self.rx_buf.len());
        if self.rx_pos == self.rx_buf.len() {
            self.rx_buf.clear();
            self.rx_pos = 0;
        }
    }

    fn compact_rx_if_needed(&mut self) {
        if self.rx_pos == 0 {
            return;
        }
        if self.rx_pos >= self.rx_buf.len() {
            self.rx_buf.clear();
            self.rx_pos = 0;
            return;
        }
        if self.rx_buf.capacity().saturating_sub(self.rx_buf.len()) < RX_COMPACT_HEADROOM {
            let remaining = self.rx_buf.len() - self.rx_pos;
            self.rx_buf.copy_within(self.rx_pos.., 0);
            self.rx_buf.truncate(remaining);
            self.rx_pos = 0;
        }
    }

    fn copy_plain_into(&mut self, dst: &mut ReadBuf<'_>) -> usize {
        let available = self.plain_buf.len().saturating_sub(self.plain_pos);
        if available == 0 || dst.remaining() == 0 {
            return 0;
        }
        let n = available.min(dst.remaining());
        dst.put_slice(&self.plain_buf[self.plain_pos..self.plain_pos + n]);
        self.plain_pos += n;
        if self.plain_pos >= self.plain_buf.len() {
            self.plain_buf.clear();
            self.plain_pos = 0;
        }
        n
    }

    fn poll_flush_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tx_pos < self.tx_len {
            match Pin::new(&mut self.io).poll_write(cx, &self.tx_buf[self.tx_pos..self.tx_len]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS socket closed during write",
                    )));
                }
                Poll::Ready(Ok(written)) => {
                    self.tx_pos += written;
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_len = 0;
        self.tx_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn try_write_tx_once(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        while self.tx_pos < self.tx_len {
            match Pin::new(&mut self.io).poll_write(cx, &self.tx_buf[self.tx_pos..self.tx_len]) {
                Poll::Ready(Ok(0)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS socket closed during write",
                    ));
                }
                Poll::Ready(Ok(written)) => {
                    self.tx_pos += written;
                }
                Poll::Ready(Err(err)) => return Err(err),
                Poll::Pending => return Ok(()),
            }
        }
        self.tx_len = 0;
        self.tx_pos = 0;
        Ok(())
    }

    async fn flush_tx_async(&mut self) -> io::Result<()> {
        if self.tx_pos < self.tx_len {
            self.io
                .write_all(&self.tx_buf[self.tx_pos..self.tx_len])
                .await?;
            self.tx_len = 0;
            self.tx_pos = 0;
        }
        Ok(())
    }

    async fn complete_handshake(&mut self) -> io::Result<()> {
        loop {
            let mut need_transmit = false;
            let mut need_read = false;
            let mut handshake_done = false;

            let discard = {
                let UnbufferedStatus { discard, state } =
                    self.conn.process_records(&mut self.rx_buf[self.rx_pos..]);
                let mut total_discard = discard;
                match state {
                    Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                        encode_into_tx(&mut enc, &mut self.tx_buf, &mut self.tx_len)?;
                    }
                    Ok(ConnectionState::TransmitTlsData(_)) => {
                        need_transmit = true;
                    }
                    Ok(ConnectionState::BlockedHandshake) => {
                        need_read = true;
                    }
                    Ok(ConnectionState::WriteTraffic(_)) => {
                        handshake_done = true;
                    }
                    Ok(ConnectionState::ReadTraffic(mut traffic)) => {
                        while let Some(record) = traffic.next_record() {
                            let record = record
                                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                            total_discard += record.discard;
                            self.plain_buf.extend_from_slice(record.payload);
                        }
                        handshake_done = true;
                    }
                    Ok(ConnectionState::PeerClosed | ConnectionState::Closed) => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "TLS peer closed during handshake",
                        ));
                    }
                    Ok(ConnectionState::ReadEarlyData(_)) => {
                        need_read = true;
                    }
                    Err(err) => {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, err));
                    }
                    Ok(_) => {
                        return Err(io::Error::other("unsupported TLS handshake state"));
                    }
                }
                total_discard
            };
            self.advance_rx(discard);

            if need_transmit {
                self.flush_tx_async().await?;
                let UnbufferedStatus { discard, state } =
                    self.conn.process_records(&mut self.rx_buf[self.rx_pos..]);
                if let Ok(ConnectionState::TransmitTlsData(tx)) = state {
                    tx.done();
                }
                self.advance_rx(discard);
                continue;
            }

            if handshake_done {
                self.flush_tx_async().await?;
                return Ok(());
            }

            if need_read {
                self.flush_tx_async().await?;
                self.compact_rx_if_needed();
                if self.rx_buf.len() >= MAX_HANDSHAKE_RX_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TLS handshake record exceeded maximum buffer size",
                    ));
                }
                let room = (MAX_HANDSHAKE_RX_BYTES - self.rx_buf.len()).min(TLS_RX_CAPACITY);
                if self.rx_buf.capacity() - self.rx_buf.len() < room.min(16 * 1024) {
                    self.rx_buf.reserve(room.min(64 * 1024));
                }
                let read = self.io.read_buf(&mut self.rx_buf).await?;
                if read == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "TLS peer closed before completing handshake",
                    ));
                }
            }
        }
    }

    fn poll_read_socket_into_rx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        self.compact_rx_if_needed();
        if self.rx_buf.capacity() == self.rx_buf.len() {
            self.rx_buf.reserve(32 * 1024);
        }
        let old_len = self.rx_buf.len();
        let max_read = self.rx_buf.capacity() - old_len;
        let mut read_buf = ReadBuf::uninit(&mut self.rx_buf.spare_capacity_mut()[..max_read]);
        match Pin::new(&mut self.io).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                // SAFETY: `poll_read` initialized exactly `n` bytes into spare capacity.
                unsafe {
                    self.rx_buf.set_len(old_len + n);
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }
}

fn ensure_tx_tail(dst: &mut Vec<u8>, len: usize, needed: usize) {
    let required = len + needed;
    if dst.len() < required {
        dst.resize(required, 0);
    }
}

fn encode_into_tx<Data>(
    enc: &mut EncodeTlsData<'_, Data>,
    dst: &mut Vec<u8>,
    tx_len: &mut usize,
) -> io::Result<()> {
    let base = *tx_len;
    ensure_tx_tail(dst, base, 4096);
    match enc.encode(&mut dst[base..]) {
        Ok(written) => {
            *tx_len = base + written;
            Ok(())
        }
        Err(EncodeError::InsufficientSize(InsufficientSizeError { required_size })) => {
            ensure_tx_tail(dst, base, required_size);
            let written = enc
                .encode(&mut dst[base..])
                .map_err(|err| io::Error::other(format!("TLS encode failed: {err}")))?;
            *tx_len = base + written;
            Ok(())
        }
        Err(err) => Err(io::Error::other(format!("TLS encode failed: {err}"))),
    }
}

fn encrypt_into_tx<Data>(
    wt: &mut WriteTraffic<'_, Data>,
    plaintext: &[u8],
    dst: &mut Vec<u8>,
    tx_len: &mut usize,
) -> io::Result<()> {
    let base = *tx_len;
    ensure_tx_tail(dst, base, plaintext.len() + MAX_TLS_RECORD_OVERHEAD);
    match wt.encrypt(plaintext, &mut dst[base..]) {
        Ok(written) => {
            *tx_len = base + written;
            Ok(())
        }
        Err(EncryptError::InsufficientSize(InsufficientSizeError { required_size })) => {
            ensure_tx_tail(dst, base, required_size);
            let written = wt
                .encrypt(plaintext, &mut dst[base..])
                .map_err(|err| io::Error::other(format!("TLS encrypt failed: {err}")))?;
            *tx_len = base + written;
            Ok(())
        }
        Err(err) => Err(io::Error::other(format!("TLS encrypt failed: {err}"))),
    }
}

fn queue_close_notify_into_tx<Data>(
    wt: &mut WriteTraffic<'_, Data>,
    dst: &mut Vec<u8>,
    tx_len: &mut usize,
) -> io::Result<()> {
    let base = *tx_len;
    ensure_tx_tail(dst, base, 128);
    match wt.queue_close_notify(&mut dst[base..]) {
        Ok(written) => {
            *tx_len = base + written;
            Ok(())
        }
        Err(EncryptError::InsufficientSize(InsufficientSizeError { required_size })) => {
            ensure_tx_tail(dst, base, required_size);
            let written = wt
                .queue_close_notify(&mut dst[base..])
                .map_err(|err| io::Error::other(format!("TLS close_notify failed: {err}")))?;
            *tx_len = base + written;
            Ok(())
        }
        Err(err) => Err(io::Error::other(format!("TLS close_notify failed: {err}"))),
    }
}

impl<C: UnbufferedTlsConn + Unpin> AsyncRead for UnbufferedTlsStream<C> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.tx_pos < this.tx_len
            && let Poll::Ready(Err(err)) = this.poll_flush_tx(cx)
        {
            return Poll::Ready(Err(err));
        }
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.copy_plain_into(dst) > 0 {
            return Poll::Ready(Ok(()));
        }

        let start_filled = dst.filled().len();
        loop {
            let mut need_transmit = false;
            let mut need_socket_read = false;
            let mut eof = false;

            let discard = {
                let UnbufferedStatus { discard, state } =
                    this.conn.process_records(&mut this.rx_buf[this.rx_pos..]);
                let mut total_discard = discard;
                match state {
                    Ok(ConnectionState::ReadTraffic(mut traffic)) => {
                        while let Some(record) = traffic.next_record() {
                            let record = match record {
                                Ok(record) => record,
                                Err(err) => {
                                    this.advance_rx(total_discard);
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        err,
                                    )));
                                }
                            };
                            total_discard += record.discard;
                            let payload = record.payload;
                            let direct = payload.len().min(dst.remaining());
                            if direct > 0 {
                                dst.put_slice(&payload[..direct]);
                            }
                            if direct < payload.len() {
                                this.plain_buf.extend_from_slice(&payload[direct..]);
                            }
                        }
                    }
                    Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                        if let Err(err) =
                            encode_into_tx(&mut enc, &mut this.tx_buf, &mut this.tx_len)
                        {
                            this.advance_rx(total_discard);
                            return Poll::Ready(Err(err));
                        }
                    }
                    Ok(ConnectionState::TransmitTlsData(_)) => {
                        need_transmit = true;
                    }
                    Ok(ConnectionState::PeerClosed | ConnectionState::Closed) => {
                        this.peer_closed = true;
                        eof = true;
                    }
                    Ok(
                        ConnectionState::WriteTraffic(_)
                        | ConnectionState::BlockedHandshake
                        | ConnectionState::ReadEarlyData(_),
                    ) => {
                        need_socket_read = true;
                    }
                    Err(err) => {
                        this.advance_rx(total_discard);
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, err)));
                    }
                    Ok(_) => {
                        this.advance_rx(total_discard);
                        return Poll::Ready(Err(io::Error::other("unsupported TLS read state")));
                    }
                }
                total_discard
            };
            this.advance_rx(discard);

            if need_transmit {
                match this.poll_flush_tx(cx) {
                    Poll::Ready(Ok(())) => {
                        let UnbufferedStatus { discard, state } =
                            this.conn.process_records(&mut this.rx_buf[this.rx_pos..]);
                        if let Ok(ConnectionState::TransmitTlsData(tx)) = state {
                            tx.done();
                        }
                        this.advance_rx(discard);
                        continue;
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => {
                        if dst.filled().len() > start_filled {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Pending;
                    }
                }
            }

            if dst.filled().len() > start_filled {
                return Poll::Ready(Ok(()));
            }
            if eof || this.peer_closed {
                return Poll::Ready(Ok(()));
            }

            if need_socket_read {
                match this.poll_read_socket_into_rx(cx) {
                    Poll::Ready(Ok(0)) => {
                        if this.rx_pos >= this.rx_buf.len() {
                            this.peer_closed = true;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "TLS peer closed mid-record",
                        )));
                    }
                    Poll::Ready(Ok(_)) => continue,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
    }
}

impl<C: UnbufferedTlsConn + Unpin> UnbufferedTlsStream<C> {
    fn poll_write_slices(
        &mut self,
        cx: &mut Context<'_>,
        slices: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.tx_pos < self.tx_len {
            match self.poll_flush_tx(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }

        let total_input: usize = slices.iter().map(|s| s.len()).sum();
        if total_input == 0 {
            return Poll::Ready(Ok(0));
        }

        loop {
            let mut need_transmit = false;
            let mut encrypted_plaintext = 0_usize;

            let discard = {
                let UnbufferedStatus { discard, state } = self.conn.process_records(&mut []);
                let mut total_discard = discard;
                match state {
                    Ok(ConnectionState::WriteTraffic(mut wt)) => {
                        let mut budget = TLS_TX_CAPACITY;
                        for slice in slices {
                            let mut bytes: &[u8] = slice;
                            while !bytes.is_empty() && budget > 0 {
                                let take = bytes.len().min(MAX_TLS_PLAINTEXT_RECORD).min(budget);
                                if let Err(err) = encrypt_into_tx(
                                    &mut wt,
                                    &bytes[..take],
                                    &mut self.tx_buf,
                                    &mut self.tx_len,
                                ) {
                                    return Poll::Ready(Err(err));
                                }
                                bytes = &bytes[take..];
                                encrypted_plaintext += take;
                                budget -= take;
                            }
                            if budget == 0 {
                                break;
                            }
                        }
                    }
                    Ok(ConnectionState::ReadTraffic(mut traffic)) => {
                        while let Some(record) = traffic.next_record() {
                            let record = match record {
                                Ok(record) => record,
                                Err(err) => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        err,
                                    )));
                                }
                            };
                            total_discard += record.discard;
                            self.plain_buf.extend_from_slice(record.payload);
                        }
                    }
                    Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                        if let Err(err) =
                            encode_into_tx(&mut enc, &mut self.tx_buf, &mut self.tx_len)
                        {
                            return Poll::Ready(Err(err));
                        }
                    }
                    Ok(ConnectionState::TransmitTlsData(_)) => {
                        need_transmit = true;
                    }
                    Ok(ConnectionState::Closed) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "TLS connection is closed",
                        )));
                    }
                    Ok(ConnectionState::PeerClosed) => {
                        self.peer_closed = true;
                    }
                    Ok(ConnectionState::BlockedHandshake | ConnectionState::ReadEarlyData(_)) => {
                        return Poll::Ready(Err(io::Error::other(
                            "TLS handshake incomplete during write",
                        )));
                    }
                    Err(err) => {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, err)));
                    }
                    Ok(_) => {
                        return Poll::Ready(Err(io::Error::other("unsupported TLS write state")));
                    }
                }
                total_discard
            };
            debug_assert_eq!(discard, 0);

            if need_transmit {
                match self.poll_flush_tx(cx) {
                    Poll::Ready(Ok(())) => {
                        let UnbufferedStatus { state, .. } = self.conn.process_records(&mut []);
                        if let Ok(ConnectionState::TransmitTlsData(tx)) = state {
                            tx.done();
                        }
                        continue;
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            if encrypted_plaintext > 0 {
                if let Err(err) = self.try_write_tx_once(cx) {
                    return Poll::Ready(Err(err));
                }
                return Poll::Ready(Ok(encrypted_plaintext));
            }
        }
    }
}

impl<C: UnbufferedTlsConn + Unpin> AsyncWrite for UnbufferedTlsStream<C> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let slice = [IoSlice::new(buf)];
        self.get_mut().poll_write_slices(cx, &slice)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_write_slices(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_tx(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.io).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.sent_close_notify {
            match this.poll_flush_tx(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
            let UnbufferedStatus { state, .. } = this.conn.process_records(&mut []);
            if let Ok(ConnectionState::WriteTraffic(mut wt)) = state {
                let _ = queue_close_notify_into_tx(&mut wt, &mut this.tx_buf, &mut this.tx_len);
            }
            this.sent_close_notify = true;
        }
        match this.poll_flush_tx(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.io).poll_shutdown(cx),
            other => other,
        }
    }
}

/// Validated client TLS configuration shared across connections.
#[derive(Debug, Clone)]
pub struct ClientTlsConfig {
    pub config: Arc<ClientConfig>,
    pub server_name: ServerName<'static>,
}

/// Validates server TLS flags without performing filesystem I/O.
pub fn validate_server_tls_args(
    tls_cert: Option<&Path>,
    tls_key: Option<&Path>,
    tls_self_signed: bool,
) -> io::Result<()> {
    match (tls_cert, tls_key, tls_self_signed) {
        (Some(_), None, _) | (None, Some(_), _) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--tls-cert and --tls-key must be specified together",
        )),
        (Some(_), Some(_), true) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--tls-self-signed cannot be combined with --tls-cert or --tls-key",
        )),
        _ => Ok(()),
    }
}

/// Builds a pure-Rust (`rustls` + `ring`) TLS acceptor when server TLS is enabled.
pub fn build_server_tls_acceptor(
    listen: SocketAddr,
    tls_cert: Option<&Path>,
    tls_key: Option<&Path>,
    tls_self_signed: bool,
) -> io::Result<Option<TlsAcceptor>> {
    validate_server_tls_args(tls_cert, tls_key, tls_self_signed)?;

    let (certs, key) = match (tls_cert, tls_key, tls_self_signed) {
        (Some(cert_path), Some(key_path), false) => load_cert_and_key(cert_path, key_path)?,
        (None, None, true) => generate_self_signed_cert_and_key(listen)?,
        (None, None, false) => return Ok(None),
        _ => unreachable!("validated above"),
    };

    let config = ServerConfig::builder_with_provider(ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|err| io::Error::other(format!("failed to configure TLS versions: {err}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid TLS certificate or private key: {err}"),
            )
        })?;

    Ok(Some(TlsAcceptor {
        config: Arc::new(config),
    }))
}

/// Validates client TLS flags before opening any network sockets.
pub fn validate_client_tls_args(
    tls: bool,
    tls_insecure: bool,
    tls_ca: Option<&Path>,
    tls_server_name: Option<&str>,
) -> io::Result<()> {
    if !tls && (tls_insecure || tls_ca.is_some() || tls_server_name.is_some()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--tls-insecure, --tls-ca, and --tls-server-name require --tls",
        ));
    }
    if tls_insecure && tls_ca.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--tls-insecure and --tls-ca are mutually exclusive",
        ));
    }
    if let Some(name) = tls_server_name {
        parse_server_name(name)?;
    }
    Ok(())
}

/// Builds a pure-Rust (`rustls` + `ring`) client TLS configuration when `--tls` is enabled.
pub fn build_client_tls_config(
    connect: SocketAddr,
    tls: bool,
    tls_insecure: bool,
    tls_ca: Option<&Path>,
    tls_server_name: Option<&str>,
) -> io::Result<Option<ClientTlsConfig>> {
    validate_client_tls_args(tls, tls_insecure, tls_ca, tls_server_name)?;
    if !tls {
        return Ok(None);
    }

    let provider = ring_crypto_provider();
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|err| io::Error::other(format!("failed to configure TLS versions: {err}")))?;

    let config = if tls_insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifyServerCert::new(&provider)))
            .with_no_client_auth()
    } else if let Some(ca_path) = tls_ca {
        let roots = load_ca_store(ca_path)?;
        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        let roots = load_default_roots();
        builder.with_root_certificates(roots).with_no_client_auth()
    };

    let server_name = match tls_server_name {
        Some(name) => parse_server_name(name)?,
        None => ServerName::from(connect.ip()),
    };

    Ok(Some(ClientTlsConfig {
        config: Arc::new(config),
        server_name,
    }))
}

// Pure-Rust `ring` is explicitly selected to avoid C TLS dependencies (`aws-lc-rs`).
#[allow(deprecated)]
fn ring_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(ring_provider::default_provider())
}

fn parse_server_name(name: &str) -> io::Result<ServerName<'static>> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TLS server name must not be empty",
        ));
    }
    ServerName::try_from(trimmed.to_owned()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid TLS server name: {name}"),
        )
    })
}

fn generate_self_signed_cert_and_key(
    listen: SocketAddr,
) -> io::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let mut subject_alt_names = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    let listen_ip = listen.ip().to_string();
    if !subject_alt_names.contains(&listen_ip) {
        subject_alt_names.push(listen_ip);
    }

    let certified = rcgen::generate_simple_self_signed(subject_alt_names).map_err(|err| {
        io::Error::other(format!(
            "failed to generate self-signed TLS certificate: {err}"
        ))
    })?;
    let cert_der = certified.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    Ok((vec![cert_der], key_der))
}

fn load_cert_and_key(
    cert_path: &Path,
    key_path: &Path,
) -> io::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let certs = load_pem_certs(cert_path, "TLS certificate")?;
    let key = PrivateKeyDer::from_pem_file(key_path).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "failed to load TLS private key from {}: {err}",
                key_path.display()
            ),
        )
    })?;
    Ok((certs, key))
}

fn load_pem_certs(path: &Path, label: &str) -> io::Result<Vec<CertificateDer<'static>>> {
    let iter = CertificateDer::pem_file_iter(path).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("failed to read {label} from {}: {err}", path.display()),
        )
    })?;
    let mut certs = Vec::new();
    for item in iter {
        let cert = item.map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid PEM {label} in {}: {err}", path.display()),
            )
        })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("no certificates found in {}", path.display()),
        ));
    }
    Ok(certs)
}

fn load_ca_store(ca_path: &Path) -> io::Result<RootCertStore> {
    let certs = load_pem_certs(ca_path, "TLS CA certificate")?;
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots.add(cert).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid CA certificate in {}: {err}", ca_path.display()),
            )
        })?;
    }
    Ok(roots)
}

fn load_default_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

/// Skips certificate chain and hostname checks when `--tls-insecure` is requested,
/// while still checking handshake signatures against the peer's presented key.
#[derive(Debug)]
struct NoVerifyServerCert {
    supported: WebPkiSupportedAlgorithms,
}

impl NoVerifyServerCert {
    fn new(provider: &CryptoProvider) -> Self {
        Self {
            supported: provider.signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for NoVerifyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}
