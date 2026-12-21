use std::io::{self, IoSlice};
use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::Mutex;
use std::task::{Context, Poll};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientConnectionData, UnbufferedClientConnection};
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, ring as ring_provider, verify_tls12_signature,
    verify_tls13_signature,
};
#[cfg(target_os = "linux")]
use rustls::kernel::KernelConnection;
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
#[cfg(target_os = "linux")]
use rustls::{ConnectionTrafficSecrets, ExtractedSecrets, ProtocolVersion};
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
    /// Accepts a TLS connection using `UnbufferedServerConnection`, optionally
    /// upgrading to Linux kTLS when `NNTPBENCH_KTLS=1` is set and the kernel
    /// supports it.
    pub async fn accept(&self, stream: TcpStream) -> io::Result<ServerTlsStream> {
        let conn = UnbufferedServerConnection::new(Arc::clone(&self.config))
            .map_err(|err| io::Error::other(format!("failed to create TLS server state: {err}")))?;
        let mut tls = UnbufferedTlsStream::new(stream, conn);
        tls.complete_handshake().await?;
        #[cfg(target_os = "linux")]
        if ktls::ktls_env_enabled() {
            return match tls.try_into_ktls()? {
                Ok(ktls) => Ok(ServerTlsStream::Ktls(Box::new(ktls))),
                Err(unbuf) => Ok(ServerTlsStream::Unbuffered(Box::new(unbuf))),
            };
        }
        Ok(ServerTlsStream::Unbuffered(Box::new(tls)))
    }
}

/// Client TLS stream (Linux kTLS when available, otherwise `rustls::unbuffered`).
pub enum ClientTlsStream {
    #[cfg(target_os = "linux")]
    Ktls(Box<KtlsStream<ClientConnectionData>>),
    Unbuffered(Box<UnbufferedTlsStream<UnbufferedClientConnection>>),
}

impl ClientTlsStream {
    /// Returns whether this connection is offloaded to Linux kTLS.
    pub fn is_ktls(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            matches!(self, Self::Ktls(_))
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }
}

/// Server TLS stream (Linux kTLS when available, otherwise `rustls::unbuffered`).
pub enum ServerTlsStream {
    #[cfg(target_os = "linux")]
    Ktls(Box<KtlsStream<ServerConnectionData>>),
    Unbuffered(Box<UnbufferedTlsStream<UnbufferedServerConnection>>),
}

impl ServerTlsStream {
    /// Returns whether this connection is offloaded to Linux kTLS.
    pub fn is_ktls(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            matches!(self, Self::Ktls(_))
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }
}

/// Connects a client TLS session using `UnbufferedClientConnection`,
/// optionally upgrading to Linux kTLS when `NNTPBENCH_KTLS=1` is set and the
/// kernel supports it.
pub async fn connect_client_tls(
    stream: TcpStream,
    tls: &ClientTlsConfig,
) -> io::Result<ClientTlsStream> {
    let conn = UnbufferedClientConnection::new(Arc::clone(&tls.config), tls.server_name.clone())
        .map_err(|err| io::Error::other(format!("failed to create TLS client state: {err}")))?;
    let mut tls_stream = UnbufferedTlsStream::new(stream, conn);
    tls_stream.complete_handshake().await?;
    #[cfg(target_os = "linux")]
    if ktls::ktls_env_enabled() {
        return match tls_stream.try_into_ktls()? {
            Ok(ktls) => Ok(ClientTlsStream::Ktls(Box::new(ktls))),
            Err(unbuf) => Ok(ClientTlsStream::Unbuffered(Box::new(unbuf))),
        };
    }
    Ok(ClientTlsStream::Unbuffered(Box::new(tls_stream)))
}

impl AsyncRead for ClientTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            #[cfg(target_os = "linux")]
            Self::Ktls(stream) => Pin::new(stream.as_mut()).poll_read(cx, dst),
            Self::Unbuffered(stream) => Pin::new(stream.as_mut()).poll_read(cx, dst),
        }
    }
}

impl AsyncWrite for ClientTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            #[cfg(target_os = "linux")]
            Self::Ktls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
            Self::Unbuffered(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            #[cfg(target_os = "linux")]
            Self::Ktls(stream) => Pin::new(stream.as_mut()).poll_write_vectored(cx, bufs),
            Self::Unbuffered(stream) => Pin::new(stream.as_mut()).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            #[cfg(target_os = "linux")]
            Self::Ktls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            Self::Unbuffered(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            #[cfg(target_os = "linux")]
            Self::Ktls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            Self::Unbuffered(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

pub trait UnbufferedTlsConn: Sized {
    type Data;

    fn process_records<'c, 'i>(
        &'c mut self,
        incoming_tls: &'i mut [u8],
    ) -> UnbufferedStatus<'c, 'i, Self::Data>;

    #[cfg(target_os = "linux")]
    fn into_kernel_connection(
        self,
    ) -> Result<(ExtractedSecrets, KernelConnection<Self::Data>), RustlsError>;
}

impl UnbufferedTlsConn for UnbufferedClientConnection {
    type Data = ClientConnectionData;

    fn process_records<'c, 'i>(
        &'c mut self,
        incoming_tls: &'i mut [u8],
    ) -> UnbufferedStatus<'c, 'i, Self::Data> {
        self.process_tls_records(incoming_tls)
    }

    #[cfg(target_os = "linux")]
    fn into_kernel_connection(
        self,
    ) -> Result<(ExtractedSecrets, KernelConnection<Self::Data>), RustlsError> {
        self.dangerous_into_kernel_connection()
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

    #[cfg(target_os = "linux")]
    fn into_kernel_connection(
        self,
    ) -> Result<(ExtractedSecrets, KernelConnection<Self::Data>), RustlsError> {
        self.dangerous_into_kernel_connection()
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

#[cfg(target_os = "linux")]
mod ktls {
    use super::*;

    const TLS_TX: libc::c_int = 1;
    const TLS_RX: libc::c_int = 2;
    const TLS_TX_ZEROCOPY_RO: libc::c_int = 3;
    const TLS_RX_EXPECT_NO_PAD: libc::c_int = 4;
    const TLS_SET_RECORD_TYPE: libc::c_int = 1;
    const TLS_GET_RECORD_TYPE: libc::c_int = 2;

    const TLS_1_2_VERSION: u16 = 0x0303;
    const TLS_1_3_VERSION: u16 = 0x0304;

    const TLS_CIPHER_AES_GCM_128: u16 = 51;
    const TLS_CIPHER_AES_GCM_256: u16 = 52;
    const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

    const TLS_RECORD_TYPE_ALERT: u8 = 21;
    const TLS_RECORD_TYPE_HANDSHAKE: u8 = 22;
    const TLS_RECORD_TYPE_DATA: u8 = 23;
    const TLS_HANDSHAKE_NEW_SESSION_TICKET: u8 = 4;
    const TLS_HANDSHAKE_KEY_UPDATE: u8 = 24;
    const TLS_ALERT_WARNING: u8 = 1;
    const TLS_ALERT_CLOSE_NOTIFY: u8 = 0;

    #[repr(C)]
    struct TlsCryptoInfo {
        version: u16,
        cipher_type: u16,
    }

    #[repr(C)]
    struct Tls12CryptoInfoAesGcm128 {
        info: TlsCryptoInfo,
        iv: [u8; 8],
        key: [u8; 16],
        salt: [u8; 4],
        rec_seq: [u8; 8],
    }

    #[repr(C)]
    struct Tls12CryptoInfoAesGcm256 {
        info: TlsCryptoInfo,
        iv: [u8; 8],
        key: [u8; 32],
        salt: [u8; 4],
        rec_seq: [u8; 8],
    }

    #[repr(C)]
    struct Tls12CryptoInfoChacha20Poly1305 {
        info: TlsCryptoInfo,
        iv: [u8; 12],
        key: [u8; 32],
        rec_seq: [u8; 8],
    }

    #[repr(C, align(8))]
    struct ControlMsgBuf([u8; 64]);

    pub trait KtlsData: Sized {
        fn handle_new_session_ticket(conn: &mut KernelConnection<Self>, payload: &[u8]);
    }

    impl KtlsData for ClientConnectionData {
        fn handle_new_session_ticket(conn: &mut KernelConnection<Self>, payload: &[u8]) {
            let _ = conn.handle_new_session_ticket(payload);
        }
    }

    impl KtlsData for ServerConnectionData {
        fn handle_new_session_ticket(_conn: &mut KernelConnection<Self>, _payload: &[u8]) {}
    }

    /// Linux kTLS-offloaded TCP stream established via `rustls`.
    pub struct KtlsStream<Data> {
        io: TcpStream,
        plain_buf: Vec<u8>,
        plain_pos: usize,
        peer_closed: bool,
        sent_close_notify: bool,
        version: u16,
        kernel_conn: Mutex<KernelConnection<Data>>,
    }

    /// Borrowed kTLS read half that avoids `tokio::io::split`'s `BiLock` mutex.
    pub struct KtlsReadHalf<'a, Data> {
        inner: tokio::net::tcp::ReadHalf<'a>,
        plain_buf: &'a mut Vec<u8>,
        plain_pos: &'a mut usize,
        peer_closed: &'a mut bool,
        version: u16,
        kernel_conn: &'a Mutex<KernelConnection<Data>>,
    }

    /// Borrowed kTLS write half that exposes `&TcpStream` for `sendfile()` and `TCP_CORK`.
    pub struct KtlsWriteHalf<'a> {
        inner: tokio::net::tcp::WriteHalf<'a>,
        sent_close_notify: &'a mut bool,
    }

    impl<Data> KtlsStream<Data> {
        /// Splits the kTLS stream into zero-lock borrowed halves backed by the raw `TcpStream`.
        pub fn split(&mut self) -> (KtlsReadHalf<'_, Data>, KtlsWriteHalf<'_>) {
            let (read_half, write_half) = self.io.split();
            (
                KtlsReadHalf {
                    inner: read_half,
                    plain_buf: &mut self.plain_buf,
                    plain_pos: &mut self.plain_pos,
                    peer_closed: &mut self.peer_closed,
                    version: self.version,
                    kernel_conn: &self.kernel_conn,
                },
                KtlsWriteHalf {
                    inner: write_half,
                    sent_close_notify: &mut self.sent_close_notify,
                },
            )
        }
    }

    impl KtlsWriteHalf<'_> {
        /// Returns the underlying kTLS-configured `TcpStream` for `TCP_CORK` and `sendfile()`.
        pub fn as_tcp_stream(&self) -> &TcpStream {
            self.inner.as_ref()
        }
    }

    pub(super) fn ktls_env_enabled() -> bool {
        std::env::var_os("NNTPBENCH_KTLS").is_some_and(|v| !v.is_empty() && v != "0")
    }

    impl<C> UnbufferedTlsStream<C>
    where
        C: UnbufferedTlsConn,
        C::Data: KtlsData,
    {
        #[cfg_attr(coverage_nightly, coverage(off))]
        pub(super) fn try_into_ktls(self) -> io::Result<Result<KtlsStream<C::Data>, Self>> {
            if self.rx_pos < self.rx_buf.len() || self.tx_pos < self.tx_len {
                return Ok(Err(self));
            }

            let fd = self.io.as_raw_fd();
            // SAFETY: `fd` is a valid TCP socket fd and `b"tls\0"` is a valid 4-byte NUL-terminated ULP name.
            let ulp_rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_ULP,
                    c"tls".as_ptr().cast(),
                    4,
                )
            };
            if ulp_rc != 0 {
                return Ok(Err(self));
            }

            let (secrets, kernel_conn) = self
                .conn
                .into_kernel_connection()
                .map_err(|err| io::Error::other(format!("failed to extract TLS secrets: {err}")))?;
            let version = match kernel_conn.protocol_version() {
                ProtocolVersion::TLSv1_3 => TLS_1_3_VERSION,
                ProtocolVersion::TLSv1_2 => TLS_1_2_VERSION,
                other => {
                    return Err(io::Error::other(format!(
                        "unsupported TLS version for kTLS: {other:?}"
                    )));
                }
            };

            install_ktls_secret(fd, TLS_TX, version, secrets.tx.0, &secrets.tx.1)?;
            install_ktls_secret(fd, TLS_RX, version, secrets.rx.0, &secrets.rx.1)?;

            let enable: libc::c_int = 1;
            // SAFETY: Optional Linux kTLS TX zero-copy hint for read-only `sendfile` pages.
            unsafe {
                let _ = libc::setsockopt(
                    fd,
                    libc::SOL_TLS,
                    TLS_TX_ZEROCOPY_RO,
                    (&raw const enable).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
            if version == TLS_1_3_VERSION {
                // SAFETY: Optional Linux kTLS 1.3 direct-to-userspace RX decryption hint.
                unsafe {
                    let _ = libc::setsockopt(
                        fd,
                        libc::SOL_TLS,
                        TLS_RX_EXPECT_NO_PAD,
                        (&raw const enable).cast(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                }
            }

            Ok(Ok(KtlsStream {
                io: self.io,
                plain_buf: self.plain_buf,
                plain_pos: self.plain_pos,
                peer_closed: self.peer_closed,
                sent_close_notify: self.sent_close_notify,
                version,
                kernel_conn: Mutex::new(kernel_conn),
            }))
        }
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn install_ktls_secret(
        fd: libc::c_int,
        direction: libc::c_int,
        version: u16,
        seq: u64,
        secrets: &ConnectionTrafficSecrets,
    ) -> io::Result<()> {
        let rec_seq = seq.to_be_bytes();
        let rc = match secrets {
            ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
                let iv_bytes = iv.as_ref();
                let key_bytes = key.as_ref();
                let mut crypto = Tls12CryptoInfoAesGcm128 {
                    info: TlsCryptoInfo {
                        version,
                        cipher_type: TLS_CIPHER_AES_GCM_128,
                    },
                    iv: [0; 8],
                    key: [0; 16],
                    salt: [0; 4],
                    rec_seq,
                };
                crypto.salt.copy_from_slice(&iv_bytes[..4]);
                crypto.iv.copy_from_slice(&iv_bytes[4..12]);
                crypto.key.copy_from_slice(key_bytes);
                // SAFETY: `crypto` matches Linux's `struct tls12_crypto_info_aes_gcm_128` ABI.
                unsafe {
                    libc::setsockopt(
                        fd,
                        libc::SOL_TLS,
                        direction,
                        (&raw const crypto).cast(),
                        std::mem::size_of::<Tls12CryptoInfoAesGcm128>() as libc::socklen_t,
                    )
                }
            }
            ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
                let iv_bytes = iv.as_ref();
                let key_bytes = key.as_ref();
                let mut crypto = Tls12CryptoInfoAesGcm256 {
                    info: TlsCryptoInfo {
                        version,
                        cipher_type: TLS_CIPHER_AES_GCM_256,
                    },
                    iv: [0; 8],
                    key: [0; 32],
                    salt: [0; 4],
                    rec_seq,
                };
                crypto.salt.copy_from_slice(&iv_bytes[..4]);
                crypto.iv.copy_from_slice(&iv_bytes[4..12]);
                crypto.key.copy_from_slice(key_bytes);
                // SAFETY: `crypto` matches Linux's `struct tls12_crypto_info_aes_gcm_256` ABI.
                unsafe {
                    libc::setsockopt(
                        fd,
                        libc::SOL_TLS,
                        direction,
                        (&raw const crypto).cast(),
                        std::mem::size_of::<Tls12CryptoInfoAesGcm256>() as libc::socklen_t,
                    )
                }
            }
            ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
                let mut crypto = Tls12CryptoInfoChacha20Poly1305 {
                    info: TlsCryptoInfo {
                        version,
                        cipher_type: TLS_CIPHER_CHACHA20_POLY1305,
                    },
                    iv: [0; 12],
                    key: [0; 32],
                    rec_seq,
                };
                crypto.iv.copy_from_slice(iv.as_ref());
                crypto.key.copy_from_slice(key.as_ref());
                // SAFETY: `crypto` matches Linux's `struct tls12_crypto_info_chacha20_poly1305` ABI.
                unsafe {
                    libc::setsockopt(
                        fd,
                        libc::SOL_TLS,
                        direction,
                        (&raw const crypto).cast(),
                        std::mem::size_of::<Tls12CryptoInfoChacha20Poly1305>() as libc::socklen_t,
                    )
                }
            }
            _ => {
                return Err(io::Error::other("unsupported cipher suite for Linux kTLS"));
            }
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn send_ktls_control_record(
        fd: libc::c_int,
        record_type: u8,
        payload: &[u8],
    ) -> io::Result<()> {
        let mut iov = libc::iovec {
            iov_base: payload.as_ptr().cast_mut().cast(),
            iov_len: payload.len(),
        };
        let mut cmsg_buf = ControlMsgBuf([0; 64]);
        // SAFETY: Zeroed `msghdr` with valid `iov` and aligned `cmsg_buf` for 1-byte `TLS_SET_RECORD_TYPE`.
        unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.0.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(1) as _;
            let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
            if cmsg.is_null() {
                return Err(io::Error::other("failed to build kTLS control message"));
            }
            (*cmsg).cmsg_level = libc::SOL_TLS;
            (*cmsg).cmsg_type = TLS_SET_RECORD_TYPE;
            (*cmsg).cmsg_len = libc::CMSG_LEN(1) as _;
            *libc::CMSG_DATA(cmsg) = record_type;
            let rc = libc::sendmsg(fd, &raw const msg, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL);
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn recv_ktls_control_record(fd: libc::c_int, buf: &mut [u8]) -> io::Result<(usize, u8)> {
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut cmsg_buf = ControlMsgBuf([0; 64]);
        loop {
            // SAFETY: Zeroed `msghdr` with valid `iov` and aligned `cmsg_buf`.
            let (n, record_type) = unsafe {
                let mut msg: libc::msghdr = std::mem::zeroed();
                msg.msg_iov = &raw mut iov;
                msg.msg_iovlen = 1;
                msg.msg_control = cmsg_buf.0.as_mut_ptr().cast();
                msg.msg_controllen = cmsg_buf.0.len() as _;
                let n = libc::recvmsg(fd, &raw mut msg, libc::MSG_DONTWAIT);
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                let mut record_type = TLS_RECORD_TYPE_DATA;
                let mut cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
                while !cmsg.is_null() {
                    if (*cmsg).cmsg_level == libc::SOL_TLS
                        && (*cmsg).cmsg_type == TLS_GET_RECORD_TYPE
                    {
                        record_type = *libc::CMSG_DATA(cmsg);
                        break;
                    }
                    cmsg = libc::CMSG_NXTHDR(&raw const msg, cmsg);
                }
                (n as usize, record_type)
            };
            return Ok((n, record_type));
        }
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn handle_ktls_handshake_record<Data: KtlsData>(
        fd: libc::c_int,
        version: u16,
        kernel_conn: &Mutex<KernelConnection<Data>>,
        mut data: &[u8],
    ) -> io::Result<()> {
        while data.len() >= 4 {
            let msg_type = data[0];
            let msg_len = ((data[1] as usize) << 16) | ((data[2] as usize) << 8) | data[3] as usize;
            let end = 4 + msg_len;
            if end > data.len() {
                break;
            }
            let body = &data[4..end];
            match msg_type {
                TLS_HANDSHAKE_NEW_SESSION_TICKET => {
                    if let Ok(mut conn) = kernel_conn.lock() {
                        Data::handle_new_session_ticket(&mut conn, body);
                    }
                }
                TLS_HANDSHAKE_KEY_UPDATE => {
                    let mut conn = kernel_conn
                        .lock()
                        .map_err(|_| io::Error::other("kTLS state lock poisoned"))?;
                    let (rx_seq, rx_secret) = conn.update_rx_secret().map_err(|err| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("kTLS RX key update failed: {err}"),
                        )
                    })?;
                    install_ktls_secret(fd, TLS_RX, version, rx_seq, &rx_secret)?;
                    if body.first() == Some(&1) {
                        send_ktls_control_record(
                            fd,
                            TLS_RECORD_TYPE_HANDSHAKE,
                            &[TLS_HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0],
                        )?;
                        let (tx_seq, tx_secret) = conn.update_tx_secret().map_err(|err| {
                            io::Error::other(format!("kTLS TX key update failed: {err}"))
                        })?;
                        install_ktls_secret(fd, TLS_TX, version, tx_seq, &tx_secret)?;
                    }
                }
                _ => {}
            }
            data = &data[end..];
        }
        Ok(())
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    #[allow(clippy::too_many_arguments)]
    fn poll_read_ktls_inner<R, Data>(
        reader: &mut R,
        fd: libc::c_int,
        plain_buf: &mut Vec<u8>,
        plain_pos: &mut usize,
        peer_closed: &mut bool,
        version: u16,
        kernel_conn: &Mutex<KernelConnection<Data>>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>>
    where
        R: AsyncRead + Unpin,
        Data: KtlsData,
    {
        if *plain_pos < plain_buf.len() {
            let available = plain_buf.len() - *plain_pos;
            let n = available.min(dst.remaining());
            dst.put_slice(&plain_buf[*plain_pos..*plain_pos + n]);
            *plain_pos += n;
            if *plain_pos >= plain_buf.len() {
                plain_buf.clear();
                *plain_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        if *peer_closed || dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            match Pin::new(&mut *reader).poll_read(cx, dst) {
                Poll::Ready(Ok(())) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) if err.raw_os_error() == Some(libc::EIO) => {
                    let mut ctrl_buf = [0_u8; 16 * 1024];
                    match recv_ktls_control_record(fd, &mut ctrl_buf) {
                        Ok((0, _)) => {
                            *peer_closed = true;
                            return Poll::Ready(Ok(()));
                        }
                        Ok((n, TLS_RECORD_TYPE_DATA)) => {
                            let direct = n.min(dst.remaining());
                            if direct > 0 {
                                dst.put_slice(&ctrl_buf[..direct]);
                            }
                            if direct < n {
                                plain_buf.extend_from_slice(&ctrl_buf[direct..n]);
                            }
                            return Poll::Ready(Ok(()));
                        }
                        Ok((n, TLS_RECORD_TYPE_ALERT)) => {
                            if n >= 2 && ctrl_buf[1] == TLS_ALERT_CLOSE_NOTIFY {
                                *peer_closed = true;
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "TLS alert received over kTLS",
                            )));
                        }
                        Ok((n, TLS_RECORD_TYPE_HANDSHAKE)) => {
                            handle_ktls_handshake_record(fd, version, kernel_conn, &ctrl_buf[..n])?;
                        }
                        Ok((_, _)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unexpected TLS record type over kTLS",
                            )));
                        }
                        Err(ctrl_err) if ctrl_err.kind() == io::ErrorKind::WouldBlock => {
                            continue;
                        }
                        Err(ctrl_err) => return Poll::Ready(Err(ctrl_err)),
                    }
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            }
        }
    }

    impl<Data: KtlsData + Unpin> AsyncRead for KtlsStream<Data> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            dst: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            let fd = this.io.as_raw_fd();
            poll_read_ktls_inner(
                &mut this.io,
                fd,
                &mut this.plain_buf,
                &mut this.plain_pos,
                &mut this.peer_closed,
                this.version,
                &this.kernel_conn,
                cx,
                dst,
            )
        }
    }

    impl<Data: Unpin> AsyncWrite for KtlsStream<Data> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().io).poll_write_vectored(cx, bufs)
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().io).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if !this.sent_close_notify {
                let _ = send_ktls_control_record(
                    this.io.as_raw_fd(),
                    TLS_RECORD_TYPE_ALERT,
                    &[TLS_ALERT_WARNING, TLS_ALERT_CLOSE_NOTIFY],
                );
                this.sent_close_notify = true;
            }
            Pin::new(&mut this.io).poll_shutdown(cx)
        }
    }

    impl<Data: KtlsData> AsyncRead for KtlsReadHalf<'_, Data> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            dst: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            let fd = this.inner.as_ref().as_raw_fd();
            poll_read_ktls_inner(
                &mut this.inner,
                fd,
                this.plain_buf,
                this.plain_pos,
                this.peer_closed,
                this.version,
                this.kernel_conn,
                cx,
                dst,
            )
        }
    }

    impl AsyncWrite for KtlsWriteHalf<'_> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if !*this.sent_close_notify {
                let _ = send_ktls_control_record(
                    this.inner.as_ref().as_raw_fd(),
                    TLS_RECORD_TYPE_ALERT,
                    &[TLS_ALERT_WARNING, TLS_ALERT_CLOSE_NOTIFY],
                );
                *this.sent_close_notify = true;
            }
            Pin::new(&mut this.inner).poll_shutdown(cx)
        }
    }
}

#[cfg(target_os = "linux")]
pub use ktls::{KtlsReadHalf, KtlsStream, KtlsWriteHalf};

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

    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut config = ServerConfig::builder_with_provider(ring_crypto_provider())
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
    #[cfg(target_os = "linux")]
    {
        config.enable_secret_extraction = true;
        config.send_tls13_tickets = 0;
    }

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

    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut config = if tls_insecure {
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
    #[cfg(target_os = "linux")]
    {
        config.enable_secret_extraction = true;
    }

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

#[cfg(all(test, target_os = "linux"))]
mod ktls_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn linux_tls_defaults_to_unbuffered_when_ktls_opt_in_is_unset() {
        if ktls::ktls_env_enabled() {
            return;
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let acceptor = build_server_tls_acceptor(addr, None, None, true)
            .expect("build server tls")
            .expect("server tls acceptor");
        let client_tls = build_client_tls_config(addr, true, true, None, None)
            .expect("build client tls")
            .expect("client tls config");

        let server_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.expect("accept");
            let stream = acceptor.accept(sock).await.expect("tls accept");
            assert!(
                !stream.is_ktls(),
                "expected userspace UnbufferedTlsStream by default"
            );
        });

        let sock = TcpStream::connect(addr).await.expect("connect");
        let client = connect_client_tls(sock, &client_tls)
            .await
            .expect("tls connect");
        assert!(
            !client.is_ktls(),
            "expected userspace UnbufferedTlsStream by default"
        );
        server_task.await.expect("server join");
    }

    #[tokio::test]
    async fn linux_ktls_activates_and_transfers_roundtrip_when_ulp_available() {
        let ulps =
            std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_ulp").unwrap_or_default();
        if !ulps.split_whitespace().any(|ulp| ulp == "tls") {
            return;
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let acceptor = build_server_tls_acceptor(addr, None, None, true)
            .expect("build server tls")
            .expect("server tls acceptor");
        let client_tls = build_client_tls_config(addr, true, true, None, None)
            .expect("build client tls")
            .expect("client tls config");

        let payload = vec![b'k'; 256 * 1024 + 17];
        let expected = payload.clone();

        let server_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.expect("accept");
            let conn = UnbufferedServerConnection::new(Arc::clone(&acceptor.config))
                .expect("server state");
            let mut tls = UnbufferedTlsStream::new(sock, conn);
            tls.complete_handshake().await.expect("server handshake");
            let mut ktls = tls
                .try_into_ktls()
                .expect("server ktls io")
                .ok()
                .expect("expected server kTLS offload");
            let (mut reader, mut writer) = ktls.split();
            let mut req = [0_u8; 4];
            reader.read_exact(&mut req).await.expect("read ping");
            assert_eq!(&req, b"PING");
            writer.write_all(&payload).await.expect("write payload");
            writer.shutdown().await.expect("shutdown server ktls");
            let mut eof = [0_u8; 1];
            assert_eq!(reader.read(&mut eof).await.expect("read eof"), 0);
        });

        let sock = TcpStream::connect(addr).await.expect("connect");
        let conn =
            UnbufferedClientConnection::new(Arc::clone(&client_tls.config), client_tls.server_name)
                .expect("client state");
        let mut tls = UnbufferedTlsStream::new(sock, conn);
        tls.complete_handshake().await.expect("client handshake");
        let mut client = tls
            .try_into_ktls()
            .expect("client ktls io")
            .ok()
            .expect("expected client kTLS offload");
        client.write_all(b"PING").await.expect("write ping");
        let mut received = Vec::new();
        client
            .read_to_end(&mut received)
            .await
            .expect("read payload to close_notify EOF");
        assert_eq!(received, expected);
        client.shutdown().await.expect("shutdown client ktls");

        server_task.await.expect("server join");
    }
}
