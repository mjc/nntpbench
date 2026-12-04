use std::future::Future;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use arrayvec::ArrayVec;
use tokio::io::AsyncWrite;
use tokio::time::{self, Instant, Sleep};

const BITS_PER_BYTE: f64 = 8.0;
const MEGABIT: f64 = 1_000_000.0;
const BYTES_PER_SEC_PER_MBPS: f64 = MEGABIT / BITS_PER_BYTE;
const DEFAULT_MAX_BURST_NS: u64 = 2_000_000;
const MIN_PACE_SLEEP_NS: u64 = 1_000_000;
const MAX_PACED_VECTORED_SLICES: usize = 32;

/// Validates WAN simulation CLI options before starting the server.
pub fn validate_wan_args(
    max_mbps: Option<f64>,
    per_conn_mbps: Option<f64>,
    miss_rate: f64,
) -> io::Result<()> {
    validate_rate_mbps("--max-mbps", max_mbps)?;
    validate_rate_mbps("--per-conn-mbps", per_conn_mbps)?;
    if !miss_rate.is_finite() || !(0.0..=1.0).contains(&miss_rate) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--miss-rate must be a finite value between 0.0 and 1.0",
        ));
    }
    Ok(())
}

fn validate_rate_mbps(flag: &str, rate_mbps: Option<f64>) -> io::Result<()> {
    let Some(mbps) = rate_mbps else {
        return Ok(());
    };
    if !mbps.is_finite() || mbps <= 0.0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{flag} must be a finite number greater than zero"),
        ));
    }
    let bytes_per_sec = mbps * BYTES_PER_SEC_PER_MBPS;
    if !bytes_per_sec.is_finite() || bytes_per_sec <= 0.0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{flag} is outside the representable rate range"),
        ));
    }
    Ok(())
}

/// Fast per-session SplitMix64 PRNG for jitter and completion miss simulation.
#[derive(Debug, Clone)]
pub struct SessionRng {
    state: u64,
}

impl SessionRng {
    pub fn new(seed: u64) -> Self {
        let mut rng = Self {
            state: seed ^ 0x9e37_79b9_7f4a_7c15,
        };
        let _ = rng.next_u64();
        rng
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_unit_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 * (1.0 / ((1_u64 << 53) as f64))
    }

    pub fn should_miss(&mut self, miss_rate: f64) -> bool {
        if miss_rate <= 0.0 {
            false
        } else if miss_rate >= 1.0 {
            true
        } else {
            self.next_unit_f64() < miss_rate
        }
    }

    pub fn response_delay(&mut self, base_ms: u64, jitter_ms: u64) -> Duration {
        let extra = if jitter_ms == 0 {
            0
        } else {
            (u128::from(self.next_u64()) % (u128::from(jitter_ms) + 1)) as u64
        };
        Duration::from_millis(base_ms.saturating_add(extra))
    }
}

/// Lock-free virtual-clock egress pacer shared across one or many connections.
#[derive(Debug)]
pub struct BandwidthBucket {
    epoch: Instant,
    next_free_ns: AtomicU64,
    bytes_per_sec: f64,
    max_burst_ns: u64,
}

impl BandwidthBucket {
    pub fn from_mbps(mbps: f64) -> Self {
        Self {
            epoch: Instant::now(),
            next_free_ns: AtomicU64::new(0),
            bytes_per_sec: mbps * BYTES_PER_SEC_PER_MBPS,
            max_burst_ns: DEFAULT_MAX_BURST_NS,
        }
    }

    fn reserve_deadline(&self, bytes: usize) -> Option<Instant> {
        if bytes == 0 {
            return None;
        }
        let now = Instant::now();
        let now_ns =
            u64::try_from(now.saturating_duration_since(self.epoch).as_nanos()).unwrap_or(u64::MAX);
        let cost_ns = ((bytes as f64) * 1_000_000_000.0 / self.bytes_per_sec)
            .round()
            .max(1.0) as u64;
        let earliest_ns = now_ns.saturating_sub(self.max_burst_ns);

        let mut prev = self.next_free_ns.load(Ordering::Relaxed);
        let start_ns = loop {
            let start = prev.max(earliest_ns);
            let next = start.saturating_add(cost_ns);
            match self.next_free_ns.compare_exchange_weak(
                prev,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break start,
                Err(actual) => prev = actual,
            }
        };

        let wait_ns = start_ns.saturating_sub(now_ns);
        if wait_ns >= MIN_PACE_SLEEP_NS {
            self.epoch.checked_add(Duration::from_nanos(start_ns))
        } else {
            None
        }
    }
}

/// Chooses a write chunk size (~2 ms of payload at the tightest active limit) so
/// large responses pace smoothly without excessive timer overhead.
pub fn pacing_chunk_bytes(max_mbps: Option<f64>, per_conn_mbps: Option<f64>) -> usize {
    let mbps = match (max_mbps, per_conn_mbps) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) | (None, Some(a)) => a,
        (None, None) => return usize::MAX,
    };
    let bytes_per_sec = mbps * BYTES_PER_SEC_PER_MBPS;
    let target = (bytes_per_sec * 0.002) as usize;
    target.clamp(1024, 64 * 1024)
}

#[derive(Debug, Clone, Copy)]
enum PaceState {
    Idle,
    WaitingPerConn(usize),
    ReadyToAggregate(usize),
    WaitingAggregate(usize),
    ReadyToWrite(usize),
}

/// AsyncWrite wrapper that enforces per-connection and aggregate egress limits.
pub struct PacedWriter<W> {
    inner: W,
    aggregate: Option<Arc<BandwidthBucket>>,
    per_conn: Option<BandwidthBucket>,
    chunk_bytes: usize,
    state: PaceState,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl<W> PacedWriter<W> {
    pub fn new(
        inner: W,
        aggregate: Option<Arc<BandwidthBucket>>,
        per_conn_mbps: Option<f64>,
        chunk_bytes: usize,
    ) -> Self {
        Self {
            inner,
            aggregate,
            per_conn: per_conn_mbps.map(BandwidthBucket::from_mbps),
            chunk_bytes: chunk_bytes.max(1),
            state: PaceState::Idle,
            sleep: None,
        }
    }

    fn arm_sleep(&mut self, deadline: Instant) {
        match &mut self.sleep {
            Some(sleep) => sleep.as_mut().reset(deadline),
            None => self.sleep = Some(Box::pin(time::sleep_until(deadline))),
        }
    }

    fn poll_advance_pacing(&mut self, cx: &mut Context<'_>, requested_len: usize) -> Poll<usize> {
        loop {
            match self.state {
                PaceState::Idle => {
                    if requested_len == 0 {
                        return Poll::Ready(0);
                    }
                    let chunk_len = requested_len.min(self.chunk_bytes);
                    if let Some(per_conn) = &self.per_conn
                        && let Some(deadline) = per_conn.reserve_deadline(chunk_len)
                    {
                        self.arm_sleep(deadline);
                        self.state = PaceState::WaitingPerConn(chunk_len);
                        continue;
                    }
                    self.state = PaceState::ReadyToAggregate(chunk_len);
                }
                PaceState::WaitingPerConn(chunk_len) => {
                    let sleep = self.sleep.as_mut().expect("sleep armed for WaitingPerConn");
                    match sleep.as_mut().poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(()) => self.state = PaceState::ReadyToAggregate(chunk_len),
                    }
                }
                PaceState::ReadyToAggregate(chunk_len) => {
                    if let Some(aggregate) = &self.aggregate
                        && let Some(deadline) = aggregate.reserve_deadline(chunk_len)
                    {
                        self.arm_sleep(deadline);
                        self.state = PaceState::WaitingAggregate(chunk_len);
                        continue;
                    }
                    self.state = PaceState::ReadyToWrite(chunk_len);
                }
                PaceState::WaitingAggregate(chunk_len) => {
                    let sleep = self
                        .sleep
                        .as_mut()
                        .expect("sleep armed for WaitingAggregate");
                    match sleep.as_mut().poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(()) => self.state = PaceState::ReadyToWrite(chunk_len),
                    }
                }
                PaceState::ReadyToWrite(allowed) => return Poll::Ready(allowed),
            }
        }
    }

    fn finish_write(&mut self, allowed: usize, written: usize) {
        if written >= allowed || written == 0 {
            self.state = PaceState::Idle;
        } else {
            self.state = PaceState::ReadyToWrite(allowed - written);
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for PacedWriter<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let allowed = match self.poll_advance_pacing(cx, buf.len()) {
            Poll::Ready(allowed) => allowed,
            Poll::Pending => return Poll::Pending,
        };
        let to_write = buf.len().min(allowed);
        match Pin::new(&mut self.inner).poll_write(cx, &buf[..to_write]) {
            Poll::Ready(Ok(written)) => {
                self.finish_write(allowed, written);
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Err(err)) => {
                self.state = PaceState::Idle;
                Poll::Ready(Err(err))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let total_len: usize = bufs.iter().map(|slice| slice.len()).sum();
        if total_len == 0 {
            return Poll::Ready(Ok(0));
        }

        let allowed = match self.poll_advance_pacing(cx, total_len) {
            Poll::Ready(allowed) => allowed,
            Poll::Pending => return Poll::Pending,
        };

        let result = if !self.inner.is_write_vectored() {
            let first = bufs
                .iter()
                .find(|slice| !slice.is_empty())
                .map_or(&[][..], |slice| &slice[..]);
            let to_write = first.len().min(allowed);
            Pin::new(&mut self.inner).poll_write(cx, &first[..to_write])
        } else {
            let mut remaining = allowed;
            let mut capped = ArrayVec::<IoSlice<'_>, MAX_PACED_VECTORED_SLICES>::new();
            for slice in bufs {
                if slice.is_empty() {
                    continue;
                }
                if remaining == 0 || capped.is_full() {
                    break;
                }
                let take = slice.len().min(remaining);
                capped.push(IoSlice::new(&slice[..take]));
                remaining -= take;
            }
            Pin::new(&mut self.inner).poll_write_vectored(cx, capped.as_slice())
        };

        match result {
            Poll::Ready(Ok(written)) => {
                self.finish_write(allowed, written);
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Err(err)) => {
                self.state = PaceState::Idle;
                Poll::Ready(Err(err))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
