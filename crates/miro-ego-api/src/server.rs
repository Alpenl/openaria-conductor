//! Async `tokio` + `hyper` + `rustls` (TLS 1.2/1.3) `GatewayServer` with bounded TLS handshake
//! timeout, bounded connection concurrency, and graceful shutdown.

use crate::backend::GatewayBackend;
use crate::error::{ApiError, ApiResult};
use crate::middleware::{
    DEFAULT_REQUEST_BODY_TIMEOUT, GatewayRuntimeConfig, GatewayState, PeerIp,
    bucket_external_peer_ip, canonicalize_peer_ip,
};
use crate::router::build_router;
use crate::security::{SecurityPolicy, SecurityProfile, normalize_allowed_hosts};
use axum::Router;
use futures_util::task::AtomicWaker;
use hyper::body::{Body as HttpBody, Frame, Incoming, SizeHint};
use hyper::server::conn::http1;
use hyper::service::Service as HyperService;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::ServerConfig as RustlsServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::io::BufReader;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

/// Default reserved loopback (`127.0.0.1` / `::1`) connection slots immune to external exhaustion.
pub const DEFAULT_LOOPBACK_CONNECTIONS: usize = 16;
/// Default maximum concurrent connections admitted from any single non-loopback peer IP.
pub const DEFAULT_MAX_CONNECTIONS_PER_IP: usize = 16;
/// Strict HTTP/1.1 read buffer ceiling (16 KiB) preventing per-socket ~408 KiB header buffer DoS.
pub const MAX_HTTP1_BUF_SIZE: usize = 16 * 1024;
/// Minimum bytes that must be written within `write_stall_timeout` once socket backpressure
/// engages, preventing 1-byte slow-drip attacks from pinning downloads/leases indefinitely (`API-01`).
pub const DEFAULT_MIN_WRITE_STALL_PROGRESS_BYTES: usize = 64 * 1024;
/// Bounded default TCP `SO_SNDBUF` (256 KiB) keeping kernel socket send memory bounded while
/// preserving full LAN download throughput (`API-01`).
#[cfg(unix)]
pub const DEFAULT_TCP_SO_SNDBUF: libc::c_int = 256 * 1024;
/// Tighter TCP `SO_SNDBUF` (16 KiB) applied to long-lived SSE sockets so non-reading peers that
/// still ACK TCP packets hit userspace write backpressure promptly (`API-01`).
#[cfg(unix)]
pub const SSE_TCP_SO_SNDBUF: libc::c_int = 16 * 1024;

/// TLS 1.2+ server configuration using `rustls` with the pure-Rust/C `ring` crypto provider.
#[derive(Clone)]
pub struct TlsConfig {
    server_config: Arc<RustlsServerConfig>,
}

impl std::fmt::Debug for TlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsConfig").finish_non_exhaustive()
    }
}

impl TlsConfig {
    /// Construct a TLS 1.2 / 1.3 `TlsConfig` from PEM-encoded certificate chain and private key bytes.
    pub fn from_pem_bytes(cert_pem: &[u8], key_pem: &[u8]) -> ApiResult<Self> {
        let mut cert_reader = BufReader::new(cert_pem);
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| ApiError::bad_request(format!("invalid TLS certificate PEM: {err}")))?;
        if certs.is_empty() {
            return Err(ApiError::bad_request(
                "TLS certificate PEM contains no certificates",
            ));
        }

        let mut key_reader = BufReader::new(key_pem);
        let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
            .map_err(|err| ApiError::bad_request(format!("invalid TLS private key PEM: {err}")))?
            .ok_or_else(|| ApiError::bad_request("TLS private key PEM contains no private key"))?;

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = RustlsServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|err| ApiError::internal("tls_config_error", format!("{err}")))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|err| ApiError::bad_request(format!("TLS certificate/key mismatch: {err}")))?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];

        Ok(Self {
            server_config: Arc::new(config),
        })
    }

    /// Construct a TLS 1.2 / 1.3 `TlsConfig` from PEM files on disk.
    pub fn from_pem_files(cert_path: &Path, key_path: &Path) -> ApiResult<Self> {
        let cert_pem = std::fs::read(cert_path)
            .map_err(|err| ApiError::bad_request(format!("read TLS cert file: {err}")))?;
        let key_pem = std::fs::read(key_path)
            .map_err(|err| ApiError::bad_request(format!("read TLS key file: {err}")))?;
        Self::from_pem_bytes(&cert_pem, &key_pem)
    }

    pub fn acceptor(&self) -> TlsAcceptor {
        TlsAcceptor::from(Arc::clone(&self.server_config))
    }
}

/// Complete configuration for [`GatewayServer`].
#[derive(Debug, Clone)]
pub struct GatewayServerConfig {
    pub bind_addr: SocketAddr,
    pub allowed_hosts: Vec<String>,
    pub tls: Option<TlsConfig>,
    /// Explicit opt-in required to bind `SecurityProfile::Customer` without TLS (test-only).
    pub allow_insecure_customer_http: bool,
    pub tls_handshake_timeout: Duration,
    pub request_header_timeout: Duration,
    pub request_body_timeout: Duration,
    pub keep_alive_idle_timeout: Duration,
    pub write_stall_timeout: Duration,
    pub min_write_stall_progress_bytes: usize,
    pub max_connections: usize,
    pub max_loopback_connections: usize,
    pub max_connections_per_ip: usize,
    pub runtime: GatewayRuntimeConfig,
    pub shutdown_drain_timeout: Duration,
}

impl GatewayServerConfig {
    pub fn http(bind_addr: SocketAddr) -> Self {
        Self {
            bind_addr,
            allowed_hosts: Vec::new(),
            tls: None,
            allow_insecure_customer_http: false,
            tls_handshake_timeout: Duration::from_secs(10),
            request_header_timeout: Duration::from_secs(30),
            request_body_timeout: DEFAULT_REQUEST_BODY_TIMEOUT,
            keep_alive_idle_timeout: Duration::from_secs(15),
            write_stall_timeout: Duration::from_secs(30),
            min_write_stall_progress_bytes: DEFAULT_MIN_WRITE_STALL_PROGRESS_BYTES,
            max_connections: 64,
            max_loopback_connections: DEFAULT_LOOPBACK_CONNECTIONS,
            max_connections_per_ip: DEFAULT_MAX_CONNECTIONS_PER_IP,
            runtime: GatewayRuntimeConfig::default(),
            shutdown_drain_timeout: Duration::from_secs(5),
        }
    }

    pub fn https(bind_addr: SocketAddr, tls: TlsConfig) -> Self {
        let mut cfg = Self::http(bind_addr);
        cfg.tls = Some(tls);
        cfg.runtime.external_scheme = "https".to_owned();
        cfg
    }
}

/// Bound async HTTP / HTTPS gateway server ready to serve connections until a shutdown signal.
pub struct GatewayServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    router: Router,
    state: Arc<GatewayState>,
    tls_acceptor: Option<TlsAcceptor>,
    tls_handshake_timeout: Duration,
    request_header_timeout: Duration,
    keep_alive_idle_timeout: Duration,
    write_stall_timeout: Duration,
    min_write_stall_progress_bytes: usize,
    max_connections: usize,
    max_loopback_connections: usize,
    max_connections_per_ip: usize,
    shutdown_drain_timeout: Duration,
}

impl GatewayServer {
    /// Bind the TCP listener and assemble the complete Miro-Ego v1 router and TLS acceptor.
    pub async fn bind(
        config: GatewayServerConfig,
        backend: Arc<dyn GatewayBackend>,
        security: Arc<SecurityPolicy>,
    ) -> ApiResult<Self> {
        if security.profile() == SecurityProfile::Customer
            && config.tls.is_none()
            && !config.allow_insecure_customer_http
        {
            return Err(ApiError::bad_request(
                "customer security profile requires TLS unless allow_insecure_customer_http is explicitly enabled",
            ));
        }

        let listener = TcpListener::bind(config.bind_addr).await.map_err(|err| {
            ApiError::internal("bind_failed", format!("bind {}: {err}", config.bind_addr))
        })?;
        let local_addr = listener
            .local_addr()
            .map_err(|err| ApiError::internal("bind_failed", format!("local_addr: {err}")))?;

        let listen_host = local_addr.ip().to_string();
        let allowed_hosts = normalize_allowed_hosts(&listen_host, &config.allowed_hosts);
        let mut runtime = config.runtime;
        if config.tls.is_some() {
            runtime.external_scheme = "https".to_owned();
        }
        if config.request_body_timeout != DEFAULT_REQUEST_BODY_TIMEOUT
            || runtime.request_body_timeout == DEFAULT_REQUEST_BODY_TIMEOUT
        {
            runtime.request_body_timeout =
                config.request_body_timeout.max(Duration::from_millis(20));
        }
        let state = GatewayState::new(backend, security, allowed_hosts, runtime);
        let router = build_router(Arc::clone(&state));
        let tls_acceptor = config.tls.as_ref().map(TlsConfig::acceptor);
        let max_connections = config.max_connections.max(1);
        let max_loopback_connections = config.max_loopback_connections.min(max_connections).max(1);
        let max_connections_per_ip = config.max_connections_per_ip.min(max_connections).max(1);

        Ok(Self {
            listener,
            local_addr,
            router,
            state,
            tls_acceptor,
            tls_handshake_timeout: config.tls_handshake_timeout.max(Duration::from_millis(50)),
            request_header_timeout: config
                .request_header_timeout
                .max(Duration::from_millis(100)),
            keep_alive_idle_timeout: config
                .keep_alive_idle_timeout
                .max(Duration::from_millis(50)),
            write_stall_timeout: config.write_stall_timeout.max(Duration::from_millis(20)),
            min_write_stall_progress_bytes: config.min_write_stall_progress_bytes.max(1),
            max_connections,
            max_loopback_connections,
            max_connections_per_ip,
            shutdown_drain_timeout: config
                .shutdown_drain_timeout
                .max(Duration::from_millis(100)),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn is_tls(&self) -> bool {
        self.tls_acceptor.is_some()
    }

    pub fn state(&self) -> Arc<GatewayState> {
        Arc::clone(&self.state)
    }

    /// Serve incoming HTTP / HTTPS connections until `shutdown` resolves, then gracefully drain.
    pub async fn serve_with_graceful_shutdown<F>(self, shutdown: F) -> ApiResult<()>
    where
        F: Future<Output = ()> + Send,
    {
        let limiter = Arc::new(ConnectionLimiter::new(
            self.max_connections,
            self.max_loopback_connections,
            self.max_connections_per_ip,
        ));
        let shutdown_rx = self.state.subscribe_shutdown();
        let mut join_set = tokio::task::JoinSet::new();
        let mut shutdown = pin!(shutdown);

        loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => {
                    self.state.signal_shutdown();
                    break;
                }
                accepted = self.listener.accept() => {
                    let (stream, peer_addr) = match accepted {
                        Ok(pair) => pair,
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            continue;
                        }
                    };
                    let _ = stream.set_nodelay(true);
                    configure_tcp_keepalive(&stream);

                    // Enforce reserved loopback pool + bounded external pool + per-IP connection cap.
                    let Some(permit) = limiter.try_acquire(peer_addr.ip()) else {
                        drop(stream);
                        continue;
                    };

                    let router = self.router.clone();
                    let tls_acceptor = self.tls_acceptor.clone();
                    let tls_timeout = self.tls_handshake_timeout;
                    let header_timeout = self.request_header_timeout;
                    let idle_timeout = self.keep_alive_idle_timeout;
                    let write_stall_timeout = self.write_stall_timeout;
                    let min_write_stall_progress_bytes = self.min_write_stall_progress_bytes;
                    let drain_timeout = self.shutdown_drain_timeout;
                    let mut conn_shutdown_rx = shutdown_rx.clone();
                    let peer_ip = PeerIp(canonicalize_peer_ip(peer_addr.ip()));

                    join_set.spawn(async move {
                        let _permit = permit;
                        let (managed_stream, socket_control) = ManagedTcpStream::new(stream);
                        if let Some(acceptor) = tls_acceptor {
                            let handshake = tokio::select! {
                                biased;
                                _ = wait_for_shutdown(&mut conn_shutdown_rx) => return,
                                res = tokio::time::timeout(tls_timeout, acceptor.accept(managed_stream)) => res,
                            };
                            let Ok(Ok(tls_stream)) = handshake else {
                                return;
                            };
                            serve_http1_stream(
                                tls_stream,
                                router,
                                peer_ip,
                                socket_control,
                                header_timeout,
                                idle_timeout,
                                write_stall_timeout,
                                min_write_stall_progress_bytes,
                                drain_timeout,
                                &mut conn_shutdown_rx,
                            )
                            .await;
                        } else {
                            serve_http1_stream(
                                managed_stream,
                                router,
                                peer_ip,
                                socket_control,
                                header_timeout,
                                idle_timeout,
                                write_stall_timeout,
                                min_write_stall_progress_bytes,
                                drain_timeout,
                                &mut conn_shutdown_rx,
                            )
                            .await;
                        }
                    });

                    // Reap completed connection handles opportunistically.
                    while join_set.try_join_next().is_some() {}
                }
            }
        }

        // Wait up to shutdown_drain_timeout for active connections to close cleanly, then abort stragglers.
        let drain = async { while join_set.join_next().await.is_some() {} };
        if tokio::time::timeout(self.shutdown_drain_timeout, drain)
            .await
            .is_err()
        {
            join_set.abort_all();
            while join_set.join_next().await.is_some() {}
        }
        // Drain detached gateway tasks (in-flight idempotent mutations, deletes, pinned permits,
        // and file-streaming blocking readers) before returning to daemon teardown (`API-03`).
        let _ = self
            .state
            .drain_background_tasks(self.shutdown_drain_timeout.max(Duration::from_secs(5)))
            .await;
        Ok(())
    }
}

/// Admission limiter isolating loopback (`127.0.0.1` / `::1`) clients from external connection
/// floods while enforcing a global external cap and per-non-loopback-IP connection cap.
pub(crate) struct ConnectionLimiter {
    loopback_semaphore: Arc<Semaphore>,
    external_semaphore: Arc<Semaphore>,
    max_per_ip: usize,
    per_ip_counts: Mutex<HashMap<IpAddr, usize>>,
}

pub(crate) struct ConnectionPermit {
    _semaphore_permit: OwnedSemaphorePermit,
    tracked_external_ip: Option<(Arc<ConnectionLimiter>, IpAddr)>,
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        if let Some((limiter, ip)) = self.tracked_external_ip.take()
            && let Ok(mut counts) = limiter.per_ip_counts.lock()
            && let Some(active) = counts.get_mut(&ip)
        {
            *active = active.saturating_sub(1);
            if *active == 0 {
                counts.remove(&ip);
            }
        }
    }
}

impl ConnectionLimiter {
    pub(crate) fn new(max_external: usize, max_loopback: usize, max_per_ip: usize) -> Self {
        let external = max_external.max(1);
        Self {
            loopback_semaphore: Arc::new(Semaphore::new(max_loopback.max(1))),
            external_semaphore: Arc::new(Semaphore::new(external)),
            max_per_ip: max_per_ip.min(external).max(1),
            per_ip_counts: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn try_acquire(self: &Arc<Self>, peer_ip: IpAddr) -> Option<ConnectionPermit> {
        let ip = canonicalize_peer_ip(peer_ip);
        if ip.is_loopback() {
            let permit = Arc::clone(&self.loopback_semaphore)
                .try_acquire_owned()
                .ok()?;
            return Some(ConnectionPermit {
                _semaphore_permit: permit,
                tracked_external_ip: None,
            });
        }
        let bucket = bucket_external_peer_ip(ip);
        let permit = Arc::clone(&self.external_semaphore)
            .try_acquire_owned()
            .ok()?;
        let mut counts = self.per_ip_counts.lock().ok()?;
        let active = counts.entry(bucket).or_insert(0);
        if *active >= self.max_per_ip {
            if *active == 0 {
                counts.remove(&bucket);
            }
            return None;
        }
        *active += 1;
        Some(ConnectionPermit {
            _semaphore_permit: permit,
            tracked_external_ip: Some((Arc::clone(self), bucket)),
        })
    }
}

#[cfg(unix)]
fn configure_tcp_keepalive(stream: &tokio::net::TcpStream) {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    let enable: libc::c_int = 1;
    let keepidle: libc::c_int = 15;
    let keepintvl: libc::c_int = 5;
    let keepcnt: libc::c_int = 3;
    // SAFETY: `fd` is a valid open TCP socket descriptor owned by `stream`, and each `c_int`
    // option value matches the kernel `setsockopt` ABI for `SOL_SOCKET` / `IPPROTO_TCP`.
    unsafe {
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            std::ptr::from_ref(&enable).cast(),
            std::mem::size_of_val(&enable) as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPIDLE,
            std::ptr::from_ref(&keepidle).cast(),
            std::mem::size_of_val(&keepidle) as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPINTVL,
            std::ptr::from_ref(&keepintvl).cast(),
            std::mem::size_of_val(&keepintvl) as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPCNT,
            std::ptr::from_ref(&keepcnt).cast(),
            std::mem::size_of_val(&keepcnt) as libc::socklen_t,
        );
        let sndbuf: libc::c_int = DEFAULT_TCP_SO_SNDBUF;
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            std::ptr::from_ref(&sndbuf).cast(),
            std::mem::size_of_val(&sndbuf) as libc::socklen_t,
        );
    }
    #[cfg(target_os = "linux")]
    {
        // Cap unacknowledged transmit retransmission duration (e.g. SSE heartbeats to a vanished
        // Wi-Fi peer) to 30s instead of Linux's default ~15 min `tcp_retries2`, releasing SSE
        // concurrency permits promptly.
        let user_timeout_ms: libc::c_uint = 30_000;
        // SAFETY: `fd` is a valid open TCP socket descriptor owned by `stream`, and
        // `TCP_USER_TIMEOUT` accepts an unsigned integer millisecond value (`c_uint`) on Linux.
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_USER_TIMEOUT,
                std::ptr::from_ref(&user_timeout_ms).cast(),
                std::mem::size_of_val(&user_timeout_ms) as libc::socklen_t,
            );
        }
    }
}

#[cfg(not(unix))]
fn configure_tcp_keepalive(_stream: &tokio::net::TcpStream) {}

/// Safe handle allowing an HTTP handler (specifically SSE endpoints) to tighten `SO_SNDBUF` on the
/// active TCP socket and mark the connection as SSE (exempting idle heartbeats from the 64 KiB
/// sustained bulk-write floor) without risking use-after-close fd reuse (`API-01`).
pub(crate) struct ConnectionSocketControl {
    #[cfg(unix)]
    fd: Mutex<Option<std::os::fd::RawFd>>,
    sse_mode: AtomicBool,
}

impl ConnectionSocketControl {
    #[cfg(test)]
    fn detached() -> Arc<Self> {
        Arc::new(Self {
            #[cfg(unix)]
            fd: Mutex::new(None),
            sse_mode: AtomicBool::new(false),
        })
    }

    pub(crate) fn shrink_sndbuf_for_sse(&self) {
        self.sse_mode.store(true, Ordering::Release);
        #[cfg(unix)]
        {
            if let Ok(guard) = self.fd.lock()
                && let Some(fd) = *guard
            {
                let sndbuf: libc::c_int = SSE_TCP_SO_SNDBUF;
                // SAFETY: `ManagedTcpStream::drop` clears `self.fd` under this mutex before
                // dropping its `TcpStream`, guaranteeing `fd` is open and owned by this socket.
                unsafe {
                    let _ = libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_SNDBUF,
                        std::ptr::from_ref(&sndbuf).cast(),
                        std::mem::size_of_val(&sndbuf) as libc::socklen_t,
                    );
                }
            }
        }
    }

    fn is_sse(&self) -> bool {
        self.sse_mode.load(Ordering::Acquire)
    }
}

struct ManagedTcpStream {
    stream: TcpStream,
    control: Arc<ConnectionSocketControl>,
}

impl ManagedTcpStream {
    fn new(stream: TcpStream) -> (Self, Arc<ConnectionSocketControl>) {
        #[cfg(unix)]
        let control = {
            use std::os::fd::AsRawFd;
            Arc::new(ConnectionSocketControl {
                fd: Mutex::new(Some(stream.as_raw_fd())),
                sse_mode: AtomicBool::new(false),
            })
        };
        #[cfg(not(unix))]
        let control = Arc::new(ConnectionSocketControl {
            sse_mode: AtomicBool::new(false),
        });
        (
            Self {
                stream,
                control: Arc::clone(&control),
            },
            control,
        )
    }
}

impl Drop for ManagedTcpStream {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Ok(mut guard) = self.control.fd.lock() {
            *guard = None;
        }
    }
}

impl AsyncRead for ManagedTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for ManagedTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

struct ConnectionIdleTracker {
    active_count: AtomicUsize,
    idle_epoch: AtomicU64,
    read_waker: AtomicWaker,
}

impl ConnectionIdleTracker {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            active_count: AtomicUsize::new(0),
            idle_epoch: AtomicU64::new(0),
            read_waker: AtomicWaker::new(),
        })
    }
}

struct ActiveRequestGuard {
    tracker: Arc<ConnectionIdleTracker>,
}

impl ActiveRequestGuard {
    fn acquire(tracker: Arc<ConnectionIdleTracker>) -> Self {
        tracker.active_count.fetch_add(1, Ordering::AcqRel);
        Self { tracker }
    }
}

impl Drop for ActiveRequestGuard {
    fn drop(&mut self) {
        let prev = self.tracker.active_count.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            self.tracker.idle_epoch.fetch_add(1, Ordering::AcqRel);
            self.tracker.read_waker.wake();
        }
    }
}

struct GuardedResponseBody {
    inner: axum::body::Body,
    guard: Option<ActiveRequestGuard>,
}

impl HttpBody for GuardedResponseBody {
    type Data = bytes::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let poll = Pin::new(&mut self.inner).poll_frame(cx);
        if matches!(poll, Poll::Ready(None)) {
            self.guard.take();
        }
        poll
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[derive(Clone)]
struct TrackedRouterService {
    router: Router,
    tracker: Arc<ConnectionIdleTracker>,
    peer_ip: PeerIp,
    socket_control: Arc<ConnectionSocketControl>,
}

impl HyperService<hyper::Request<Incoming>> for TrackedRouterService {
    type Response = hyper::Response<GuardedResponseBody>;
    type Error = Infallible;
    type Future =
        Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send + 'static>>;

    fn call(&self, mut req: hyper::Request<Incoming>) -> Self::Future {
        let guard = ActiveRequestGuard::acquire(Arc::clone(&self.tracker));
        req.extensions_mut().insert(self.peer_ip);
        req.extensions_mut()
            .insert(Arc::clone(&self.socket_control));
        let router = self.router.clone();
        Box::pin(async move {
            let Ok(resp) = router.oneshot(req).await;
            Ok(resp.map(|body| GuardedResponseBody {
                inner: body,
                guard: Some(guard),
            }))
        })
    }
}

struct IdleTimeoutIo<IO> {
    io: IO,
    idle_timeout: Duration,
    write_stall_timeout: Duration,
    min_write_stall_progress_bytes: usize,
    tracker: Arc<ConnectionIdleTracker>,
    socket_control: Arc<ConnectionSocketControl>,
    observed_epoch: u64,
    sleep: Pin<Box<tokio::time::Sleep>>,
    write_stall_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    write_stall_bytes: usize,
}

impl<IO> IdleTimeoutIo<IO> {
    #[cfg(test)]
    fn new(
        io: IO,
        idle_timeout: Duration,
        write_stall_timeout: Duration,
        tracker: Arc<ConnectionIdleTracker>,
    ) -> Self {
        Self::with_min_progress(
            io,
            idle_timeout,
            write_stall_timeout,
            DEFAULT_MIN_WRITE_STALL_PROGRESS_BYTES,
            tracker,
            ConnectionSocketControl::detached(),
        )
    }

    fn with_min_progress(
        io: IO,
        idle_timeout: Duration,
        write_stall_timeout: Duration,
        min_write_stall_progress_bytes: usize,
        tracker: Arc<ConnectionIdleTracker>,
        socket_control: Arc<ConnectionSocketControl>,
    ) -> Self {
        Self {
            io,
            idle_timeout,
            write_stall_timeout,
            min_write_stall_progress_bytes: min_write_stall_progress_bytes.max(1),
            tracker,
            socket_control,
            observed_epoch: 0,
            sleep: Box::pin(tokio::time::sleep(idle_timeout)),
            write_stall_sleep: None,
            write_stall_bytes: 0,
        }
    }

    fn reset_write_stall(&mut self) {
        self.write_stall_sleep = None;
        self.write_stall_bytes = 0;
    }

    fn record_write_progress(
        &mut self,
        cx: &mut Context<'_>,
        written: usize,
        attempted: usize,
    ) -> std::io::Result<usize> {
        let active = self.tracker.active_count.load(Ordering::Acquire);
        if active == 0 {
            self.reset_write_stall();
            if written > 0 {
                let ep = self.tracker.idle_epoch.fetch_add(1, Ordering::AcqRel) + 1;
                self.observed_epoch = ep;
                self.sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + self.idle_timeout);
            }
            return Ok(written);
        }

        if written > 0 {
            let _ = self.tracker.idle_epoch.fetch_add(1, Ordering::AcqRel);
        }

        // API-01: Exempt SSE connections from the 64 KiB sustained bulk-write floor so a single
        // transient backpressure event followed by 13-byte `: keepalive\n\n` heartbeats never
        // kills a healthy idle SSE stream. Genuinely stalled SSE peers remain bounded by
        // `SSE_TCP_SO_SNDBUF` (16 KiB) + `SSE_CHANNEL_DEPTH` (8) + `sse_send_stall_timeout` (30s)
        // + `TCP_USER_TIMEOUT` (30s) + `poll_write_stall` on `Poll::Pending`.
        if self.socket_control.is_sse() {
            if written > 0 {
                self.reset_write_stall();
            }
            return Ok(written);
        }

        // Only engage or retain the rolling write-stall throughput floor when the socket has
        // experienced backpressure (`write_stall_sleep.is_some()` or a partial write `n < attempted`).
        let partial = attempted > 0 && written < attempted;
        if self.write_stall_sleep.is_none() && !partial {
            return Ok(written);
        }

        let stall_timeout = self.write_stall_timeout;
        let stall_sleep = self
            .write_stall_sleep
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(stall_timeout)));
        self.write_stall_bytes = self.write_stall_bytes.saturating_add(written);
        if self.write_stall_bytes >= self.min_write_stall_progress_bytes {
            self.reset_write_stall();
            return Ok(written);
        }
        if stall_sleep.as_mut().poll(cx).is_ready() {
            self.reset_write_stall();
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "HTTP response write throughput below minimum sustained floor",
            ));
        }
        Ok(written)
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for IdleTimeoutIo<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        let before = buf.filled().len();
        match Pin::new(&mut this.io).poll_read(cx, buf) {
            Poll::Ready(res) => {
                if res.is_ok() && buf.filled().len() > before {
                    if this.tracker.active_count.load(Ordering::Acquire) == 0 {
                        this.reset_write_stall();
                    }
                    let ep = this.tracker.idle_epoch.fetch_add(1, Ordering::AcqRel) + 1;
                    this.observed_epoch = ep;
                    this.sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + this.idle_timeout);
                }
                Poll::Ready(res)
            }
            Poll::Pending => {
                if this.tracker.active_count.load(Ordering::Acquire) > 0 {
                    this.tracker.read_waker.register(cx.waker());
                    if this.tracker.active_count.load(Ordering::Acquire) > 0 {
                        return Poll::Pending;
                    }
                }
                this.reset_write_stall();
                let cur_epoch = this.tracker.idle_epoch.load(Ordering::Acquire);
                if cur_epoch != this.observed_epoch {
                    this.observed_epoch = cur_epoch;
                    this.sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + this.idle_timeout);
                }
                if this.sleep.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "HTTP/1.1 keep-alive idle timeout",
                    )));
                }
                Poll::Pending
            }
        }
    }
}

impl<IO> IdleTimeoutIo<IO> {
    fn poll_write_stall(
        &mut self,
        cx: &mut Context<'_>,
        timeout_msg: &'static str,
    ) -> Poll<std::io::Result<()>> {
        let stall_timeout = self.write_stall_timeout;
        let stall_sleep = self
            .write_stall_sleep
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(stall_timeout)));
        if stall_sleep.as_mut().poll(cx).is_ready() {
            self.reset_write_stall();
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                timeout_msg,
            )));
        }
        Poll::Pending
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for IdleTimeoutIo<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        match Pin::new(&mut this.io).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => Poll::Ready(this.record_write_progress(cx, n, buf.len())),
            Poll::Ready(Err(err)) => {
                this.reset_write_stall();
                Poll::Ready(Err(err))
            }
            Poll::Pending => match this.poll_write_stall(cx, "HTTP response write stalled") {
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                _ => Poll::Pending,
            },
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        let total_attempted: usize = bufs
            .iter()
            .fold(0usize, |acc, s| acc.saturating_add(s.len()));
        match Pin::new(&mut this.io).poll_write_vectored(cx, bufs) {
            Poll::Ready(Ok(n)) => Poll::Ready(this.record_write_progress(cx, n, total_attempted)),
            Poll::Ready(Err(err)) => {
                this.reset_write_stall();
                Poll::Ready(Err(err))
            }
            Poll::Pending => match this.poll_write_stall(cx, "HTTP response write stalled") {
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                _ => Poll::Pending,
            },
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        match Pin::new(&mut this.io).poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                // Do not clear an active backpressure throughput window on a no-op TCP flush;
                // only clear once the request has completed (`active_count == 0`).
                if this.tracker.active_count.load(Ordering::Acquire) == 0 {
                    this.reset_write_stall();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => {
                this.reset_write_stall();
                Poll::Ready(Err(err))
            }
            Poll::Pending => this.poll_write_stall(cx, "HTTP response flush stalled"),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        match Pin::new(&mut this.io).poll_shutdown(cx) {
            Poll::Ready(res) => {
                this.reset_write_stall();
                Poll::Ready(res)
            }
            Poll::Pending => this.poll_write_stall(cx, "HTTP response shutdown stalled"),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_http1_stream<IO>(
    io: IO,
    router: Router,
    peer_ip: PeerIp,
    socket_control: Arc<ConnectionSocketControl>,
    header_timeout: Duration,
    idle_timeout: Duration,
    write_stall_timeout: Duration,
    min_write_stall_progress_bytes: usize,
    drain_timeout: Duration,
    shutdown_rx: &mut watch::Receiver<bool>,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let tracker = ConnectionIdleTracker::new();
    let tracked_io = IdleTimeoutIo::with_min_progress(
        io,
        idle_timeout,
        write_stall_timeout,
        min_write_stall_progress_bytes,
        Arc::clone(&tracker),
        Arc::clone(&socket_control),
    );
    let service = TrackedRouterService {
        router,
        tracker,
        peer_ip,
        socket_control,
    };
    let mut builder = http1::Builder::new();
    builder.timer(TokioTimer::new());
    builder.header_read_timeout(header_timeout);
    builder.keep_alive(true);
    builder.max_buf_size(MAX_HTTP1_BUF_SIZE);
    let conn = builder.serve_connection(TokioIo::new(tracked_io), service);
    let mut conn = pin!(conn);

    tokio::select! {
        _ = &mut conn => {}
        _ = wait_for_shutdown(shutdown_rx) => {
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(drain_timeout, conn).await;
        }
    }
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    struct PendingShutdownIo;

    impl AsyncRead for PendingShutdownIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for PendingShutdownIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    #[tokio::test]
    async fn idle_timeout_io_poll_shutdown_enforces_write_stall_timeout() {
        let tracker = ConnectionIdleTracker::new();
        let mut io = IdleTimeoutIo::new(
            PendingShutdownIo,
            Duration::from_secs(5),
            Duration::from_millis(30),
            tracker,
        );
        let err = io.shutdown().await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn configure_tcp_keepalive_sets_tcp_user_timeout_30s() {
        use std::os::fd::AsRawFd;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client_res, accept_res) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        let _client = client_res.unwrap();
        let (server_stream, _) = accept_res.unwrap();

        configure_tcp_keepalive(&server_stream);

        let fd = server_stream.as_raw_fd();
        let mut user_timeout_ms: libc::c_uint = 0;
        let mut opt_len = std::mem::size_of_val(&user_timeout_ms) as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_USER_TIMEOUT,
                std::ptr::from_mut(&mut user_timeout_ms).cast(),
                &raw mut opt_len,
            )
        };
        assert_eq!(rc, 0, "getsockopt(TCP_USER_TIMEOUT) failed");
        assert_eq!(user_timeout_ms, 30_000);

        let mut keepalive: libc::c_int = 0;
        let mut ka_len = std::mem::size_of_val(&keepalive) as libc::socklen_t;
        let ka_rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_KEEPALIVE,
                std::ptr::from_mut(&mut keepalive).cast(),
                &raw mut ka_len,
            )
        };
        assert_eq!(ka_rc, 0, "getsockopt(SO_KEEPALIVE) failed");
        assert_ne!(keepalive, 0);
    }

    #[test]
    fn connection_limiter_reserves_loopback_and_enforces_per_ip_cap() {
        let limiter = Arc::new(ConnectionLimiter::new(4, 2, 2));
        let ext_a: std::net::IpAddr = "192.168.10.20".parse().unwrap();
        let ext_b: std::net::IpAddr = "192.168.10.21".parse().unwrap();
        let ext_c: std::net::IpAddr = "192.168.10.22".parse().unwrap();
        let mapped_a: std::net::IpAddr = "::ffff:192.168.10.20".parse().unwrap();
        let loopback_v4: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let loopback_mapped: std::net::IpAddr = "::ffff:127.0.0.1".parse().unwrap();

        // Single external IP is capped at 2 (including IPv4-mapped IPv6 canonicalization).
        let p_a1 = limiter.try_acquire(ext_a).expect("ext_a #1");
        let p_a2 = limiter.try_acquire(mapped_a).expect("ext_a #2 via mapped");
        assert!(
            limiter.try_acquire(ext_a).is_none(),
            "per-IP cap must reject 3rd connection from same external IP"
        );

        // Second external IP can still use the remaining global external slots (4 total).
        let p_b1 = limiter.try_acquire(ext_b).expect("ext_b #1");
        let p_b2 = limiter.try_acquire(ext_b).expect("ext_b #2");
        assert!(
            limiter.try_acquire(ext_c).is_none(),
            "global external cap must reject 5th external connection"
        );

        // Loopback slots remain reserved and available even when external pool is 100% full!
        let p_lo1 = limiter
            .try_acquire(loopback_v4)
            .expect("loopback slot #1 must remain available under external exhaustion");
        let p_lo2 = limiter
            .try_acquire(loopback_mapped)
            .expect("loopback slot #2 via IPv4-mapped loopback");
        assert!(
            limiter.try_acquire(loopback_v4).is_none(),
            "loopback pool enforces its own cap"
        );

        // Releasing permits frees both per-IP and global slots cleanly.
        drop(p_a1);
        let p_a3 = limiter
            .try_acquire(ext_a)
            .expect("dropping p_a1 frees slot for ext_a");
        drop((p_a2, p_a3, p_b1, p_b2, p_lo1, p_lo2));
        assert!(limiter.try_acquire(ext_c).is_some());
    }

    #[test]
    fn connection_limiter_buckets_external_ipv6_by_64_prefix_and_preserves_loopback() {
        let limiter = Arc::new(ConnectionLimiter::new(4, 2, 2));
        let v6_a1: std::net::IpAddr = "2001:db8:abcd:0001::10".parse().unwrap();
        let v6_a2: std::net::IpAddr = "2001:db8:abcd:0001:dead:beef:1234:5678".parse().unwrap();
        let v6_a3: std::net::IpAddr = "2001:db8:abcd:0001::9999".parse().unwrap();
        let v6_b1: std::net::IpAddr = "2001:db8:abcd:0002::10".parse().unwrap();
        let loopback_v6: std::net::IpAddr = "::1".parse().unwrap();

        // R2-API-11: Distinct SLAAC addresses in the same /64 share one per-IP bucket (cap 2).
        let p_a1 = limiter.try_acquire(v6_a1).expect("first /64 conn");
        let p_a2 = limiter.try_acquire(v6_a2).expect("second /64 conn");
        assert!(
            limiter.try_acquire(v6_a3).is_none(),
            "3rd distinct host ID in same /64 must be rejected by per-/64 cap"
        );

        // Different /64 prefix gets its own independent bucket.
        let p_b1 = limiter.try_acquire(v6_b1).expect("different /64 conn");
        let p_b2 = limiter.try_acquire(v6_b1).expect("different /64 conn #2");

        // ::1 loopback remains isolated in the reserved loopback pool.
        let p_lo1 = limiter
            .try_acquire(loopback_v6)
            .expect("::1 loopback must remain available when external pool is full");
        assert_eq!(
            bucket_external_peer_ip(v6_a1),
            bucket_external_peer_ip(v6_a2)
        );
        assert_ne!(
            bucket_external_peer_ip(v6_a1),
            bucket_external_peer_ip(v6_b1)
        );

        drop((p_a1, p_a2, p_b1, p_b2, p_lo1));
        assert!(limiter.try_acquire(v6_a3).is_some());
    }

    struct SlowDripWriteIo {
        interval: Duration,
        next_ready: Option<Pin<Box<tokio::time::Sleep>>>,
        bytes_per_tick: usize,
    }

    impl AsyncRead for SlowDripWriteIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for SlowDripWriteIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let interval = self.interval;
            let sleep = self
                .next_ready
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(interval)));
            match sleep.as_mut().poll(cx) {
                Poll::Ready(()) => {
                    self.next_ready = None;
                    Poll::Ready(Ok(buf.len().min(self.bytes_per_tick)))
                }
                Poll::Pending => Poll::Pending,
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn api01_idle_timeout_io_aborts_slow_drip_below_floor_and_preserves_healthy_writes() {
        let tracker = ConnectionIdleTracker::new();
        let req_guard = ActiveRequestGuard::acquire(Arc::clone(&tracker));
        // Trickle 1 byte every 15ms: well below 64-byte progress floor over 70ms stall window.
        let mut slow_io = IdleTimeoutIo::with_min_progress(
            SlowDripWriteIo {
                interval: Duration::from_millis(15),
                next_ready: None,
                bytes_per_tick: 1,
            },
            Duration::from_secs(5),
            Duration::from_millis(70),
            64,
            Arc::clone(&tracker),
            ConnectionSocketControl::detached(),
        );
        let payload = vec![0x5a_u8; 4096];
        let err = slow_io.write_all(&payload).await.unwrap_err();
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::TimedOut,
            "1-byte trickle below throughput floor must time out instead of resetting stall timer"
        );
        drop(req_guard);

        // Healthy stream exceeding the progress floor completes cleanly without spurious timeout.
        let req_guard2 = ActiveRequestGuard::acquire(Arc::clone(&tracker));
        let mut healthy_io = IdleTimeoutIo::with_min_progress(
            SlowDripWriteIo {
                interval: Duration::from_millis(10),
                next_ready: None,
                bytes_per_tick: 128,
            },
            Duration::from_secs(5),
            Duration::from_millis(80),
            64,
            Arc::clone(&tracker),
            ConnectionSocketControl::detached(),
        );
        let small = vec![0x33_u8; 512];
        healthy_io
            .write_all(&small)
            .await
            .expect("writes meeting throughput floor must succeed");
        drop(req_guard2);
    }

    #[tokio::test]
    async fn api01_sse_socket_survives_transient_backpressure_and_idle_heartbeats() {
        struct TransientBackpressureIo {
            pending_once: bool,
            partial_once: bool,
            permanently_stalled: bool,
            waker_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
        }

        impl AsyncRead for TransientBackpressureIo {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
        }

        impl AsyncWrite for TransientBackpressureIo {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                if self.permanently_stalled {
                    return Poll::Pending;
                }
                if self.pending_once {
                    let sleep = self.waker_sleep.get_or_insert_with(|| {
                        Box::pin(tokio::time::sleep(Duration::from_millis(10)))
                    });
                    match sleep.as_mut().poll(cx) {
                        Poll::Ready(()) => {
                            self.pending_once = false;
                            self.waker_sleep = None;
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
                if self.partial_once && buf.len() > 1 {
                    self.partial_once = false;
                    return Poll::Ready(Ok(buf.len() / 2));
                }
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let tracker = ConnectionIdleTracker::new();
        let _req_guard = ActiveRequestGuard::acquire(Arc::clone(&tracker));
        let socket_control = ConnectionSocketControl::detached();
        socket_control.shrink_sndbuf_for_sse();

        let mut sse_io = IdleTimeoutIo::with_min_progress(
            TransientBackpressureIo {
                pending_once: true,
                partial_once: true,
                permanently_stalled: false,
                waker_sleep: None,
            },
            Duration::from_secs(5),
            Duration::from_millis(50),
            DEFAULT_MIN_WRITE_STALL_PROGRESS_BYTES,
            Arc::clone(&tracker),
            Arc::clone(&socket_control),
        );

        // 1. Transient Pending + partial write recovers cleanly and disarms stall timer.
        sse_io
            .write_all(b"event: snapshot\ndata: {}\n\n")
            .await
            .expect("initial SSE write after transient backpressure must succeed");

        // 2. Idle gap exceeding write_stall_timeout followed by 13-byte keepalive heartbeats
        //    MUST NOT trip the 64 KiB bulk-write floor.
        for _ in 0..2 {
            tokio::time::sleep(Duration::from_millis(70)).await;
            sse_io
                .write_all(b": keepalive\n\n")
                .await
                .expect("healthy idle SSE heartbeat must not be killed by 64 KiB floor");
        }

        // 3. Permanent TCP stall on SSE socket MUST still time out via `poll_write_stall`.
        sse_io.io.permanently_stalled = true;
        let err = sse_io.write_all(b": keepalive\n\n").await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn api01_socket_sndbuf_is_bounded_and_sse_shrinks_sndbuf_safely() {
        use std::os::fd::AsRawFd;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client_res, accept_res) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        let _client = client_res.unwrap();
        let (server_stream, _) = accept_res.unwrap();

        configure_tcp_keepalive(&server_stream);
        let fd = server_stream.as_raw_fd();
        let read_sndbuf = |raw_fd: libc::c_int| -> libc::c_int {
            let mut val: libc::c_int = 0;
            let mut len = std::mem::size_of_val(&val) as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    raw_fd,
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    std::ptr::from_mut(&mut val).cast(),
                    &raw mut len,
                )
            };
            assert_eq!(rc, 0);
            val
        };

        let initial_sndbuf = read_sndbuf(fd);
        // Linux doubles the requested SO_SNDBUF value for kernel bookkeeping.
        assert!(
            initial_sndbuf <= DEFAULT_TCP_SO_SNDBUF * 2 + 4096,
            "default SO_SNDBUF must stay bounded, got {initial_sndbuf}"
        );

        let (managed, control) = ManagedTcpStream::new(server_stream);
        control.shrink_sndbuf_for_sse();
        let sse_sndbuf = read_sndbuf(fd);
        assert!(
            sse_sndbuf <= SSE_TCP_SO_SNDBUF * 2 + 4096,
            "SSE SO_SNDBUF must shrink to bounded kernel buffer, got {sse_sndbuf}"
        );

        // Dropping ManagedTcpStream invalidates fd before closing socket -> subsequent call is a safe no-op.
        drop(managed);
        control.shrink_sndbuf_for_sse();
    }
}
