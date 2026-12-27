// API Server Implementation

use crate::Result;
use crate::api::{
    config::{ApiConfig, JobBackend},
    field_validation,
    jobs::DatabaseJobQueue,
    middleware,
    models::error::ApiError,
    routes,
    state::AppState,
};
use crate::utils::network::canonical_target;
use axum::{
    Router,
    error_handling::HandleErrorLayer,
    extract::DefaultBodyLimit,
    middleware as axum_middleware,
    routing::{delete, get, post},
};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tower::{BoxError, ServiceBuilder};
use tower_http::compression::CompressionLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use tracing::info;

#[derive(Clone, Copy)]
pub(crate) struct PeerAddr(pub(crate) std::net::SocketAddr);

const ACCEPT_RETRY_INITIAL_DELAY: Duration = Duration::from_millis(100);
const ACCEPT_RETRY_MAX_DELAY: Duration = Duration::from_secs(5);

fn next_accept_retry_delay(current: Duration) -> Duration {
    current.saturating_mul(2).min(ACCEPT_RETRY_MAX_DELAY)
}

fn log_listener_accept_failure(retry_delay: Duration) {
    #[rustfmt::skip]
    tracing::warn!(event_name = "api.tls_listener.accept_failed", error_type = "tls_listener", retry_delay_ms = u64::try_from(retry_delay.as_millis()).unwrap_or(u64::MAX), outcome = "retrying", "TLS listener accept failed");
}

async fn accept_tcp_with_retry<F, Fut>(mut accept: F) -> (TcpStream, std::net::SocketAddr)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = std::io::Result<(TcpStream, std::net::SocketAddr)>>,
{
    let mut retry_delay = ACCEPT_RETRY_INITIAL_DELAY;
    loop {
        match accept().await {
            Ok(connection) => return connection,
            Err(_) => {
                log_listener_accept_failure(retry_delay);
                tokio::time::sleep(retry_delay).await;
                retry_delay = next_accept_retry_delay(retry_delay);
            }
        }
    }
}

/// Time a client has to send a complete request head: hyper's default, which
/// only takes effect with a timer. `axum::serve` configures none, so a client
/// that sent part of a request and stopped held its connection (a socket and
/// a task) forever, and enough of them exhausted the server's descriptors.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

type ShutdownFuture = std::pin::Pin<Box<dyn Future<Output = ()> + Send>>;

/// A connection the API serves: plain TCP or an established TLS session.
trait ApiIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static> ApiIo for T {}

enum ApiListener {
    Plain(TcpListener),
    Tls(TlsListener),
}

impl ApiListener {
    async fn accept(&mut self) -> (Box<dyn ApiIo>, std::net::SocketAddr) {
        match self {
            Self::Plain(listener) => {
                let (stream, address) = accept_tcp_with_retry(|| listener.accept()).await;
                (Box::new(stream), address)
            }
            Self::Tls(listener) => {
                let (stream, address) = axum::serve::Listener::accept(listener).await;
                (Box::new(stream), address)
            }
        }
    }
}

#[rustfmt::skip]
fn log_connection_closed_with_error(error: &hyper::Error) { tracing::debug!(event_name = "api_server.connection.error", error_type = "http_connection", error_code = if error.is_timeout() { "header_read_timeout" } else { "connection_error" }, outcome = "closed", "HTTP connection closed with an error"); }

/// Serve `app` on `listener` until `shutdown` resolves, then let open
/// connections finish (idle ones close at once). This is `axum::serve` with
/// graceful shutdown, plus hyper's [`HEADER_READ_TIMEOUT`].
async fn serve_api(
    mut listener: ApiListener,
    app: Router,
    mut shutdown: ShutdownFuture,
) -> std::io::Result<()> {
    let (signal_tx, _) = tokio::sync::watch::channel(());
    let (close_tx, close_rx) = tokio::sync::watch::channel(());
    loop {
        let (io, address) = tokio::select! {
            connection = listener.accept() => connection,
            () = &mut shutdown => break,
        };
        let app = app.clone();
        let service = tower::service_fn(
            move |mut request: axum::http::Request<hyper::body::Incoming>| {
                request
                    .extensions_mut()
                    .insert(axum::extract::ConnectInfo(PeerAddr(address)));
                tower::ServiceExt::oneshot(app.clone(), request)
            },
        );
        let mut signal_rx = signal_tx.subscribe();
        let close_rx = close_rx.clone();
        crate::utils::task::spawn_with_current_span(async move {
            let connection = hyper::server::conn::http1::Builder::new()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .serve_connection(
                    hyper_util::rt::TokioIo::new(io),
                    hyper_util::service::TowerToHyperService::new(service),
                )
                .with_upgrades();
            tokio::pin!(connection);
            let mut draining = false;
            loop {
                tokio::select! {
                    result = connection.as_mut() => {
                        if let Err(error) = result {
                            log_connection_closed_with_error(&error);
                        }
                        break;
                    }
                    _ = signal_rx.changed(), if !draining => {
                        draining = true;
                        connection.as_mut().graceful_shutdown();
                    }
                }
            }
            drop(close_rx);
        });
    }
    // Every connection task sees the sender close and starts draining.
    drop(signal_tx);
    drop(close_rx);
    drop(listener);
    close_tx.closed().await;
    Ok(())
}

type ServeFuture = std::pin::Pin<Box<dyn Future<Output = std::io::Result<()>> + Send>>;

#[rustfmt::skip]
fn log_connection_drain_timed_out(grace: Duration) { tracing::warn!(event_name = "api_server.drain.timeout", grace_ms = u64::try_from(grace.as_millis()).unwrap_or(u64::MAX), outcome = "connections_closed", "Open HTTP connections did not finish within the shutdown grace period; closing them"); }

/// Run the server until it stops on its own, or until `grace` after the
/// shutdown signal. Graceful shutdown otherwise waits for every connection,
/// and a client that sent half a request and went quiet kept the process
/// alive (listener already closed) until the supervisor killed it.
async fn serve_until_drained(
    mut serve: ServeFuture,
    signalled: Arc<tokio::sync::Notify>,
    grace: Duration,
) -> std::io::Result<()> {
    tokio::select! {
        result = &mut serve => return result,
        () = signalled.notified() => {}
    }
    match tokio::time::timeout(grace, serve).await {
        Ok(result) => result,
        Err(_) => {
            log_connection_drain_timed_out(grace);
            Ok(())
        }
    }
}

/// Time a client has to complete the TLS handshake. The handshake runs before
/// axum sees the connection, so hyper's own timers never cover it.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Handshakes in flight at once; further connections wait in the kernel
/// backlog until one finishes or times out.
const MAX_PENDING_TLS_HANDSHAKES: usize = 1024;

type PendingTlsHandshake = std::pin::Pin<
    Box<dyn Future<Output = Option<(TlsStream<TcpStream>, std::net::SocketAddr)>> + Send>,
>;

/// Accepts TCP connections and completes their TLS handshakes concurrently,
/// each under [`TLS_HANDSHAKE_TIMEOUT`], so a client that connects and stays
/// silent cannot stall the accept loop for every other client.
struct TlsListener {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    handshake_timeout: Duration,
    handshakes: futures::stream::FuturesUnordered<PendingTlsHandshake>,
}

impl TlsListener {
    fn new(listener: TcpListener, acceptor: TlsAcceptor) -> Self {
        Self {
            listener,
            acceptor,
            handshake_timeout: TLS_HANDSHAKE_TIMEOUT,
            handshakes: futures::stream::FuturesUnordered::new(),
        }
    }
}

#[rustfmt::skip]
fn log_tls_handshake_rejected() { tracing::debug!(event_name = "api.tls_listener.handshake_rejected", error_type = "tls_handshake", "TLS handshake rejected"); }

#[rustfmt::skip]
fn log_tls_handshake_timed_out(timeout: Duration) { tracing::debug!(event_name = "api.tls_listener.handshake_timeout", error_type = "timeout", timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX), outcome = "closed", "TLS handshake timed out"); }

async fn complete_tls_handshake(
    acceptor: TlsAcceptor,
    stream: TcpStream,
    address: std::net::SocketAddr,
    handshake_timeout: Duration,
) -> Option<(TlsStream<TcpStream>, std::net::SocketAddr)> {
    match tokio::time::timeout(handshake_timeout, acceptor.accept(stream)).await {
        Ok(Ok(stream)) => Some((stream, address)),
        Ok(Err(_)) => {
            log_tls_handshake_rejected();
            None
        }
        Err(_) => {
            log_tls_handshake_timed_out(handshake_timeout);
            None
        }
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        use futures::StreamExt;
        loop {
            // Both branches are cancel-safe: an accepted socket is queued
            // before the next await, and pending handshakes stay in `self`.
            tokio::select! {
                (stream, address) = accept_tcp_with_retry(|| self.listener.accept()),
                    if self.handshakes.len() < MAX_PENDING_TLS_HANDSHAKES =>
                {
                    self.handshakes.push(Box::pin(complete_tls_handshake(
                        self.acceptor.clone(),
                        stream,
                        address,
                        self.handshake_timeout,
                    )));
                }
                Some(handshake) = self.handshakes.next() => {
                    if let Some(connection) = handshake {
                        return connection;
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

fn load_api_tls_config(
    cert_file: &std::path::Path,
    key_file: &std::path::Path,
    client_ca_file: Option<&std::path::Path>,
) -> Result<rustls::ServerConfig> {
    let provider = Arc::new(crate::utils::rustls_provider::default_provider());
    load_api_tls_config_with_provider(cert_file, key_file, client_ca_file, provider)
}

fn load_api_tls_config_with_provider(
    cert_file: &std::path::Path,
    key_file: &std::path::Path,
    client_ca_file: Option<&std::path::Path>,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Result<rustls::ServerConfig> {
    let material = crate::utils::mtls::MtlsConfig::from_separate_files(cert_file, key_file, None)
        .map_err(|error| crate::error::TlsError::ConfigError {
        message: format!("Failed to load API TLS material: {error}"),
    })?;
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|error| crate::error::TlsError::ConfigError {
            message: format!("Failed to configure API TLS protocol versions: {error}"),
        })?;
    let builder = if let Some(ca_file) = client_ca_file {
        let ca_bytes =
            std::fs::read(ca_file).map_err(|error| crate::error::TlsError::ConfigError {
                message: format!("Failed to read API TLS client CA: {error}"),
            })?;
        let mut roots = rustls::RootCertStore::empty();
        let mut found = 0usize;
        for item in
            pem::parse_many(ca_bytes).map_err(|error| crate::error::TlsError::ConfigError {
                message: format!("Failed to parse API TLS client CA: {error}"),
            })?
        {
            if item.tag() == "CERTIFICATE" {
                roots
                    .add(rustls::pki_types::CertificateDer::from(
                        item.into_contents(),
                    ))
                    .map_err(|error| crate::error::TlsError::ConfigError {
                        message: format!("Invalid API TLS client CA: {error}"),
                    })?;
                found += 1;
            }
        }
        if found == 0 {
            return Err(crate::error::TlsError::ConfigError {
                message: "API TLS client CA file contains no certificates".to_string(),
            });
        }
        builder.with_client_cert_verifier(build_api_client_cert_verifier(roots, provider)?)
    } else {
        builder.with_no_client_auth()
    };
    builder
        .with_single_cert(material.cert_chain, material.private_key)
        .map_err(|error| crate::error::TlsError::ConfigError {
            message: format!("Invalid API TLS material: {error}"),
        })
}

fn build_api_client_cert_verifier(
    roots: rustls::RootCertStore,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Result<Arc<dyn rustls::server::danger::ClientCertVerifier>> {
    rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
        .build()
        .map_err(|error| crate::error::TlsError::ConfigError {
            message: format!("Invalid API TLS client verifier: {error}"),
        })
}

/// API Server
pub struct ApiServer {
    config: ApiConfig,
    state: Arc<AppState>,
}

/// A path no route serves. Like the Kubernetes API server, which answers an
/// unknown path with a `Status` object, it gets the same JSON error body as
/// every other failure instead of an empty 404.
async fn unknown_route() -> ApiError {
    ApiError::NotFound("No API route matches this path".to_string())
}

/// A method the matched path does not serve; axum still adds the `Allow`
/// header (RFC 9110 §15.5.6).
async fn method_not_allowed() -> ApiError {
    ApiError::Rejected {
        status: axum::http::StatusCode::METHOD_NOT_ALLOWED,
        code: "METHOD_NOT_ALLOWED",
        message: "This path does not support the request method".to_string(),
    }
}

async fn handle_timeout_error(error: BoxError) -> ApiError {
    if error.is::<tower::timeout::error::Elapsed>() {
        ApiError::Timeout("Request timed out".to_string())
    } else {
        ApiError::internal_with_diagnostic("request_middleware", "middleware_error")
    }
}

fn log_shutdown_signal_result(result: std::io::Result<&'static str>) {
    let signal = match result {
        Ok(signal) => signal,
        Err(_) => {
            #[rustfmt::skip]
            tracing::warn!(event_name = "api_server.shutdown_signal.failed", error_type = "signal_handler", error_code = "signal_wait_failed", "Failed to receive shutdown signal");
            "unknown"
        }
    };
    #[rustfmt::skip]
    tracing::info!(event_name = "api_server.shutdown_requested", signal, "API server shutdown requested");
}

impl ApiServer {
    /// Create new API server without database persistence.
    ///
    /// History, certificate-inventory and stats endpoints will report 503
    /// Service Unavailable until a pool is supplied via [`Self::with_db_pool`].
    pub fn new(config: ApiConfig) -> Result<Self> {
        Self::with_db_pool(config, None)
    }

    /// Create a new API server with an optional database pool attached.
    ///
    /// When `db_pool` is `Some`, the database-backed endpoints (history,
    /// certificate inventory, stats persistence) become available. The
    /// `--serve --db-config <file>` invocation supplies the pool.
    pub fn with_db_pool(
        config: ApiConfig,
        db_pool: Option<Arc<crate::db::DatabasePool>>,
    ) -> Result<Self> {
        Self::with_db_pool_and_config_path(config, db_pool, None)
    }

    pub fn with_db_pool_and_config_path(
        config: ApiConfig,
        db_pool: Option<Arc<crate::db::DatabasePool>>,
        config_path: Option<std::path::PathBuf>,
    ) -> Result<Self> {
        let mut state = AppState::new_with_config_path(config.clone(), config_path)?;
        state.db_pool = db_pool;
        if let Some(pool) = &state.db_pool {
            state.replace_results_store(Arc::new(pool.as_ref().clone()));
        }
        if config.job_backend == JobBackend::Database {
            let pool =
                state
                    .db_pool
                    .clone()
                    .ok_or_else(|| crate::error::TlsError::ConfigError {
                        message: "database job backend requires a configured database pool"
                            .to_string(),
                    })?;
            let retention = config.job_retention()?;
            state.replace_job_queue(DatabaseJobQueue::new(
                pool,
                config.job_queue_capacity,
                Some(retention),
            ));
            #[rustfmt::skip]
            tracing::info!(event_name = "scan_jobs.initialized", backend = "database", capacity = config.job_queue_capacity, outcome = "ready", "Scan job queue initialized");
        }

        Ok(Self {
            config,
            state: Arc::new(state),
        })
    }

    /// Build the authenticated application router without binding a listener.
    ///
    /// This is useful for embedded deployments and integration tests that need
    /// to exercise the same middleware and route graph as [`Self::run`].
    pub fn router(&self) -> Result<Router> {
        // Create API routes
        let api_routes = Router::new()
            // Scan routes — create/cancel are write actions and require at least
            // User permission; status/results/stream are reads (ReadOnly allowed).
            .route(
                "/scan",
                post(routes::scans::create_scan)
                    .layer(axum_middleware::from_fn(middleware::require_user)),
            )
            .route("/scan/{id}", get(routes::scans::get_scan_status))
            .route(
                "/scan/{id}",
                delete(routes::scans::cancel_scan)
                    .layer(axum_middleware::from_fn(middleware::require_user)),
            )
            .route("/scan/{id}/results", get(routes::scans::get_scan_results))
            .route("/scan/{id}/stream", get(routes::scans::websocket_handler))
            .route(
                "/scan/{id}/stream-ticket",
                post(routes::scans::create_stream_ticket),
            )
            // Credential lifecycle is restricted to administrators and never
            // returns a stored hash or an existing secret.
            .route(
                "/credentials",
                get(routes::credentials::list_credentials)
                    .post(routes::credentials::create_credential)
                    .layer(axum_middleware::from_fn(middleware::require_admin)),
            )
            .route(
                "/credentials/{key_id}/rotate",
                post(routes::credentials::rotate_credential)
                    .layer(axum_middleware::from_fn(middleware::require_admin)),
            )
            .route(
                "/credentials/{key_id}/revoke",
                post(routes::credentials::revoke_credential)
                    .layer(axum_middleware::from_fn(middleware::require_admin)),
            )
            // Certificate routes
            .route(
                "/certificates",
                get(routes::certificates::list_certificates_for_auth)
                    .layer(axum_middleware::from_fn(middleware::require_user)),
            )
            .route(
                "/certificates/{fingerprint}",
                get(routes::certificates::get_certificate_for_auth)
                    .layer(axum_middleware::from_fn(middleware::require_user)),
            )
            // Compliance checks run a fresh full scan of the target, so they are
            // a write action (User+) like POST /scan, not a ReadOnly read.
            .route(
                "/compliance/{framework}",
                get(routes::compliance::check_compliance)
                    .layer(axum_middleware::from_fn(middleware::require_user)),
            )
            // Policy routes — create/evaluate are write actions (User+); get is a read.
            .route(
                "/policies",
                post(routes::policies::create_policy)
                    .layer(axum_middleware::from_fn(middleware::require_user)),
            )
            .route("/policies/{id}", get(routes::policies::get_policy))
            .route(
                "/policies/{id}/evaluate",
                post(routes::policies::evaluate_policy)
                    .layer(axum_middleware::from_fn(middleware::require_user)),
            )
            // History routes
            .route(
                "/history/{domain}",
                get(routes::history::get_history_for_auth)
                    .layer(axum_middleware::from_fn(middleware::require_user)),
            )
            // Stats routes
            .route(
                "/stats",
                get(routes::stats::get_stats_for_auth)
                    .layer(axum_middleware::from_fn(middleware::require_user)),
            )
            // Prometheus counters are process-wide (every tenant's traffic and
            // queue depth), so only administrators may scrape them.
            .route(
                "/metrics",
                get(routes::prometheus::metrics)
                    .layer(axum_middleware::from_fn(middleware::require_admin)),
            )
            // Health check
            .route("/health", get(routes::health::health_check));

        // Build main router with versioning
        // Note: Middleware layers are applied in reverse order in Axum
        let router = Router::new()
            .nest("/api/v1", api_routes)
            // Also support /health at root level
            .route("/health", get(routes::health::health_check))
            // Add OpenAPI/Swagger UI if enabled
            .merge(self.swagger_routes())
            // Unknown paths and methods answer with the JSON error body too.
            .fallback(unknown_route)
            .method_not_allowed_fallback(method_not_allowed)
            // Authenticate before the per-key limiter needs the principal.
            .layer(axum_middleware::from_fn_with_state(
                self.state.clone(),
                middleware::rate_limit,
            ))
            .layer(axum_middleware::from_fn_with_state(
                self.state.credential_store.clone(),
                middleware::authenticate,
            ))
            // Throttle client addresses whose credentials keep failing; it
            // wraps authentication so it sees the 401 answers.
            .layer(axum_middleware::from_fn_with_state(
                self.state.clone(),
                middleware::throttle_failed_authentication,
            ));

        // CORS is opt-in and only permits explicitly configured origins.
        let mut router = if self.config.enable_cors {
            router.layer(middleware::cors_layer_with_origins(
                self.config.allowed_origins.clone(),
            )?)
        } else {
            router
        };

        if self.config.tls_cert_file.is_some() {
            router = router.layer(SetResponseHeaderLayer::if_not_present(
                axum::http::header::STRICT_TRANSPORT_SECURITY,
                axum::http::HeaderValue::from_static("max-age=31536000"),
            ));
        }

        #[cfg(test)]
        let router = router.route(
            "/__test/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(2)).await;
                "ok"
            }),
        );

        Ok(router
            // Enforce the configured JSON/body size limit for request extractors.
            .layer(DefaultBodyLimit::max(self.config.max_body_size))
            // Report unknown request-body fields (Kubernetes-style fieldValidation).
            .layer(axum_middleware::from_fn(field_validation::field_warnings))
            // Bound total request handling time using the configured API timeout.
            .layer(
                ServiceBuilder::new()
                    .layer(HandleErrorLayer::new(handle_timeout_error))
                    .timeout(Duration::from_secs(self.config.request_timeout_seconds)),
            )
            // Add compression
            .layer(CompressionLayer::new())
            // Keep metrics outermost so timeout, CORS, auth and quota
            // rejections all receive request IDs and audit events.
            .layer(axum_middleware::from_fn_with_state(
                self.state.clone(),
                middleware::metrics,
            ))
            // Outermost: any answer sent before the request body was read
            // ends the connection, and says so.
            .layer(axum_middleware::from_fn(middleware::close_on_unread_body))
            // Add shared state
            .with_state(self.state.clone()))
    }

    /// Build Swagger UI routes.
    ///
    /// Swagger UI is only available when the `swagger` cargo feature is enabled
    /// (it requires downloading the Swagger UI bundle at build time). When the
    /// feature is disabled, this is a no-op even if `enable_swagger` is set, so
    /// the rest of the API server builds and runs fully offline.
    fn swagger_routes(&self) -> Router<Arc<AppState>> {
        #[cfg(feature = "swagger")]
        {
            if self.config.enable_swagger {
                use utoipa::OpenApi;
                use utoipa_swagger_ui::SwaggerUi;

                let openapi = crate::api::openapi::ApiDoc::openapi();

                return Router::new()
                    .merge(SwaggerUi::new("/api/docs").url("/api/docs/openapi.json", openapi));
            }
        }
        #[cfg(not(feature = "swagger"))]
        {
            if self.config.enable_swagger {
                #[rustfmt::skip]
                tracing::warn!(event_name = "api.swagger.unavailable", reason = "feature_disabled", "Swagger UI is configured but unavailable in this build");
            }
        }
        Router::new()
    }

    /// Run the server
    pub async fn run(self) -> Result<()> {
        self.run_with_shutdown_signal(crate::utils::shutdown::shutdown_signal())
            .await
    }

    async fn run_with_shutdown_signal(
        self,
        signal: impl Future<Output = std::io::Result<&'static str>> + Send + 'static,
    ) -> Result<()> {
        use tracing::instrument::WithSubscriber;

        let subscriber = tracing::dispatcher::get_default(Clone::clone);
        let shutdown = async move {
            log_shutdown_signal_result(signal.await);
        }
        .with_subscriber(subscriber);
        self.run_with_shutdown(shutdown).await
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    async fn run_with_shutdown(
        self,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> Result<()> {
        // API-only deployments can hand the shared database queue to external
        // workers instead of running a local executor.
        let background_tasks = if self.config.local_executor {
            let state = self.state.clone();
            Some(state.start_executor().await?)
        } else {
            None
        };

        // The executor's shutdown grace period starts with the signal, not
        // after the HTTP server has drained its connections.
        let executor = background_tasks
            .as_ref()
            .map(|_| self.state.executor.clone());
        let signalled = Arc::new(tokio::sync::Notify::new());
        let signal_seen = signalled.clone();
        let shutdown = async move {
            shutdown.await;
            signal_seen.notify_one();
            if let Some(executor) = executor {
                crate::api::state::log_executor_shutdown_result(executor.shutdown().await);
            }
        };
        let drain_grace = Duration::from_secs(self.config.shutdown_grace_seconds);

        // Build router
        let app = self.router()?;

        // Create listener
        let addr = canonical_target(&self.config.host, self.config.port);
        let listener = TcpListener::bind(&addr).await?;

        let tls_enabled = self.config.tls_cert_file.is_some();
        #[rustfmt::skip]
        info!(event_name = "api_server.listening", bind_address = %addr, transport = if tls_enabled { "https" } else { "http" }, "API server listening");
        // Serve with native TLS when both certificate paths are configured.
        if let (Some(cert_file), Some(key_file)) =
            (&self.config.tls_cert_file, &self.config.tls_key_file)
        {
            let tls_config = load_api_tls_config(
                cert_file,
                key_file,
                self.config.tls_client_ca_file.as_deref(),
            )?;
            let listener = ApiListener::Tls(TlsListener::new(
                listener,
                TlsAcceptor::from(Arc::new(tls_config)),
            ));
            let serve = serve_api(listener, app, Box::pin(shutdown));
            serve_until_drained(Box::pin(serve), signalled, drain_grace).await?;
        } else {
            let serve = serve_api(ApiListener::Plain(listener), app, Box::pin(shutdown));
            serve_until_drained(Box::pin(serve), signalled, drain_grace).await?;
        }

        if let Some(background_tasks) = background_tasks {
            background_tasks.shutdown().await?;
        }
        info!(event_name = "api_server.stopped", "API server stopped");
        Ok(())
    }

    /// Get the application state
    pub fn state(&self) -> Arc<AppState> {
        self.state.clone()
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::config::{JobBackend, Permission};
    use crate::api::jobs::ScanJob;
    use crate::db::{DatabaseConfig, DatabasePool};
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tower::ServiceExt;

    fn write_test_tls_pair(
        directory: &std::path::Path,
        name: &str,
    ) -> (std::path::PathBuf, std::path::PathBuf, String) {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("test certificate should be generated");
        let cert_path = directory.join(format!("{name}.pem"));
        let key_path = directory.join(format!("{name}-key.pem"));
        let certificate = certified.cert.pem();
        std::fs::write(&cert_path, &certificate).expect("test certificate should be written");
        std::fs::write(&key_path, certified.signing_key.serialize_pem())
            .expect("test key should be written");
        (cert_path, key_path, certificate)
    }

    #[derive(Clone)]
    struct TlsListenerOutput(Arc<std::sync::Mutex<Vec<u8>>>);

    struct TlsListenerWriter(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for TlsListenerWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for TlsListenerOutput {
        type Writer = TlsListenerWriter;

        fn make_writer(&'a self) -> Self::Writer {
            TlsListenerWriter(self.0.clone())
        }
    }

    #[test]
    fn api_tls_config_validates_server_material_and_client_ca() {
        let directory = tempfile::tempdir().expect("test directory should be created");
        let (cert_path, key_path, certificate) = write_test_tls_pair(directory.path(), "server");
        assert!(load_api_tls_config(&cert_path, &key_path, None).is_ok());

        let error =
            load_api_tls_config(&directory.path().join("missing-cert.pem"), &key_path, None)
                .expect_err("missing server certificate must fail");
        assert!(
            error
                .to_string()
                .contains("Failed to load API TLS material")
        );

        let error = load_api_tls_config(
            &cert_path,
            &key_path,
            Some(&directory.path().join("missing-ca.pem")),
        )
        .expect_err("missing client CA must fail");
        assert!(
            error
                .to_string()
                .contains("Failed to read API TLS client CA")
        );

        let malformed_ca = directory.path().join("malformed-ca.pem");
        std::fs::write(
            &malformed_ca,
            "-----BEGIN CERTIFICATE-----\n%%%\n-----END CERTIFICATE-----\n",
        )
        .expect("malformed CA fixture should be written");
        let error = load_api_tls_config(&cert_path, &key_path, Some(&malformed_ca))
            .expect_err("malformed client CA must fail");
        assert!(
            error
                .to_string()
                .contains("Failed to parse API TLS client CA")
        );

        let invalid_der_ca = directory.path().join("invalid-der-ca.pem");
        std::fs::write(
            &invalid_der_ca,
            "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n",
        )
        .expect("invalid DER CA fixture should be written");
        let error = load_api_tls_config(&cert_path, &key_path, Some(&invalid_der_ca))
            .expect_err("invalid client CA DER must fail");
        assert!(error.to_string().contains("Invalid API TLS client CA"));

        let key_as_ca = directory.path().join("key-as-ca.pem");
        std::fs::write(&key_as_ca, std::fs::read(&key_path).unwrap())
            .expect("key fixture should be copied");
        let error = load_api_tls_config(&cert_path, &key_path, Some(&key_as_ca))
            .expect_err("client CA without certificates must fail");
        assert!(error.to_string().contains("contains no certificates"));

        let ca_path = directory.path().join("client-ca.pem");
        std::fs::write(&ca_path, certificate).expect("client CA fixture should be written");
        assert!(load_api_tls_config(&cert_path, &key_path, Some(&ca_path)).is_ok());

        let (_, other_key_path, _) = write_test_tls_pair(directory.path(), "other");
        let error = load_api_tls_config(&cert_path, &other_key_path, None)
            .expect_err("mismatched server certificate and key must fail");
        assert!(error.to_string().contains("does not match"), "{error}");

        // A matching pair the TLS provider cannot sign with (Ed448).
        let key = openssl::pkey::PKey::generate_ed448().expect("Ed448 key should generate");
        let mut name = openssl::x509::X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "localhost").unwrap();
        let name = name.build();
        let mut builder = openssl::x509::X509::builder().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&openssl::asn1::Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        builder
            .sign(&key, openssl::hash::MessageDigest::null())
            .unwrap();
        let ed448_cert = directory.path().join("ed448.pem");
        let ed448_key = directory.path().join("ed448-key.pem");
        std::fs::write(&ed448_cert, builder.build().to_pem().unwrap()).unwrap();
        std::fs::write(&ed448_key, key.private_key_to_pem_pkcs8().unwrap()).unwrap();
        let error = load_api_tls_config(&ed448_cert, &ed448_key, None)
            .expect_err("a key type the TLS provider cannot use must fail");
        assert!(
            error.to_string().contains("Invalid API TLS material"),
            "{error}"
        );
    }

    #[test]
    fn api_tls_config_rejects_provider_without_compatible_cipher_suites() {
        let directory = tempfile::tempdir().expect("test directory should be created");
        let (cert_path, key_path, _) = write_test_tls_pair(directory.path(), "empty-provider");
        let mut provider = crate::utils::rustls_provider::default_provider();
        provider.cipher_suites.clear();

        let error =
            load_api_tls_config_with_provider(&cert_path, &key_path, None, Arc::new(provider))
                .expect_err("a provider without cipher suites cannot configure protocol versions");

        assert!(
            error
                .to_string()
                .contains("Failed to configure API TLS protocol versions")
        );
    }

    #[test]
    fn api_tls_client_verifier_rejects_empty_trust_roots() {
        let error = build_api_client_cert_verifier(
            rustls::RootCertStore::empty(),
            Arc::new(crate::utils::rustls_provider::default_provider()),
        )
        .expect_err("an empty trust store cannot build a client verifier");

        assert!(
            error
                .to_string()
                .contains("Invalid API TLS client verifier")
        );
    }

    #[tokio::test]
    async fn tls_listener_retries_transient_tcp_accept_errors() {
        use tracing::instrument::WithSubscriber;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test TCP listener should bind");
        let address = listener.local_addr().unwrap();
        let listener_ref = &listener;
        let fail_once = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let fail_once_for_accept = Arc::clone(&fail_once);
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_ansi(false)
            .with_writer(TlsListenerOutput(output.clone()))
            .finish();
        let accept = accept_tcp_with_retry(move || {
            let fail_once = Arc::clone(&fail_once_for_accept);
            async move {
                if fail_once.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    Err(std::io::Error::other("transient accept failure"))
                } else {
                    listener_ref.accept().await
                }
            }
        })
        .with_subscriber(crate::test_tracing::dispatch(subscriber));

        let (accepted, client) = tokio::join!(accept, TcpStream::connect(address));
        let (stream, peer) = accepted;
        let client = client.expect("client should connect after retry");

        assert_eq!(peer, client.local_addr().unwrap());
        drop(stream);
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(
            event["fields"]["event_name"],
            "api.tls_listener.accept_failed"
        );
        assert_eq!(event["fields"]["retry_delay_ms"], 100);
        assert_eq!(event["fields"]["outcome"], "retrying");
    }

    /// A TLS acceptor for a fresh self-signed `localhost` certificate and a
    /// client connector that trusts it.
    fn tls_listener_fixture(
        directory: &std::path::Path,
        name: &str,
    ) -> (TlsAcceptor, tokio_rustls::TlsConnector) {
        let (cert_path, key_path, certificate) = write_test_tls_pair(directory, name);
        let acceptor = TlsAcceptor::from(Arc::new(
            load_api_tls_config(&cert_path, &key_path, None)
                .expect("test TLS server configuration should load"),
        ));
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(
                pem::parse(certificate)
                    .expect("test PEM should parse")
                    .into_contents(),
            ))
            .expect("test certificate should be trusted by the client");
        let connector = tokio_rustls::TlsConnector::from(Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                crate::utils::rustls_provider::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("test TLS protocol versions should be supported")
            .with_root_certificates(roots)
            .with_no_client_auth(),
        ));
        (acceptor, connector)
    }

    #[tokio::test]
    async fn tls_listener_accepts_clients_while_another_stays_silent() {
        use axum::serve::Listener;

        let directory = tempfile::tempdir().expect("test directory should be created");
        let (acceptor, connector) = tls_listener_fixture(directory.path(), "silent");
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("TLS listener fixture should bind");
        let address = listener.local_addr().expect("listener address");
        let mut tls_listener = TlsListener::new(listener, acceptor);
        let accept_task = tokio::spawn(async move { tls_listener.accept().await });

        // Connects and never sends a ClientHello; it stays open for the test.
        let _silent = TcpStream::connect(address)
            .await
            .expect("silent client should connect");
        tokio::time::sleep(Duration::from_millis(50)).await;
        let client_stream = TcpStream::connect(address)
            .await
            .expect("valid client should connect");
        let server_name = rustls::pki_types::ServerName::try_from("localhost".to_string())
            .expect("test hostname should be valid");
        let client = tokio::time::timeout(
            Duration::from_secs(2),
            connector.connect(server_name, client_stream),
        )
        .await
        .expect("a silent client must not hold up other handshakes")
        .expect("TLS handshake should succeed");
        let (_server_stream, peer) = tokio::time::timeout(Duration::from_secs(2), accept_task)
            .await
            .expect("TLS listener should return the valid connection")
            .expect("TLS listener task should not panic");

        assert_eq!(peer, client.get_ref().0.local_addr().unwrap());
    }

    #[tokio::test]
    async fn tls_listener_closes_handshakes_that_exceed_the_timeout() {
        use axum::serve::Listener;
        use tracing::instrument::WithSubscriber;

        let directory = tempfile::tempdir().expect("test directory should be created");
        let (acceptor, _) = tls_listener_fixture(directory.path(), "timeout");
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("TLS listener fixture should bind");
        let address = listener.local_addr().expect("listener address");
        let mut tls_listener = TlsListener::new(listener, acceptor);
        assert_eq!(tls_listener.handshake_timeout, TLS_HANDSHAKE_TIMEOUT);
        tls_listener.handshake_timeout = Duration::from_millis(100);
        let output = TlsListenerOutput(Arc::new(std::sync::Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(output.clone())
            .finish();
        let accept_task = tokio::spawn(
            async move { tls_listener.accept().await }
                .with_subscriber(crate::test_tracing::dispatch(subscriber)),
        );

        let mut silent = TcpStream::connect(address)
            .await
            .expect("silent client should connect");
        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), silent.read_to_end(&mut received))
            .await
            .expect("the listener should close a stalled handshake")
            .expect("closing the connection is not a read error");

        assert!(received.is_empty());
        assert!(!accept_task.is_finished());
        accept_task.abort();
        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|event| event["fields"]["event_name"] == "api.tls_listener.handshake_timeout")
            .unwrap_or_else(|| panic!("missing timeout event: {output}"));
        assert_eq!(event["level"], "DEBUG");
        assert_eq!(event["fields"]["timeout_ms"], 100);
        assert_eq!(event["fields"]["outcome"], "closed");
    }

    #[tokio::test]
    async fn tls_listener_rejects_bad_handshake_and_accepts_next_client() {
        use axum::serve::Listener;
        use tracing::instrument::WithSubscriber;

        let directory = tempfile::tempdir().expect("test directory should be created");
        let (acceptor, connector) = tls_listener_fixture(directory.path(), "listener");
        let server_name = rustls::pki_types::ServerName::try_from("localhost".to_string())
            .expect("test hostname should be valid");
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("TLS listener fixture should bind");
        let address = listener
            .local_addr()
            .expect("TLS listener fixture should have an address");
        let output = TlsListenerOutput(Arc::new(std::sync::Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(output.clone())
            .finish();
        let mut tls_listener = TlsListener::new(listener, acceptor);
        let accept_task = tokio::spawn(
            async move { tls_listener.accept().await }
                .with_subscriber(crate::test_tracing::dispatch(subscriber)),
        );

        drop(
            TcpStream::connect(address)
                .await
                .expect("malformed client should connect"),
        );

        let client_stream = TcpStream::connect(address)
            .await
            .expect("valid client should connect after the rejected handshake");
        let client = tokio::time::timeout(
            Duration::from_secs(2),
            connector.connect(server_name, client_stream),
        )
        .await
        .expect("TLS client handshake should complete")
        .expect("TLS listener should accept a valid client after a bad handshake");
        let (_server_stream, peer) = tokio::time::timeout(Duration::from_secs(2), accept_task)
            .await
            .expect("TLS listener should return the valid connection")
            .expect("TLS listener task should not panic");

        assert_eq!(peer, client.get_ref().0.local_addr().unwrap());
        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        assert!(
            output.contains("api.tls_listener.handshake_rejected"),
            "{output}"
        );
    }

    #[tokio::test]
    async fn tls_listener_reports_its_bound_address() {
        use axum::serve::Listener;

        let directory = tempfile::tempdir().expect("test directory should be created");
        let (cert_path, key_path, _) = write_test_tls_pair(directory.path(), "listener-address");
        let acceptor = TlsAcceptor::from(Arc::new(
            load_api_tls_config(&cert_path, &key_path, None)
                .expect("test TLS configuration should load"),
        ));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("TLS listener fixture should bind");
        let expected = listener
            .local_addr()
            .expect("TLS listener fixture should have an address");
        let tls_listener = TlsListener::new(listener, acceptor);

        assert_eq!(tls_listener.local_addr().unwrap(), expected);
    }

    #[test]
    fn listener_accept_backoff_is_exponential_and_capped() {
        assert_eq!(
            next_accept_retry_delay(ACCEPT_RETRY_INITIAL_DELAY),
            Duration::from_millis(200)
        );
        assert_eq!(
            next_accept_retry_delay(Duration::from_secs(4)),
            ACCEPT_RETRY_MAX_DELAY
        );
        assert_eq!(
            next_accept_retry_delay(ACCEPT_RETRY_MAX_DELAY),
            ACCEPT_RETRY_MAX_DELAY
        );
    }

    #[test]
    fn listener_accept_failure_logs_retry_context() {
        use std::{io::Write, sync::Mutex};
        use tracing_subscriber::fmt::MakeWriter;

        #[derive(Clone)]
        struct Output(Arc<Mutex<Vec<u8>>>);
        struct Writer(Arc<Mutex<Vec<u8>>>);

        impl Write for Writer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> MakeWriter<'a> for Output {
            type Writer = Writer;

            fn make_writer(&'a self) -> Self::Writer {
                Writer(self.0.clone())
            }
        }

        let output = Output(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(output.clone())
            .finish();
        crate::test_tracing::with_subscriber(subscriber, || {
            log_listener_accept_failure(Duration::from_millis(400));
        });

        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(event["level"], "WARN");
        assert_eq!(
            event["fields"]["event_name"],
            "api.tls_listener.accept_failed"
        );
        assert_eq!(event["fields"]["retry_delay_ms"], 400);
        assert_eq!(event["fields"]["outcome"], "retrying");
    }

    #[test]
    fn test_server_creation() {
        let config = ApiConfig::default();
        let server = ApiServer::new(config);
        assert!(server.is_ok());
    }

    #[cfg(not(feature = "swagger"))]
    #[test]
    fn configured_swagger_without_feature_logs_unavailable_event() {
        let config = ApiConfig {
            enable_swagger: true,
            ..ApiConfig::default()
        };
        let server = ApiServer::new(config).expect("API server should initialize");
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_ansi(false)
            .with_writer(TlsListenerOutput(output.clone()))
            .finish();

        crate::test_tracing::with_subscriber(subscriber, || {
            let _routes = server.swagger_routes();
        });

        let output = String::from_utf8(output.lock().unwrap().clone())
            .expect("captured event should be UTF-8");
        let event: serde_json::Value = serde_json::from_str(output.trim())
            .expect("unavailable Swagger event should be valid JSON");
        assert_eq!(event["level"], "WARN");
        assert_eq!(event["fields"]["event_name"], "api.swagger.unavailable");
        assert_eq!(event["fields"]["reason"], "feature_disabled");
    }

    #[cfg(feature = "swagger")]
    #[test]
    fn configured_swagger_with_feature_builds_routes() {
        let config = ApiConfig {
            enable_swagger: true,
            ..ApiConfig::default()
        };
        let server = ApiServer::new(config).expect("API server should initialize");

        let _routes = server.swagger_routes();
    }

    #[test]
    fn shutdown_signal_results_emit_safe_structured_events() {
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_ansi(false)
            .with_writer(TlsListenerOutput(output.clone()))
            .finish();
        crate::test_tracing::with_subscriber(subscriber, || {
            log_shutdown_signal_result(Ok("SIGTERM"));
            log_shutdown_signal_result(Err(std::io::Error::other("private signal detail")));
        });

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 3, "{output}");
        assert_eq!(
            events[0]["fields"]["event_name"],
            "api_server.shutdown_requested"
        );
        assert_eq!(events[0]["fields"]["signal"], "SIGTERM");
        assert_eq!(
            events[1]["fields"]["event_name"],
            "api_server.shutdown_signal.failed"
        );
        assert_eq!(events[1]["fields"]["error_code"], "signal_wait_failed");
        assert_eq!(events[2]["fields"]["signal"], "unknown");
        assert!(!output.contains("private signal detail"));
    }

    #[tokio::test]
    async fn server_startup_returns_bind_errors_without_local_executor() {
        let directory = tempfile::tempdir().expect("test directory should be created");
        let pool = DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("jobs.db")))
            .await
            .expect("temporary database pool should be created");
        let occupied = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let address = occupied.local_addr().expect("test listener has an address");
        let config = ApiConfig {
            host: address.ip().to_string(),
            port: address.port(),
            local_executor: false,
            job_backend: JobBackend::Database,
            ..Default::default()
        };

        ApiServer::with_db_pool(config, Some(Arc::new(pool)))
            .expect("server configuration should be valid")
            .run()
            .await
            .expect_err("startup should return the occupied address error");
    }

    /// Runs the server until the returned sender fires. Every lifecycle test
    /// shares this one shutdown-future type, so the plain-HTTP and TLS paths
    /// exercise the same `run_with_shutdown` instantiation.
    fn run_until_shutdown(
        server: ApiServer,
    ) -> (
        tokio::sync::oneshot::Sender<()>,
        impl Future<Output = Result<()>> + Send,
    ) {
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let run = server.run_with_shutdown(async move {
            let _ = shutdown_rx.await;
        });
        (shutdown_tx, run)
    }

    #[tokio::test]
    async fn server_serves_health_and_gracefully_stops_on_shutdown_future() {
        use tracing::instrument::WithSubscriber;

        let reservation = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test port should be reserved");
        let port = reservation.local_addr().unwrap().port();
        drop(reservation);
        let config = ApiConfig {
            host: "127.0.0.1".to_string(),
            port,
            ..Default::default()
        };
        let server = ApiServer::new(config).expect("server configuration should be valid");
        let (shutdown_tx, run) = run_until_shutdown(server);
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_ansi(false)
            .with_writer(TlsListenerOutput(output.clone()))
            .finish();
        let server_task =
            tokio::spawn(run.with_subscriber(crate::test_tracing::dispatch(subscriber)));

        let mut connection = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match TcpStream::connect(("127.0.0.1", port)).await {
                    Ok(connection) => break connection,
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        })
        .await
        .expect("server should bind and accept a loopback connection before timeout");
        connection
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("health request should be sent");
        let mut response = Vec::new();
        connection
            .read_to_end(&mut response)
            .await
            .expect("health response should finish");
        assert!(response.starts_with(b"HTTP/1.1 200 OK"));

        shutdown_tx.send(()).expect("shutdown signal should send");
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("server should shut down gracefully")
            .expect("server task should not panic")
            .expect("server should stop successfully");

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        let listening = events
            .iter()
            .find(|event| event["fields"]["event_name"] == "api_server.listening")
            .expect("server startup should emit a listening event");
        assert_eq!(
            listening["fields"]["bind_address"],
            format!("127.0.0.1:{port}")
        );
        assert_eq!(listening["fields"]["transport"], "http");
    }

    #[tokio::test]
    async fn shutdown_closes_a_stalled_request_after_the_grace_period() {
        let reservation = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test port should be reserved");
        let port = reservation.local_addr().unwrap().port();
        drop(reservation);
        let server = ApiServer::new(ApiConfig {
            host: "127.0.0.1".to_string(),
            port,
            shutdown_grace_seconds: 1,
            ..Default::default()
        })
        .expect("server configuration should be valid");
        let (shutdown_tx, run) = run_until_shutdown(server);
        let server_task = tokio::spawn(run);
        let mut connection = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match TcpStream::connect(("127.0.0.1", port)).await {
                    Ok(connection) => break connection,
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        })
        .await
        .expect("server should accept a loopback connection");
        // Half a request, then silence: hyper waits for the rest of the head.
        connection
            .write_all(b"GET /health HTTP/1.1\r\n")
            .await
            .expect("partial request should be sent");
        tokio::time::sleep(Duration::from_millis(100)).await;

        shutdown_tx.send(()).expect("shutdown signal should send");
        tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("a stalled client must not keep the server from stopping")
            .expect("server task should not panic")
            .expect("server should stop successfully");
    }

    /// The failed-authentication throttle keys on the peer address that
    /// `serve_api` attaches as `ConnectInfo<PeerAddr>`; without it the throttle
    /// skips every request. Drive the production server over TCP so a server
    /// that stops attaching the address fails here.
    #[tokio::test]
    async fn production_server_throttles_failed_authentication_by_peer_address() {
        let reservation = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test port should be reserved");
        let port = reservation.local_addr().unwrap().port();
        drop(reservation);
        let server = ApiServer::new(ApiConfig {
            host: "127.0.0.1".to_string(),
            port,
            auth_failure_limit: 2,
            ..Default::default()
        })
        .expect("server configuration should be valid");
        let (shutdown_tx, run) = run_until_shutdown(server);
        let server_task = tokio::spawn(run);
        let mut statuses = Vec::new();
        for _ in 0..3 {
            let mut connection = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    match TcpStream::connect(("127.0.0.1", port)).await {
                        Ok(connection) => break connection,
                        Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                    }
                }
            })
            .await
            .expect("server should accept a loopback connection");
            connection
                .write_all(
                    b"GET /api/v1/stats HTTP/1.1\r\nHost: localhost\r\nX-API-Key: wrong\r\nConnection: close\r\n\r\n",
                )
                .await
                .expect("request should be sent");
            let mut response = Vec::new();
            connection
                .read_to_end(&mut response)
                .await
                .expect("response should finish");
            let response = String::from_utf8(response).unwrap();
            statuses.push(response.lines().next().unwrap_or_default().to_string());
        }

        assert_eq!(
            statuses,
            [
                "HTTP/1.1 401 Unauthorized",
                "HTTP/1.1 401 Unauthorized",
                "HTTP/1.1 429 Too Many Requests",
            ]
        );
        shutdown_tx.send(()).expect("shutdown signal should send");
        tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("server should stop")
            .expect("server task should not panic")
            .expect("server should stop successfully");
    }

    #[tokio::test(start_paused = true)]
    async fn serve_api_closes_connections_that_never_finish_the_request_head() {
        use tracing::instrument::WithSubscriber;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let address = listener.local_addr().unwrap();
        let output = TlsListenerOutput(Arc::new(std::sync::Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(output.clone())
            .finish();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(
            serve_api(
                ApiListener::Plain(listener),
                Router::new().route("/health", get(|| async { "ok" })),
                Box::pin(async move {
                    let _ = shutdown_rx.await;
                }),
            )
            .with_subscriber(crate::test_tracing::dispatch(subscriber)),
        );

        let mut client = TcpStream::connect(address).await.expect("client connects");
        client
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .expect("partial request head should be sent");
        let mut received = Vec::new();
        // Time is paused and jumps to the earliest timer whenever the runtime
        // is idle, even while loopback I/O is still in flight. A guard on the
        // same clock (`tokio::time::timeout`) could be that earliest timer
        // before the server has accepted the connection and armed its 30 s
        // header timeout, and the clock then jumped past the guard. The guard
        // therefore runs on a real-time thread, so the server's header timer
        // is the only timer this runtime has.
        let (expired_tx, expired_rx) = tokio::sync::oneshot::channel::<()>();
        let (finished_tx, finished_rx) = std::sync::mpsc::channel::<()>();
        let guard = std::thread::spawn(move || {
            if finished_rx.recv_timeout(Duration::from_secs(60)).is_err() {
                expired_tx.send(()).expect("test should await the guard");
            }
        });
        tokio::select! {
            read = client.read_to_end(&mut received) => {
                read.expect("closing is not a read error");
            }
            _ = expired_rx => panic!("the server must close a connection whose request head never ends"),
        }
        finished_tx
            .send(())
            .expect("guard thread should wait for the read");
        guard.join().expect("guard thread should not panic");

        shutdown_tx.send(()).expect("shutdown signal should send");
        server
            .await
            .expect("server task should not panic")
            .expect("server should stop");
        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|event| event["fields"]["event_name"] == "api_server.connection.error")
            .unwrap_or_else(|| panic!("missing connection error event: {output}"));
        assert_eq!(event["level"], "DEBUG");
        assert_eq!(event["fields"]["error_code"], "header_read_timeout");
        assert_eq!(event["fields"]["outcome"], "closed");
    }

    #[tokio::test]
    async fn serve_api_upgrades_websocket_connections() {
        use axum::extract::ws::{Message, WebSocketUpgrade};
        use futures::{SinkExt, StreamExt};

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let address = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/echo",
            get(|upgrade: WebSocketUpgrade| async move {
                upgrade.on_upgrade(|mut socket| async move {
                    if let Some(Ok(Message::Text(text))) = socket.recv().await {
                        socket
                            .send(Message::Text(text))
                            .await
                            .expect("echo should be sent");
                    }
                })
            }),
        );
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve_api(
            ApiListener::Plain(listener),
            app,
            Box::pin(async move {
                let _ = shutdown_rx.await;
            }),
        ));

        let (mut socket, _) = tokio_tungstenite::connect_async(format!("ws://{address}/echo"))
            .await
            .expect("websocket upgrade should succeed");
        socket
            .send(tokio_tungstenite::tungstenite::Message::Text("ping".into()))
            .await
            .expect("message should be sent");
        let echoed = tokio::time::timeout(Duration::from_secs(5), socket.next())
            .await
            .expect("echo should arrive")
            .expect("socket should stay open")
            .expect("echo should be readable");

        assert_eq!(echoed.into_text().expect("text frame").as_str(), "ping");
        shutdown_tx.send(()).expect("shutdown signal should send");
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server should stop")
            .expect("server task should not panic")
            .expect("server should stop cleanly");
    }

    #[tokio::test]
    async fn serve_api_gives_handlers_the_peer_address() {
        use axum::extract::ConnectInfo;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let address = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/peer",
            get(|ConnectInfo(PeerAddr(peer)): ConnectInfo<PeerAddr>| async move {
                peer.to_string()
            }),
        );
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve_api(
            ApiListener::Plain(listener),
            app,
            Box::pin(async move {
                let _ = shutdown_rx.await;
            }),
        ));

        let mut client = TcpStream::connect(address).await.expect("client connects");
        let local = client.local_addr().unwrap();
        client
            .write_all(b"GET /peer HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("request should be sent");
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut response))
            .await
            .expect("response should arrive")
            .expect("response should be readable");
        let response = String::from_utf8(response).unwrap();

        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.ends_with(&local.to_string()), "{response}");
        shutdown_tx.send(()).expect("shutdown signal should send");
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server should stop")
            .expect("server task should not panic")
            .expect("server should stop cleanly");
    }

    /// Send `head` and a `body_len`-byte body on `client` while reading the
    /// response, as a client does that keeps writing a large body. Returns
    /// the lowercase response head and its body.
    async fn exchange_with_large_body(
        client: &mut TcpStream,
        head: &str,
        body_len: usize,
    ) -> (String, String) {
        let (mut reader, mut writer) = client.split();
        let request = format!("{head}Content-Length: {body_len}\r\n\r\n");
        let write = async {
            writer.write_all(request.as_bytes()).await?;
            writer.write_all(&vec![b'x'; body_len]).await
        };
        let read = async {
            let mut received = Vec::new();
            let mut chunk = [0_u8; 4096];
            loop {
                let read = reader
                    .read(&mut chunk)
                    .await
                    .expect("response should arrive");
                assert!(
                    read > 0,
                    "connection closed before the response: {received:?}"
                );
                received.extend_from_slice(&chunk[..read]);
                let text = String::from_utf8_lossy(&received).to_string();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let head = head.to_ascii_lowercase();
                    let length: usize = head
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length: "))
                        .map_or(0, |length| length.parse().unwrap());
                    if body.len() >= length {
                        break (head, body.to_string());
                    }
                }
            }
        };
        // A server that answers early stops reading, so the upload may fail
        // part-way; only the response matters here.
        let (_upload, response) =
            tokio::time::timeout(Duration::from_secs(10), async { tokio::join!(write, read) })
                .await
                .expect("response should arrive in time");
        response
    }

    /// Every answer sent before the request body was read ends the
    /// connection (hyper closes it), so it must carry `Connection: close`
    /// (RFC 9112 §9.6); an answer after reading the whole body keeps the
    /// connection open.
    #[tokio::test]
    async fn production_router_closes_connections_answered_before_the_body() {
        let mut config = ApiConfig {
            auth_failure_limit: 1,
            ..Default::default()
        };
        config.api_keys.clear();
        config
            .api_keys
            .insert("user-key".to_string(), Permission::User);
        config
            .api_keys
            .insert("read-key".to_string(), Permission::ReadOnly);
        let server = ApiServer::new(config).expect("server should build");
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let address = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let serve = tokio::spawn(serve_api(
            ApiListener::Plain(listener),
            server.router().expect("router should build"),
            Box::pin(async move {
                let _ = shutdown_rx.await;
            }),
        ));
        let large = 256 * 1024;
        let scan =
            |extra: &str| format!("POST /api/v1/scan{extra} HTTP/1.1\r\nHost: localhost\r\n");

        // Whole body read (malformed JSON): the connection stays usable.
        let mut client = TcpStream::connect(address).await.expect("client connects");
        let (head, body) = exchange_with_large_body(
            &mut client,
            &format!(
                "{}X-API-Key: user-key\r\nContent-Type: application/json\r\n",
                scan("")
            ),
            large,
        )
        .await;
        assert!(head.starts_with("http/1.1 400"), "{head}");
        assert!(body.contains("MALFORMED_JSON"), "{body}");
        assert!(!head.contains("connection: close"), "{head}");
        let (head, _) = exchange_with_large_body(
            &mut client,
            "GET /health HTTP/1.1\r\nHost: localhost\r\n",
            0,
        )
        .await;
        assert!(head.starts_with("http/1.1 200"), "{head}");

        // The 401 is last but one: it throttles this address, so the final
        // request is answered 429 without checking credentials.
        let early = [
            (
                "403",
                format!(
                    "{}X-API-Key: read-key\r\nContent-Type: application/json\r\n",
                    scan("")
                ),
            ),
            (
                "415",
                format!(
                    "{}X-API-Key: user-key\r\nContent-Type: text/plain\r\n",
                    scan("")
                ),
            ),
            (
                "400",
                format!(
                    "{}X-API-Key: user-key\r\nContent-Type: application/json\r\n",
                    scan("?fieldValidation=bogus")
                ),
            ),
            (
                "413",
                format!(
                    "{}X-API-Key: user-key\r\nContent-Type: application/json\r\n",
                    scan("")
                ),
            ),
            (
                "401",
                format!(
                    "{}X-API-Key: wrong\r\nContent-Type: application/json\r\n",
                    scan("")
                ),
            ),
            (
                "429",
                format!(
                    "{}X-API-Key: user-key\r\nContent-Type: application/json\r\n",
                    scan("")
                ),
            ),
        ];
        for (status, head) in early {
            let body_len = if status == "413" {
                2 * 1024 * 1024
            } else {
                large
            };
            let mut client = TcpStream::connect(address).await.expect("client connects");
            let (head, _) = exchange_with_large_body(&mut client, &head, body_len).await;
            assert!(head.starts_with(&format!("http/1.1 {status}")), "{head}");
            assert!(head.contains("\r\nconnection: close"), "{status}: {head}");
        }

        shutdown_tx.send(()).expect("shutdown signal should send");
        tokio::time::timeout(Duration::from_secs(5), serve)
            .await
            .expect("server should stop")
            .expect("server task should not panic")
            .expect("server should stop cleanly");
    }

    #[tokio::test]
    async fn serve_until_drained_returns_when_the_server_stops_by_itself() {
        let serve: ServeFuture = Box::pin(async { Err(std::io::Error::other("listener failed")) });

        let error = serve_until_drained(
            serve,
            Arc::new(tokio::sync::Notify::new()),
            Duration::from_secs(60),
        )
        .await
        .expect_err("the server's own error is returned");

        assert_eq!(error.to_string(), "listener failed");
    }

    #[tokio::test(start_paused = true)]
    async fn serve_until_drained_returns_the_drain_result_within_the_grace_period() {
        let signalled = Arc::new(tokio::sync::Notify::new());
        signalled.notify_one();
        let serve: ServeFuture = Box::pin(async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            Err(std::io::Error::other("drain failed"))
        });

        let error = serve_until_drained(serve, signalled, Duration::from_secs(60))
            .await
            .expect_err("a drain that ends within the grace returns its own result");

        assert_eq!(error.to_string(), "drain failed");
    }

    #[tokio::test]
    async fn serve_until_drained_stops_waiting_after_the_grace_period() {
        use tracing::instrument::WithSubscriber;

        let output = TlsListenerOutput(Arc::new(std::sync::Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_ansi(false)
            .with_writer(output.clone())
            .finish();
        let signalled = Arc::new(tokio::sync::Notify::new());
        signalled.notify_one();

        serve_until_drained(
            Box::pin(std::future::pending()),
            signalled,
            Duration::from_millis(50),
        )
        .with_subscriber(crate::test_tracing::dispatch(subscriber))
        .await
        .expect("an expired drain is not an error");

        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|event| event["fields"]["event_name"] == "api_server.drain.timeout")
            .unwrap_or_else(|| panic!("missing drain timeout event: {output}"));
        assert_eq!(event["level"], "WARN");
        assert_eq!(event["fields"]["grace_ms"], 50);
        assert_eq!(event["fields"]["outcome"], "connections_closed");
    }

    #[tokio::test]
    async fn run_with_shutdown_signal_logs_safe_signal_failure_and_stops() {
        use tracing::instrument::WithSubscriber;

        let reservation = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test port should be reserved");
        let port = reservation.local_addr().unwrap().port();
        drop(reservation);
        let server = ApiServer::new(ApiConfig {
            host: "127.0.0.1".to_string(),
            port,
            ..Default::default()
        })
        .expect("server configuration should be valid");
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_ansi(false)
            .with_writer(TlsListenerOutput(output.clone()))
            .finish();

        server
            .run_with_shutdown_signal(async { Err(std::io::Error::other("private signal detail")) })
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .expect("server should shut down after the signal result is logged");

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(
            output.contains("api_server.shutdown_signal.failed"),
            "{output}"
        );
        assert!(output.contains("api_server.stopped"), "{output}");
        assert!(!output.contains("private signal detail"));
    }

    #[tokio::test]
    async fn tls_server_serves_health_and_gracefully_stops() {
        let directory = tempfile::tempdir().expect("test directory should be created");
        let (cert_path, key_path, certificate) = write_test_tls_pair(directory.path(), "api-tls");
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(
                pem::parse(certificate)
                    .expect("test PEM should parse")
                    .into_contents(),
            ))
            .expect("test certificate should be trusted by the client");
        let connector = tokio_rustls::TlsConnector::from(Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                crate::utils::rustls_provider::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("test TLS protocol versions should be supported")
            .with_root_certificates(roots)
            .with_no_client_auth(),
        ));
        let reservation = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test port should be reserved");
        let port = reservation.local_addr().unwrap().port();
        drop(reservation);
        let pool = DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("jobs.db")))
            .await
            .expect("temporary database pool should be created");
        let config = ApiConfig {
            host: "127.0.0.1".to_string(),
            port,
            local_executor: false,
            job_backend: JobBackend::Database,
            tls_cert_file: Some(cert_path),
            tls_key_file: Some(key_path),
            ..Default::default()
        };
        let server = ApiServer::with_db_pool(config, Some(Arc::new(pool)))
            .expect("server configuration should be valid");
        let (shutdown_tx, run) = run_until_shutdown(server);
        let server_task = tokio::spawn(run);
        let connection = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match TcpStream::connect(("127.0.0.1", port)).await {
                    Ok(connection) => break connection,
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        })
        .await
        .expect("TLS server should bind and accept a connection before timeout");
        let server_name = rustls::pki_types::ServerName::try_from("localhost".to_string())
            .expect("test hostname should be valid");
        let mut connection = tokio::time::timeout(
            Duration::from_secs(2),
            connector.connect(server_name, connection),
        )
        .await
        .expect("TLS handshake should finish before timeout")
        .expect("TLS server should accept the trusted client");
        connection
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("health request should be sent");
        let mut response = Vec::new();
        connection
            .read_to_end(&mut response)
            .await
            .expect("health response should finish");
        let response = String::from_utf8_lossy(&response).to_ascii_lowercase();
        assert!(response.starts_with("http/1.1 200 ok"));
        assert!(response.contains("strict-transport-security: max-age=31536000"));

        shutdown_tx.send(()).expect("shutdown signal should send");
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("TLS server should shut down gracefully")
            .expect("TLS server task should not panic")
            .expect("TLS server should stop successfully");
    }

    #[tokio::test]
    async fn timeout_middleware_maps_unexpected_errors_to_safe_internal_errors() {
        let error =
            handle_timeout_error(Box::new(std::io::Error::other("private middleware detail")))
                .await;

        assert_eq!(error.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(error.error_code(), "INTERNAL_ERROR");
        assert!(!error.to_string().contains("private middleware detail"));
    }

    #[tokio::test]
    async fn test_database_job_backend_uses_attached_pool() {
        let directory = tempfile::tempdir().unwrap();
        let pool = DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("jobs.db")))
            .await
            .unwrap();
        // Regression: the discarded in-memory queue was built from
        // `job_storage_dir` (creating it and loading its job files) and
        // logged "scan_jobs.initialized" with zero jobs and no storage.
        let unused_storage = directory.path().join("job-files");
        let config = ApiConfig {
            job_backend: JobBackend::Database,
            job_storage_dir: Some(unused_storage.clone()),
            ..Default::default()
        };
        let output = TlsListenerOutput(Arc::new(std::sync::Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_ansi(false)
            .with_writer(output.clone())
            .finish();
        let server =
            tracing::dispatcher::with_default(&crate::test_tracing::dispatch(subscriber), || {
                ApiServer::with_db_pool(config, Some(Arc::new(pool)))
            })
            .unwrap();
        assert!(!unused_storage.exists());
        let logged = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let initialized = logged
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|event| event["fields"]["event_name"] == "scan_jobs.initialized")
            .collect::<Vec<_>>();
        assert_eq!(initialized.len(), 1, "{logged}");
        assert_eq!(initialized[0]["fields"]["backend"], "database");
        assert_eq!(initialized[0]["fields"]["outcome"], "ready");
        let job = ScanJob::new("example.com:443".to_string(), Default::default(), None);
        let id = server.state().job_queue.enqueue(job).await.unwrap();
        assert!(
            server
                .state()
                .job_queue
                .get_job(&id)
                .await
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn test_database_job_backend_requires_pool() {
        let config = ApiConfig {
            job_backend: JobBackend::Database,
            ..Default::default()
        };
        let error = match ApiServer::new(config) {
            Ok(_) => panic!("database backend needs a pool"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("requires a configured database pool")
        );
    }

    #[tokio::test]
    async fn test_router_build() {
        let config = ApiConfig::default();
        let server = ApiServer::new(config).expect("test assertion should succeed");
        let _router = server.router().expect("router should build");
        // Just verify it builds without panicking
    }

    #[cfg(feature = "swagger")]
    #[tokio::test]
    async fn configured_swagger_routes_serve_the_openapi_document() {
        let config = ApiConfig {
            enable_swagger: true,
            ..Default::default()
        };
        let server = ApiServer::new(config).expect("server should build");
        let app = server.swagger_routes().with_state(server.state());
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/docs/openapi.json")
                    .body(Body::empty())
                    .expect("OpenAPI request should build"),
            )
            .await
            .expect("OpenAPI request should complete");

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("OpenAPI response body should be readable");
        let document: serde_json::Value =
            serde_json::from_slice(&body).expect("OpenAPI response should be JSON");
        assert!(document["openapi"].is_string());
    }

    #[tokio::test]
    async fn router_forbids_read_only_keys_from_running_compliance_scans() {
        let mut config = ApiConfig::default();
        config.api_keys.clear();
        config
            .api_keys
            .insert("test-readonly-key".to_string(), Permission::ReadOnly);
        let server = ApiServer::new(config).expect("server should build");
        let app = server.router().expect("router should build");

        // A compliance check launches a full active scan; the target is valid
        // and public, so only the permission gate can stop it before scanning.
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/compliance/pci-dss-v4?target=example.com:443")
                    .header("X-API-Key", "test-readonly-key")
                    .body(Body::empty())
                    .expect("request should build"),
            )
            .await
            .expect("request should complete");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn router_observes_auth_failures_and_enforces_authenticated_rate_limits() {
        let mut config = ApiConfig {
            rate_limit_per_minute: 1,
            ..Default::default()
        };
        config.api_keys.clear();
        config
            .api_keys
            .insert("test-user-key".to_string(), Permission::User);
        let server = ApiServer::new(config).expect("server should build");
        let app = server.router().expect("router should build");

        let rejected = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/stats")
                    .body(Body::empty())
                    .expect("request should build"),
            )
            .await
            .expect("request should complete");
        assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
        assert!(rejected.headers().contains_key("x-request-id"));

        let allowed = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/stats")
                    .header("X-API-Key", "test-user-key")
                    .body(Body::empty())
                    .expect("request should build"),
            )
            .await
            .expect("request should complete");
        assert_eq!(allowed.status(), StatusCode::OK);
        assert_eq!(allowed.headers()["x-ratelimit-limit"], "1");
        assert!(allowed.headers().contains_key("x-request-id"));

        let limited = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/stats")
                    .header("X-API-Key", "test-user-key")
                    .body(Body::empty())
                    .expect("request should build"),
            )
            .await
            .expect("request should complete");
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(limited.headers().contains_key("x-request-id"));

        let state = server.state();
        let stats = state.stats.read().await;
        assert_eq!(stats.total_responses, 3);
        assert_eq!(stats.http_responses_4xx, 2);
    }

    async fn send_from_client(
        app: &Router,
        forwarded_for: &str,
        path: &str,
        api_key: Option<&str>,
    ) -> axum::response::Response {
        let mut builder = Request::builder()
            .uri(path)
            .header("x-forwarded-for", forwarded_for);
        if let Some(api_key) = api_key {
            builder = builder.header("X-API-Key", api_key);
        }
        let mut request = builder.body(Body::empty()).expect("request should build");
        // Every request arrives through the same trusted reverse proxy.
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(PeerAddr(
                "192.0.2.10:443".parse().unwrap(),
            )));
        app.clone()
            .oneshot(request)
            .await
            .expect("request should complete")
    }

    #[tokio::test]
    async fn router_throttles_client_addresses_with_repeated_failed_authentications() {
        let mut config = ApiConfig {
            auth_failure_limit: 3,
            auth_failure_window_seconds: 300,
            trusted_proxy_cidrs: vec!["192.0.2.0/24".parse().unwrap()],
            ..Default::default()
        };
        config.api_keys.clear();
        config
            .api_keys
            .insert("valid-user-key".to_string(), Permission::User);
        let server = ApiServer::new(config).expect("server should build");
        let app = server.router().expect("router should build");
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        let attacker = "198.51.100.66";

        for guess in ["guess-1", "guess-2", "guess-3"] {
            let response = send_from_client(&app, attacker, "/api/v1/stats", Some(guess)).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
        let throttled = send_from_client(&app, attacker, "/api/v1/stats", Some("guess-4")).await;
        assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(throttled.headers()["retry-after"], "300");
        assert_eq!(throttled.headers()["x-ratelimit-limit"], "3");
        assert_eq!(throttled.headers()["x-ratelimit-remaining"], "0");
        assert!(throttled.headers().contains_key("x-ratelimit-reset"));
        assert!(throttled.headers().contains_key("x-request-id"));
        let body = axum::body::to_bytes(throttled.into_body(), usize::MAX)
            .await
            .expect("body should be readable");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
        assert_eq!(
            body,
            serde_json::json!({
                "error": "Too many failed authentication attempts",
                "limit": 3,
                "window_seconds": 300,
                "retry_after": 300,
            })
        );

        // A throttled address is refused before its credentials are checked,
        // so a valid key is no oracle; a forged leftmost entry changes nothing.
        let valid = send_from_client(&app, attacker, "/api/v1/stats", Some("valid-user-key")).await;
        assert_eq!(valid.status(), StatusCode::TOO_MANY_REQUESTS);
        let spoofed = send_from_client(
            &app,
            &format!("203.0.113.1, {attacker}"),
            "/api/v1/stats",
            Some("guess-5"),
        )
        .await;
        assert_eq!(spoofed.status(), StatusCode::TOO_MANY_REQUESTS);
        let unauthenticated = send_from_client(&app, attacker, "/api/v1/stats", None).await;
        assert_eq!(unauthenticated.status(), StatusCode::TOO_MANY_REQUESTS);
        // Health checks need no credentials and stay reachable.
        let health = send_from_client(&app, attacker, "/api/v1/health", None).await;
        assert_eq!(health.status(), StatusCode::OK);

        // Another client behind the same proxy is not blocked by those failures.
        let neighbour = "198.51.100.8";
        let other =
            send_from_client(&app, neighbour, "/api/v1/stats", Some("valid-user-key")).await;
        assert_eq!(other.status(), StatusCode::OK);
        let other_typo = send_from_client(&app, neighbour, "/api/v1/stats", Some("typo")).await;
        assert_eq!(other_typo.status(), StatusCode::UNAUTHORIZED);
        drop(guard);

        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = logs
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .filter(|event: &serde_json::Value| {
                event["fields"]["event_name"] == "api.auth.throttled"
            })
            .collect();
        assert_eq!(events.len(), 1, "one audit event per throttled address");
        let event = &events[0];
        assert_eq!(event["level"], "WARN");
        assert_eq!(event["target"], "audit");
        assert_eq!(event["fields"]["client_ip"], attacker);
        assert_eq!(event["fields"]["failures"], 3);
        assert_eq!(event["fields"]["block_seconds"], 300);
        assert!(!logs.contains("guess-"), "no attempted key is logged");
        assert!(logs.contains("api.auth.throttle.rejected"));
    }

    #[tokio::test]
    async fn router_failed_authentication_throttle_can_be_disabled() {
        let mut config = ApiConfig {
            auth_failure_limit: 0,
            trusted_proxy_cidrs: vec!["192.0.2.0/24".parse().unwrap()],
            ..Default::default()
        };
        config.api_keys.clear();
        config
            .api_keys
            .insert("valid-user-key".to_string(), Permission::User);
        let server = ApiServer::new(config).expect("server should build");
        let app = server.router().expect("router should build");
        for _ in 0..20 {
            let response =
                send_from_client(&app, "198.51.100.66", "/api/v1/stats", Some("guess")).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
    }

    #[tokio::test]
    async fn router_without_client_address_skips_the_failed_authentication_throttle() {
        let mut config = ApiConfig {
            auth_failure_limit: 1,
            ..Default::default()
        };
        config.api_keys.clear();
        config
            .api_keys
            .insert("valid-user-key".to_string(), Permission::User);
        let server = ApiServer::new(config).expect("server should build");
        let app = server.router().expect("router should build");
        for _ in 0..3 {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/v1/stats")
                        .header("X-API-Key", "guess")
                        .body(Body::empty())
                        .expect("request should build"),
                )
                .await
                .expect("request should complete");
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
    }

    #[tokio::test]
    async fn router_counts_authenticated_requests_against_their_owner() {
        let mut config = ApiConfig::default();
        config.api_keys.clear();
        config
            .credentials
            .push(crate::api::config::ApiCredential::from_secret(
                "tenant-key".to_string(),
                "tenant-secret-value",
                "alice".to_string(),
                Some("tenant-a".to_string()),
                Permission::User,
            ));
        let server = ApiServer::new(config).expect("server should build");
        let app = server.router().expect("router should build");

        for _ in 0..2 {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/v1/stats")
                        .header("X-API-Key", "tenant-secret-value")
                        .body(Body::empty())
                        .expect("request should build"),
                )
                .await
                .expect("request should complete");
            assert_eq!(response.status(), StatusCode::OK);
        }

        // The metrics layer wraps authentication, so the owner must still be
        // credited: the tenant's own /stats view reports its request usage.
        let owner = server
            .state()
            .get_stats_for_owner("alice", Some("tenant-a"))
            .await;
        assert_eq!(owner.total_requests, 2);
        assert_eq!(owner.total_responses, 2);
        assert_eq!(owner.requests_in_last_hour(), 2);
    }

    #[tokio::test]
    async fn router_restricts_process_wide_metrics_to_administrators() {
        let mut config = ApiConfig::default();
        config.api_keys.clear();
        config
            .api_keys
            .insert("metrics-user-key".to_string(), Permission::User);
        config
            .api_keys
            .insert("metrics-admin-key".to_string(), Permission::Admin);
        let server = ApiServer::new(config).expect("server should build");
        let app = server.router().expect("router should build");

        let status_for = |key: &'static str| {
            let app = app.clone();
            async move {
                app.oneshot(
                    Request::builder()
                        .uri("/api/v1/metrics")
                        .header("X-API-Key", key)
                        .body(Body::empty())
                        .expect("request should build"),
                )
                .await
                .expect("request should complete")
                .status()
            }
        };

        assert_eq!(status_for("metrics-user-key").await, StatusCode::FORBIDDEN);
        assert_eq!(status_for("metrics-admin-key").await, StatusCode::OK);
    }

    #[tokio::test]
    async fn https_router_sets_hsts_header() {
        let config = ApiConfig {
            tls_cert_file: Some("/tmp/cipherrun-test-cert.pem".into()),
            tls_key_file: Some("/tmp/cipherrun-test-key.pem".into()),
            ..Default::default()
        };
        let app = ApiServer::new(config)
            .expect("server should build")
            .router()
            .expect("router should build");
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .expect("request should build"),
            )
            .await
            .expect("request should complete");

        assert_eq!(
            response
                .headers()
                .get("strict-transport-security")
                .and_then(|value| value.to_str().ok()),
            Some("max-age=31536000")
        );
    }

    #[tokio::test]
    async fn test_router_enforces_configured_body_limit() {
        let mut config = ApiConfig {
            max_body_size: 8,
            ..Default::default()
        };
        config.api_keys.clear();
        config
            .api_keys
            .insert("test-key".to_string(), Permission::User);

        let server = ApiServer::new(config).expect("server should build");
        let app = server.router().expect("router should build");
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/scan")
                    .header("X-API-Key", "test-key")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"target":"example.com"}"#))
                    .expect("request should build"),
            )
            .await
            .expect("request should complete");

        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(response.headers().contains_key("x-request-id"));
        let state = server.state();
        assert_eq!(state.stats.read().await.total_responses, 1);
    }

    #[tokio::test]
    async fn test_router_enforces_configured_request_timeout() {
        let config = ApiConfig {
            request_timeout_seconds: 1,
            ..Default::default()
        };

        let server = ApiServer::new(config).expect("server should build");
        let app = server.router().expect("router should build");
        let response = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/__test/slow")
                    .body(Body::empty())
                    .expect("request should build"),
            )
            .await
            .expect("request should complete");

        // RFC 9110 §15.5.9: 408 is for a client that was too slow to send
        // its request; a slow handler is a 503 with Retry-After.
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()["retry-after"], "30");
        assert!(response.headers().contains_key("x-request-id"));
        let state = server.state();
        let stats = state.stats.read().await;
        assert_eq!(stats.total_responses, 1);
        assert_eq!(stats.http_responses_4xx, 0);
        assert_eq!(stats.http_responses_5xx, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn test_router_slow_endpoint_completes_when_timeout_allows_it() {
        let config = ApiConfig {
            request_timeout_seconds: 3,
            ..Default::default()
        };
        let server = ApiServer::new(config).expect("server should build");
        let app = server.router().expect("router should build");
        let response = app.oneshot(
            Request::builder()
                .method("GET")
                .uri("/__test/slow")
                .body(Body::empty())
                .expect("request should build"),
        );
        tokio::pin!(response);
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(2)).await;

        let response = response.await.expect("slow response should complete");
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("response body should be readable");
        assert_eq!(body, "ok");
    }

    #[tokio::test]
    async fn cors_preflight_is_included_in_request_metrics() {
        let config = ApiConfig {
            enable_cors: true,
            allowed_origins: vec!["https://client.example".to_string()],
            ..Default::default()
        };
        let server = ApiServer::new(config).expect("server should build");
        let app = server.router().expect("router should build");
        let response = app
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/api/v1/stats")
                    .header("Origin", "https://client.example")
                    .header("Access-Control-Request-Method", "GET")
                    .body(Body::empty())
                    .expect("request should build"),
            )
            .await
            .expect("request should complete");

        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().contains_key("x-request-id"));
        let state = server.state();
        assert_eq!(state.stats.read().await.total_responses, 1);
    }
}
