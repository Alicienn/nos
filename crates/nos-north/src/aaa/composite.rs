//! Composite northbound authenticator chaining OIDC Bearer, TACACS+, RADIUS, a SHA-256 RAM cache,
//! bounded concurrency permits, and strict `Denied` vs `Unreachable` break-glass fallback.

use std::collections::HashSet;
use std::future::Future;
use std::net::IpAddr;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime};

use crate::aaa::cache::AaaCache;
use crate::aaa::oidc::{MAX_JWT_BYTES, OidcVerifier};
use crate::aaa::radius::RadiusClient;
use crate::aaa::tacacs::TacacsClient;
use crate::aaa::{
    AaaError, AaaObserver, AaaOutcomeMetric, AaaProviderKind, NoopAaaObserver, ProviderOutcome,
};
use crate::errors::NorthError;
use crate::tls::{Authenticator, Identity, Listener};

/// Default upper bound on simultaneous external AAA network operations.
pub const DEFAULT_MAX_CONCURRENT_AAA: usize = 32;

/// Default maximum wait time to acquire an external AAA concurrency slot.
const PERMIT_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);

/// Ordered external password provider entry in [`CompositeConfig::providers`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExternalPasswordProvider {
    /// TACACS+ (`TacacsClient`).
    Tacacs,
    /// RADIUS / RadSec (`RadiusClient`).
    Radius,
}

impl ExternalPasswordProvider {
    /// Converts to [`AaaProviderKind`] for telemetry.
    pub fn kind(self) -> AaaProviderKind {
        match self {
            Self::Tacacs => AaaProviderKind::Tacacs,
            Self::Radius => AaaProviderKind::Radius,
        }
    }
}

/// Local fallback policy applied **only** when every configured external password provider returns
/// [`ProviderOutcome::Unreachable`] (never on [`ProviderOutcome::Denied`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FallbackPolicy {
    /// Only accounts explicitly listed in `local_break_glass_users` may authenticate locally when
    /// remote AAA is unreachable (default, recommended for telecom operations).
    #[default]
    BreakGlassOnly,
    /// Any valid account in the local user database may authenticate when remote AAA is unreachable.
    OnUnreachable,
    /// Local password fallback is completely disabled whenever external password providers are active.
    Never,
}

impl FallbackPolicy {
    /// Parses a YAML policy identifier (`"break_glass_only"`, `"on_unreachable"`, `"never"`).
    pub fn from_yaml_str(value: &str) -> Option<Self> {
        match value {
            "break_glass_only" => Some(Self::BreakGlassOnly),
            "on_unreachable" => Some(Self::OnUnreachable),
            "never" => Some(Self::Never),
            _ => None,
        }
    }
}

/// Configuration parameters for [`CompositeAuthenticator`].
#[derive(Debug, Clone)]
pub struct CompositeConfig {
    /// Ordered external password providers (`[Tacacs, Radius]`, `[Tacacs]`, `[Radius]`, or `[]`).
    pub providers: Vec<ExternalPasswordProvider>,
    /// Policy governing local password fallback when all external providers are `Unreachable`.
    pub fallback_policy: FallbackPolicy,
    /// Explicit list of emergency local accounts allowed under [`FallbackPolicy::BreakGlassOnly`].
    pub local_break_glass_users: HashSet<String>,
    /// Maximum concurrent in-flight external AAA requests (`1..=1024`, default `32`).
    pub max_concurrent_aaa: usize,
}

impl Default for CompositeConfig {
    fn default() -> Self {
        Self {
            providers: Vec::new(),
            fallback_policy: FallbackPolicy::BreakGlassOnly,
            local_break_glass_users: HashSet::new(),
            max_concurrent_aaa: DEFAULT_MAX_CONCURRENT_AAA,
        }
    }
}

struct BlockingLimiter {
    max: usize,
    active: Mutex<usize>,
    cvar: Condvar,
}

struct LimiterGuard<'a>(&'a BlockingLimiter);

impl Drop for LimiterGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self
            .0
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = guard.saturating_sub(1);
        self.0.cvar.notify_one();
    }
}

impl BlockingLimiter {
    fn new(max: usize) -> Self {
        Self {
            max: max.max(1),
            active: Mutex::new(0),
            cvar: Condvar::new(),
        }
    }

    fn try_acquire(&self, timeout: Duration) -> Option<LimiterGuard<'_>> {
        let deadline = Instant::now().checked_add(timeout)?;
        let mut guard = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *guard >= self.max {
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let remaining = deadline.saturating_duration_since(now);
            let (next_guard, wait_res) = self
                .cvar
                .wait_timeout(guard, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = next_guard;
            if wait_res.timed_out() && *guard >= self.max {
                return None;
            }
        }
        *guard = guard.saturating_add(1);
        Some(LimiterGuard(self))
    }
}

/// Northbound [`Authenticator`] orchestrating OIDC Bearer, TACACS+, RADIUS, SHA-256 RAM caching,
/// and controlled `break-glass` fallback onto a local [`Authenticator`].
pub struct CompositeAuthenticator {
    config: CompositeConfig,
    cache: Arc<AaaCache>,
    oidc: Option<Arc<OidcVerifier>>,
    tacacs: Option<Arc<TacacsClient>>,
    radius: Option<Arc<RadiusClient>>,
    local: Arc<dyn Authenticator>,
    observer: Arc<dyn AaaObserver>,
    limiter: BlockingLimiter,
}

impl std::fmt::Debug for CompositeAuthenticator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompositeAuthenticator")
            .field("providers", &self.config.providers)
            .field("fallback_policy", &self.config.fallback_policy)
            .field("oidc_enabled", &self.oidc.is_some())
            .field("tacacs_enabled", &self.tacacs.is_some())
            .field("radius_enabled", &self.radius.is_some())
            .finish()
    }
}

impl CompositeAuthenticator {
    /// Builds and validates a [`CompositeAuthenticator`].
    pub fn try_new(
        config: CompositeConfig,
        cache: Arc<AaaCache>,
        oidc: Option<Arc<OidcVerifier>>,
        tacacs: Option<Arc<TacacsClient>>,
        radius: Option<Arc<RadiusClient>>,
        local: Arc<dyn Authenticator>,
        observer: Arc<dyn AaaObserver>,
    ) -> Result<Self, AaaError> {
        if config.max_concurrent_aaa == 0 || config.max_concurrent_aaa > 1_024 {
            return Err(AaaError::InvalidConfig {
                message: "authentication.max_concurrent_aaa must be between 1 and 1024".to_owned(),
            });
        }
        for provider in &config.providers {
            match provider {
                ExternalPasswordProvider::Tacacs if tacacs.is_none() => {
                    return Err(AaaError::InvalidConfig {
                        message: "`tacacs` listed in `authentication.providers` without an enabled `tacacs` section".to_owned(),
                    });
                }
                ExternalPasswordProvider::Radius if radius.is_none() => {
                    return Err(AaaError::InvalidConfig {
                        message: "`radius` listed in `authentication.providers` without an enabled `radius` section".to_owned(),
                    });
                }
                _ => {}
            }
        }
        let max = config.max_concurrent_aaa;
        Ok(Self {
            config,
            cache,
            oidc,
            tacacs,
            radius,
            local,
            observer,
            limiter: BlockingLimiter::new(max),
        })
    }

    /// Convenience constructor using [`NoopAaaObserver`].
    pub fn try_new_without_observer(
        config: CompositeConfig,
        cache: Arc<AaaCache>,
        oidc: Option<Arc<OidcVerifier>>,
        tacacs: Option<Arc<TacacsClient>>,
        radius: Option<Arc<RadiusClient>>,
        local: Arc<dyn Authenticator>,
    ) -> Result<Self, AaaError> {
        Self::try_new(
            config,
            cache,
            oidc,
            tacacs,
            radius,
            local,
            Arc::new(NoopAaaObserver),
        )
    }

    /// Drives an async AAA future from synchronous [`Authenticator`] methods (invoked inside
    /// `tokio::task::spawn_blocking` by northbound gates, or directly from synchronous tests).
    fn run_async<F, T>(&self, fut: F) -> Result<T, NorthError>
    where
        F: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                let (tx, rx) = std::sync::mpsc::sync_channel(1);
                handle.spawn(async move {
                    let _ = tx.send(fut.await);
                });
                rx.recv().map_err(|_| NorthError::Authentication {
                    reason: "AAA async task cancelled".to_owned(),
                })
            }
            Err(_) => {
                // Invoked from a pure synchronous thread outside any Tokio runtime: creating and
                // dropping a single-threaded runtime here is outside any async context.
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| NorthError::Authentication {
                        reason: format!("AAA async runtime unavailable: {e}"),
                    })?;
                Ok(rt.block_on(fut))
            }
        }
    }

    fn verify_external_password_chain(
        &self,
        name: &str,
        password: &str,
        address: IpAddr,
        listener: Listener,
    ) -> Result<Identity, NorthError> {
        let now_wall = SystemTime::now();
        let cache_start = Instant::now();
        if let Some(cached) = self
            .cache
            .lookup("password", name, password.as_bytes(), now_wall)
        {
            if let Some(first) = self.config.providers.first() {
                self.observer.observe_request(
                    first.kind(),
                    AaaOutcomeMetric::CacheHit,
                    cache_start.elapsed(),
                );
            }
            return Ok(cached.to_identity(address, listener));
        }

        let Some(_permit) = self.limiter.try_acquire(PERMIT_ACQUIRE_TIMEOUT) else {
            return Err(NorthError::Authentication {
                reason: "AAA concurrency limit reached".to_owned(),
            });
        };

        for provider in &self.config.providers {
            let start = Instant::now();
            let outcome = match provider {
                ExternalPasswordProvider::Tacacs => {
                    let Some(tacacs) = self.tacacs.as_ref().cloned() else {
                        continue;
                    };
                    let u = name.to_owned();
                    let p = zeroize::Zeroizing::new(password.to_owned());
                    self.run_async(async move {
                        tacacs.authenticate(&u, p.as_str(), address, listener).await
                    })?
                }
                ExternalPasswordProvider::Radius => {
                    let Some(radius) = self.radius.as_ref().cloned() else {
                        continue;
                    };
                    let u = name.to_owned();
                    let p = zeroize::Zeroizing::new(password.to_owned());
                    self.run_async(async move {
                        radius.authenticate(&u, p.as_str(), address, listener).await
                    })?
                }
            };
            let elapsed = start.elapsed();
            match outcome {
                ProviderOutcome::Authenticated {
                    identity,
                    expires_at,
                } => {
                    self.observer.observe_request(
                        provider.kind(),
                        AaaOutcomeMetric::Success,
                        elapsed,
                    );
                    let domain = format!("password:{}", provider.kind().as_str());
                    let _ = domain;
                    self.cache.store(
                        "password",
                        name,
                        password.as_bytes(),
                        &identity,
                        expires_at,
                        SystemTime::now(),
                    );
                    return Ok(identity);
                }
                ProviderOutcome::Denied { reason } => {
                    // Threat T4: Explicit denial from TACACS+ or RADIUS MUST stop evaluation
                    // immediately — NEVER try secondary providers or fall back to local accounts!
                    self.observer.observe_request(
                        provider.kind(),
                        AaaOutcomeMetric::Denied,
                        elapsed,
                    );
                    return Err(NorthError::Authentication { reason });
                }
                ProviderOutcome::Unreachable { reason } => {
                    self.observer.observe_request(
                        provider.kind(),
                        AaaOutcomeMetric::Unreachable,
                        elapsed,
                    );
                    tracing::warn!(
                        provider = provider.kind().as_str(),
                        listener = listener.name(),
                        %reason,
                        "external AAA provider unreachable"
                    );
                }
            }
        }

        // Every configured external password provider was `Unreachable`.
        self.apply_unreachable_fallback(name, password, address, listener)
    }

    fn apply_unreachable_fallback(
        &self,
        name: &str,
        password: &str,
        address: IpAddr,
        listener: Listener,
    ) -> Result<Identity, NorthError> {
        match self.config.fallback_policy {
            FallbackPolicy::Never => Err(NorthError::Authentication {
                reason: "external AAA providers unreachable and fallback_policy is never"
                    .to_owned(),
            }),
            FallbackPolicy::BreakGlassOnly => {
                if !self.config.local_break_glass_users.contains(name) {
                    return Err(NorthError::Authentication {
                        reason: "external AAA providers unreachable and user is not authorized for break-glass fallback".to_owned(),
                    });
                }
                let start = Instant::now();
                match self
                    .local
                    .verify_password(name, password, address, listener)
                {
                    Ok(identity) => {
                        tracing::warn!(
                            user = %identity.name,
                            listener = listener.name(),
                            "emergency break-glass local account authenticated while external AAA is unreachable"
                        );
                        self.observer.observe_request(
                            AaaProviderKind::Local,
                            AaaOutcomeMetric::BreakGlass,
                            start.elapsed(),
                        );
                        Ok(identity)
                    }
                    Err(err) => {
                        self.observer.observe_request(
                            AaaProviderKind::Local,
                            AaaOutcomeMetric::Denied,
                            start.elapsed(),
                        );
                        Err(err)
                    }
                }
            }
            FallbackPolicy::OnUnreachable => {
                let start = Instant::now();
                match self
                    .local
                    .verify_password(name, password, address, listener)
                {
                    Ok(identity) => {
                        self.observer.observe_request(
                            AaaProviderKind::Local,
                            AaaOutcomeMetric::Success,
                            start.elapsed(),
                        );
                        Ok(identity)
                    }
                    Err(err) => {
                        self.observer.observe_request(
                            AaaProviderKind::Local,
                            AaaOutcomeMetric::Denied,
                            start.elapsed(),
                        );
                        Err(err)
                    }
                }
            }
        }
    }
}

impl Authenticator for CompositeAuthenticator {
    fn verify_password(
        &self,
        name: &str,
        password: &str,
        address: IpAddr,
        listener: Listener,
    ) -> Result<Identity, NorthError> {
        if self.config.providers.is_empty() {
            let start = Instant::now();
            let res = self
                .local
                .verify_password(name, password, address, listener);
            let metric = if res.is_ok() {
                AaaOutcomeMetric::Success
            } else {
                AaaOutcomeMetric::Denied
            };
            self.observer
                .observe_request(AaaProviderKind::Local, metric, start.elapsed());
            return res;
        }
        self.verify_external_password_chain(name, password, address, listener)
    }

    fn verify_public_key(
        &self,
        name: &str,
        openssh_key: &str,
        address: IpAddr,
        listener: Listener,
    ) -> Result<Identity, NorthError> {
        self.local
            .verify_public_key(name, openssh_key, address, listener)
    }

    fn identity_from_certificate(
        &self,
        der: &[u8],
        address: IpAddr,
        listener: Listener,
    ) -> Result<Identity, NorthError> {
        self.local.identity_from_certificate(der, address, listener)
    }

    fn verify_bearer(
        &self,
        token: &str,
        address: IpAddr,
        listener: Listener,
    ) -> Result<Identity, NorthError> {
        let Some(oidc) = self.oidc.as_ref().cloned() else {
            return Err(NorthError::Authentication {
                reason: "OIDC bearer authentication is not enabled".to_owned(),
            });
        };
        let trimmed = token.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_JWT_BYTES || !trimmed.is_ascii() {
            self.observer.observe_request(
                AaaProviderKind::Oidc,
                AaaOutcomeMetric::Denied,
                Duration::ZERO,
            );
            return Err(NorthError::Authentication {
                reason: "invalid bearer token format or length".to_owned(),
            });
        }

        let now_wall = SystemTime::now();
        let cache_start = Instant::now();
        if let Some(cached) = self.cache.lookup("oidc", "", trimmed.as_bytes(), now_wall) {
            self.observer.observe_request(
                AaaProviderKind::Oidc,
                AaaOutcomeMetric::CacheHit,
                cache_start.elapsed(),
            );
            return Ok(cached.to_identity(address, listener));
        }

        let Some(_permit) = self.limiter.try_acquire(PERMIT_ACQUIRE_TIMEOUT) else {
            return Err(NorthError::Authentication {
                reason: "AAA concurrency limit reached".to_owned(),
            });
        };

        let start = Instant::now();
        let tok_owned = zeroize::Zeroizing::new(trimmed.to_owned());
        let outcome = self.run_async(async move {
            oidc.verify_token(tok_owned.as_str(), address, listener)
                .await
        })?;
        let elapsed = start.elapsed();

        match outcome {
            ProviderOutcome::Authenticated {
                identity,
                expires_at,
            } => {
                self.observer.observe_request(
                    AaaProviderKind::Oidc,
                    AaaOutcomeMetric::Success,
                    elapsed,
                );
                self.cache.store(
                    "oidc",
                    "",
                    trimmed.as_bytes(),
                    &identity,
                    expires_at,
                    SystemTime::now(),
                );
                Ok(identity)
            }
            ProviderOutcome::Denied { reason } => {
                self.observer.observe_request(
                    AaaProviderKind::Oidc,
                    AaaOutcomeMetric::Denied,
                    elapsed,
                );
                Err(NorthError::Authentication { reason })
            }
            ProviderOutcome::Unreachable { reason } => {
                self.observer.observe_request(
                    AaaProviderKind::Oidc,
                    AaaOutcomeMetric::Unreachable,
                    elapsed,
                );
                Err(NorthError::Authentication { reason })
            }
        }
    }

    fn supports_bearer(&self) -> bool {
        self.oidc.is_some()
    }

    fn verify_bearer_for_audience(
        &self,
        token: &str,
        audience: &str,
        address: IpAddr,
        listener: Listener,
    ) -> Result<Identity, NorthError> {
        let Some(oidc) = self.oidc.as_ref().cloned() else {
            return Err(NorthError::Authentication {
                reason: "OIDC bearer authentication is not enabled".to_owned(),
            });
        };
        let trimmed = token.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_JWT_BYTES
            || !trimmed.is_ascii()
            || audience.trim().is_empty()
        {
            self.observer.observe_request(
                AaaProviderKind::Oidc,
                AaaOutcomeMetric::Denied,
                Duration::ZERO,
            );
            return Err(NorthError::Authentication {
                reason: "invalid bearer token format or length".to_owned(),
            });
        }

        // The audience is part of the cache key: a token cached for one resource is never
        // reused for another one (RFC 8707), nor for the listener-wide audience.
        let now_wall = SystemTime::now();
        let cache_start = Instant::now();
        if let Some(cached) =
            self.cache
                .lookup("oidc-resource", audience, trimmed.as_bytes(), now_wall)
        {
            self.observer.observe_request(
                AaaProviderKind::Oidc,
                AaaOutcomeMetric::CacheHit,
                cache_start.elapsed(),
            );
            return Ok(cached.to_identity(address, listener));
        }

        let Some(_permit) = self.limiter.try_acquire(PERMIT_ACQUIRE_TIMEOUT) else {
            return Err(NorthError::Authentication {
                reason: "AAA concurrency limit reached".to_owned(),
            });
        };

        let start = Instant::now();
        let tok_owned = zeroize::Zeroizing::new(trimmed.to_owned());
        let audience_owned = audience.to_owned();
        let outcome = self.run_async(async move {
            oidc.verify_token_for_audience(tok_owned.as_str(), &audience_owned, address, listener)
                .await
        })?;
        let elapsed = start.elapsed();

        match outcome {
            ProviderOutcome::Authenticated {
                identity,
                expires_at,
            } => {
                self.observer.observe_request(
                    AaaProviderKind::Oidc,
                    AaaOutcomeMetric::Success,
                    elapsed,
                );
                self.cache.store(
                    "oidc-resource",
                    audience,
                    trimmed.as_bytes(),
                    &identity,
                    expires_at,
                    SystemTime::now(),
                );
                Ok(identity)
            }
            ProviderOutcome::Denied { reason } => {
                self.observer.observe_request(
                    AaaProviderKind::Oidc,
                    AaaOutcomeMetric::Denied,
                    elapsed,
                );
                Err(NorthError::Authentication { reason })
            }
            ProviderOutcome::Unreachable { reason } => {
                self.observer.observe_request(
                    AaaProviderKind::Oidc,
                    AaaOutcomeMetric::Unreachable,
                    elapsed,
                );
                Err(NorthError::Authentication { reason })
            }
        }
    }
}
