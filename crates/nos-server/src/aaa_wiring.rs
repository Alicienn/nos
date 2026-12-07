//! Server-side wiring translating [`crate::config::AuthenticationJ4`] into a live
//! [`nos_north::aaa::composite::CompositeAuthenticator`] connected to Prometheus telemetry.

use std::collections::HashSet;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result};
use nos_north::aaa::AaaObserver;
use nos_north::aaa::cache::AaaCache;
use nos_north::aaa::composite::{CompositeAuthenticator, CompositeConfig};
use nos_north::aaa::oidc::OidcVerifier;
use nos_north::aaa::radius::{RadiusClient, RadiusConfig, RadiusServerConfig};
use nos_north::aaa::tacacs::{TacacsClient, TacacsConfig, TacacsServerConfig};
use nos_north::tls::{Authenticator, CertificateNameRule};
use nos_north::users::{LocalAuthenticator, UserBase};

use crate::config::{AuthenticationJ4, ConfigurationJ4, RadiusJ4, TacacsJ4};
use crate::observability::ServerAaaObserver;

/// Validates external AAA secrets (`secret_env` / `0600` `secret_file`), CA bundles, and provider
/// configurations without opening network sockets.
///
/// Called by both `nos-server --verify-config` and server startup.
pub fn validate_authentication(auth: &AuthenticationJ4) -> Result<()> {
    let observer: Arc<dyn AaaObserver> = Arc::new(ServerAaaObserver);
    if let Some(oidc_cfg) = &auth.oidc {
        let _ = OidcVerifier::try_new_with_observer(oidc_cfg.clone(), Arc::clone(&observer))
            .context("validating authentication.oidc")?;
    }
    if let Some(tacacs_j4) = &auth.tacacs {
        let _ = build_tacacs_client(tacacs_j4).context("validating authentication.tacacs")?;
    }
    if let Some(radius_j4) = &auth.radius {
        let _ = build_radius_client(radius_j4).context("validating authentication.radius")?;
    }
    Ok(())
}

/// Builds the northbound [`Authenticator`] (`CompositeAuthenticator` wrapping `LocalAuthenticator`
/// plus any enabled OIDC / TACACS+ / RADIUS providers and Prometheus [`ServerAaaObserver`]).
pub fn build_authenticator(
    j4: &ConfigurationJ4,
    certificate_rules: Vec<CertificateNameRule>,
    user_base: Arc<RwLock<UserBase>>,
) -> Result<Arc<dyn Authenticator>> {
    build_authenticator_from_section(
        &j4.authentication,
        certificate_rules,
        user_base,
        Arc::new(ServerAaaObserver),
    )
}

/// Lower-level builder accepting an explicit [`AuthenticationJ4`] and [`AaaObserver`] (used by
/// integration tests as well as [`build_authenticator`]).
pub fn build_authenticator_from_section(
    auth: &AuthenticationJ4,
    certificate_rules: Vec<CertificateNameRule>,
    user_base: Arc<RwLock<UserBase>>,
    observer: Arc<dyn AaaObserver>,
) -> Result<Arc<dyn Authenticator>> {
    let local = LocalAuthenticator::try_new(
        user_base,
        certificate_rules,
        Duration::from_secs(auth.cache_duration_s),
        4,
    )
    .context("initializing LocalAuthenticator")?;
    build_authenticator_with_local_and_observer(auth, Arc::new(local), observer)
}

/// Wraps a pre-configured [`LocalAuthenticator`] (such as one wired with Raft cluster user-base
/// replication hooks) inside the enterprise [`CompositeAuthenticator`] configured by `j4`.
pub fn build_authenticator_with_local(
    j4: &ConfigurationJ4,
    local: Arc<LocalAuthenticator>,
) -> Result<Arc<dyn Authenticator>> {
    build_authenticator_with_local_and_observer(
        &j4.authentication,
        local,
        Arc::new(ServerAaaObserver),
    )
}

fn build_authenticator_with_local_and_observer(
    auth: &AuthenticationJ4,
    local: Arc<LocalAuthenticator>,
    observer: Arc<dyn AaaObserver>,
) -> Result<Arc<dyn Authenticator>> {
    let local_arc: Arc<dyn Authenticator> = local;

    let oidc = match &auth.oidc {
        Some(cfg) => Some(Arc::new(
            OidcVerifier::try_new_with_observer(cfg.clone(), Arc::clone(&observer))
                .context("initializing OIDC verifier")?,
        )),
        None => None,
    };

    let tacacs = match &auth.tacacs {
        Some(t) => Some(Arc::new(
            build_tacacs_client(t).context("initializing TACACS+ client")?,
        )),
        None => None,
    };

    let radius = match &auth.radius {
        Some(r) => Some(Arc::new(
            build_radius_client(r).context("initializing RADIUS client")?,
        )),
        None => None,
    };

    let cache = Arc::new(
        AaaCache::try_new(
            Duration::from_secs(auth.cache_duration_s),
            auth.cache_max_entries,
        )
        .context("initializing SHA-256 AAA cache")?,
    );

    let break_glass: HashSet<String> = auth.local_break_glass_users.iter().cloned().collect();
    let composite = CompositeAuthenticator::try_new(
        CompositeConfig {
            providers: auth.providers.clone(),
            fallback_policy: auth.fallback_policy,
            local_break_glass_users: break_glass,
            max_concurrent_aaa: auth.max_concurrent_aaa,
        },
        cache,
        oidc,
        tacacs,
        radius,
        local_arc,
        observer,
    )
    .context("initializing CompositeAuthenticator")?;

    Ok(Arc::new(composite))
}

fn build_tacacs_client(tacacs_j4: &TacacsJ4) -> Result<TacacsClient> {
    let mut servers = Vec::with_capacity(tacacs_j4.servers.len());
    for s in &tacacs_j4.servers {
        let secret =
            match &s.secret_source {
                Some(src) => Some(src.load().with_context(|| {
                    format!("loading secret for TACACS+ server `{}`", s.address)
                })?),
                None => None,
            };
        servers.push(TacacsServerConfig {
            address: s.address,
            tls: s.tls,
            server_name: s.server_name.clone(),
            ca_file: s.ca_file.clone(),
            allow_legacy_md5: s.allow_legacy_md5,
            secret,
        });
    }
    TacacsClient::try_new(TacacsConfig {
        servers,
        timeout: tacacs_j4.timeout,
        circuit_breaker: tacacs_j4.circuit_breaker,
        authorization: tacacs_j4.authorization,
        service_name: tacacs_j4.service_name.clone(),
        group_attributes: tacacs_j4.group_attributes.clone(),
        priv_lvl_mapping: tacacs_j4.priv_lvl_mapping.clone(),
        group_mapping: tacacs_j4.group_mapping.clone(),
    })
    .map_err(|e| anyhow::anyhow!("{e}"))
}

fn build_radius_client(radius_j4: &RadiusJ4) -> Result<RadiusClient> {
    let mut servers = Vec::with_capacity(radius_j4.servers.len());
    for s in &radius_j4.servers {
        let secret = match &s.secret_source {
            Some(src) => Some(
                src.load()
                    .with_context(|| format!("loading secret for RADIUS server `{}`", s.address))?,
            ),
            None => None,
        };
        servers.push(RadiusServerConfig {
            address: s.address,
            radsec_tls: s.radsec_tls,
            server_name: s.server_name.clone(),
            ca_file: s.ca_file.clone(),
            secret,
        });
    }
    RadiusClient::try_new(RadiusConfig {
        servers,
        timeout: radius_j4.timeout,
        circuit_breaker: radius_j4.circuit_breaker,
        require_message_authenticator: radius_j4.require_message_authenticator,
        group_attributes: radius_j4.group_attributes.clone(),
        vsa_specs: radius_j4.vsa_specs.clone(),
        group_mapping: radius_j4.group_mapping.clone(),
        nas_identifier: radius_j4.nas_identifier.clone(),
    })
    .map_err(|e| anyhow::anyhow!("{e}"))
}
