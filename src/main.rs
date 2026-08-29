//! EvoCrawl binary entrypoint.

use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use anyhow::Result;
use clap::Parser;
use tracing_subscriber::EnvFilter;
use url::Url;

use evocrawl::auth::{Auth, AuthScope, build_jar, parse_headers_file};
use evocrawl::cli::{Cli, Command};
use evocrawl::config::Config;
use evocrawl::crawl::{self, CrawlOptions};
use evocrawl::destructive::default_blocklist;
use evocrawl::detect::harness::{Identity, ScanConfig};
use evocrawl::detect::relation::{Lifecycle, RelationAttrs, RoleClass, TenantId};
use evocrawl::detect::{self, DetectorRegistry};
use evocrawl::fetch;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, ReportFormat};
use evocrawl::scope::Scope;

// Optional throughput allocator (feature `perf-alloc`). Static C dep; off by default.
#[cfg(feature = "perf-alloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Initialize tracing. `RUST_LOG` wins if set; otherwise the resolved config log level.
fn init_logging(level: &str) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .with_writer(std::io::stderr)
        .init();
}

/// Build a scan [`Identity`] from a bundle of credential flags (SEC-02: scope = seed origin).
///
/// Supports the stateless mechanisms (basic/digest/bearer/api-key) and imported sessions
/// (cookies.txt / JSON cookie export / extra headers file). Form-login and OAuth2 sessions are
/// configured via their exported cookies, satisfying "any existing auth mechanism" (IDOR-01)
/// without an async per-identity login step at scan time.
#[allow(clippy::too_many_arguments)]
fn build_scan_identity(
    label: &str,
    seed: &Url,
    basic: Option<&str>,
    digest: Option<&str>,
    bearer: Option<&str>,
    api_key: Option<&str>,
    cookies: Option<&std::path::Path>,
    cookies_json: Option<&std::path::Path>,
    headers_file: Option<&std::path::Path>,
    relation: Option<RelationAttrs>,
) -> Result<Arc<Identity>> {
    let scope = AuthScope::new(seed);
    let has_import = cookies.is_some() || cookies_json.is_some() || headers_file.is_some();
    let auth = Auth::resolve(basic, digest, bearer, api_key, has_import);
    let headers = match headers_file {
        Some(hf) => parse_headers_file(hf)?,
        None => reqwest::header::HeaderMap::new(),
    };
    let jar = build_jar(cookies, cookies_json)?;
    let mut identity = Identity::authenticated_with_jar(label, auth, scope, headers, jar)?;
    if let Some(rel) = relation {
        identity = identity.with_relation(rel);
    }
    Ok(Arc::new(identity))
}

/// Build data-only [`RelationAttrs`] from a bundle of relation flags (PRINCIPAL-01, Phase 27).
///
/// Returns `Ok(None)` when the attrs are fully default (no `role`, no `tenant`, `lifecycle=active`)
/// so the identity's `relation` stays `None` — the byte-identical-v4 anchor (MH-01). Errors on an
/// unrecognized lifecycle value (only `active`/`revoked`, case-insensitive, are accepted).
fn build_relation_attrs(
    role: Option<&str>,
    tenant: Option<&str>,
    lifecycle: Option<&str>,
) -> Result<Option<RelationAttrs>> {
    let lc = match lifecycle {
        None => Lifecycle::Active,
        Some(s) if s.eq_ignore_ascii_case("active") => Lifecycle::Active,
        Some(s) if s.eq_ignore_ascii_case("revoked") => Lifecycle::Revoked,
        Some(s) => anyhow::bail!("invalid lifecycle value {s:?}: expected 'active' or 'revoked'"),
    };
    let role = role.map(|r| RoleClass(r.to_string()));
    let tenant = tenant.map(|t| TenantId(t.to_string()));
    if role.is_none() && tenant.is_none() && lc == Lifecycle::Active {
        return Ok(None);
    }
    Ok(Some(RelationAttrs {
        role,
        tenant,
        lifecycle: lc,
    }))
}

#[tokio::main]
async fn main() -> Result<()> {
    // Install the ring crypto provider process-wide (self-contained; no OpenSSL/aws-lc-rs).
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cli = Cli::parse();
    let overrides = cli.crawl_overrides().unwrap_or_else(|| cli.overrides());
    let cfg = Config::load(cli.config.as_deref(), overrides)?;
    init_logging(&cfg.log_level);
    tracing::debug!(?cfg, "configuration loaded");

    match &cli.command {
        Command::Fetch { url } => {
            tracing::info!(%url, "fetching");
            let client = fetch::build_client(&cfg)?;
            let outcome = fetch::fetch(&client, url).await?;
            println!("status: {}", outcome.status);
            println!("final_url: {}", outcome.final_url);
        }

        Command::Crawl {
            url,
            evo,
            evo_seed,
            evo_generations,
            evo_seq_len,
            evo_submit_forms,
            evo_max_requests,
            sidecar,
            sidecar_bin,
            deployment_id,
            #[cfg(feature = "discover")]
            undoc_discovery,
            #[cfg(feature = "discover")]
            undoc_probe_budget,
            #[cfg(feature = "persist")]
            persist,
            #[cfg(feature = "persist")]
            resume,
            ..
        } => {
            tracing::info!(%url, "crawling");
            let mut opts = CrawlOptions::from_config(&cfg);

            // Evo (ESM) integration is wired via DIRECT flags (P15 convention, not figment). Absent
            // `--evo` ⇒ evo off ⇒ byte-identical pre-P17 crawl.
            if *evo {
                let mut engine = evocrawl::evo::EngineConfig {
                    seed: *evo_seed,
                    ..Default::default()
                };
                if let Some(g) = evo_generations {
                    engine.generations = *g;
                }
                if let Some(l) = evo_seq_len {
                    engine.max_sequence_len = *l;
                }
                let egress = evocrawl::evo::EvoEgressConfig {
                    submit_forms: *evo_submit_forms,
                    max_requests: *evo_max_requests,
                };
                tracing::info!(
                    "{}",
                    evocrawl::evo::log_run_ceilings(cfg.max_pages, egress.max_requests)
                );
                // Opt-in Tier-5 sidecar (P19): resolve the binary path from --sidecar-bin, else the
                // EVOCRAWL_SIDECAR_BIN env, else the default `evocrawl-sidecar` on PATH.
                let sidecar_bin = if *sidecar {
                    Some(
                        sidecar_bin
                            .clone()
                            .or_else(|| std::env::var("EVOCRAWL_SIDECAR_BIN").ok())
                            .unwrap_or_else(|| "evocrawl-sidecar".to_string()),
                    )
                } else {
                    None
                };
                if sidecar_bin.is_some() {
                    tracing::info!("evo Tier-5 sidecar enabled (out-of-process browser)");
                }
                opts.evo = Some(evocrawl::crawl::EvoRunConfig {
                    engine,
                    egress,
                    sidecar_bin,
                    #[cfg(feature = "discover")]
                    undoc_discovery: *undoc_discovery,
                    #[cfg(feature = "discover")]
                    undoc_probe_budget: *undoc_probe_budget,
                });
            }

            // REVISION-04: `--deployment-id` (direct flag, P15 convention) with an
            // `EVOCRAWL_DEPLOYMENT_ID` env fallback. When present it is authoritative for `revision_id`.
            opts.deployment_id = deployment_id
                .clone()
                .or_else(|| std::env::var("EVOCRAWL_DEPLOYMENT_ID").ok());

            #[cfg(feature = "persist")]
            let report = match (persist.as_ref(), resume.as_ref()) {
                (None, None) => crawl::crawl(url, opts).await?,
                // --resume takes precedence (read the last checkpoint, then keep checkpointing there).
                (_, Some(rp)) => {
                    crawl::crawl_resumable(
                        url,
                        opts,
                        evocrawl::persist::PersistOptions {
                            path: rp.clone(),
                            resume: true,
                        },
                    )
                    .await?
                }
                (Some(pp), None) => {
                    crawl::crawl_resumable(
                        url,
                        opts,
                        evocrawl::persist::PersistOptions {
                            path: pp.clone(),
                            resume: false,
                        },
                    )
                    .await?
                }
            };
            #[cfg(not(feature = "persist"))]
            let report = crawl::crawl(url, opts).await?;

            // Build the structured attack surface (OUT-01) + human summary (OUT-02).
            let surface = AttackSurface::from_report(&report);
            if let Some(path) = cfg.output.as_deref() {
                let format = ReportFormat::parse(&cfg.output_format)?;
                surface.write_to(std::path::Path::new(path), format)?;
                tracing::info!(%path, ?format, "attack-surface report written");
            }
            print!("{}", surface.summary());
        }

        Command::Scan {
            surface,
            scan,
            allow_destructive,
            injection_budget,
            #[cfg(feature = "oast")]
            oast_poll_rounds,
            #[cfg(feature = "oast")]
            oast_poll_interval_ms,
            #[cfg(feature = "oast-interactsh")]
            oast_server,
            #[cfg(feature = "oast-interactsh")]
            oast_token,
            #[cfg(feature = "oast-listener")]
            oast_listen,
            #[cfg(feature = "proto-openapi")]
            openapi_spec,
            #[cfg(feature = "proto-graphql")]
            graphql_endpoint,
            #[cfg(feature = "proto-soap")]
            soap_wsdl,
            #[cfg(feature = "bizlogic")]
            invariants,
            #[cfg(feature = "multistep")]
            flows,
            #[cfg(feature = "proto-asyncapi")]
            asyncapi_doc,
            #[cfg(feature = "proto-grpcweb-import")]
            grpc_descriptor,
            evo_submit_forms,
            evo_max_requests,
            format,
            output,
            auth_basic,
            auth_digest,
            auth_bearer,
            api_key,
            cookies,
            cookies_json,
            headers_file,
            #[cfg(feature = "authvuln")]
            form_login_url,
            #[cfg(feature = "authvuln")]
            form_user_field,
            #[cfg(feature = "authvuln")]
            form_pass_field,
            #[cfg(feature = "authvuln")]
            form_username,
            #[cfg(feature = "authvuln")]
            form_password,
            role,
            tenant,
            lifecycle,
            idor_auth_bearer,
            idor_auth_basic,
            idor_api_key,
            idor_cookies,
            idor_cookies_json,
            idor_headers_file,
            idor_role,
            idor_tenant,
            idor_lifecycle,
            idor_enum_window,
            idor_enum_max,
            idor_userc_auth_bearer,
            idor_userc_auth_basic,
            idor_userc_api_key,
            idor_userc_cookies,
            idor_userc_cookies_json,
            idor_userc_headers_file,
            idor_userc_role,
            idor_userc_tenant,
            idor_userc_lifecycle,
            idor_trialb_auth_bearer,
            idor_trialb_auth_basic,
            idor_trialb_api_key,
            idor_trialb_cookies,
            idor_trialb_cookies_json,
            idor_trialb_headers_file,
            idor_trialb_role,
            idor_trialb_tenant,
            idor_trialb_lifecycle,
            idor_ctrlb2_auth_bearer,
            idor_ctrlb2_auth_basic,
            idor_ctrlb2_api_key,
            idor_ctrlb2_cookies,
            idor_ctrlb2_cookies_json,
            idor_ctrlb2_headers_file,
            idor_ctrlb2_role,
            idor_ctrlb2_tenant,
            idor_ctrlb2_lifecycle,
            idor_triallow_auth_bearer,
            idor_triallow_auth_basic,
            idor_triallow_api_key,
            idor_triallow_cookies,
            idor_triallow_cookies_json,
            idor_triallow_headers_file,
            idor_triallow_role,
            idor_triallow_tenant,
            idor_triallow_lifecycle,
            idor_ctrllow2_auth_bearer,
            idor_ctrllow2_auth_basic,
            idor_ctrllow2_api_key,
            idor_ctrllow2_cookies,
            idor_ctrllow2_cookies_json,
            idor_ctrllow2_headers_file,
            idor_ctrllow2_role,
            idor_ctrllow2_tenant,
            idor_ctrllow2_lifecycle,
            revoked_auth_bearer,
            revoked_auth_basic,
            revoked_api_key,
            revoked_cookies,
            revoked_cookies_json,
            revoked_headers_file,
            #[cfg(feature = "race")]
            race_k,
            #[cfg(feature = "race")]
            race_rounds,
            #[cfg(feature = "race")]
            race_margin,
            // v19.0 UNDOC-01: the Scan subcommand mirrors the flag (parsed, OFF by default) but the
            // undocumented-op discovery ESM runs during CRAWL (`run_esm`), not the static-surface Scan
            // pass — so these are inert here (bind-ignored), mirroring the shipped inert Scan `--evo-*`.
            #[cfg(feature = "discover")]
            undoc_discovery: _,
            #[cfg(feature = "discover")]
            undoc_probe_budget: _,
        } => {
            tracing::info!(?surface, "scanning attack surface");

            // 1. Read surface JSON from file. `mut` because OpenAPI recovery (proto-openapi) enriches
            //    it pre-scan; under the default build it is never mutated (allow(unused_mut) then).
            let data = std::fs::read_to_string(surface)?;
            #[cfg_attr(not(feature = "proto-openapi"), allow(unused_mut))]
            let mut attack_surface: AttackSurface = serde_json::from_str(&data)?;

            // 2. Build ScanConfig — scope seeded from surface.seed, default blocklist.
            let seed_url = Url::parse(&attack_surface.seed)?;
            let scope = Scope::new(&seed_url, &[], &[], &[]);
            let budget_max = *injection_budget;
            let initial_budget = if budget_max == 0 {
                usize::MAX
            } else {
                budget_max
            };
            let config = Arc::new(ScanConfig {
                scope,
                allow_destructive: *allow_destructive,
                destructive_blocklist: default_blocklist(),
                rate_limiter: HostRateLimiter::new(0), // unlimited; Phase 12 wires config
                budget: Arc::new(AtomicUsize::new(initial_budget)),
                budget_max,
            });

            // Evo egress policy (Phase 15). Not wired into a live command yet (P17/P18); the flags
            // populate EvoEgressConfig and BOTH ceilings are logged in the run header (EVO-09).
            let evo_egress = evocrawl::evo::EvoEgressConfig {
                submit_forms: *evo_submit_forms,
                max_requests: *evo_max_requests,
            };
            tracing::info!(
                "{}",
                evocrawl::evo::log_run_ceilings(budget_max, evo_egress.max_requests)
            );

            // 3. Build the owner identity from the owner auth flags (SEC-02: scope = seed origin).
            let identity = build_scan_identity(
                "owner",
                &seed_url,
                auth_basic.as_deref(),
                auth_digest.as_deref(),
                auth_bearer.as_deref(),
                api_key.as_deref(),
                cookies.as_deref(),
                cookies_json.as_deref(),
                headers_file.as_deref(),
                build_relation_attrs(role.as_deref(), tenant.as_deref(), lifecycle.as_deref())?,
            )?;

            // 3b. OpenAPI recovery enrichment (P35, proto-openapi): import the operator spec + recover
            //     description-free from the observed surface, fuse (§9.1), confirm reachability via
            //     read-only discriminator probes through the harness, and fold concrete reachable
            //     GETs into the surface so the EXISTING detectors exercise them. Gated — absent from
            //     the default binary (byte-unchanged). Read-only: mutating ops are never fired.
            #[cfg(feature = "proto-openapi")]
            if let Some(spec_path) = openapi_spec.as_deref() {
                let spec_src = std::fs::read_to_string(spec_path)?;
                let probe_harness = evocrawl::detect::harness::Harness {
                    config: config.clone(),
                    identity: identity.clone(),
                };
                evocrawl::protocol::openapi::OpenApiAdapter::enrich_surface(
                    &mut attack_surface,
                    Some(spec_src.as_str()),
                    &probe_harness,
                    true,
                )
                .await;
            }

            // 3c. GraphQL recovery enrichment (P36, proto-graphql): discover a GraphQL endpoint
            //     (flag or auto), attempt introspection, and — when introspection is disabled —
            //     recover via the §9.5 fallback ladder under a bounded reserved probe budget. Sets
            //     `surface.graphql_operations`. Gated; read-only (mutations POLICY_BLOCKED).
            #[cfg(feature = "proto-graphql")]
            {
                use evocrawl::protocol::graphql::{GraphQlAdapter, IntrospectionOutcome};
                let endpoints: Vec<String> = match graphql_endpoint.as_deref() {
                    Some(e) => vec![e.to_string()],
                    None => GraphQlAdapter::discover_endpoints(&attack_surface),
                };
                for ep in endpoints {
                    let gql_harness = evocrawl::detect::harness::Harness {
                        config: config.clone(),
                        identity: identity.clone(),
                    };
                    let mut ops = match GraphQlAdapter::introspect(&ep, &gql_harness).await {
                        IntrospectionOutcome::Open(ops) => ops,
                        IntrospectionOutcome::Disabled => {
                            // DEGRADED (§9.5): passive recovery + a bounded reserved-budget probe.
                            let mut recovered =
                                GraphQlAdapter::recover_from_surface(&ep, &attack_surface);
                            let probe_budget = evocrawl::detect::harness::EnumBudget::new(16);
                            recovered.extend(
                                GraphQlAdapter::probe_fallback(&ep, &gql_harness, &probe_budget)
                                    .await,
                            );
                            recovered
                        }
                    };
                    attack_surface.graphql_operations.append(&mut ops);
                }
            }

            // 3d. SOAP/WSDL recovery enrichment (P61, proto-soap): fetch the operator WSDL URL (if
            //     any) + observed ?wsdl-style surface through the harness read door, parse it
            //     XXE-safely, and fold each SOAP endpoint into the surface for visibility. Gated —
            //     absent from the default binary (byte-unchanged). Read-only: SOAP POST execution is
            //     destructive-gated and never auto-fired here (recovery only).
            #[cfg(feature = "proto-soap")]
            {
                let soap_harness = evocrawl::detect::harness::Harness {
                    config: config.clone(),
                    identity: identity.clone(),
                };
                evocrawl::protocol::soap::SoapAdapter::enrich_surface(
                    &mut attack_surface,
                    soap_wsdl.as_deref(),
                    &soap_harness,
                    true,
                )
                .await;
            }

            // 3e. gRPC-Web recovery enrichment (P62, proto-grpcweb): schema-free discovery of
            //     /pkg.Service/Method endpoints from the surface, folded into discovered_endpoints.
            //     Pure (no I/O); gated — absent from the default binary. Fields are never decoded
            //     without a descriptor (honest Degraded). Execution is destructive-gated (not here).
            #[cfg(feature = "proto-grpcweb")]
            evocrawl::protocol::grpcweb::GrpcWebAdapter::enrich_surface(&mut attack_surface);

            // 3e'. gRPC-Web reflection recon enrichment (P97, proto-grpcweb-reflect): for each
            //      discovered grpc-go-class endpoint, fetch its schema (FileDescriptorSet) through the
            //      gated read door `Harness::inject_proto_read` (read-safe recon; gate 2 skipped) and
            //      lift `schema_coverage` degraded→supported on the RUNTIME per-endpoint axis for
            //      descriptor-covered services. Envoy/grpcwebproxy/traefik/reflection-off/non-grpc-go
            //      stay Degraded by construction (FORK 1 Option A). Gated — absent from the default
            //      binary. Recovery only (no destructive send); the static import row stays Degraded.
            #[cfg(feature = "proto-grpcweb-reflect")]
            #[cfg_attr(not(feature = "discover"), allow(unused_variables))]
            let grpcweb_reflect_adapter = {
                let reflect_harness = evocrawl::detect::harness::Harness {
                    config: config.clone(),
                    identity: identity.clone(),
                };
                // P98 (GRPCWEB-09/10): CAPTURE the pool-carrying adapter (P97 discarded it) so the
                // Scan-path BOLA/IDOR oracle can synthesize+exercise from the recovered descriptors.
                evocrawl::protocol::grpcweb::GrpcWebAdapter::enrich_surface_reflect(
                    &mut attack_surface,
                    &reflect_harness,
                )
                .await
            };

            // 3e'''. Native-h2 gRPC reflection enrichment (P105, proto-h2-reflect, H2GRPC-04): the
            //        walled SECOND physical egress socket. For each still-`degraded` endpoint whose
            //        origin answers native `application/grpc` AND reflects, drive one reflection recon
            //        through the gated read door `Harness::inject_h2_reflect` (anonymous read-only;
            //        connects ONLY to the gate-approved authority) and lift `schema_coverage`
            //        degraded→supported on the RUNTIME per-endpoint axis, recording
            //        reflect_transport="native-h2" — OR-merged with the grpc-web-text pass above.
            //        grpc-web-only-proxy / reflection-off / reflection-behind-auth / unreachable stay
            //        Degraded by construction. Native-h2-recovered pools are merged into the adapter so
            //        `normalize`/the oracle see them. Gated ⇒ absent from the default binary; the
            //        static §9.3 rows stay unchanged (runtime-axis observation only).
            #[cfg(feature = "proto-h2-reflect")]
            #[cfg_attr(not(feature = "discover"), allow(unused_variables))]
            let grpcweb_reflect_adapter = {
                let h2_reflect_harness = evocrawl::detect::harness::Harness {
                    config: config.clone(),
                    identity: identity.clone(),
                };
                let h2_adapter = evocrawl::protocol::grpcweb::GrpcWebAdapter::enrich_surface_reflect_h2(
                    &mut attack_surface,
                    &h2_reflect_harness,
                )
                .await;
                grpcweb_reflect_adapter.merged_with(h2_adapter)
            };

            // 3e''. gRPC-Web local descriptor import (P102, proto-grpcweb-import, IMPORT-01/02/03):
            //       read the operator-supplied `--grpc-descriptor <PATH.pb>` FileDescriptorSet
            //       file(s) — local read ONLY, no egress, zero codegen — and fold the decoded pool
            //       into the adapter carrier (shadowing `grpcweb_reflect_adapter`), lifting
            //       `schema_coverage` degraded→supported on the RUNTIME per-endpoint axis for
            //       descriptor-COVERED services (uncovered / absent stay Degraded). The static import
            //       §9.3 row stays its honest Degraded ceiling (the runtime axis carries the truth).
            //       Gated ⇒ absent from the default binary (byte-unchanged).
            #[cfg(feature = "proto-grpcweb-import")]
            let grpcweb_reflect_adapter = {
                let mut fds_files: Vec<Vec<u8>> = Vec::with_capacity(grpc_descriptor.len());
                for path in grpc_descriptor {
                    fds_files
                        .push(std::fs::read(path).map_err(|e| {
                            anyhow::anyhow!("--grpc-descriptor {path:?}: {e}")
                        })?);
                }
                grpcweb_reflect_adapter
                    .enrich_with_imported_descriptors(&mut attack_surface, &fds_files)
            };

            // 3f. AsyncAPI recovery enrichment (P63, proto-asyncapi): fetch the doc URL (if any) +
            //     observed asyncapi.* docs through the harness read door, parse 2.6/3.0, fold ws/http
            //     channels into the surface. Gated — absent from the default binary. Broker bindings
            //     stay honest Unavailable; recovery only (execution destructive-gated, not here).
            #[cfg(feature = "proto-asyncapi")]
            {
                let aa_harness = evocrawl::detect::harness::Harness {
                    config: config.clone(),
                    identity: identity.clone(),
                };
                evocrawl::protocol::asyncapi::AsyncApiAdapter::enrich_surface(
                    &mut attack_surface,
                    asyncapi_doc.as_deref(),
                    &aa_harness,
                    true,
                )
                .await;
            }

            // 3g. v11.0 P66 BIZLOGIC-01 — user `--invariants <path>` JSON declarations. Pure
            //     parse (no I/O beyond reading the file), extends `surface.declared_invariants`
            //     with `source: Declared` records. Invalid declarations fail-fast with a clear
            //     error (never a silent drop). Gated ⇒ default build does not compile this path.
            #[cfg(feature = "bizlogic")]
            if let Some(path) = invariants.as_deref() {
                let src = std::fs::read_to_string(path)?;
                let parsed = crate::detect::bizlogic::parse_declarations(&src)
                    .map_err(|e| anyhow::anyhow!("--invariants {path:?}: {e}"))?;
                attack_surface.declared_invariants.extend(parsed);
            }

            // 3h. v12.0 P71 MULTISTEP-01 — user `--flows <path>` JSON declarations. Pure
            //     parse (no I/O beyond reading the file), extends `surface.declared_flows`
            //     with `source: Declared` records. Invalid declarations fail-fast with a clear
            //     error (never a silent drop). Gated ⇒ default build does not compile this path.
            #[cfg(feature = "multistep")]
            if let Some(path) = flows.as_deref() {
                let src = std::fs::read_to_string(path)?;
                let parsed = crate::detect::multistep::parse_flows(&src)
                    .map_err(|e| anyhow::anyhow!("--flows {path:?}: {e}"))?;
                attack_surface.declared_flows.extend(parsed);
            }

            // 4. Build the optional IDOR second identity from the `--idor-*` flags. Only present
            //    when at least one is set; otherwise IDOR has nothing to differentiate (no-op).
            let any_idor_flag = idor_auth_bearer.is_some()
                || idor_auth_basic.is_some()
                || idor_api_key.is_some()
                || idor_cookies.is_some()
                || idor_cookies_json.is_some()
                || idor_headers_file.is_some();
            let idor_second: Option<Arc<Identity>> = if any_idor_flag {
                Some(build_scan_identity(
                    "other",
                    &seed_url,
                    idor_auth_basic.as_deref(),
                    None,
                    idor_auth_bearer.as_deref(),
                    idor_api_key.as_deref(),
                    idor_cookies.as_deref(),
                    idor_cookies_json.as_deref(),
                    idor_headers_file.as_deref(),
                    build_relation_attrs(
                        idor_role.as_deref(),
                        idor_tenant.as_deref(),
                        idor_lifecycle.as_deref(),
                    )?,
                )?)
            } else {
                None
            };

            // 4b. Build the optional IDOR third identity `userC` (triad noise-subtraction control,
            //     RT:BLOCKER-2). Present only when at least one `--idor-userc-*` flag is set.
            let any_userc_flag = idor_userc_auth_bearer.is_some()
                || idor_userc_auth_basic.is_some()
                || idor_userc_api_key.is_some()
                || idor_userc_cookies.is_some()
                || idor_userc_cookies_json.is_some()
                || idor_userc_headers_file.is_some();
            let idor_userc: Option<Arc<Identity>> = if any_userc_flag {
                Some(build_scan_identity(
                    "userC",
                    &seed_url,
                    idor_userc_auth_basic.as_deref(),
                    None,
                    idor_userc_auth_bearer.as_deref(),
                    idor_userc_api_key.as_deref(),
                    idor_userc_cookies.as_deref(),
                    idor_userc_cookies_json.as_deref(),
                    idor_userc_headers_file.as_deref(),
                    build_relation_attrs(
                        idor_userc_role.as_deref(),
                        idor_userc_tenant.as_deref(),
                        idor_userc_lifecycle.as_deref(),
                    )?,
                )?)
            } else {
                None
            };

            // 4c. Build the P30 widened-matrix trial identities (AUTHZ-01/02/03). Each is present
            //     only when at least one of its flags is set; each reuses `build_scan_identity`.
            let trialb: Option<Arc<Identity>> = if idor_trialb_auth_bearer.is_some()
                || idor_trialb_auth_basic.is_some()
                || idor_trialb_api_key.is_some()
                || idor_trialb_cookies.is_some()
                || idor_trialb_cookies_json.is_some()
                || idor_trialb_headers_file.is_some()
            {
                Some(build_scan_identity(
                    "trialB",
                    &seed_url,
                    idor_trialb_auth_basic.as_deref(),
                    None,
                    idor_trialb_auth_bearer.as_deref(),
                    idor_trialb_api_key.as_deref(),
                    idor_trialb_cookies.as_deref(),
                    idor_trialb_cookies_json.as_deref(),
                    idor_trialb_headers_file.as_deref(),
                    build_relation_attrs(
                        idor_trialb_role.as_deref(),
                        idor_trialb_tenant.as_deref(),
                        idor_trialb_lifecycle.as_deref(),
                    )?,
                )?)
            } else {
                None
            };
            let ctrlb2: Option<Arc<Identity>> = if idor_ctrlb2_auth_bearer.is_some()
                || idor_ctrlb2_auth_basic.is_some()
                || idor_ctrlb2_api_key.is_some()
                || idor_ctrlb2_cookies.is_some()
                || idor_ctrlb2_cookies_json.is_some()
                || idor_ctrlb2_headers_file.is_some()
            {
                Some(build_scan_identity(
                    "ctrlB2",
                    &seed_url,
                    idor_ctrlb2_auth_basic.as_deref(),
                    None,
                    idor_ctrlb2_auth_bearer.as_deref(),
                    idor_ctrlb2_api_key.as_deref(),
                    idor_ctrlb2_cookies.as_deref(),
                    idor_ctrlb2_cookies_json.as_deref(),
                    idor_ctrlb2_headers_file.as_deref(),
                    build_relation_attrs(
                        idor_ctrlb2_role.as_deref(),
                        idor_ctrlb2_tenant.as_deref(),
                        idor_ctrlb2_lifecycle.as_deref(),
                    )?,
                )?)
            } else {
                None
            };
            let triallow: Option<Arc<Identity>> = if idor_triallow_auth_bearer.is_some()
                || idor_triallow_auth_basic.is_some()
                || idor_triallow_api_key.is_some()
                || idor_triallow_cookies.is_some()
                || idor_triallow_cookies_json.is_some()
                || idor_triallow_headers_file.is_some()
            {
                Some(build_scan_identity(
                    "trialLow",
                    &seed_url,
                    idor_triallow_auth_basic.as_deref(),
                    None,
                    idor_triallow_auth_bearer.as_deref(),
                    idor_triallow_api_key.as_deref(),
                    idor_triallow_cookies.as_deref(),
                    idor_triallow_cookies_json.as_deref(),
                    idor_triallow_headers_file.as_deref(),
                    build_relation_attrs(
                        idor_triallow_role.as_deref(),
                        idor_triallow_tenant.as_deref(),
                        idor_triallow_lifecycle.as_deref(),
                    )?,
                )?)
            } else {
                None
            };
            let ctrllow2: Option<Arc<Identity>> = if idor_ctrllow2_auth_bearer.is_some()
                || idor_ctrllow2_auth_basic.is_some()
                || idor_ctrllow2_api_key.is_some()
                || idor_ctrllow2_cookies.is_some()
                || idor_ctrllow2_cookies_json.is_some()
                || idor_ctrllow2_headers_file.is_some()
            {
                Some(build_scan_identity(
                    "ctrlLow2",
                    &seed_url,
                    idor_ctrllow2_auth_basic.as_deref(),
                    None,
                    idor_ctrllow2_auth_bearer.as_deref(),
                    idor_ctrllow2_api_key.as_deref(),
                    idor_ctrllow2_cookies.as_deref(),
                    idor_ctrllow2_cookies_json.as_deref(),
                    idor_ctrllow2_headers_file.as_deref(),
                    build_relation_attrs(
                        idor_ctrllow2_role.as_deref(),
                        idor_ctrllow2_tenant.as_deref(),
                        idor_ctrllow2_lifecycle.as_deref(),
                    )?,
                )?)
            } else {
                None
            };
            // Revoked identity: lifecycle FORCED to `revoked` (AUTHZ-03, off by default).
            let revoked: Option<Arc<Identity>> = if revoked_auth_bearer.is_some()
                || revoked_auth_basic.is_some()
                || revoked_api_key.is_some()
                || revoked_cookies.is_some()
                || revoked_cookies_json.is_some()
                || revoked_headers_file.is_some()
            {
                Some(build_scan_identity(
                    "revoked",
                    &seed_url,
                    revoked_auth_basic.as_deref(),
                    None,
                    revoked_auth_bearer.as_deref(),
                    revoked_api_key.as_deref(),
                    revoked_cookies.as_deref(),
                    revoked_cookies_json.as_deref(),
                    revoked_headers_file.as_deref(),
                    build_relation_attrs(None, None, Some("revoked"))?,
                )?)
            } else {
                None
            };

            let idor_requested = scan
                .as_deref()
                .map(|s| s.split(',').any(|n| n.trim() == "idor"))
                .unwrap_or(true);
            if idor_requested && idor_second.is_none() {
                tracing::warn!(
                    "IDOR detection needs a second identity; supply --idor-auth-bearer \
                     (or --idor-auth-basic/--idor-api-key/--idor-cookies/--idor-cookies-json/\
                     --idor-headers-file). Without one, IDOR is a no-op."
                );
            }
            if idor_requested && idor_second.is_some() && idor_userc.is_none() {
                tracing::warn!(
                    "IDOR cross-object BOLA has no userC identity (--idor-userc-*): cross-object \
                     findings are capped at Medium/Tentative (RT:BLOCKER-2 honesty contract)."
                );
            }
            // P30 honesty-coverage warnings for capped / not-assessed relations.
            if trialb.is_some() && ctrlb2.is_none() {
                tracing::warn!(
                    "cross-tenant trial has no ctrlB2 tenant-noise control (--idor-ctrlb2-*): \
                     cross-tenant findings are capped at Medium/Tentative (RT:MAJOR-3)."
                );
            }
            if triallow.is_some() && ctrllow2.is_none() {
                tracing::warn!(
                    "BFLA trial has no ctrlLow2 role-noise control (--idor-ctrllow2-*): \
                     role-general access is not confirmed (capped Medium/Tentative)."
                );
            }

            // 5. Build detector registry. XssDetector (Phase 11) + IdorDetector (Phase 12/21/30).
            //    The cross-object + widened-relation reads draw from a RESERVED budget partition
            //    mirroring the shared detect `injection_budget` as a SEPARATE atomic, so they never
            //    starve XSS / same-object IDOR (RT:MAJOR-1). With the widened matrix (~70 GETs/
            //    candidate, ≈2× v4) the reserved partition defaults to 2× the shared budget so
            //    enumeration is not starved before all candidates are classified (RT:MAJOR-4).
            let relations_configured = trialb.is_some() || triallow.is_some() || revoked.is_some();
            let reserved_budget = if relations_configured {
                budget_max.saturating_mul(2)
            } else {
                budget_max
            };
            let relations = crate::detect::idor::RelationTrials {
                cross_tenant: trialb.map(|trial| crate::detect::idor::RelationTrial {
                    trial,
                    control: ctrlb2,
                }),
                lower_role: triallow.map(|trial| crate::detect::idor::RelationTrial {
                    trial,
                    control: ctrllow2,
                }),
                revoked,
            };
            // P98 (GRPCWEB-10) — schema-aware gRPC-Web cross-tenant BOLA/IDOR oracle. Runs HERE, in
            // the Scan/detect path, where the P97 reflection pools (`grpcweb_reflect_adapter`), the
            // operator `trialB` (`relations.cross_tenant`), and the gated `inject_proto` door all
            // coexist. Borrows `&relations` + `&attack_surface` before they are consumed below; the
            // fired findings fold into the report after `run_scan`. Gated ⇒ absent from default +
            // non-reflect builds (observe-only ceiling preserved).
            #[cfg(all(feature = "proto-grpcweb-reflect", feature = "discover"))]
            let grpcweb_oracle_findings: Vec<crate::detect::findings::Finding> = {
                let oracle_harness = evocrawl::detect::harness::Harness {
                    config: config.clone(),
                    identity: identity.clone(),
                };
                let (f, statuses) = evocrawl::detect::grpcweb_oracle::run(
                    &grpcweb_reflect_adapter,
                    &attack_surface,
                    &relations,
                    &oracle_harness,
                )
                .await;
                for (ep, st) in &statuses {
                    tracing::info!(
                        endpoint = %ep,
                        status = ?st,
                        "gRPC-Web BOLA/IDOR oracle runtime status (§9.3 GRPCWEB-12)"
                    );
                }
                f
            };
            // P99 (GRPCWEB-11): Scan-path NAMES-ONLY producer-consumer correlate. Reachable HERE
            // where the P97 reflection pools live: correlates the reflection-covered gRPC-Web ops
            // into producer→consumer EffectLinks (a response field NAME of op A == a request field
            // NAME of op B), NAMES ONLY (SEC-02, never a decoded value). Surfaced on
            // report.discovery_links after run_scan (for the P100 output). Feeding the Crawl
            // op-reveal loop is DEFERRED under Option A (out-of-reach; NOT faked). Gated ⇒ absent
            // from default + non-reflect builds.
            #[cfg(all(feature = "proto-grpcweb-reflect", feature = "discover"))]
            let grpcweb_effect_links: Vec<evocrawl::protocol::EffectLink> = {
                use evocrawl::protocol::ProtocolAdapter as _;
                let observations: Vec<evocrawl::protocol::ProtocolObservation> = attack_surface
                    .grpcweb_endpoints
                    .iter()
                    .map(|ep| evocrawl::protocol::ProtocolObservation {
                        endpoint: ep.endpoint.clone(),
                        status: 0,
                        body: String::new(),
                    })
                    .collect();
                grpcweb_reflect_adapter.correlate(&observations)
            };
            // P103 (MUTATE-01..05, Leg 3) — protobuf-body mutation/fuzzing family. Runs HERE, in the
            // Scan/detect path, where the descriptor pools (v17 reflection OR P102 import), the gated
            // destructive door, and `--allow-destructive` coexist. Every send rides the reserved-
            // budget destructive door `Harness::inject_proto_metered` (gate-2 enforced ⇒ PolicyBlocked
            // without --allow-destructive, no byte leaves); ChaCha-seeded deterministic. The fired
            // findings fold into the report after `run_scan`. The RUNTIME per-family status is logged
            // (the static §9.3 `mutate` row stays PolicyBlocked). Gated ⇒ absent from default + all
            // non-mutate builds.
            #[cfg(feature = "proto-grpcweb-mutate")]
            let (grpcweb_mutate_findings, grpcweb_mutate_statuses): (
                Vec<crate::detect::findings::Finding>,
                Vec<evocrawl::detect::grpcweb_mutate::GrpcWebMutateStatus>,
            ) = {
                let mutate_harness = evocrawl::detect::harness::Harness {
                    config: config.clone(),
                    identity: identity.clone(),
                };
                let (f, statuses) = evocrawl::detect::grpcweb_mutate::run(
                    &grpcweb_reflect_adapter,
                    &attack_surface,
                    &mutate_harness,
                    evocrawl::detect::grpcweb_mutate::DEFAULT_SEED,
                )
                .await;
                // §9.3 mutate runtime axis (OUT-20): log each verdict AND carry it into the report so
                // it round-trips across JSON/NDJSON/SARIF (never silently omitted, never a false clean).
                let rows = statuses
                    .into_iter()
                    .map(|(ep, st)| {
                        tracing::info!(
                            endpoint = %ep,
                            status = ?st,
                            "gRPC-Web protobuf-body mutation runtime status (§9.3 mutate runtime axis)"
                        );
                        evocrawl::detect::grpcweb_mutate::GrpcWebMutateStatus::new(ep, st)
                    })
                    .collect();
                (f, rows)
            };
            let mut registry = DetectorRegistry::new();
            registry.register(Box::new(crate::detect::xss::XssDetector::new()));
            // v14.0 RACE (FORK 2 Option A): collect the supplied relational identities the burst
            // distributes round-robin over (owner + IDOR second + userC), cloned BEFORE they are
            // consumed below. `< K` of them ⇒ shared-identity burst ⇒ observable-proxy Degraded.
            #[cfg(feature = "race")]
            let race_identities: Vec<std::sync::Arc<Identity>> = std::iter::once(identity.clone())
                .chain(idor_second.clone())
                .chain(idor_userc.clone())
                .collect();
            // P68 BIZLOGIC-06: clone the IDOR second identity (Arc — cheap) for the role-gated
            // differential BEFORE it is consumed below. Empty ⇒ single-identity ⇒ Degraded
            // ([FLAG:role-degraded]); present (--idor-*) ⇒ full differential via inject_as.
            #[cfg(feature = "bizlogic")]
            let bizlogic_others: Vec<std::sync::Arc<Identity>> =
                idor_second.clone().into_iter().collect();
            let others = idor_second.into_iter().collect::<Vec<_>>();
            registry.register(Box::new(
                crate::detect::idor::IdorDetector::new(others, Arc::new(Identity::anonymous()?))
                    .with_cross_object(
                        idor_userc,
                        *idor_enum_window,
                        *idor_enum_max,
                        reserved_budget,
                    )
                    .with_relations(relations),
            ));
            // v8.0 OAST deferred-confirmation seam (OAST-04): the shared pending registry the OOB
            // family detectors (P47-51) clone into their `Arc<PendingRegistry>` field so no new state
            // threads through `run_scan` (it stays byte-identical). The concrete collaborator client
            // (`--oast-server`) lands in P48; P46 wires the seam + drain with no collaborator and no
            // OOB family, so with an empty registry the drain is a clean no-op.
            #[cfg(feature = "oast")]
            let oast_pending = std::sync::Arc::new(evocrawl::oast::PendingRegistry::new());
            #[cfg(feature = "oast")]
            let oast_collaborator: Option<std::sync::Arc<dyn evocrawl::oast::Collaborator>> = {
                #[allow(unused_mut)]
                let mut collab: Option<std::sync::Arc<dyn evocrawl::oast::Collaborator>> = None;
                // Self-hosted listener (`--oast-listen`) takes precedence when built + requested.
                #[cfg(feature = "oast-listener")]
                if let Some(domain) = oast_listen.as_deref() {
                    match evocrawl::oast::LocalCollaborator::start(
                        domain,
                        std::net::Ipv4Addr::UNSPECIFIED,
                        rand::random::<u64>(),
                    )
                    .await
                    {
                        Ok(l) => {
                            tracing::info!(dns = %l.dns_addr(), http = %l.http_addr(), "OAST listener bound (capture-only)");
                            collab = Some(std::sync::Arc::new(l));
                        }
                        Err(e) => tracing::warn!("OAST listener failed to start: {e}; OOB families report Unavailable"),
                    }
                }
                // External interactsh collaborator (`--oast-server`), origin-locked; register pre-scan.
                #[cfg(feature = "oast-interactsh")]
                if collab.is_none()
                    && let Some(server) = oast_server.as_deref()
                {
                    use evocrawl::oast::Collaborator as _;
                    match evocrawl::oast::InteractshClient::new(server, oast_token.clone(), rand::random::<u64>()) {
                        Ok(c) => match c.register().await {
                            Ok(()) => {
                                tracing::info!(%server, "OAST interactsh collaborator registered (origin-locked)");
                                collab = Some(std::sync::Arc::new(c));
                            }
                            Err(e) => tracing::warn!("OAST interactsh register failed: {e}; OOB families report Unavailable"),
                        },
                        Err(e) => tracing::warn!("OAST interactsh init failed: {e}; OOB families report Unavailable"),
                    }
                }
                collab
            };
            // v7.0 injection oracle suite (INJ-01, [RT:m3]): register the seven reserved family
            // detectors so their `name()`s are `--scan`-selectable and each family appears in the
            // honest coverage table (`NotObserved`). Default-on-`inject` — compiling the OFF-by-default
            // `inject` feature IS the explicit opt-in; `--scan ssti,sqli,…` narrows the set. Family
            // phases P41–P44 replace each reserved detector with its real oracle.
            #[cfg(feature = "inject")]
            {
                // P41 replaced `ssti`/`cmdi`; P42 `open-redirect`/`path-traversal`; P43 `sqli`/`nosqli`;
                // P44 `host-injection` — the SEVENTH and last family. All of `budget::INJECT_FAMILIES`
                // now register a real oracle, so the reserved remainder is empty (nothing left to fill).
                // Order stays `budget::INJECT_FAMILIES`.
                registry.register(Box::new(crate::detect::ssti::SstiDetector::new()));
                registry.register(Box::new(crate::detect::cmdi::CmdiDetector::new()));
                registry.register(Box::new(
                    crate::detect::open_redirect::OpenRedirectDetector::new(),
                ));
                registry.register(Box::new(
                    crate::detect::path_traversal::PathTraversalDetector::new(),
                ));
                registry.register(Box::new(crate::detect::sqli::SqliDetector::new()));
                registry.register(Box::new(crate::detect::nosqli::NosqliDetector::new()));
                registry.register(Box::new(
                    crate::detect::header_injection::HeaderInjectionDetector::new(),
                ));
            }
            // v8.0 OAST families (P47+): registered under `oast` (default-on-`oast`; `--scan` narrows).
            // P47 lands the two collaborator-free time-based oracles; OOB families (P49-51) register
            // here too, cloning `oast_pending` into their detector.
            #[cfg(feature = "oast")]
            {
                registry.register(Box::new(crate::detect::blind_time::BlindTimeDetector::sqli()));
                registry.register(Box::new(crate::detect::blind_time::BlindTimeDetector::cmdi()));
                // OOB families (P49-51): each holds a clone of the shared pending registry + the
                // configured collaborator so `run()` plants a token'd probe and the drain correlates.
                registry.register(Box::new(crate::detect::blind_oob::OobDetector::sqli_oob(
                    oast_pending.clone(),
                    oast_collaborator.clone(),
                )));
                registry.register(Box::new(crate::detect::blind_oob::OobDetector::cmdi_oob(
                    oast_pending.clone(),
                    oast_collaborator.clone(),
                )));
                registry.register(Box::new(crate::detect::blind_oob::OobDetector::ssrf(
                    oast_pending.clone(),
                    oast_collaborator.clone(),
                )));
                registry.register(Box::new(crate::detect::blind_oob::OobDetector::xxe(
                    oast_pending.clone(),
                    oast_collaborator.clone(),
                )));
                registry.register(Box::new(crate::detect::blind_oob::OobDetector::rfi(
                    oast_pending.clone(),
                    oast_collaborator.clone(),
                )));
            }
            // v9.0 auth & session-integrity families (AUTHVULN-01, [RT:sec-verified]). Real oracles land
            // per family phase (P54 cors+csrf); the not-yet-implemented families stay reserved so their
            // `name()`s are still `--scan`-selectable and appear in the honest coverage table
            // (`NotObserved`). Default-on-`authvuln`; `--scan cors,jwt,…` narrows.
            #[cfg(feature = "authvuln")]
            {
                registry.register(Box::new(crate::detect::authvuln::cors::CorsDetector::new()));
                registry.register(Box::new(crate::detect::authvuln::csrf::CsrfDetector::new()));
                // Session-fixation (P55): build the configured form-login (if any) so the oracle can
                // perform ONE non-destructive login and diff the session cookie pre/post-auth; `None`
                // ⇒ the family reports `Unavailable` (honest).
                let sessfix_login = form_login_url.as_ref().map(|url| evocrawl::login::FormLogin {
                    login_url: url.clone(),
                    user_field: form_user_field
                        .clone()
                        .unwrap_or_else(|| "username".to_string()),
                    pass_field: form_pass_field
                        .clone()
                        .unwrap_or_else(|| "password".to_string()),
                    username: form_username.clone().unwrap_or_default(),
                    password: form_password.clone().unwrap_or_default(),
                });
                registry.register(Box::new(
                    crate::detect::authvuln::session_fixation::SessionFixationDetector::new(
                        sessfix_login,
                    ),
                ));
                registry.register(Box::new(crate::detect::authvuln::oauth::OAuthDetector::new()));
                // JWT abuse (P57): forge from the captured baseline bearer token, replayed via an
                // auth-suppressed anonymous identity ([RT:jwt-inject]) so exactly one Authorization
                // header leaves. `None` baseline ⇒ the family reports `Unavailable` (honest).
                let jwt_baseline = identity.baseline_bearer_token();
                registry.register(Box::new(crate::detect::authvuln::jwt::JwtDetector::new(
                    jwt_baseline,
                    Arc::new(Identity::anonymous()?),
                )));
                registry.register(Box::new(
                    crate::detect::authvuln::mass_assignment::MassAssignmentDetector::new(),
                ));
                for d in crate::detect::authvuln::reserved::reserved_detectors() {
                    registry.register(d);
                }
            }
            // v11.0 typed-invariant business-logic families (BUILD-21): P67 landed
            // `numeric-bounds` + `non-negative`; P68 lands `enum-role` + `cross-field` — ALL
            // four are now REAL oracles (differential probe through the existing inject/inject_as
            // doors; exact-integer/decimal; 4-way acceptance matrix + sentinel-asymmetry). The
            // reserved loop is now empty (all four shipped). Default-on-`bizlogic`; `--scan
            // numeric-bounds,…` narrows.
            #[cfg(feature = "bizlogic")]
            {
                registry.register(Box::new(
                    crate::detect::bizlogic::NumericBoundsDetector::new(),
                ));
                registry.register(Box::new(
                    crate::detect::bizlogic::NonNegativeDetector::new(),
                ));
                registry.register(Box::new(
                    crate::detect::bizlogic::EnumRoleDetector::new(bizlogic_others.clone()),
                ));
                registry.register(Box::new(
                    crate::detect::bizlogic::CrossFieldDetector::new(),
                ));
                for d in crate::detect::bizlogic::reserved::reserved_detectors() {
                    registry.register(d);
                }
            }
            // v12.0 multi-step business-logic families (BUILD-23): P71 ships the real
            // `workflow-bypass` oracle (MULTISTEP-01/03/04/07 — step skip/replay/reorder,
            // CWE-841/837, effect-witnessed). P72 ships the 5 `chain-*` source-to-sink oracles
            // (MULTISTEP-05/06 — CWE-89/78/918/601/639, plant→observe→correlate via
            // TaintChainRegistry, per-sink execution witness). The reserved set is now empty.
            // Default-on-`multistep`; `--scan` narrows.
            #[cfg(feature = "multistep")]
            {
                registry.register(Box::new(
                    crate::detect::multistep::WorkflowBypassDetector::new(),
                ));
                registry.register(Box::new(
                    crate::detect::multistep::ChainDetector::new(
                        crate::detect::multistep::ChainClass::Sqli,
                    ),
                ));
                registry.register(Box::new(
                    crate::detect::multistep::ChainDetector::new(
                        crate::detect::multistep::ChainClass::Cmdi,
                    ),
                ));
                registry.register(Box::new(
                    crate::detect::multistep::ChainDetector::new(
                        crate::detect::multistep::ChainClass::Ssrf,
                    ),
                ));
                registry.register(Box::new(
                    crate::detect::multistep::ChainDetector::new(
                        crate::detect::multistep::ChainClass::Redirect,
                    ),
                ));
                registry.register(Box::new(
                    crate::detect::multistep::ChainDetector::new(
                        crate::detect::multistep::ChainClass::Authz,
                    ),
                ));
                for d in crate::detect::multistep::reserved::reserved_detectors() {
                    registry.register(d);
                }
            }
            // v14.0 race / TOCTOU families (RACE-01, honesty spine): P80 reserves BOTH family
            // names with an honest-`Unavailable` `RaceDetector` (the P70→P71 multistep progression),
            // so `race-limit-overrun` / `race-duplicate-resource` are `--scan`-selectable and render
            // honestly in the §9.3 coverage table. P81/P82 replace them with the real burst oracles.
            // Default-on-`race`; `--scan` narrows. Gated ⇒ default build does not compile this path.
            #[cfg(feature = "race")]
            {
                // P81 (RACE-03/06): the REAL race-limit-overrun oracle (CWE-367). P82 (RACE-04): the
                // REAL race-duplicate-resource oracle (CWE-362) + the Declared-only balance-TOCTOU
                // leg. Both take clamped knobs + the supplied relational identities. After P82 NO
                // race family is reserved (reserved_detectors yields empty).
                let race_knobs = crate::detect::race::RaceKnobs::clamped(
                    *race_k,
                    *race_rounds,
                    *race_margin,
                );
                registry.register(Box::new(
                    crate::detect::race::RaceLimitOverrunDetector::new(
                        race_knobs,
                        race_identities.clone(),
                    ),
                ));
                registry.register(Box::new(
                    crate::detect::race::RaceDuplicateResourceDetector::new(
                        race_knobs,
                        race_identities,
                    ),
                ));
                for d in crate::detect::race::reserved_detectors() {
                    registry.register(d);
                }
            }
            // v16.0 h2desync (H2-03, H2DESYNC-01, honesty spine): the two well-formed read-safe
            // discovery oracles that survive the P91 wall — hidden-h2 (DiscoveryOnly) + downgrade
            // (DiscoveryOnly/Degraded) — plus the reserved honest-`Unavailable` detector for every
            // remaining family name, so all ten h2desync families are `--scan`-selectable and render
            // in the §9.3 coverage table. Gated ⇒ the default build does not compile this path.
            #[cfg(feature = "h2probe")]
            {
                registry.register(Box::new(crate::detect::h2desync::HiddenH2Detector::new()));
                registry.register(Box::new(crate::detect::h2desync::DowngradeDetector::new()));
                // v16.0 P94 (H2DESYNC-03): the REAL rapid-reset resilience oracle (CWE-400,
                // destructive-gated, honestly Degraded) replaces its P92 reserved Unavailable no-op.
                registry.register(Box::new(
                    crate::detect::h2desync::RapidResetResilienceDetector::new(
                        crate::detect::h2desync::RapidResetKnobs::default(),
                    ),
                ));
                for d in crate::detect::h2desync::reserved_detectors() {
                    registry.register(d);
                }
            }
            if let Some(scan_list) = scan {
                let names: Vec<&str> = scan_list.split(',').map(str::trim).collect();
                registry = registry.filter_by_names(&names);
            }

            // 6. Run scan.
            #[allow(unused_mut)]
            let mut report = detect::run_scan(attack_surface, registry, config, identity).await?;
            // P98 (GRPCWEB-10): fold the gRPC-Web BOLA/IDOR oracle's fired findings into the report
            // (post-`run_scan` attach precedent; `run_scan` stays byte-identical). Gated ⇒ default +
            // non-reflect output unchanged.
            #[cfg(all(feature = "proto-grpcweb-reflect", feature = "discover"))]
            report.findings.extend(grpcweb_oracle_findings);
            // P103 (MUTATE-01..05): fold the protobuf-body mutation family's fired findings into the
            // report (post-`run_scan` attach precedent). Gated ⇒ default + non-mutate output unchanged.
            #[cfg(feature = "proto-grpcweb-mutate")]
            report.findings.extend(grpcweb_mutate_findings);
            // P106 (OUT-20): surface the mutation family's RUNTIME per-endpoint status axis so it
            // round-trips (JSON/NDJSON/SARIF). SEPARATE from the STATIC §9.3 `mutate` row (stays
            // PolicyBlocked). Gated ⇒ default + non-mutate output unchanged.
            #[cfg(feature = "proto-grpcweb-mutate")]
            {
                report.grpcweb_mutate_status = grpcweb_mutate_statuses;
            }
            // P99 (GRPCWEB-11): surface the Scan-path names-only correlate EffectLinks (for P100
            // output). Gated ⇒ default + non-reflect output unchanged.
            #[cfg(all(feature = "proto-grpcweb-reflect", feature = "discover"))]
            report.discovery_links.extend(grpcweb_effect_links);
            // P38 (OUT-09): attach the complete §9.3 capability table (every known adapter present;
            // feature-disabled ones report `unavailable`). Gated ⇒ default output byte-identical.
            #[cfg(feature = "proto")]
            {
                report.adapter_capabilities = evocrawl::protocol::adapter_capability_table();
            }
            // v13.0 (OUT-16): attach the static per-family discovery-capability table (every §9.3
            // status present; feature-off families report `unavailable`). Gated ⇒ default output
            // byte-identical. Mirrors the P38 adapter_capabilities post-scan attach.
            #[cfg(feature = "discover")]
            {
                report.discovery_coverage = evocrawl::evo::discovery_coverage_table();
            }
            // v8.0 (OAST-04): deferred confirmation drain — AFTER `run_scan` (P38 post-scan-attach
            // precedent; `run_scan` stays byte-identical). Polls the collaborator over the bounded,
            // operator-configurable window, exact-key-correlates out-of-band interactions into
            // findings, and reconciles each OOB family's honest coverage. Gated ⇒ default build
            // unaffected. P46: no collaborator + no OOB family registered ⇒ empty registry ⇒ no-op.
            #[cfg(feature = "oast")]
            {
                let poll = evocrawl::oast::PollConfig {
                    rounds: *oast_poll_rounds,
                    interval: std::time::Duration::from_millis(*oast_poll_interval_ms),
                };
                evocrawl::oast::drain_and_correlate(
                    &mut report,
                    &oast_pending,
                    oast_collaborator.as_deref(),
                    &poll,
                )
                .await?;
            }

            // 7. Serialize and output.
            let fmt_str = format.as_deref().unwrap_or("json");
            let scan_fmt = ReportFormat::parse(fmt_str)?;

            let mut out: Box<dyn Write> = match output {
                Some(path) => Box::new(std::fs::File::create(path)?),
                None => Box::new(std::io::stdout()),
            };

            match scan_fmt {
                ReportFormat::Json => {
                    let json = serde_json::to_string_pretty(&report)?;
                    writeln!(out, "{json}")?;
                }
                ReportFormat::Ndjson => {
                    // Surface records + per-finding records + the §13.3 coverage table (OUT-08).
                    report.write_ndjson(&mut out)?;
                }
                ReportFormat::Sarif => {
                    let v = detect::sarif::to_sarif(&report);
                    writeln!(out, "{}", serde_json::to_string_pretty(&v)?)?;
                }
            }

            // Honest fidelity self-labelling (OUT-06): for an evo-derived run, print the run +
            // per-finding fidelity block to STDERR (machine output on stdout stays clean for `| jq`).
            if report.surface.evo_fidelity.is_some() {
                eprint!("{}", report.summary());
            }
        }
    }

    Ok(())
}
