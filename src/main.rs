//! EvoCrawl binary entrypoint.

use std::io::Write;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

use anyhow::Result;
use clap::Parser;
use tracing_subscriber::EnvFilter;
use url::Url;

use evocrawl::cli::{Cli, Command};
use evocrawl::config::Config;
use evocrawl::crawl::{self, CrawlOptions};
use evocrawl::destructive::default_blocklist;
use evocrawl::detect::{self, DetectorRegistry};
use evocrawl::auth::{build_jar, parse_headers_file, Auth, AuthScope};
use evocrawl::detect::harness::{Identity, ScanConfig};
use evocrawl::detect::relation::{Lifecycle, RelationAttrs, RoleClass, TenantId};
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
    Ok(Some(RelationAttrs { role, tenant, lifecycle: lc }))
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
                        evocrawl::persist::PersistOptions { path: rp.clone(), resume: true },
                    )
                    .await?
                }
                (Some(pp), None) => {
                    crawl::crawl_resumable(
                        url,
                        opts,
                        evocrawl::persist::PersistOptions { path: pp.clone(), resume: false },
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
        } => {
            tracing::info!(?surface, "scanning attack surface");

            // 1. Read surface JSON from file.
            let data = std::fs::read_to_string(surface)?;
            let attack_surface: AttackSurface = serde_json::from_str(&data)?;

            // 2. Build ScanConfig — scope seeded from surface.seed, default blocklist.
            let seed_url = Url::parse(&attack_surface.seed)?;
            let scope = Scope::new(&seed_url, &[], &[], &[]);
            let budget_max = *injection_budget;
            let initial_budget = if budget_max == 0 { usize::MAX } else { budget_max };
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

            // 5. Build detector registry. XssDetector (Phase 11) + IdorDetector (Phase 12/21).
            //    The cross-object BOLA pass draws from a RESERVED budget partition mirroring the
            //    shared detect `injection_budget` as a SEPARATE atomic, so it never starves XSS /
            //    same-object IDOR (RT:MAJOR-1).
            let mut registry = DetectorRegistry::new();
            registry.register(Box::new(crate::detect::xss::XssDetector::new()));
            let others = idor_second.into_iter().collect::<Vec<_>>();
            registry.register(Box::new(
                crate::detect::idor::IdorDetector::new(others, Arc::new(Identity::anonymous()?))
                    .with_cross_object(
                        idor_userc,
                        *idor_enum_window,
                        *idor_enum_max,
                        budget_max,
                    ),
            ));
            if let Some(scan_list) = scan {
                let names: Vec<&str> = scan_list.split(',').map(str::trim).collect();
                registry = registry.filter_by_names(&names);
            }

            // 6. Run scan.
            let report = detect::run_scan(attack_surface, registry, config, identity).await?;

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
                    report.surface.write_ndjson(&mut out)?;
                    for finding in &report.findings {
                        let mut v = serde_json::to_value(finding)?;
                        if let serde_json::Value::Object(m) = &mut v {
                            m.insert(
                                "kind".to_string(),
                                serde_json::Value::String("finding".to_string()),
                            );
                        }
                        writeln!(out, "{}", serde_json::to_string(&v)?)?;
                    }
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
