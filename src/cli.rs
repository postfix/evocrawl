//! Command-line interface (clap derive).

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::config::{ConfigOverrides, Secret};

/// EvoCrawl — a fast, self-contained security-testing web crawler (foundation build).
#[derive(Debug, Parser)]
#[command(name = "evocrawl", version, about, long_about = None)]
pub struct Cli {
    /// Path to an optional TOML config file.
    #[arg(short = 'c', long, global = true)]
    pub config: Option<PathBuf>,

    /// Log-level override (e.g. `info`, `debug`, `evocrawl=trace`). `RUST_LOG` still wins.
    #[arg(long, global = true)]
    pub log_level: Option<String>,

    /// Subcommand to run.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level subcommands.
// `Scan`/`Crawl` carry many optional per-identity CLI flags (P30 widened the matrix with the
// trialB/ctrlB2/trialLow/ctrlLow2/revoked identity flag sets); the enum is only ever constructed
// once at parse time, so the size difference between variants is irrelevant to hot-path allocation.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Fetch a single URL over rustls HTTPS and print its status + final URL.
    Fetch {
        /// The URL to fetch (http/https).
        url: String,
    },

    /// Crawl a target within scope: concurrent frontier, limits, politeness, safety.
    Crawl {
        /// The seed URL to crawl (http/https).
        url: String,

        /// Max concurrent in-flight fetches.
        #[arg(long)]
        concurrency: Option<usize>,

        /// Max crawl depth from the seed (seed = 0).
        #[arg(long)]
        max_depth: Option<usize>,

        /// Max pages fetched before stopping.
        #[arg(long)]
        max_pages: Option<usize>,

        /// Overall wall-clock budget in seconds (0 = unlimited).
        #[arg(long)]
        crawl_timeout: Option<u64>,

        /// Additional in-scope host (repeatable). Bare host matches any port; `host:port` is exact.
        /// The host is crawled, and the form login (--form-login-url) may send the user name and
        /// password to it (to its form action and redirects); no other host receives them.
        #[arg(long = "scope-host")]
        scope_host: Vec<String>,

        /// URL must contain at least one include pattern, if any given (repeatable).
        #[arg(long = "include")]
        include: Vec<String>,

        /// URL must not contain any exclude pattern (repeatable).
        #[arg(long = "exclude")]
        exclude: Vec<String>,

        /// Per-host request rate (requests/second); 0 disables rate limiting. A digest login sends
        /// its answer to the challenge as a second request on the same rate slot, so the host sees
        /// two requests for the first one.
        #[arg(long)]
        rate: Option<u32>,

        /// Disable per-host rate limiting (equivalent to `--rate 0`).
        #[arg(long = "no-rate-limit")]
        no_rate_limit: bool,

        /// Do not honor robots.txt.
        #[arg(long = "no-robots")]
        no_robots: bool,

        /// Disable the destructive-action filter (follow logout/delete/... links).
        #[arg(long = "no-destructive-filter")]
        no_destructive_filter: bool,

        /// Replace the destructive-action blocklist with these tokens (repeatable).
        #[arg(long = "destructive")]
        destructive: Vec<String>,

        /// Write the machine-readable attack-surface report to this file (OUT-01).
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,

        /// Output format for `--output`: `json` (default) or `ndjson`.
        #[arg(long)]
        format: Option<String>,

        // --- analysis ladder (Phase 6) ---
        /// Disable Tier 1 (HTML extraction) in the analysis ladder.
        #[arg(long = "no-tier1")]
        no_tier1: bool,

        /// Disable Tier 2 (static JS analysis via oxc).
        #[arg(long = "no-tier2")]
        no_tier2: bool,

        /// Disable Tier 3 (deterministic client-side-pattern handlers).
        #[arg(long = "no-tier3")]
        no_tier3: bool,

        /// Disable Tier 4 (bounded QuickJS execution; requires the `jstier4_qjs` build).
        #[arg(long = "no-tier4")]
        no_tier4: bool,

        /// Escalation threshold: minimum inline-script bytes to justify escalating to Tier 2.
        #[arg(long = "escalate-min-script-bytes")]
        escalate_min_script_bytes: Option<usize>,

        /// HTTP Basic credentials as `user:pass` (AUTH-02). Prefer `EVOCRAWL_AUTH_BASIC` for secrets.
        #[arg(long = "auth-basic")]
        auth_basic: Option<String>,

        /// HTTP Digest credentials as `user:pass` (AUTH-02). Prefer `EVOCRAWL_AUTH_DIGEST` for secrets.
        #[arg(long = "auth-digest")]
        auth_digest: Option<String>,

        /// Bearer token — sent as `Authorization: Bearer <token>` (AUTH-03). Prefer `EVOCRAWL_AUTH_BEARER`.
        #[arg(long = "auth-bearer")]
        auth_bearer: Option<String>,

        /// API-key header as `Name: Value` — e.g. `X-API-Key: secret` (AUTH-03).
        #[arg(long = "api-key")]
        api_key: Option<String>,

        /// Import cookies from a Netscape `cookies.txt` file into the session jar (AUTH-04).
        #[arg(long = "cookies")]
        cookies: Option<PathBuf>,

        /// Import cookies from a JSON cookie-export file into the session jar (AUTH-04).
        #[arg(long = "cookies-json")]
        cookies_json: Option<PathBuf>,

        /// Load extra request headers (`Name: Value` per line) from a file (AUTH-04).
        #[arg(long = "headers-file")]
        headers_file: Option<PathBuf>,

        // --- form login (AUTH-01) ---
        /// Form-login page URL — enables form login (AUTH-01). The user name and password are sent
        /// only to the origin of this address (scheme, host and port; an http login may also go to
        /// https on the same host, on port 443 or its own port) and to hosts named with
        /// --scope-host, for the form's action and every redirect; any other address is refused with
        /// a warning and the login fails.
        #[arg(long = "form-login-url")]
        form_login_url: Option<String>,

        /// Login form username/email field name (default `username`).
        #[arg(long = "form-user-field")]
        form_user_field: Option<String>,

        /// Login form password field name (default `password`).
        #[arg(long = "form-pass-field")]
        form_pass_field: Option<String>,

        /// Username to submit to the login form. Prefer `EVOCRAWL_FORM_USERNAME`.
        #[arg(long = "form-username")]
        form_username: Option<String>,

        /// Password to submit to the login form. Prefer `EVOCRAWL_FORM_PASSWORD` for secrets.
        #[arg(long = "form-password")]
        form_password: Option<String>,

        // --- OAuth2 (AUTH-05) ---
        /// OAuth2 grant: `client-credentials` or `authorization-code` — enables OAuth2 (AUTH-05).
        #[arg(long = "oauth-flow")]
        oauth_flow: Option<String>,

        /// OAuth2 client id.
        #[arg(long = "oauth-client-id")]
        oauth_client_id: Option<String>,

        /// OAuth2 client secret. Prefer `EVOCRAWL_OAUTH_CLIENT_SECRET`.
        #[arg(long = "oauth-client-secret")]
        oauth_client_secret: Option<String>,

        /// OAuth2 authorization endpoint (authorization-code grant).
        #[arg(long = "oauth-auth-url")]
        oauth_auth_url: Option<String>,

        /// OAuth2 token endpoint.
        #[arg(long = "oauth-token-url")]
        oauth_token_url: Option<String>,

        /// OAuth2 redirect URL registered for the client (authorization-code grant).
        #[arg(long = "oauth-redirect-url")]
        oauth_redirect_url: Option<String>,

        /// OAuth2 scope to request (repeatable).
        #[arg(long = "oauth-scope")]
        oauth_scope: Vec<String>,

        /// Pre-obtained OAuth2 authorization code (authorization-code grant). Prefer `EVOCRAWL_OAUTH_CODE`.
        #[arg(long = "oauth-code")]
        oauth_code: Option<String>,

        /// PKCE verifier paired with the challenge used to obtain the code. Prefer `EVOCRAWL_OAUTH_PKCE_VERIFIER`.
        #[arg(long = "oauth-pkce-verifier")]
        oauth_pkce_verifier: Option<String>,

        // --- auth-aware bounded re-login (AUTH-06) ---
        /// Max bounded re-login attempts on detected auth loss (0 disables re-login).
        #[arg(long = "relogin-max-attempts")]
        relogin_max_attempts: Option<usize>,

        /// Base backoff between re-login attempts in ms (exponential).
        #[arg(long = "relogin-backoff-ms")]
        relogin_backoff_ms: Option<u64>,

        /// Extra auth-loss marker substring (redirect/URL/body) beyond the login heuristic (repeatable).
        #[arg(long = "relogin-marker")]
        relogin_marker: Vec<String>,

        // --- evolutionary search module (ESM), Phase 17 (EVO-07) ---
        /// Enable the evolutionary search module during the crawl (per-page fill→submit→reveal).
        #[arg(long = "evo")]
        evo: bool,

        /// ESM RNG seed — the sole source of stochastic reproducibility (EVO-03).
        #[arg(long = "evo-seed", default_value = "0")]
        evo_seed: u64,

        /// ESM generations to evolve per page (default: the engine default).
        #[arg(long = "evo-generations")]
        evo_generations: Option<usize>,

        /// ESM maximum interaction-sequence length (default: the engine default).
        #[arg(long = "evo-seq-len")]
        evo_seq_len: Option<usize>,

        /// Permit evo form submission (POST/form-fill) and, for what `crawl` discovers, other
        /// state-changing sends. Default-deny (EVO-09). With `--undoc-discovery` it also lets an
        /// address whose path holds `/query` but not `graphql` be asked whether it speaks GraphQL.
        #[arg(long = "evo-submit-forms")]
        evo_submit_forms: bool,

        /// Evo egress sub-ceiling, distinct from the crawl page budget so evo cannot starve detect
        /// (0 = unlimited) (EVO-09 / RT:MAJOR-12).
        #[arg(long = "evo-max-requests", default_value = "0")]
        evo_max_requests: usize,

        // --- v19.0 undocumented-op discovery (UNDOC-01), requires the `discover` build ---
        /// v19.0 UNDOC-01 (opt-in): enable GA-driven UNDOCUMENTED-op discovery (guessed candidates).
        /// OFF by default even under a `discover` build; guessed candidates are QUARANTINED (P107) —
        /// no confirm/reward until the P108/P109 calibrated oracle. Requires `--evo`. GraphQL queries
        /// (never a mutation) are sent by POST to in-scope addresses whose path holds `graphql`,
        /// also without `--evo-submit-forms`.
        #[cfg(feature = "discover")]
        #[arg(long = "undoc-discovery")]
        undoc_discovery: bool,

        /// v19.0 UNDOC-01: cap on the undocumented candidates of each page with a form (0 ⇒ default
        /// 64). GraphQL field candidates have the same cap on their own. The total over all pages is
        /// bounded by the discovery reserve that they share (`--evo-max-requests`, 0 = unlimited).
        #[cfg(feature = "discover")]
        #[arg(long = "undoc-probe-budget", default_value = "0")]
        undoc_probe_budget: usize,

        // --- opt-in Tier-5 browser sidecar, Phase 19 (EVO-10) ---
        /// Drive evo genes through the opt-in Tier-5 browser sidecar (a separate `evocrawl-sidecar`
        /// process running a real Chrome via CDP): faithful DOM-interaction genes, MutationObserver
        /// dependency tracking, and EXECUTION-confirmed XSS. Requires `--evo`. The default binary
        /// stays browser-free — it only spawns + speaks JSON to the sidecar.
        #[arg(long = "sidecar")]
        sidecar: bool,

        /// Path to the `evocrawl-sidecar` binary (else `EVOCRAWL_SIDECAR_BIN`, else
        /// `evocrawl-sidecar` on `PATH`). Only used with `--sidecar`.
        #[arg(long = "sidecar-bin")]
        sidecar_bin: Option<String>,

        // --- target-revision pinning, Phase 28 (REVISION-04) ---
        /// Operator-supplied deployment id. When set (or via `EVOCRAWL_DEPLOYMENT_ID`), it is
        /// authoritative and makes the pinned `revision_id` deterministic regardless of the auto
        /// black-box signals — supply a fresh id per deploy for cross-deploy drift tracking.
        #[arg(long = "deployment-id")]
        deployment_id: Option<String>,

        // --- resumable frontier (redb), Phase 23 (PERSIST-01..05) — requires the `persist` build ---
        /// Checkpoint the frontier + dedup + evo state to this redb file for resumable crawls
        /// (PERSIST-01). Starts a NEW checkpoint: an earlier one in the file is replaced, never
        /// resumed (use `--resume` for that), also when it is damaged or in an old format. A file in
        /// use by another run, one that cannot be opened for another reason (for example no
        /// permission) and a file that is not a redb database are left as they are: the crawl warns
        /// and runs without storing. Absent, the crawl is pure in-memory. (Built only with
        /// `--features persist`.)
        #[cfg(feature = "persist")]
        #[arg(long = "persist")]
        persist: Option<PathBuf>,

        /// Resume a crawl from the last checkpoint at this redb file (PERSIST-02): already-crawled
        /// surface is not re-fetched. A checkpoint that is damaged, in an old format or of another
        /// crawl (other seed, options or target revision) is not resumed: the crawl warns, starts
        /// fresh and its checkpoints replace the old one. When the start page cannot be read, a
        /// checkpoint of the same crawl is resumed, and one of another crawl is kept (the crawl then
        /// runs without storing). A file in use by another run, or one that cannot be opened for
        /// another reason, is left as it is and the crawl runs without storing. (Built only with
        /// `--features persist`.)
        #[cfg(feature = "persist")]
        #[arg(long = "resume")]
        resume: Option<PathBuf>,
    },

    /// Run active detection over an existing attack-surface report produced by `crawl`.
    Scan {
        /// Path to a JSON attack-surface report produced by `crawl`.
        surface: std::path::PathBuf,

        /// Detectors to run, comma-separated (e.g. `xss,idor`). Default: all registered. Every name
        /// that no detector of this build has is reported on stderr (the names are checked once the
        /// detectors are built, so after the requests that `--openapi-spec` and the like send), and a
        /// list with no known name, empty or blank, is an error.
        #[arg(long)]
        scan: Option<String>,

        /// Permit injection into non-idempotent (POST/PUT/PATCH/DELETE) endpoints.
        #[arg(long)]
        allow_destructive: bool,

        /// Max injection requests before stopping (0 = unlimited). The limit holds for the shared
        /// detectors; each race family, the gRPC-Web mutation and the gRPC-Web access test count up
        /// to the same limit on their own, so the total can be higher. For the two gRPC-Web tests
        /// the limit is at most 128, and 0 means 128, not unlimited. The access test (IDOR) counts
        /// against the limit on its own (the object-access test), and each further identity multiplies its requests.
        /// `rapid-reset` sends a fixed 26 requests (2 warm-up requests and 3 bursts of 8), whatever
        /// the limit is.
        #[arg(long, default_value = "500")]
        injection_budget: usize,

        /// Per-host request rate (requests/second); 0 disables rate limiting. `scan` has NO rate
        /// limit unless this is given: the `--rate` of the crawl is not taken over. The login of the
        /// session-fixation test is not spaced by it (it sends two or three requests). A digest login
        /// sends its answer to the challenge as a second request on the same rate slot, so the host
        /// sees two requests for the first one.
        #[arg(long)]
        rate: Option<u32>,

        /// Disable per-host rate limiting (equivalent to `--rate 0`).
        #[arg(long = "no-rate-limit")]
        no_rate_limit: bool,

        /// URL must contain at least one include pattern, if any given (repeatable). The patterns
        /// of the crawl are not taken over: `scan` has none unless they are given here.
        #[arg(long = "include")]
        include: Vec<String>,

        /// URL must not contain any exclude pattern (repeatable). The patterns of the crawl are not
        /// taken over: give them here again to keep `scan` away from the same addresses.
        #[arg(long = "exclude")]
        exclude: Vec<String>,

        /// Replace the destructive-action blocklist with these tokens (repeatable). Without it the
        /// default words apply; the words of the crawl are not taken over.
        #[arg(long = "destructive")]
        destructive: Vec<String>,

        /// OAST deferred-confirmation poll rounds after the scan (v8.0, requires an `oast` build).
        /// The bounded, operator-configurable window ([RT:m4]) the drain polls the collaborator for
        /// out-of-band callbacks; a scan terminates when the window elapses even if no callback
        /// arrives (honest `NotObserved`, never a silent hang). The concrete collaborator client +
        /// `--oast-server` land in P48.
        #[cfg(feature = "oast")]
        #[arg(long = "oast-poll-rounds", default_value = "3")]
        oast_poll_rounds: usize,

        /// Delay in milliseconds between OAST poll rounds (v8.0, requires an `oast` build). `0` polls
        /// back-to-back (tests / net-free); operators raise it to give a target time to call back.
        #[cfg(feature = "oast")]
        #[arg(long = "oast-poll-interval-ms", default_value = "2000")]
        oast_poll_interval_ms: u64,

        /// External interactsh-compatible collaborator server URL (v8.0, requires an `oast-interactsh`
        /// build). Origin-locked: register/poll/deregister go ONLY here (redirects off), never a target
        /// URL. OOB families mint `<token>.<host>` callback hosts under this server. Off ⇒ OOB families
        /// report `Unavailable` (never a false-clean).
        #[cfg(feature = "oast-interactsh")]
        #[arg(long = "oast-server")]
        oast_server: Option<String>,

        /// Optional `Authorization` token for the interactsh server (v8.0, `oast-interactsh`).
        #[cfg(feature = "oast-interactsh")]
        #[arg(long = "oast-token")]
        oast_token: Option<String>,

        /// Self-hosted OAST listener (v8.0, requires an `oast-listener` build), as `<zone>=<public
        /// IPv4>` or just `<zone>`, e.g. `oast.example.net=203.0.113.10`. Starts a capture-only
        /// responder for `*.<zone>` on UDP 53 (DNS) and TCP 80 (HTTP), on all interfaces, and uses
        /// it as the collaborator. With the address every `A` query in the zone is answered with it
        /// (the address the target reaches); without it only DNS callbacks are possible (a hit of
        /// `ssrf`, `xxe-oob` or `rfi` is then at most Tentative; blind SQL and command injection are
        /// Firm). Both ports need privilege: when one cannot be bound a random port is
        /// taken and a warning names the port to forward. The parent zone needs two records:
        /// `<zone>. NS ns1.<zone>.` and `ns1.<zone>. A <address>`. An invalid value is an error at
        /// the start.
        #[cfg(feature = "oast-listener")]
        #[arg(long = "oast-listen")]
        oast_listen: Option<String>,

        /// Recover REST operations from an OpenAPI v3 spec file (JSON or YAML) and fold them into
        /// the surface before scanning (P35, requires the `proto-openapi` build). Read-only: mutating
        /// operations are reported POLICY_BLOCKED, never fired. A controlled discriminator probe
        /// (read-only GET, gated by scope/budget/rate) confirms spec-only operation reachability.
        #[cfg(feature = "proto-openapi")]
        #[arg(long = "openapi-spec")]
        openapi_spec: Option<PathBuf>,

        /// Recover GraphQL operations from this endpoint URL before scanning (P36, requires the
        /// `proto-graphql` build). Introspection is attempted first; if disabled, the §9.5 fallback
        /// ladder recovers operations under a bounded reserved probe budget. Omit to auto-discover a
        /// `/graphql`-shaped endpoint from the surface. Read-only: mutations are POLICY_BLOCKED.
        #[cfg(feature = "proto-graphql")]
        #[arg(long = "graphql-endpoint")]
        graphql_endpoint: Option<String>,

        /// Recover SOAP operations from this WSDL URL (fetched read-only through the harness) and
        /// fold the SOAP endpoint into the surface before scanning (P61, requires the `proto-soap`
        /// build). Also description-free-discovers observed `?wsdl`/`.asmx`/`.svc` surface. Read-only:
        /// SOAP POST execution is destructive-gated (requires `--allow-destructive`), never auto-fired.
        #[cfg(feature = "proto-soap")]
        #[arg(long = "soap-wsdl")]
        soap_wsdl: Option<String>,
        /// Declare per-endpoint typed invariants (numeric bounds / non-negative / enum-allowlist
        /// / role-gated / cross-field) from a JSON file (v11.0 BIZLOGIC-01, requires the `bizlogic`
        /// build). Probes are issued ONLY against declared fields; trace-inferred constraints are
        /// NEVER auto-probed (BIZLOGIC-08 sourcing honesty).
        #[cfg(feature = "bizlogic")]
        #[arg(long = "invariants")]
        invariants: Option<PathBuf>,

        /// Declare multi-step workflow flows (ordered steps, auth transitions, privileged-action
        /// marker) from a JSON file (v12.0 MULTISTEP-01, requires the `multistep` build). The
        /// workflow-bypass oracle probes each declared privileged step for skip/replay/reorder
        /// violations (CWE-841/837). Flow-inferred state machines are NEVER auto-probed
        /// (MULTISTEP-08 sourcing honesty — Declared only in v12; SpecDerived deferred to v12.x).
        #[cfg(feature = "multistep")]
        #[arg(long = "flows")]
        flows: Option<PathBuf>,

        /// Recover an AsyncAPI 2.6/3.0 event-driven API from this document URL (fetched read-only
        /// through the harness) before scanning (P63, requires the `proto-asyncapi` build). ws/wss
        /// channels are folded into the WS surface; http channels into discovered endpoints; broker
        /// bindings (kafka/mqtt/amqp/nats) are honest `Unavailable`. Read-only recovery.
        #[cfg(feature = "proto-asyncapi")]
        #[arg(long = "asyncapi-doc")]
        asyncapi_doc: Option<String>,

        /// Import local protobuf `FileDescriptorSet` file(s) (`protoc --descriptor_set_out` /
        /// `buf build -o`) to schema-decode reflection-OFF gRPC-Web services (P102 IMPORT-01,
        /// requires the `proto-grpcweb-import` build). Repeatable. Local file read ONLY — no network
        /// egress, zero codegen. Descriptor-covered services lift `schema_coverage`
        /// degraded→supported (the runtime per-endpoint axis); uncovered / absent stay Degraded.
        #[cfg(feature = "proto-grpcweb-import")]
        #[arg(long = "grpc-descriptor")]
        grpc_descriptor: Vec<PathBuf>,

        /// Permit evo (evolutionary) form submission (POST/form-fill). Default-deny (EVO-09).
        #[arg(long = "evo-submit-forms")]
        evo_submit_forms: bool,

        /// Max evo egress requests — a sub-ceiling distinct from `--injection-budget` so evo
        /// cannot starve detection (0 = unlimited) (EVO-09 / RT:MAJOR-12).
        #[arg(long = "evo-max-requests", default_value = "0")]
        evo_max_requests: usize,

        // --- v19.0 undocumented-op discovery (UNDOC-01), requires the `discover` build ---
        /// v19.0 UNDOC-01 (opt-in): enable GA-driven UNDOCUMENTED-op discovery (guessed candidates).
        /// OFF by default even under a `discover` build; guessed candidates are QUARANTINED (P107).
        /// Accepted so that a command line can be shared with `crawl`; it only has an effect in
        /// `crawl` (the discovery runs during the crawl), `scan` ignores it and says so.
        #[cfg(feature = "discover")]
        #[arg(long = "undoc-discovery")]
        undoc_discovery: bool,

        /// v19.0 UNDOC-01: cap on the undocumented candidates of each page with a form (0 ⇒ default
        /// 64). Only has an effect in `crawl`; `scan` ignores it and says so.
        #[cfg(feature = "discover")]
        #[arg(long = "undoc-probe-budget", default_value = "0")]
        undoc_probe_budget: usize,

        /// Output format: `json`, `ndjson`, or `sarif` (SARIF 2.1.0).
        #[arg(long, default_value = "json")]
        format: Option<String>,

        /// Write findings output to file (stdout if omitted).
        #[arg(short = 'o', long)]
        output: Option<std::path::PathBuf>,

        /// Owner-identity HTTP Basic credentials `user:pass` (SEC-02: sent only to the seed origin).
        #[arg(long = "auth-basic")]
        auth_basic: Option<String>,
        /// Owner-identity HTTP Digest credentials `user:pass`.
        #[arg(long = "auth-digest")]
        auth_digest: Option<String>,
        /// Owner-identity Bearer token.
        #[arg(long = "auth-bearer")]
        auth_bearer: Option<String>,
        /// Owner-identity API key header `Name: Value`.
        #[arg(long = "api-key")]
        api_key: Option<String>,
        /// Owner-identity cookies from a Netscape cookies.txt.
        #[arg(long = "cookies")]
        cookies: Option<PathBuf>,
        /// Owner-identity cookies from a JSON cookie export.
        #[arg(long = "cookies-json")]
        cookies_json: Option<PathBuf>,
        /// Owner-identity extra headers file (`Name: Value` per line).
        #[arg(long = "headers-file")]
        headers_file: Option<PathBuf>,

        // --- v9.0 session-fixation form login (SESSFIX-01, requires an `authvuln` build) ---
        /// Form-login page URL — enables the session-fixation oracle (SESSFIX-01). Without it the
        /// family reports `Unavailable` (honest). The oracle performs ONE non-destructive login on an
        /// isolated jar and diffs the session cookie pre/post-auth (never leaks the value, SEC-02).
        /// The user name and password go only to the origin of this address (scheme, host and port;
        /// an http login may also go to https on the same host, on port 443 or its own port). This
        /// scan has no --scope-host, so the origin cannot be widened.
        #[cfg(feature = "authvuln")]
        #[arg(long = "form-login-url")]
        form_login_url: Option<String>,
        /// Login form username/email field name (default `username`).
        #[cfg(feature = "authvuln")]
        #[arg(long = "form-user-field")]
        form_user_field: Option<String>,
        /// Login form password field name (default `password`).
        #[cfg(feature = "authvuln")]
        #[arg(long = "form-pass-field")]
        form_pass_field: Option<String>,
        /// Username value to submit to the login form.
        #[cfg(feature = "authvuln")]
        #[arg(long = "form-username")]
        form_username: Option<String>,
        /// Password value to submit (secret).
        #[cfg(feature = "authvuln")]
        #[arg(long = "form-password")]
        form_password: Option<String>,

        /// Owner-identity role tag (relation attr; only `low`, case-insensitive, maps to LowerRole).
        #[arg(long = "role")]
        role: Option<String>,
        /// Owner-identity tenant id (the reference frame for cross-tenant classification of others).
        #[arg(long = "tenant")]
        tenant: Option<String>,
        /// Owner-identity credential lifecycle: `active` (default) or `revoked`.
        #[arg(long = "lifecycle")]
        lifecycle: Option<String>,

        /// IDOR second-identity Bearer token (differential replay vs the owner).
        #[arg(long = "idor-auth-bearer")]
        idor_auth_bearer: Option<String>,
        /// IDOR second-identity HTTP Basic `user:pass`.
        #[arg(long = "idor-auth-basic")]
        idor_auth_basic: Option<String>,
        /// IDOR second-identity API key header `Name: Value`.
        #[arg(long = "idor-api-key")]
        idor_api_key: Option<String>,
        /// IDOR second-identity cookies from a Netscape cookies.txt.
        #[arg(long = "idor-cookies")]
        idor_cookies: Option<PathBuf>,
        /// IDOR second-identity cookies from a JSON cookie export.
        #[arg(long = "idor-cookies-json")]
        idor_cookies_json: Option<PathBuf>,
        /// IDOR second-identity extra headers file.
        #[arg(long = "idor-headers-file")]
        idor_headers_file: Option<PathBuf>,

        /// IDOR second-identity role tag (relation attr; only `low`, case-insensitive, maps to
        /// LowerRole — the scanner never ranks roles).
        #[arg(long = "idor-role")]
        idor_role: Option<String>,
        /// IDOR second-identity tenant id (relation attr; compared to the owner's tenant for
        /// cross-tenant classification).
        #[arg(long = "idor-tenant")]
        idor_tenant: Option<String>,
        /// IDOR second-identity credential lifecycle: `active` (default) or `revoked`.
        #[arg(long = "idor-lifecycle")]
        idor_lifecycle: Option<String>,

        // --- cross-object BOLA enumeration (Phase 21, BOLA-01..04) ---
        /// Cross-object delta-window half-width `k` (`W(base)=base±k ∪ {1,2}`). Default 5.
        #[arg(long = "idor-enum-window", default_value = "5")]
        idor_enum_window: u64,
        /// Cross-object per-locus sibling-read cap. Default 10.
        #[arg(long = "idor-enum-max", default_value = "10")]
        idor_enum_max: usize,

        // --- IDOR third identity `userC` (triad noise-subtraction, RT:BLOCKER-2) ---
        /// IDOR third-identity (`userC`) Bearer token — the triad noise-subtraction control that
        /// unlocks High/Firm cross-object findings; without it, cross-object caps at Medium/Tentative.
        #[arg(long = "idor-userc-auth-bearer")]
        idor_userc_auth_bearer: Option<String>,
        /// IDOR third-identity (`userC`) HTTP Basic `user:pass`.
        #[arg(long = "idor-userc-auth-basic")]
        idor_userc_auth_basic: Option<String>,
        /// IDOR third-identity (`userC`) API key header `Name: Value`.
        #[arg(long = "idor-userc-api-key")]
        idor_userc_api_key: Option<String>,
        /// IDOR third-identity (`userC`) cookies from a Netscape cookies.txt.
        #[arg(long = "idor-userc-cookies")]
        idor_userc_cookies: Option<PathBuf>,
        /// IDOR third-identity (`userC`) cookies from a JSON cookie export.
        #[arg(long = "idor-userc-cookies-json")]
        idor_userc_cookies_json: Option<PathBuf>,
        /// IDOR third-identity (`userC`) extra headers file.
        #[arg(long = "idor-userc-headers-file")]
        idor_userc_headers_file: Option<PathBuf>,

        /// IDOR third-identity (`userC`) role tag (relation attr; only `low`, case-insensitive,
        /// maps to LowerRole — the scanner never ranks roles).
        #[arg(long = "idor-userc-role")]
        idor_userc_role: Option<String>,
        /// IDOR third-identity (`userC`) tenant id (relation attr; compared to the owner's tenant).
        #[arg(long = "idor-userc-tenant")]
        idor_userc_tenant: Option<String>,
        /// IDOR third-identity (`userC`) credential lifecycle: `active` (default) or `revoked`.
        #[arg(long = "idor-userc-lifecycle")]
        idor_userc_lifecycle: Option<String>,

        // ── P30 cross-tenant trial `trialB` (same-role, tenant B) + `ctrlB2` tenant-noise control ──
        /// Cross-tenant trial (`trialB`) Bearer token — a same-role tenant-B actor (AUTHZ-01).
        #[arg(long = "idor-trialb-auth-bearer")]
        idor_trialb_auth_bearer: Option<String>,
        /// Cross-tenant trial (`trialB`) HTTP Basic `user:pass`.
        #[arg(long = "idor-trialb-auth-basic")]
        idor_trialb_auth_basic: Option<String>,
        /// Cross-tenant trial (`trialB`) API key header `Name: Value`.
        #[arg(long = "idor-trialb-api-key")]
        idor_trialb_api_key: Option<String>,
        /// Cross-tenant trial (`trialB`) cookies from a Netscape cookies.txt.
        #[arg(long = "idor-trialb-cookies")]
        idor_trialb_cookies: Option<PathBuf>,
        /// Cross-tenant trial (`trialB`) cookies from a JSON cookie export.
        #[arg(long = "idor-trialb-cookies-json")]
        idor_trialb_cookies_json: Option<PathBuf>,
        /// Cross-tenant trial (`trialB`) extra headers file.
        #[arg(long = "idor-trialb-headers-file")]
        idor_trialb_headers_file: Option<PathBuf>,
        /// Cross-tenant trial (`trialB`) role tag (relation attr).
        #[arg(long = "idor-trialb-role")]
        idor_trialb_role: Option<String>,
        /// Cross-tenant trial (`trialB`) tenant id (relation attr; the tenant-B reference frame).
        #[arg(long = "idor-trialb-tenant")]
        idor_trialb_tenant: Option<String>,
        /// Cross-tenant trial (`trialB`) credential lifecycle: `active` (default) or `revoked`.
        #[arg(long = "idor-trialb-lifecycle")]
        idor_trialb_lifecycle: Option<String>,

        /// Cross-tenant control (`ctrlB2`) Bearer token — a second same-role tenant-B/C actor
        /// (the tenant-noise control; without it cross-tenant caps at Medium/Tentative, RT:MAJOR-3).
        #[arg(long = "idor-ctrlb2-auth-bearer")]
        idor_ctrlb2_auth_bearer: Option<String>,
        /// Cross-tenant control (`ctrlB2`) HTTP Basic `user:pass`.
        #[arg(long = "idor-ctrlb2-auth-basic")]
        idor_ctrlb2_auth_basic: Option<String>,
        /// Cross-tenant control (`ctrlB2`) API key header `Name: Value`.
        #[arg(long = "idor-ctrlb2-api-key")]
        idor_ctrlb2_api_key: Option<String>,
        /// Cross-tenant control (`ctrlB2`) cookies from a Netscape cookies.txt.
        #[arg(long = "idor-ctrlb2-cookies")]
        idor_ctrlb2_cookies: Option<PathBuf>,
        /// Cross-tenant control (`ctrlB2`) cookies from a JSON cookie export.
        #[arg(long = "idor-ctrlb2-cookies-json")]
        idor_ctrlb2_cookies_json: Option<PathBuf>,
        /// Cross-tenant control (`ctrlB2`) extra headers file.
        #[arg(long = "idor-ctrlb2-headers-file")]
        idor_ctrlb2_headers_file: Option<PathBuf>,
        /// Cross-tenant control (`ctrlB2`) role tag (relation attr).
        #[arg(long = "idor-ctrlb2-role")]
        idor_ctrlb2_role: Option<String>,
        /// Cross-tenant control (`ctrlB2`) tenant id (relation attr).
        #[arg(long = "idor-ctrlb2-tenant")]
        idor_ctrlb2_tenant: Option<String>,
        /// Cross-tenant control (`ctrlB2`) credential lifecycle: `active` (default) or `revoked`.
        #[arg(long = "idor-ctrlb2-lifecycle")]
        idor_ctrlb2_lifecycle: Option<String>,

        // ── P30 read-only BFLA trial `trialLow` (lower-priv) + `ctrlLow2` role-noise control ──
        /// BFLA trial (`trialLow`) Bearer token — a lower-privilege actor (AUTHZ-02).
        #[arg(long = "idor-triallow-auth-bearer")]
        idor_triallow_auth_bearer: Option<String>,
        /// BFLA trial (`trialLow`) HTTP Basic `user:pass`.
        #[arg(long = "idor-triallow-auth-basic")]
        idor_triallow_auth_basic: Option<String>,
        /// BFLA trial (`trialLow`) API key header `Name: Value`.
        #[arg(long = "idor-triallow-api-key")]
        idor_triallow_api_key: Option<String>,
        /// BFLA trial (`trialLow`) cookies from a Netscape cookies.txt.
        #[arg(long = "idor-triallow-cookies")]
        idor_triallow_cookies: Option<PathBuf>,
        /// BFLA trial (`trialLow`) cookies from a JSON cookie export.
        #[arg(long = "idor-triallow-cookies-json")]
        idor_triallow_cookies_json: Option<PathBuf>,
        /// BFLA trial (`trialLow`) extra headers file.
        #[arg(long = "idor-triallow-headers-file")]
        idor_triallow_headers_file: Option<PathBuf>,
        /// BFLA trial (`trialLow`) role tag (relation attr; `low`, case-insensitive, maps to LowerRole).
        #[arg(long = "idor-triallow-role")]
        idor_triallow_role: Option<String>,
        /// BFLA trial (`trialLow`) tenant id (relation attr).
        #[arg(long = "idor-triallow-tenant")]
        idor_triallow_tenant: Option<String>,
        /// BFLA trial (`trialLow`) credential lifecycle: `active` (default) or `revoked`.
        #[arg(long = "idor-triallow-lifecycle")]
        idor_triallow_lifecycle: Option<String>,

        /// BFLA control (`ctrlLow2`) Bearer token — a second lower-priv actor (the role-noise control;
        /// without it BFLA caps at Medium/Tentative).
        #[arg(long = "idor-ctrllow2-auth-bearer")]
        idor_ctrllow2_auth_bearer: Option<String>,
        /// BFLA control (`ctrlLow2`) HTTP Basic `user:pass`.
        #[arg(long = "idor-ctrllow2-auth-basic")]
        idor_ctrllow2_auth_basic: Option<String>,
        /// BFLA control (`ctrlLow2`) API key header `Name: Value`.
        #[arg(long = "idor-ctrllow2-api-key")]
        idor_ctrllow2_api_key: Option<String>,
        /// BFLA control (`ctrlLow2`) cookies from a Netscape cookies.txt.
        #[arg(long = "idor-ctrllow2-cookies")]
        idor_ctrllow2_cookies: Option<PathBuf>,
        /// BFLA control (`ctrlLow2`) cookies from a JSON cookie export.
        #[arg(long = "idor-ctrllow2-cookies-json")]
        idor_ctrllow2_cookies_json: Option<PathBuf>,
        /// BFLA control (`ctrlLow2`) extra headers file.
        #[arg(long = "idor-ctrllow2-headers-file")]
        idor_ctrllow2_headers_file: Option<PathBuf>,
        /// BFLA control (`ctrlLow2`) role tag (relation attr).
        #[arg(long = "idor-ctrllow2-role")]
        idor_ctrllow2_role: Option<String>,
        /// BFLA control (`ctrlLow2`) tenant id (relation attr).
        #[arg(long = "idor-ctrllow2-tenant")]
        idor_ctrllow2_tenant: Option<String>,
        /// BFLA control (`ctrlLow2`) credential lifecycle: `active` (default) or `revoked`.
        #[arg(long = "idor-ctrllow2-lifecycle")]
        idor_ctrllow2_lifecycle: Option<String>,

        // ── P30 lifecycle revoked identity (AUTHZ-03, off by default) ──
        /// Revoked-actor Bearer token — an operator-supplied revoked credential (AUTHZ-03). Lifecycle
        /// is forced to `revoked`; absent it the lifecycle relation reports "not assessed".
        #[arg(long = "revoked-auth-bearer")]
        revoked_auth_bearer: Option<String>,
        /// Revoked-actor HTTP Basic `user:pass`.
        #[arg(long = "revoked-auth-basic")]
        revoked_auth_basic: Option<String>,
        /// Revoked-actor API key header `Name: Value`.
        #[arg(long = "revoked-api-key")]
        revoked_api_key: Option<String>,
        /// Revoked-actor cookies from a Netscape cookies.txt.
        #[arg(long = "revoked-cookies")]
        revoked_cookies: Option<PathBuf>,
        /// Revoked-actor cookies from a JSON cookie export.
        #[arg(long = "revoked-cookies-json")]
        revoked_cookies_json: Option<PathBuf>,
        /// Revoked-actor extra headers file.
        #[arg(long = "revoked-headers-file")]
        revoked_headers_file: Option<PathBuf>,

        // ── v14.0 race / TOCTOU burst knobs (RACE-06, requires a `race` build) ──
        /// Concurrent burst width for the race oracle (hard-capped at 30).
        #[cfg(feature = "race")]
        #[arg(long = "race-k", default_value = "8")]
        race_k: usize,
        /// Number of burst rounds the race oracle runs (floored at 2 — a single batch is Tentative).
        #[cfg(feature = "race")]
        #[arg(long = "race-rounds", default_value = "3")]
        race_rounds: usize,
        /// Over-limit margin: a burst round over-runs when accepted ≥ baseline-limit + margin (≥ 1).
        #[cfg(feature = "race")]
        #[arg(long = "race-margin", default_value = "1")]
        race_margin: usize,
    },
}

impl Cli {
    /// Base config overrides carried by the global flags.
    pub fn overrides(&self) -> ConfigOverrides {
        ConfigOverrides {
            log_level: self.log_level.clone(),
            ..Default::default()
        }
    }

    /// Full config overrides for a `crawl` invocation: global flags + crawl-specific args. Returns
    /// `None` when the command is not `crawl`.
    pub fn crawl_overrides(&self) -> Option<ConfigOverrides> {
        let Command::Crawl {
            concurrency,
            max_depth,
            max_pages,
            crawl_timeout,
            scope_host,
            include,
            exclude,
            rate,
            no_rate_limit,
            no_robots,
            no_destructive_filter,
            destructive,
            output,
            format,
            no_tier1,
            no_tier2,
            no_tier3,
            no_tier4,
            escalate_min_script_bytes,
            auth_basic,
            auth_digest,
            auth_bearer,
            api_key,
            cookies,
            cookies_json,
            headers_file,
            form_login_url,
            form_user_field,
            form_pass_field,
            form_username,
            form_password,
            oauth_flow,
            oauth_client_id,
            oauth_client_secret,
            oauth_auth_url,
            oauth_token_url,
            oauth_redirect_url,
            oauth_scope,
            oauth_code,
            oauth_pkce_verifier,
            relogin_max_attempts,
            relogin_backoff_ms,
            relogin_marker,
            ..
        } = &self.command
        else {
            return None;
        };

        let rate_per_sec = if *no_rate_limit { Some(0) } else { *rate };

        Some(ConfigOverrides {
            log_level: self.log_level.clone(),
            timeout_secs: None,
            concurrency: *concurrency,
            max_depth: *max_depth,
            max_pages: *max_pages,
            crawl_timeout_secs: *crawl_timeout,
            scope_hosts: (!scope_host.is_empty()).then(|| scope_host.clone()),
            include_patterns: (!include.is_empty()).then(|| include.clone()),
            exclude_patterns: (!exclude.is_empty()).then(|| exclude.clone()),
            rate_per_sec,
            respect_robots: no_robots.then_some(false),
            destructive_filter: no_destructive_filter.then_some(false),
            destructive_blocklist: (!destructive.is_empty()).then(|| destructive.clone()),
            output: output.as_ref().map(|p| p.to_string_lossy().into_owned()),
            output_format: format.clone(),
            tier1_enabled: no_tier1.then_some(false),
            tier2_enabled: no_tier2.then_some(false),
            tier3_enabled: no_tier3.then_some(false),
            tier4_enabled: no_tier4.then_some(false),
            escalate_min_script_bytes: *escalate_min_script_bytes,
            auth_basic: auth_basic.clone().map(Secret),
            auth_digest: auth_digest.clone().map(Secret),
            auth_bearer: auth_bearer.clone().map(Secret),
            api_key: api_key.clone().map(Secret),
            cookies_txt: cookies.as_ref().map(|p| p.to_string_lossy().into_owned()),
            cookies_json: cookies_json
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            headers_file: headers_file
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            form_login_url: form_login_url.clone(),
            form_user_field: form_user_field.clone(),
            form_pass_field: form_pass_field.clone(),
            form_username: form_username.clone(),
            form_password: form_password.clone().map(Secret),
            oauth_flow: oauth_flow.clone(),
            oauth_client_id: oauth_client_id.clone(),
            oauth_client_secret: oauth_client_secret.clone().map(Secret),
            oauth_auth_url: oauth_auth_url.clone(),
            oauth_token_url: oauth_token_url.clone(),
            oauth_redirect_url: oauth_redirect_url.clone(),
            oauth_scopes: (!oauth_scope.is_empty()).then(|| oauth_scope.clone()),
            oauth_code: oauth_code.clone().map(Secret),
            oauth_pkce_verifier: oauth_pkce_verifier.clone().map(Secret),
            relogin_max_attempts: *relogin_max_attempts,
            relogin_backoff_ms: *relogin_backoff_ms,
            relogin_markers: (!relogin_marker.is_empty()).then(|| relogin_marker.clone()),
        })
    }
}
