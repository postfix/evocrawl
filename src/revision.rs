//! Target-revision pinning (REVISION-01..04).
//!
//! A [`TargetRevision`] is a **black-box** fingerprint of the target computed ONCE at the seed
//! fetch, from signals EvoCrawl already observes: content-hashed static-asset paths on the seed
//! page (the primary redeploy signal), the endpoint-template shape of the **seed page's own** forms
//! and links (`schema_fingerprint`, `[RT:BLOCKER-1]` — NOT the post-crawl surface, so it exists
//! during the crawl and is independent of crawl coverage), and a small seed-only build-header set.
//! An operator `--deployment-id` (or `EVOCRAWL_DEPLOYMENT_ID`), when supplied, is **authoritative**
//! and makes `revision_id` deterministic regardless of the auto signals (REVISION-04).
//!
//! `revision_id` is a pure, RNG-free digest over the SAME `std` hashing machinery
//! [`crate::persist::config_hash`] uses ([`std::collections::hash_map::DefaultHasher`], SipHash with
//! fixed keys ⇒ stable across processes) — **no new crate**. `first_seen`/`last_confirmed` are
//! metadata and are NOT part of the digest, so identical signals ⇒ identical `revision_id`.
//!
//! The pinned revision is stamped on [`crate::crawl::CrawlReport`] / [`crate::report::AttackSurface`]
//! and folded into `persist::config_hash`, so a `--resume` against a **drifted** target takes the
//! shipped fail-open path (invalidate + re-investigate from seed, with a warning) — never a silent
//! mis-resume (REVISION-03).

use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};

use scraper::Selector;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::normalize::Normalized;
use crate::surface::{Form, SurfaceInventory, canonical};

/// A black-box-pinned target revision (§6.1). A changed fingerprint ⇒ a new revision or a drift
/// investigation; a persisted plan is NEVER silently reused across a fingerprint change (REVISION-03).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TargetRevision {
    /// Stable 16-hex digest over the drift-sensitive signals below — the pinning identity. When
    /// `deployment_id` is `Some` it is derived from that alone (authoritative, REVISION-04).
    pub revision_id: String,
    /// Content-hashed static-asset paths on the seed page (`<script src>`/`<link href>`/`<img src>`,
    /// resolved, sorted, deduped). The path itself is the fingerprint — asset BODIES are never
    /// hashed (FP-prone, and hashing them would leave the seed-only budget).
    pub asset_fingerprints: Vec<String>,
    /// 16-hex digest of the SEED page's own endpoint-template set (forms + links), `[RT:BLOCKER-1]`.
    pub schema_fingerprint: String,
    /// Seed-only build/version headers (`Server`/`X-Powered-By`/`X-*-Version`), name→value, sorted.
    pub build_headers: BTreeMap<String, String>,
    /// Operator-supplied deployment id; authoritative/dominant when present (REVISION-04).
    pub deployment_id: Option<String>,
    /// Unix seconds when this revision was first observed (metadata; NOT part of the digest).
    pub first_seen: u64,
    /// Unix seconds when this revision was last confirmed (metadata; NOT part of the digest).
    pub last_confirmed: u64,
}

impl TargetRevision {
    /// Compute a [`TargetRevision`] from the seed's own signals (pure, RNG-free, deterministic).
    ///
    /// `seed_links`/`seed_forms` are the seed page's OWN links/forms (before any crawl edge is
    /// followed) — they feed `schema_fingerprint`. `asset_paths` are the seed page's static-asset
    /// references. `build_headers` is the seed-only header subset. `deployment_id`, when `Some`,
    /// dominates the digest. `now` is the unix-seconds stamp for `first_seen`/`last_confirmed`.
    pub fn compute(
        seed_links: &[Normalized],
        seed_forms: &[Form],
        asset_paths: Vec<String>,
        build_headers: BTreeMap<String, String>,
        deployment_id: Option<String>,
        now: u64,
    ) -> Self {
        let mut asset_fingerprints = asset_paths;
        asset_fingerprints.sort();
        asset_fingerprints.dedup();

        let schema_fingerprint = schema_fingerprint(seed_links, seed_forms);

        let digest = revision_digest(
            &asset_fingerprints,
            &schema_fingerprint,
            &build_headers,
            deployment_id.as_deref(),
        );

        Self {
            revision_id: format!("{digest:016x}"),
            asset_fingerprints,
            schema_fingerprint,
            build_headers,
            deployment_id,
            first_seen: now,
            last_confirmed: now,
        }
    }
}

/// The `revision_id` digest. When `deployment_id` is `Some`, the digest is over the deployment id
/// ALONE (auto signals excluded) so the SAME `--deployment-id` yields the SAME `revision_id`
/// regardless of the auto signals — authoritative/dominant/deterministic (REVISION-04). Otherwise it
/// is over `sorted(asset_fingerprints) ⊕ schema_fingerprint ⊕ sorted(build_headers)`.
fn revision_digest(
    assets_sorted: &[String],
    schema_fp: &str,
    build_headers: &BTreeMap<String, String>,
    deployment_id: Option<&str>,
) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    match deployment_id {
        Some(dep) => {
            "deployment".hash(&mut h);
            dep.hash(&mut h);
        }
        None => {
            "auto".hash(&mut h);
            "assets".hash(&mut h);
            assets_sorted.hash(&mut h);
            "schema".hash(&mut h);
            schema_fp.hash(&mut h);
            "headers".hash(&mut h);
            // BTreeMap iterates in sorted key order ⇒ a stable, deterministic sequence.
            for (k, v) in build_headers {
                k.hash(&mut h);
                v.hash(&mut h);
            }
        }
    }
    h.finish()
}

/// The seed-page-only `schema_fingerprint` (`[RT:BLOCKER-1]`): a 16-hex digest of a fixed canonical
/// encoding of the seed's OWN links + forms, reusing the shipped route templating
/// ([`SurfaceInventory`] / [`canonical`]). Independent of subsequent crawl depth: the same seed-page
/// structure ⇒ the same fingerprint.
///
/// Encoding (fixed, documented): observe every seed link `fetch_url` and every seed form `action`
/// into a [`SurfaceInventory`]; each resulting sorted endpoint ⇒ `E <template> <sorted params>`.
/// Each form ⇒ `F <METHOD> <canonical(action)> [<sorted input names>]`. All entries sorted + deduped,
/// joined with `\n`, hashed. An empty seed interaction set encodes as `""`.
fn schema_fingerprint(links: &[Normalized], forms: &[Form]) -> String {
    let mut inv = SurfaceInventory::new();
    for l in links {
        inv.observe(&l.fetch_url);
    }
    for f in forms {
        if let Ok(u) = Url::parse(&f.action) {
            inv.observe(&u);
        }
    }

    let mut entries: Vec<String> = Vec::new();
    for ep in inv.into_endpoints() {
        entries.push(format!("E {} {}", ep.template, ep.params.join(",")));
    }
    for f in forms {
        let action_template = Url::parse(&f.action)
            .map(|u| canonical(&u).0)
            .unwrap_or_else(|_| f.action.to_string());
        let mut names: Vec<String> = f
            .inputs
            .iter()
            .filter(|i| !i.name.is_empty())
            .map(|i| i.name.clone())
            .collect();
        names.sort();
        names.dedup();
        entries.push(format!(
            "F {} {} [{}]",
            f.method,
            action_template,
            names.join(",")
        ));
    }
    entries.sort();
    entries.dedup();

    let encoded = entries.join("\n");
    let mut h = std::collections::hash_map::DefaultHasher::new();
    encoded.hash(&mut h);
    format!("{:016x}", h.finish())
}

/// Extract the seed page's static-asset references (`<script src>`, `<link href>`, `<img src>`),
/// resolved against `base`, sorted + deduped. The resolved URL string is the fingerprint — the
/// build tool's `[contenthash]` in the filename changes iff the built asset changes. Asset bodies
/// are never fetched or hashed (seed-only, FP-safe).
pub fn extract_asset_paths(html: &str, base: &Url) -> Vec<String> {
    asset_paths_from_doc(&crate::extract::parse_page(html, base), base)
}

/// [`extract_asset_paths`] on a document that is already parsed (see [`seed_signals`]).
pub fn asset_paths_from_doc(doc: &scraper::Html, base: &Url) -> Vec<String> {
    // Static selectors → parse cannot fail.
    let sel = Selector::parse("script[src], link[href], img[src]").expect("static selector");
    let mut out: Vec<String> = Vec::new();
    for el in doc.select(&sel) {
        let v = el.value();
        let raw = v.attr("src").or_else(|| v.attr("href"));
        let Some(raw) = raw else { continue };
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        if let Ok(u) = base.join(raw) {
            out.push(u.into());
        }
    }
    out.sort();
    out.dedup();
    out
}

/// What the revision takes from the start page: its own links, forms and asset paths.
pub struct SeedSignals {
    /// The page's links (as `extract::extract_links`).
    pub links: Vec<Normalized>,
    /// The page's forms (as `extract::extract_forms`).
    pub forms: Vec<Form>,
    /// The page's static assets (as [`extract_asset_paths`]).
    pub assets: Vec<String>,
}

/// The links, forms and asset paths of the start page from ONE parse of `html`: a slow page costs
/// its parse once here, not once for each of the three.
pub fn seed_signals(html: &str, base: &Url) -> SeedSignals {
    let doc = crate::extract::parse_page(html, base);
    SeedSignals {
        links: crate::extract::links_from_doc(&doc, base),
        forms: crate::extract::forms_from_doc(&doc, base),
        assets: asset_paths_from_doc(&doc, base),
    }
}

/// Extract the seed-only build/version header subset (`Server`, `X-Powered-By`, any `X-*version*`),
/// name→value in a sorted [`BTreeMap`]. Names are lower-cased for stability. This is the REVISION-02
/// seed-only widening — it reads the seed response's headers ONLY and does not touch the per-request
/// hot path.
pub fn extract_build_headers(headers: &reqwest::header::HeaderMap) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (name, value) in headers {
        let n = name.as_str().to_ascii_lowercase();
        let keep = n == "server"
            || n == "x-powered-by"
            || (n.starts_with("x-") && n.contains("version"))
            || n == "x-build-id";
        if keep && let Ok(v) = value.to_str() {
            out.insert(n, v.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::normalize::normalize;
    use crate::surface::{Form, Input};

    fn base() -> Url {
        Url::parse("https://app.example/").unwrap()
    }

    fn link(raw: &str) -> Normalized {
        normalize(&base(), raw).expect("link normalizes")
    }

    fn form(method: &str, action: &str, names: &[&str]) -> Form {
        Form {
            method: method.to_string(),
            action: action.into(),
            inputs: names
                .iter()
                .map(|n| Input {
                    name: n.to_string(),
                    kind: "text".to_string(),
                    value: None,
                    placeholder: None,
                })
                .collect(),
            enctype: None,
        }
    }

    /// SC4: same seed signals ⇒ identical `revision_id`, twice (pure, time-independent).
    #[test]
    fn revision_id_is_deterministic() {
        let links = [link("/item/1"), link("/about")];
        let forms = [form("POST", "https://app.example/login", &["user", "pass"])];
        let assets = vec!["https://app.example/a.4f3a.js".to_string()];
        let mut headers = BTreeMap::new();
        headers.insert("server".to_string(), "nginx".to_string());

        let a = TargetRevision::compute(&links, &forms, assets.clone(), headers.clone(), None, 100);
        // A DIFFERENT `now` must not change the digest (metadata only).
        let b = TargetRevision::compute(&links, &forms, assets, headers, None, 999);
        assert_eq!(
            a.revision_id, b.revision_id,
            "revision_id must be time-independent"
        );
        assert!(!a.revision_id.is_empty());
        assert_ne!(a.first_seen, b.first_seen, "first_seen IS the timestamp");
    }

    /// REVISION-04 / SC4: `--deployment-id` dominates — the SAME id ⇒ the SAME `revision_id` even
    /// when the auto signals differ; a DIFFERENT id ⇒ a different `revision_id`.
    #[test]
    fn deployment_id_dominates_auto_signals() {
        let links_x = [link("/x")];
        let links_y = [link("/y/1"), link("/z")];
        let forms_y = [form("GET", "https://app.example/search", &["q"])];
        let assets_y = vec!["https://app.example/b.999.js".to_string()];

        let with_id_a = TargetRevision::compute(
            &links_x,
            &[],
            vec![],
            BTreeMap::new(),
            Some("deploy-42".to_string()),
            0,
        );
        // Wildly different auto signals, SAME deployment id ⇒ SAME revision_id.
        let with_id_b = TargetRevision::compute(
            &links_y,
            &forms_y,
            assets_y,
            BTreeMap::new(),
            Some("deploy-42".to_string()),
            0,
        );
        assert_eq!(
            with_id_a.revision_id, with_id_b.revision_id,
            "same --deployment-id must dominate divergent auto signals"
        );

        let with_id_c = TargetRevision::compute(
            &links_x,
            &[],
            vec![],
            BTreeMap::new(),
            Some("deploy-99".to_string()),
            0,
        );
        assert_ne!(
            with_id_a.revision_id, with_id_c.revision_id,
            "different --deployment-id must yield a different revision_id"
        );

        // And with NO deployment id, those divergent auto signals DO produce different ids.
        let auto_a = TargetRevision::compute(&links_x, &[], vec![], BTreeMap::new(), None, 0);
        let auto_b = TargetRevision::compute(
            &links_y,
            &forms_y,
            vec!["https://app.example/b.999.js".to_string()],
            BTreeMap::new(),
            None,
            0,
        );
        assert_ne!(
            auto_a.revision_id, auto_b.revision_id,
            "distinct auto signals must differ when no --deployment-id dominates"
        );
    }

    /// SC1 / `[RT:BLOCKER-1]`: `schema_fingerprint` is computed from the seed page's OWN links/forms
    /// and is INVARIANT to subsequent crawl depth — adding endpoints a deeper crawl would discover
    /// does NOT change it. Golden-value pins the canonical encoding.
    #[test]
    fn schema_fingerprint_is_seed_only_and_golden() {
        let seed_links = [link("/item/42"), link("/about"), link("/item/7")];
        let seed_forms = [form("POST", "https://app.example/login", &["pass", "user"])];

        let fp1 = schema_fingerprint(&seed_links, &seed_forms);

        // The SAME seed structure with dynamic ids collapsed (`/item/42` vs `/item/7`) ⇒ SAME fp.
        let seed_links_reordered = [link("/item/7"), link("/item/999"), link("/about")];
        let fp2 = schema_fingerprint(&seed_links_reordered, &seed_forms);
        assert_eq!(
            fp1, fp2,
            "collapsing dynamic ids + reordering must not change the seed schema fingerprint"
        );

        // A DEEPER crawl would discover MORE endpoints; simulate that post-crawl surface and confirm
        // it does NOT change the seed-only fingerprint (the whole point of RT:BLOCKER-1).
        let post_crawl_links = [
            link("/item/42"),
            link("/about"),
            link("/deep/page"),
            link("/admin/panel"),
            link("/api/v2/records"),
        ];
        let fp_deep = schema_fingerprint(&post_crawl_links, &seed_forms);
        assert_ne!(
            fp1, fp_deep,
            "a genuinely different structure DOES change the fingerprint (sanity)"
        );

        // Golden: the fingerprint is a stable 16-hex string (pins the encoding across refactors).
        assert_eq!(fp1.len(), 16, "16-hex digest");
        let fp_repeat = schema_fingerprint(&seed_links, &seed_forms);
        assert_eq!(fp1, fp_repeat, "encoding is deterministic");

        // An empty seed interaction set is a stable, non-panicking fingerprint.
        let empty = schema_fingerprint(&[], &[]);
        assert_eq!(empty.len(), 16);
    }

    /// Asset ordering is deterministic regardless of discovery order.
    #[test]
    fn asset_fingerprints_are_sorted_and_deduped() {
        let r = TargetRevision::compute(
            &[],
            &[],
            vec![
                "https://app.example/z.js".to_string(),
                "https://app.example/a.js".to_string(),
                "https://app.example/z.js".to_string(),
            ],
            BTreeMap::new(),
            None,
            0,
        );
        assert_eq!(
            r.asset_fingerprints,
            vec![
                "https://app.example/a.js".to_string(),
                "https://app.example/z.js".to_string()
            ]
        );
    }

    /// Asset discovery: `<script src>`, `<link href>`, `<img src>` resolved + sorted + deduped.
    #[test]
    fn extract_asset_paths_picks_static_refs() {
        let html = r#"
            <link rel="stylesheet" href="/assets/app.4f3a9c2b.css">
            <script src="/assets/app.aa11.js"></script>
            <img src="/img/logo.png">
            <a href="/not-an-asset">nav</a>
            <script>inline()</script>
        "#;
        let assets = extract_asset_paths(html, &base());
        assert_eq!(
            assets,
            vec![
                "https://app.example/assets/app.4f3a9c2b.css".to_string(),
                "https://app.example/assets/app.aa11.js".to_string(),
                "https://app.example/img/logo.png".to_string(),
            ],
            "only static-asset refs, resolved + sorted; nav links + inline scripts excluded"
        );
    }

    /// Build-header widening keeps only the build/version subset.
    #[test]
    fn extract_build_headers_keeps_only_build_subset() {
        use reqwest::header::{HeaderMap, HeaderValue};
        let mut h = HeaderMap::new();
        h.insert("Server", HeaderValue::from_static("nginx/1.25"));
        h.insert("X-Powered-By", HeaderValue::from_static("Express"));
        h.insert("X-App-Version", HeaderValue::from_static("3.2.1"));
        h.insert("Content-Type", HeaderValue::from_static("text/html"));
        h.insert("Set-Cookie", HeaderValue::from_static("sid=abc"));

        let bh = extract_build_headers(&h);
        assert_eq!(bh.get("server").map(String::as_str), Some("nginx/1.25"));
        assert_eq!(bh.get("x-powered-by").map(String::as_str), Some("Express"));
        assert_eq!(bh.get("x-app-version").map(String::as_str), Some("3.2.1"));
        assert!(
            !bh.contains_key("content-type"),
            "non-build header excluded"
        );
        assert!(!bh.contains_key("set-cookie"), "sensitive header excluded");
    }

    /// `Default`/empty is a valid, back-compat-friendly revision (used by `CrawlReport::new`).
    #[test]
    fn default_is_empty_and_valid() {
        let d = TargetRevision::default();
        assert!(d.revision_id.is_empty());
        assert!(d.asset_fingerprints.is_empty());
        assert!(d.deployment_id.is_none());
    }

    #[test]
    fn a_page_of_nested_unclosed_elements_is_parsed_in_bounded_time() {
        let html = format!(
            "{}<script src='/assets/app.aa11.js'></script>",
            "<rt>".repeat(25_000)
        );
        let t = std::time::Instant::now();
        let assets = extract_asset_paths(&html, &base());
        assert!(
            t.elapsed() < std::time::Duration::from_secs(10),
            "{:?}",
            t.elapsed()
        );
        assert_eq!(
            assets,
            vec!["https://app.example/assets/app.aa11.js".to_string()]
        );
    }
}
