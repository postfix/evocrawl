//! Deterministic, network-free smoke tests for the Phase-1 scaffold: CLI parsing, layered
//! config precedence, and typed-error wiring.

use std::path::Path;

use clap::Parser;
use evocrawl::cli::{Cli, Command};
use evocrawl::config::{Config, ConfigOverrides};
use evocrawl::error::EvoError;

#[test]
fn cli_parses_fetch_and_global_flags() {
    let cli = Cli::try_parse_from([
        "evocrawl",
        "--log-level",
        "debug",
        "-c",
        "evo.toml",
        "fetch",
        "https://example.com/",
    ])
    .expect("cli should parse");

    assert_eq!(cli.log_level.as_deref(), Some("debug"));
    assert_eq!(cli.config.as_deref(), Some(Path::new("evo.toml")));
    // CLI overrides carry the log level forward into config resolution.
    assert_eq!(cli.overrides().log_level.as_deref(), Some("debug"));
    let Command::Fetch { url } = cli.command else {
        panic!("expected fetch command");
    };
    assert_eq!(url, "https://example.com/");
}

#[test]
fn cli_requires_a_subcommand() {
    // No subcommand is a usage error, not a panic.
    assert!(Cli::try_parse_from(["evocrawl"]).is_err());
}

#[test]
fn config_defaults_are_sane() {
    let d = Config::default();
    assert_eq!(d.log_level, "info");
    assert_eq!(d.timeout_secs, 30);
    assert!(d.follow_redirects);
    assert_eq!(d.max_redirects, 10);
}

#[test]
// The closure's `Result<(), figment::Error>` is imposed by `figment::Jail::expect_with`; the large
// `Err` variant is figment's type, not ours, and cannot be boxed without changing that signature.
#[allow(clippy::result_large_err)]
fn config_layering_precedence() {
    // Jail isolates env + cwd so the test is deterministic under parallel execution.
    figment::Jail::expect_with(|jail| {
        // 1. Defaults only.
        let c = Config::load(None, ConfigOverrides::default()).unwrap();
        assert_eq!(c.log_level, "info");
        assert_eq!(c.timeout_secs, 30);

        // 2. TOML file overrides defaults.
        jail.create_file("evo.toml", "log_level = \"warn\"\ntimeout_secs = 5\n")?;
        let c = Config::load(Some(Path::new("evo.toml")), ConfigOverrides::default()).unwrap();
        assert_eq!(c.log_level, "warn");
        assert_eq!(c.timeout_secs, 5);

        // 3. Env overrides the file.
        jail.set_env("EVOCRAWL_LOG_LEVEL", "error");
        let c = Config::load(Some(Path::new("evo.toml")), ConfigOverrides::default()).unwrap();
        assert_eq!(c.log_level, "error");
        assert_eq!(c.timeout_secs, 5); // untouched by env

        let ov = ConfigOverrides {
            log_level: Some("trace".to_string()),
            timeout_secs: Some(99),
            ..Default::default()
        };
        let c = Config::load(Some(Path::new("evo.toml")), ov).unwrap();
        assert_eq!(c.log_level, "trace");
        assert_eq!(c.timeout_secs, 99);

        Ok(())
    });
}

#[test]
fn typed_error_display_and_source() {
    let parse_err = url::Url::parse("::::not a url").unwrap_err();
    let err = EvoError::Url {
        url: "::::not a url".to_string(),
        source: parse_err,
    };
    let msg = err.to_string();
    assert!(msg.contains("invalid URL"), "unexpected display: {msg}");

    // The typed error flows through the defaulted `Result` alias / anyhow.
    let any: anyhow::Error = err.into();
    assert!(any.to_string().contains("invalid URL"));
}
