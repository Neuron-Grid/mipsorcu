use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mipsorcu::server::config::{
    AppConfig, ConfigError, load_config_from_sources, parse_audit_fallback_alert_threshold,
    parse_audit_fallback_archive_auto_delete_enabled, parse_audit_fallback_archive_retention_days,
    parse_audit_fallback_rotate_size, parse_audit_resend_interval, parse_dotenv_contents,
    parse_health_readiness_poll_interval, parse_http_handler_timeout,
    parse_http_rate_limit_requests, parse_http_rate_limit_window, parse_incident_notifier_config,
    parse_incident_webhook_request_timeout, parse_integrity_check_interval,
    parse_integrity_check_startup_delay, parse_jwks_refresh_interval,
    parse_outbound_http_connect_timeout, parse_outbound_http_request_timeout,
    parse_restore_test_interval, parse_restore_test_sample_limit, parse_restore_test_startup_delay,
    parse_scheduler_enabled, parse_scheduler_startup_delay, parse_siem_buffer_max_bytes,
    parse_siem_buffer_total_max_bytes, scheduler_startup_delay_value,
};
use mipsorcu::{
    AliasEncryptionKey, AliasFingerprintKey, KeyVersion, LEDGER_ED25519_SECRET_KEY_LENGTH,
    LedgerSignatureKeyVersion, LedgerSigningKey, MASTER_KEY_LENGTH, MasterKey, MasterKeyRing,
};

fn base_dotenv() -> HashMap<String, String> {
    HashMap::from([
        (
            "MIPSORCU_MASTER_KEY".to_owned(),
            hex::encode([7u8; MASTER_KEY_LENGTH]),
        ),
        ("MIPSORCU_KEY_VERSION".to_owned(), "1".to_owned()),
        (
            "MIPSORCU_ALIAS_ENCRYPTION_KEY".to_owned(),
            hex::encode([3u8; MASTER_KEY_LENGTH]),
        ),
        (
            "MIPSORCU_ALIAS_ENCRYPTION_KEY_VERSION".to_owned(),
            "1".to_owned(),
        ),
        (
            "MIPSORCU_ALIAS_FINGERPRINT_KEY".to_owned(),
            hex::encode([4u8; MASTER_KEY_LENGTH]),
        ),
        (
            "MIPSORCU_ALIAS_FINGERPRINT_KEY_VERSION".to_owned(),
            "1".to_owned(),
        ),
        (
            "MIPSORCU_SUPABASE_URL".to_owned(),
            "https://from-dotenv.supabase.co".to_owned(),
        ),
        (
            "MIPSORCU_SUPABASE_SERVICE_ROLE_KEY".to_owned(),
            "service-role-secret".to_owned(),
        ),
        (
            "MIPSORCU_SUPABASE_PUBLISHABLE_KEY".to_owned(),
            "publishable-secret".to_owned(),
        ),
        (
            "MIPSORCU_LEDGER_SIGNING_KEY".to_owned(),
            hex::encode([9u8; LEDGER_ED25519_SECRET_KEY_LENGTH]),
        ),
        (
            "MIPSORCU_LEDGER_SIGNATURE_KEY_VERSION".to_owned(),
            "1".to_owned(),
        ),
        (
            "MIPSORCU_JWT_ISSUER".to_owned(),
            "https://example.supabase.co/auth/v1".to_owned(),
        ),
        (
            "MIPSORCU_JWT_AUDIENCE".to_owned(),
            "authenticated".to_owned(),
        ),
        (
            "MIPSORCU_JWKS_URL".to_owned(),
            "https://example.supabase.co/auth/v1/.well-known/jwks.json".to_owned(),
        ),
    ])
}

fn temp_dir(test_name: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);

    std::env::temp_dir().join(format!("mipsorcu-config-{test_name}-{unique}"))
}

#[test]
fn parse_dotenv_contents_supports_unquoted_and_quoted_values() {
    let contents = r#"
MIPSORCU_SUPABASE_URL=https://from-dotenv.supabase.co
MIPSORCU_SUPABASE_SERVICE_ROLE_KEY="service role"
export MIPSORCU_SUPABASE_PUBLISHABLE_KEY='publishable key'
"#;

    let dotenv = parse_dotenv_contents(contents, Path::new(".env")).expect("dotenv should parse");

    assert_eq!(
        dotenv.get("MIPSORCU_SUPABASE_URL"),
        Some(&"https://from-dotenv.supabase.co".to_owned())
    );
    assert_eq!(
        dotenv.get("MIPSORCU_SUPABASE_SERVICE_ROLE_KEY"),
        Some(&"service role".to_owned())
    );
    assert_eq!(
        dotenv.get("MIPSORCU_SUPABASE_PUBLISHABLE_KEY"),
        Some(&"publishable key".to_owned())
    );
}

#[test]
fn load_config_from_sources_uses_dotenv_for_missing_process_vars() {
    let process_env = HashMap::<String, String>::new();
    let get_process_var = |name: &str| process_env.get(name).cloned();

    let config =
        load_config_from_sources(&get_process_var, &base_dotenv()).expect("config should load");

    assert_eq!(config.listen_addr, "127.0.0.1:3000".parse().unwrap());
    assert_eq!(config.supabase_url, "https://from-dotenv.supabase.co");
    assert_eq!(config.siem_resend_interval, Duration::from_secs(300));
    assert_eq!(config.siem_buffer_max_bytes, 100 * 1024 * 1024);
    assert_eq!(config.siem_buffer_total_max_bytes, 100 * 1024 * 1024);
}

#[test]
fn load_config_from_sources_prefers_process_env_over_dotenv() {
    let process_env = HashMap::from([
        (
            "MIPSORCU_SUPABASE_URL".to_owned(),
            "https://from-process.supabase.co".to_owned(),
        ),
        (
            "MIPSORCU_LISTEN_ADDR".to_owned(),
            "127.0.0.1:4000".to_owned(),
        ),
    ]);
    let get_process_var = |name: &str| process_env.get(name).cloned();

    let config =
        load_config_from_sources(&get_process_var, &base_dotenv()).expect("config should load");

    assert_eq!(config.listen_addr, "127.0.0.1:4000".parse().unwrap());
    assert_eq!(config.supabase_url, "https://from-process.supabase.co");
}

#[test]
fn incident_notifier_config_distinguishes_none_dummy_and_webhook() {
    let process_env = HashMap::<String, String>::new();
    let get_process_var = |name: &str| process_env.get(name).cloned();
    let dotenv = HashMap::<String, String>::new();

    assert!(matches!(
        parse_incident_notifier_config(&dotenv, &get_process_var)
            .expect("unset notifier defaults to none"),
        mipsorcu::server::config::IncidentNotifierConfig::None
    ));

    let dotenv = HashMap::from([("MIPSORCU_INCIDENT_NOTIFIER".to_owned(), "dummy".to_owned())]);
    assert!(matches!(
        parse_incident_notifier_config(&dotenv, &get_process_var)
            .expect("dummy notifier should parse"),
        mipsorcu::server::config::IncidentNotifierConfig::Dummy
    ));

    let dotenv = HashMap::from([
        (
            "MIPSORCU_INCIDENT_NOTIFIER".to_owned(),
            "webhook".to_owned(),
        ),
        (
            "MIPSORCU_INCIDENT_WEBHOOK_URL".to_owned(),
            "https://incident.example.test/hook".to_owned(),
        ),
        (
            "MIPSORCU_INCIDENT_WEBHOOK_SECRET".to_owned(),
            "hmac-secret-must-be-at-least-32b".to_owned(),
        ),
    ]);
    match parse_incident_notifier_config(&dotenv, &get_process_var)
        .expect("webhook notifier should parse")
    {
        mipsorcu::server::config::IncidentNotifierConfig::Webhook {
            endpoint,
            request_timeout,
            ..
        } => {
            assert_eq!(endpoint, "https://incident.example.test/hook");
            assert_eq!(request_timeout, Duration::from_secs(5));
        }
        other => panic!("expected webhook config, got {other:?}"),
    }
}

#[test]
fn incident_webhook_config_allows_only_https_or_local_http() {
    let process_env = HashMap::<String, String>::new();
    let get_process_var = |name: &str| process_env.get(name).cloned();
    let base = [
        (
            "MIPSORCU_INCIDENT_NOTIFIER".to_owned(),
            "webhook".to_owned(),
        ),
        (
            "MIPSORCU_INCIDENT_WEBHOOK_SECRET".to_owned(),
            "hmac-secret-must-be-at-least-32b".to_owned(),
        ),
    ];

    for endpoint in [
        "http://localhost:8080/incident",
        "http://127.0.0.1:8080/incident",
        "http://[::1]:8080/incident",
    ] {
        let mut dotenv = HashMap::from(base.clone());
        dotenv.insert(
            "MIPSORCU_INCIDENT_WEBHOOK_URL".to_owned(),
            endpoint.to_owned(),
        );
        parse_incident_notifier_config(&dotenv, &get_process_var)
            .expect("local http endpoint should be allowed");
    }

    let mut dotenv = HashMap::from(base);
    dotenv.insert(
        "MIPSORCU_INCIDENT_WEBHOOK_URL".to_owned(),
        "http://incident.example.test/hook".to_owned(),
    );
    assert!(matches!(
        parse_incident_notifier_config(&dotenv, &get_process_var),
        Err(ConfigError::InvalidValue { .. })
    ));
}

#[test]
fn incident_webhook_request_timeout_defaults_and_validates_range() {
    assert_eq!(
        parse_incident_webhook_request_timeout(None).expect("default should parse"),
        Duration::from_secs(5)
    );
    assert_eq!(
        parse_incident_webhook_request_timeout(Some("9".to_owned()))
            .expect("positive timeout should parse"),
        Duration::from_secs(9)
    );
    for value in ["0", "31", "", "not-a-number"] {
        assert!(matches!(
            parse_incident_webhook_request_timeout(Some(value.to_owned())),
            Err(ConfigError::InvalidValue { .. })
        ));
    }
}

#[test]
fn load_config_accepts_master_key_version_alias() {
    let mut dotenv = base_dotenv();
    dotenv.remove("MIPSORCU_KEY_VERSION");
    dotenv.insert("MIPSORCU_MASTER_KEY_VERSION".to_owned(), "2".to_owned());
    let process_env = HashMap::<String, String>::new();
    let get_process_var = |name: &str| process_env.get(name).cloned();

    let config = load_config_from_sources(&get_process_var, &dotenv).expect("config should load");

    assert_eq!(config.master_key_ring.active_key_version().get(), 2);
}

#[test]
fn load_config_rejects_conflicting_master_key_version_aliases() {
    let mut dotenv = base_dotenv();
    dotenv.insert("MIPSORCU_MASTER_KEY_VERSION".to_owned(), "2".to_owned());
    let process_env = HashMap::<String, String>::new();
    let get_process_var = |name: &str| process_env.get(name).cloned();

    let result = load_config_from_sources(&get_process_var, &dotenv);

    assert!(matches!(
        result,
        Err(ConfigError::InvalidValue { name, .. })
            if name == "MIPSORCU_MASTER_KEY_VERSION"
    ));
}

#[test]
fn load_config_requires_alias_encryption_key() {
    let mut dotenv = base_dotenv();
    dotenv.remove("MIPSORCU_ALIAS_ENCRYPTION_KEY");
    let process_env = HashMap::<String, String>::new();
    let get_process_var = |name: &str| process_env.get(name).cloned();

    let result = load_config_from_sources(&get_process_var, &dotenv);

    assert!(matches!(
        result,
        Err(ConfigError::MissingVar { name })
            if name == "MIPSORCU_ALIAS_ENCRYPTION_KEY"
    ));
}

#[test]
fn load_config_requires_alias_encryption_key_version() {
    let mut dotenv = base_dotenv();
    dotenv.remove("MIPSORCU_ALIAS_ENCRYPTION_KEY_VERSION");
    let process_env = HashMap::<String, String>::new();
    let get_process_var = |name: &str| process_env.get(name).cloned();

    let result = load_config_from_sources(&get_process_var, &dotenv);

    assert!(matches!(
        result,
        Err(ConfigError::MissingVar { name })
            if name == "MIPSORCU_ALIAS_ENCRYPTION_KEY_VERSION"
    ));
}

#[test]
fn load_config_requires_alias_fingerprint_key() {
    let mut dotenv = base_dotenv();
    dotenv.remove("MIPSORCU_ALIAS_FINGERPRINT_KEY");
    let process_env = HashMap::<String, String>::new();
    let get_process_var = |name: &str| process_env.get(name).cloned();

    let result = load_config_from_sources(&get_process_var, &dotenv);

    assert!(matches!(
        result,
        Err(ConfigError::MissingVar { name })
            if name == "MIPSORCU_ALIAS_FINGERPRINT_KEY"
    ));
}

#[test]
fn load_config_requires_alias_fingerprint_key_version() {
    let mut dotenv = base_dotenv();
    dotenv.remove("MIPSORCU_ALIAS_FINGERPRINT_KEY_VERSION");
    let process_env = HashMap::<String, String>::new();
    let get_process_var = |name: &str| process_env.get(name).cloned();

    let result = load_config_from_sources(&get_process_var, &dotenv);

    assert!(matches!(
        result,
        Err(ConfigError::MissingVar { name })
            if name == "MIPSORCU_ALIAS_FINGERPRINT_KEY_VERSION"
    ));
}

#[test]
fn load_config_from_sources_loads_master_keyring_from_directory() {
    let key_dir = temp_dir("keyring");
    fs::create_dir(&key_dir).expect("key directory should be created");
    fs::write(key_dir.join("1.key"), hex::encode([7u8; MASTER_KEY_LENGTH]))
        .expect("old key should be written");
    fs::write(
        key_dir.join("2.key"),
        format!("{}\n", hex::encode([8u8; MASTER_KEY_LENGTH])),
    )
    .expect("new key should be written");

    let mut dotenv = base_dotenv();
    dotenv.remove("MIPSORCU_MASTER_KEY");
    dotenv.remove("MIPSORCU_KEY_VERSION");
    dotenv.insert(
        "MIPSORCU_MASTER_KEY_DIR".to_owned(),
        key_dir.to_string_lossy().into_owned(),
    );
    dotenv.insert("MIPSORCU_ACTIVE_KEY_VERSION".to_owned(), "2".to_owned());
    let process_env = HashMap::<String, String>::new();
    let get_process_var = |name: &str| process_env.get(name).cloned();

    let config =
        load_config_from_sources(&get_process_var, &dotenv).expect("keyring config should load");

    assert!(config.master_key_ring.contains(KeyVersion::new(1).unwrap()));
    assert!(config.master_key_ring.contains(KeyVersion::new(2).unwrap()));
    assert_eq!(config.master_key_ring.active_key_version().get(), 2);

    fs::remove_dir_all(key_dir).expect("key directory should be removed");
}

#[test]
fn load_config_from_sources_rejects_duplicate_key_versions_in_directory() {
    let key_dir = temp_dir("duplicate-keyring");
    fs::create_dir(&key_dir).expect("key directory should be created");
    fs::write(key_dir.join("1.key"), hex::encode([7u8; MASTER_KEY_LENGTH]))
        .expect("key should be written");
    fs::write(
        key_dir.join("01.key"),
        hex::encode([8u8; MASTER_KEY_LENGTH]),
    )
    .expect("duplicate key should be written");

    let mut dotenv = base_dotenv();
    dotenv.insert(
        "MIPSORCU_MASTER_KEY_DIR".to_owned(),
        key_dir.to_string_lossy().into_owned(),
    );
    dotenv.insert("MIPSORCU_ACTIVE_KEY_VERSION".to_owned(), "1".to_owned());
    let process_env = HashMap::<String, String>::new();
    let get_process_var = |name: &str| process_env.get(name).cloned();

    let result = load_config_from_sources(&get_process_var, &dotenv);

    assert!(matches!(result, Err(ConfigError::InvalidValue { .. })));

    fs::remove_dir_all(key_dir).expect("key directory should be removed");
}

#[test]
fn load_config_from_sources_rejects_missing_active_key_in_directory() {
    let key_dir = temp_dir("missing-active-keyring");
    fs::create_dir(&key_dir).expect("key directory should be created");
    fs::write(key_dir.join("1.key"), hex::encode([7u8; MASTER_KEY_LENGTH]))
        .expect("key should be written");

    let mut dotenv = base_dotenv();
    dotenv.insert(
        "MIPSORCU_MASTER_KEY_DIR".to_owned(),
        key_dir.to_string_lossy().into_owned(),
    );
    dotenv.insert("MIPSORCU_ACTIVE_KEY_VERSION".to_owned(), "2".to_owned());
    let process_env = HashMap::<String, String>::new();
    let get_process_var = |name: &str| process_env.get(name).cloned();

    let result = load_config_from_sources(&get_process_var, &dotenv);

    assert!(matches!(result, Err(ConfigError::InvalidValue { .. })));

    fs::remove_dir_all(key_dir).expect("key directory should be removed");
}

#[test]
fn audit_resend_interval_defaults_to_sixty_seconds() {
    let interval = parse_audit_resend_interval(None).expect("default interval should be valid");

    assert_eq!(interval, Duration::from_secs(60));
}

#[test]
fn audit_resend_interval_accepts_positive_seconds() {
    let interval = parse_audit_resend_interval(Some("30".to_owned()))
        .expect("positive interval should be valid");

    assert_eq!(interval, Duration::from_secs(30));
}

#[test]
fn audit_resend_interval_rejects_zero_empty_and_non_numeric_values() {
    assert!(matches!(
        parse_audit_resend_interval(Some("0".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_audit_resend_interval(Some(String::new())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_audit_resend_interval(Some("not-a-number".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
}

#[test]
fn siem_buffer_max_bytes_defaults_to_task13_limit() {
    let max_bytes =
        parse_siem_buffer_max_bytes(None).expect("default SIEM buffer limit should be valid");

    assert_eq!(max_bytes, 100 * 1024 * 1024);
}

#[test]
fn siem_buffer_max_bytes_accepts_positive_values() {
    let max_bytes =
        parse_siem_buffer_max_bytes(Some("4096".to_owned())).expect("value should parse");

    assert_eq!(max_bytes, 4096);
}

#[test]
fn siem_buffer_max_bytes_rejects_zero_empty_non_numeric_and_oversized_values() {
    assert!(matches!(
        parse_siem_buffer_max_bytes(Some("0".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_siem_buffer_max_bytes(Some(String::new())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_siem_buffer_max_bytes(Some("not-a-number".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_siem_buffer_max_bytes(Some((1024_u64 * 1024 * 1024 + 1).to_string())),
        Err(ConfigError::InvalidValue { .. })
    ));
}

#[test]
fn siem_buffer_total_max_bytes_defaults_to_task13_total_limit() {
    let max_bytes = parse_siem_buffer_total_max_bytes(None)
        .expect("default SIEM total buffer limit should be valid");

    assert_eq!(max_bytes, 100 * 1024 * 1024);
}

#[test]
fn siem_buffer_total_max_bytes_accepts_positive_values() {
    let max_bytes =
        parse_siem_buffer_total_max_bytes(Some("8192".to_owned())).expect("value should parse");

    assert_eq!(max_bytes, 8192);
}

#[test]
fn siem_buffer_total_max_bytes_rejects_zero_empty_non_numeric_and_oversized_values() {
    assert!(matches!(
        parse_siem_buffer_total_max_bytes(Some("0".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_siem_buffer_total_max_bytes(Some(String::new())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_siem_buffer_total_max_bytes(Some("not-a-number".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_siem_buffer_total_max_bytes(Some((1024_u64 * 1024 * 1024 + 1).to_string())),
        Err(ConfigError::InvalidValue { .. })
    ));
}

#[test]
fn load_config_rejects_siem_total_buffer_limit_smaller_than_rotate_limit() {
    let process_env = HashMap::<String, String>::new();
    let get_process_var = |name: &str| process_env.get(name).cloned();
    let mut dotenv = base_dotenv();
    dotenv.insert(
        "MIPSORCU_SIEM_BUFFER_MAX_BYTES".to_owned(),
        "4096".to_owned(),
    );
    dotenv.insert(
        "MIPSORCU_SIEM_BUFFER_TOTAL_MAX_BYTES".to_owned(),
        "2048".to_owned(),
    );

    assert!(matches!(
        load_config_from_sources(&get_process_var, &dotenv),
        Err(ConfigError::InvalidValue {
            name: "MIPSORCU_SIEM_BUFFER_TOTAL_MAX_BYTES",
            ..
        })
    ));
}

#[test]
fn audit_fallback_alert_threshold_defaults_to_ten_mib() {
    let threshold =
        parse_audit_fallback_alert_threshold(None).expect("default threshold should be valid");

    assert_eq!(threshold, 10 * 1024 * 1024);
}

#[test]
fn audit_fallback_alert_threshold_accepts_positive_bytes() {
    let threshold = parse_audit_fallback_alert_threshold(Some("4096".to_owned()))
        .expect("positive threshold should be valid");

    assert_eq!(threshold, 4096);
}

#[test]
fn audit_fallback_alert_threshold_rejects_zero_empty_and_non_numeric_values() {
    assert!(matches!(
        parse_audit_fallback_alert_threshold(Some("0".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_audit_fallback_alert_threshold(Some(String::new())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_audit_fallback_alert_threshold(Some("not-a-number".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
}

#[test]
fn audit_fallback_rotate_size_defaults_to_sixty_four_mib() {
    let threshold =
        parse_audit_fallback_rotate_size(None).expect("default rotate size should be valid");

    assert_eq!(threshold, 64 * 1024 * 1024);
}

#[test]
fn audit_fallback_rotate_size_accepts_positive_bytes() {
    let threshold = parse_audit_fallback_rotate_size(Some("8192".to_owned()))
        .expect("positive rotate size should be valid");

    assert_eq!(threshold, 8192);
}

#[test]
fn audit_fallback_rotate_size_rejects_zero_empty_and_non_numeric_values() {
    assert!(matches!(
        parse_audit_fallback_rotate_size(Some("0".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_audit_fallback_rotate_size(Some(String::new())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_audit_fallback_rotate_size(Some("not-a-number".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
}

#[test]
fn audit_fallback_archive_auto_delete_defaults_to_false() {
    let enabled = parse_audit_fallback_archive_auto_delete_enabled(None)
        .expect("default auto delete flag should be valid");

    assert!(!enabled);
}

#[test]
fn audit_fallback_archive_auto_delete_accepts_true_and_false() {
    assert!(
        parse_audit_fallback_archive_auto_delete_enabled(Some("true".to_owned()))
            .expect("true should be valid")
    );
    assert!(
        !parse_audit_fallback_archive_auto_delete_enabled(Some("false".to_owned()))
            .expect("false should be valid")
    );
    assert!(
        parse_audit_fallback_archive_auto_delete_enabled(Some("TRUE".to_owned()))
            .expect("uppercase true should be valid")
    );
}

#[test]
fn audit_fallback_archive_auto_delete_rejects_empty_and_invalid_bool_values() {
    assert!(matches!(
        parse_audit_fallback_archive_auto_delete_enabled(Some(String::new())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_audit_fallback_archive_auto_delete_enabled(Some("yes".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
}

#[test]
fn audit_fallback_archive_retention_defaults_to_ninety_days() {
    let retention = parse_audit_fallback_archive_retention_days(None)
        .expect("default archive retention should be valid");

    assert_eq!(retention, Duration::from_secs(90 * 24 * 60 * 60));
}

#[test]
fn audit_fallback_archive_retention_accepts_positive_days() {
    let retention = parse_audit_fallback_archive_retention_days(Some("30".to_owned()))
        .expect("positive archive retention should be valid");

    assert_eq!(retention, Duration::from_secs(30 * 24 * 60 * 60));
}

#[test]
fn audit_fallback_archive_retention_rejects_zero_empty_and_non_numeric_values() {
    assert!(matches!(
        parse_audit_fallback_archive_retention_days(Some("0".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_audit_fallback_archive_retention_days(Some(String::new())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_audit_fallback_archive_retention_days(Some("not-a-number".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
}

#[test]
fn restore_test_interval_defaults_to_twenty_four_hours() {
    let interval = parse_restore_test_interval(None).expect("default interval should be valid");

    assert_eq!(interval, Duration::from_secs(24 * 60 * 60));
}

#[test]
fn restore_test_interval_accepts_positive_seconds() {
    let interval = parse_restore_test_interval(Some("3600".to_owned()))
        .expect("positive interval should be valid");

    assert_eq!(interval, Duration::from_secs(3600));
}

#[test]
fn restore_test_interval_rejects_zero_empty_and_non_numeric_values() {
    assert!(matches!(
        parse_restore_test_interval(Some("0".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_restore_test_interval(Some(String::new())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_restore_test_interval(Some("not-a-number".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
}

#[test]
fn restore_test_startup_delay_defaults_to_five_minutes() {
    let delay =
        parse_restore_test_startup_delay(None).expect("default startup delay should be valid");

    assert_eq!(delay, Duration::from_secs(300));
}

#[test]
fn restore_test_startup_delay_accepts_zero_and_positive_seconds() {
    let zero = parse_restore_test_startup_delay(Some("0".to_owned()))
        .expect("zero startup delay should be valid");
    let positive = parse_restore_test_startup_delay(Some("30".to_owned()))
        .expect("positive startup delay should be valid");

    assert_eq!(zero, Duration::from_secs(0));
    assert_eq!(positive, Duration::from_secs(30));
}

#[test]
fn restore_test_startup_delay_rejects_empty_and_non_numeric_values() {
    assert!(matches!(
        parse_restore_test_startup_delay(Some(String::new())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_restore_test_startup_delay(Some("not-a-number".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
}

#[test]
fn restore_test_sample_limit_defaults_to_three() {
    let limit =
        parse_restore_test_sample_limit(None).expect("default sample limit should be valid");

    assert_eq!(limit, 3);
}

#[test]
fn restore_test_sample_limit_accepts_positive_values() {
    let limit = parse_restore_test_sample_limit(Some("5".to_owned()))
        .expect("positive sample limit should be valid");

    assert_eq!(limit, 5);
}

#[test]
fn restore_test_sample_limit_rejects_zero_empty_and_non_numeric_values() {
    assert!(matches!(
        parse_restore_test_sample_limit(Some("0".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_restore_test_sample_limit(Some(String::new())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_restore_test_sample_limit(Some("not-a-number".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
}

#[test]
fn integrity_check_interval_defaults_to_twenty_four_hours() {
    let interval = parse_integrity_check_interval(None).expect("default interval should be valid");

    assert_eq!(interval, Duration::from_secs(24 * 60 * 60));
}

#[test]
fn integrity_check_interval_accepts_positive_seconds() {
    let interval = parse_integrity_check_interval(Some("3600".to_owned()))
        .expect("positive interval should be valid");

    assert_eq!(interval, Duration::from_secs(3600));
}

#[test]
fn integrity_check_interval_rejects_zero_empty_and_non_numeric_values() {
    assert!(matches!(
        parse_integrity_check_interval(Some("0".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_integrity_check_interval(Some(String::new())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_integrity_check_interval(Some("not-a-number".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
}

#[test]
fn integrity_check_startup_delay_defaults_to_sixty_five_minutes() {
    let delay =
        parse_integrity_check_startup_delay(None).expect("default startup delay should be valid");

    assert_eq!(delay, Duration::from_secs(3900));
}

#[test]
fn integrity_check_startup_delay_accepts_zero_and_positive_seconds() {
    let zero = parse_integrity_check_startup_delay(Some("0".to_owned()))
        .expect("zero startup delay should be valid");
    let positive = parse_integrity_check_startup_delay(Some("3900".to_owned()))
        .expect("positive startup delay should be valid");

    assert_eq!(zero, Duration::from_secs(0));
    assert_eq!(positive, Duration::from_secs(3900));
}

#[test]
fn integrity_check_startup_delay_rejects_empty_and_non_numeric_values() {
    assert!(matches!(
        parse_integrity_check_startup_delay(Some(String::new())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_integrity_check_startup_delay(Some("not-a-number".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
}

#[test]
fn scheduler_enabled_defaults_to_false_and_accepts_booleans() {
    assert!(
        !parse_scheduler_enabled(None).expect("scheduler enabled default should be valid"),
        "scheduler must be opt-in by default"
    );
    assert!(parse_scheduler_enabled(Some("true".to_owned())).expect("true should parse"));
    assert!(!parse_scheduler_enabled(Some("false".to_owned())).expect("false should parse"));
    assert!(parse_scheduler_enabled(Some("1".to_owned())).expect("1 should parse"));
    assert!(!parse_scheduler_enabled(Some("0".to_owned())).expect("0 should parse"));
}

#[test]
fn scheduler_enabled_rejects_invalid_value() {
    assert!(matches!(
        parse_scheduler_enabled(Some("enabled".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
}

#[test]
fn scheduler_startup_delay_defaults_to_thirty_seconds() {
    let delay =
        parse_scheduler_startup_delay(None).expect("default scheduler startup delay should parse");

    assert_eq!(delay, Duration::from_secs(30));
}

#[test]
fn scheduler_startup_delay_accepts_seconds_alias_with_canonical_precedence() {
    let legacy = scheduler_startup_delay_value(None, Some("5".to_owned()));
    let canonical = scheduler_startup_delay_value(Some("30".to_owned()), Some("5".to_owned()));

    assert_eq!(
        parse_scheduler_startup_delay(legacy).expect("legacy SEC alias should parse"),
        Duration::from_secs(5)
    );
    assert_eq!(
        parse_scheduler_startup_delay(canonical).expect("canonical SECONDS should parse"),
        Duration::from_secs(30)
    );
}

#[test]
fn jwks_refresh_interval_defaults_to_sixty_minutes() {
    let interval = parse_jwks_refresh_interval(None).expect("default interval should be valid");

    assert_eq!(interval, Duration::from_secs(60 * 60));
}

#[test]
fn jwks_refresh_interval_accepts_positive_seconds() {
    let interval = parse_jwks_refresh_interval(Some("300".to_owned()))
        .expect("positive interval should be valid");

    assert_eq!(interval, Duration::from_secs(300));
}

#[test]
fn jwks_refresh_interval_rejects_zero_empty_and_non_numeric_values() {
    assert!(matches!(
        parse_jwks_refresh_interval(Some("0".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_jwks_refresh_interval(Some(String::new())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_jwks_refresh_interval(Some("not-a-number".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
}

#[test]
fn health_readiness_poll_interval_defaults_to_thirty_seconds() {
    let interval =
        parse_health_readiness_poll_interval(None).expect("default poll interval should be valid");

    assert_eq!(interval, Duration::from_secs(30));
}

#[test]
fn health_readiness_poll_interval_accepts_positive_seconds() {
    let interval = parse_health_readiness_poll_interval(Some("45".to_owned()))
        .expect("positive poll interval should be valid");

    assert_eq!(interval, Duration::from_secs(45));
}

#[test]
fn health_readiness_poll_interval_rejects_zero_empty_and_non_numeric_values() {
    assert!(matches!(
        parse_health_readiness_poll_interval(Some("0".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_health_readiness_poll_interval(Some(String::new())),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_health_readiness_poll_interval(Some("not-a-number".to_owned())),
        Err(ConfigError::InvalidValue { .. })
    ));
}

#[test]
fn outbound_http_connect_timeout_defaults_to_five_seconds() {
    let timeout =
        parse_outbound_http_connect_timeout(None).expect("default timeout should be valid");

    assert_eq!(timeout, Duration::from_secs(5));
}

#[test]
fn outbound_http_request_timeout_defaults_to_twenty_seconds() {
    let timeout =
        parse_outbound_http_request_timeout(None).expect("default timeout should be valid");

    assert_eq!(timeout, Duration::from_secs(20));
}

#[test]
fn outbound_http_timeouts_accept_positive_seconds() {
    assert_eq!(
        parse_outbound_http_connect_timeout(Some("3".to_owned()))
            .expect("positive connect timeout should be valid"),
        Duration::from_secs(3)
    );
    assert_eq!(
        parse_outbound_http_request_timeout(Some("9".to_owned()))
            .expect("positive request timeout should be valid"),
        Duration::from_secs(9)
    );
}

#[test]
fn outbound_http_timeouts_reject_zero_empty_and_non_numeric_values() {
    for value in ["0", "", "not-a-number"] {
        assert!(matches!(
            parse_outbound_http_connect_timeout(Some(value.to_owned())),
            Err(ConfigError::InvalidValue { .. })
        ));
        assert!(matches!(
            parse_outbound_http_request_timeout(Some(value.to_owned())),
            Err(ConfigError::InvalidValue { .. })
        ));
    }
}

#[test]
fn http_handler_timeout_defaults_to_seventy_five_seconds() {
    let timeout = parse_http_handler_timeout(None, Duration::from_secs(20))
        .expect("default handler timeout should be valid");

    assert_eq!(timeout, Duration::from_secs(75));
}

#[test]
fn http_handler_timeout_accepts_value_at_outbound_lower_bound() {
    let timeout = parse_http_handler_timeout(Some("45".to_owned()), Duration::from_secs(10))
        .expect("handler timeout at lower bound should be valid");

    assert_eq!(timeout, Duration::from_secs(45));
}

#[test]
fn http_handler_timeout_rejects_value_below_outbound_lower_bound() {
    let result = parse_http_handler_timeout(Some("44".to_owned()), Duration::from_secs(10));

    assert!(matches!(result, Err(ConfigError::InvalidValue { .. })));
}

#[test]
fn http_handler_timeout_rejects_zero_empty_and_non_numeric_values() {
    for value in ["0", "", "not-a-number"] {
        assert!(matches!(
            parse_http_handler_timeout(Some(value.to_owned()), Duration::from_secs(1)),
            Err(ConfigError::InvalidValue { .. })
        ));
    }
}

#[test]
fn http_rate_limit_defaults_to_three_hundred_requests_per_minute() {
    let requests =
        parse_http_rate_limit_requests(None).expect("default request limit should be valid");
    let window = parse_http_rate_limit_window(None).expect("default rate window should be valid");

    assert_eq!(requests, 300);
    assert_eq!(window, Duration::from_secs(60));
}

#[test]
fn http_rate_limit_accepts_positive_values() {
    let requests = parse_http_rate_limit_requests(Some("7".to_owned()))
        .expect("positive request limit should be valid");
    let window = parse_http_rate_limit_window(Some("11".to_owned()))
        .expect("positive rate window should be valid");

    assert_eq!(requests, 7);
    assert_eq!(window, Duration::from_secs(11));
}

#[test]
fn http_rate_limit_rejects_zero_empty_and_non_numeric_values() {
    for value in ["0", "", "not-a-number"] {
        assert!(matches!(
            parse_http_rate_limit_requests(Some(value.to_owned())),
            Err(ConfigError::InvalidValue { .. })
        ));
        assert!(matches!(
            parse_http_rate_limit_window(Some(value.to_owned())),
            Err(ConfigError::InvalidValue { .. })
        ));
    }
}

#[test]
fn load_config_from_sources_loads_runtime_resilience_env_values() {
    let mut dotenv = base_dotenv();
    dotenv.insert(
        "MIPSORCU_OUTBOUND_HTTP_CONNECT_TIMEOUT_SECONDS".to_owned(),
        "4".to_owned(),
    );
    dotenv.insert(
        "MIPSORCU_OUTBOUND_HTTP_REQUEST_TIMEOUT_SECONDS".to_owned(),
        "8".to_owned(),
    );
    dotenv.insert(
        "MIPSORCU_HTTP_HANDLER_TIMEOUT_SECONDS".to_owned(),
        "39".to_owned(),
    );
    dotenv.insert(
        "MIPSORCU_HTTP_RATE_LIMIT_REQUESTS".to_owned(),
        "9".to_owned(),
    );
    dotenv.insert(
        "MIPSORCU_HTTP_RATE_LIMIT_WINDOW_SECONDS".to_owned(),
        "10".to_owned(),
    );
    dotenv.insert(
        "MIPSORCU_RESTORE_TEST_STARTUP_DELAY_SECONDS".to_owned(),
        "5".to_owned(),
    );
    dotenv.insert(
        "MIPSORCU_INTEGRITY_CHECK_INTERVAL_SECONDS".to_owned(),
        "86401".to_owned(),
    );
    dotenv.insert(
        "MIPSORCU_INTEGRITY_CHECK_STARTUP_DELAY_SECONDS".to_owned(),
        "65".to_owned(),
    );
    let process_env = HashMap::<String, String>::new();
    let get_process_var = |name: &str| process_env.get(name).cloned();

    let config = load_config_from_sources(&get_process_var, &dotenv).expect("config should load");

    assert_eq!(config.outbound_http_connect_timeout, Duration::from_secs(4));
    assert_eq!(config.outbound_http_request_timeout, Duration::from_secs(8));
    assert_eq!(config.http_handler_timeout, Duration::from_secs(39));
    assert_eq!(config.http_rate_limit_requests, 9);
    assert_eq!(config.http_rate_limit_window, Duration::from_secs(10));
    assert_eq!(config.restore_test_startup_delay, Duration::from_secs(5));
    assert_eq!(config.integrity_check_interval, Duration::from_secs(86401));
    assert_eq!(
        config.integrity_check_startup_delay,
        Duration::from_secs(65)
    );
}

#[test]
fn app_config_debug_redacts_secrets_and_shows_audit_threshold() {
    let master_key_bytes = vec![7; MASTER_KEY_LENGTH];
    let key_version = KeyVersion::new(1).expect("key version should be valid");
    let config = AppConfig {
        listen_addr: "127.0.0.1:3000"
            .parse()
            .expect("listen address should parse"),
        master_key_ring: MasterKeyRing::single(
            key_version,
            MasterKey::parse(&master_key_bytes).expect("master key should parse"),
        )
        .expect("master keyring should be valid"),
        alias_encryption_key: AliasEncryptionKey::from_bytes([3u8; MASTER_KEY_LENGTH]),
        alias_encryption_key_version: key_version,
        alias_fingerprint_key: AliasFingerprintKey::from_bytes([4u8; MASTER_KEY_LENGTH]),
        alias_fingerprint_key_version: key_version,
        supabase_url: "https://example.supabase.co".to_owned(),
        supabase_service_role_key: "service-role-secret".to_owned(),
        supabase_publishable_key: "publishable-secret".to_owned(),
        ledger_signing_key: LedgerSigningKey::from_secret_key_bytes(
            LedgerSignatureKeyVersion::new(1).expect("ledger key version should be valid"),
            &[9u8; LEDGER_ED25519_SECRET_KEY_LENGTH],
        )
        .expect("ledger signing key should be valid"),
        auxiliary_runtime_pin: None,
        auxiliary_verification_keys: None,
        jwt_issuer: "issuer".to_owned(),
        jwt_audience: "audience".to_owned(),
        jwks_url: "https://example.supabase.co/auth/v1/.well-known/jwks.json".to_owned(),
        jwks_refresh_interval: Duration::from_secs(300),
        health_readiness_poll_interval: Duration::from_secs(45),
        outbound_http_connect_timeout: Duration::from_secs(4),
        outbound_http_request_timeout: Duration::from_secs(8),
        http_handler_timeout: Duration::from_secs(39),
        http_rate_limit_requests: 9,
        http_rate_limit_window: Duration::from_secs(10),
        audit_fallback_path: PathBuf::from("/tmp/mipsorcu-audit.jsonl"),
        siem_buffer_path: PathBuf::from("/tmp/mipsorcu-siem.jsonl"),
        siem_buffer_max_bytes: 4096,
        siem_buffer_total_max_bytes: 8192,
        siem_exporter: mipsorcu::server::config::SiemExporterConfig::Disabled,
        incident_notifier: mipsorcu::server::config::IncidentNotifierConfig::None,
        audit_resend_interval: Duration::from_secs(60),
        siem_resend_interval: Duration::from_secs(61),
        siem_long_failure_threshold: Duration::from_secs(900),
        audit_fallback_alert_threshold_bytes: 4096,
        audit_fallback_rotate_size_bytes: 8192,
        audit_fallback_archive_dir: PathBuf::from("/tmp/mipsorcu-audit-archive"),
        audit_fallback_archive_auto_delete_enabled: false,
        audit_fallback_archive_retention: Duration::from_secs(90 * 24 * 60 * 60),
        restore_test_interval: Duration::from_secs(24 * 60 * 60),
        restore_test_startup_delay: Duration::from_secs(300),
        restore_test_sample_limit: 3,
        integrity_check_interval: Duration::from_secs(24 * 60 * 60),
        integrity_check_startup_delay: Duration::from_secs(3900),
        scheduler_enabled: true,
        scheduler_startup_delay: Duration::from_secs(30),
        scheduler_poll_interval: Duration::from_secs(3600),
        scheduler_monthly_day: 1,
        scheduler_monthly_hour_utc: 3,
        scheduler_quarterly_hour_utc: 4,
        scheduler_daily_hour_utc: 4,
        scheduler_envelope_migration_batch_size: 100,
        scheduler_envelope_migration_max_batches: 10,
        scheduler_local_archive_dir: PathBuf::from("/tmp/mipsorcu-scheduler-archive"),
    };

    let output = format!("{config:?}");

    assert!(output.contains("audit_fallback_alert_threshold_bytes"));
    assert!(output.contains("4096"));
    assert!(output.contains("siem_buffer_path"));
    assert!(output.contains("siem_buffer_max_bytes"));
    assert!(output.contains("4096"));
    assert!(output.contains("siem_buffer_total_max_bytes"));
    assert!(output.contains("8192"));
    assert!(output.contains("siem_resend_interval_seconds"));
    assert!(output.contains("61"));
    assert!(output.contains("siem_long_failure_threshold_seconds"));
    assert!(output.contains("900"));
    assert!(output.contains("audit_fallback_rotate_size_bytes"));
    assert!(output.contains("8192"));
    assert!(output.contains("audit_fallback_archive_dir"));
    assert!(output.contains("audit_fallback_archive_auto_delete_enabled"));
    assert!(output.contains("audit_fallback_archive_retention_days"));
    assert!(output.contains("90"));
    assert!(output.contains("restore_test_interval_seconds"));
    assert!(output.contains("restore_test_startup_delay_seconds"));
    assert!(output.contains("300"));
    assert!(output.contains("restore_test_sample_limit"));
    assert!(output.contains("3"));
    assert!(output.contains("integrity_check_interval_seconds"));
    assert!(output.contains("86400"));
    assert!(output.contains("integrity_check_startup_delay_seconds"));
    assert!(output.contains("3900"));
    assert!(output.contains("jwks_url"));
    assert!(output.contains("jwks_refresh_interval_seconds"));
    assert!(output.contains("300"));
    assert!(output.contains("health_readiness_poll_interval_seconds"));
    assert!(output.contains("45"));
    assert!(output.contains("outbound_http_connect_timeout_seconds"));
    assert!(output.contains("4"));
    assert!(output.contains("outbound_http_request_timeout_seconds"));
    assert!(output.contains("8"));
    assert!(output.contains("http_handler_timeout_seconds"));
    assert!(output.contains("39"));
    assert!(output.contains("http_rate_limit_requests"));
    assert!(output.contains("9"));
    assert!(output.contains("http_rate_limit_window_seconds"));
    assert!(output.contains("10"));
    assert!(output.contains("scheduler_enabled"));
    assert!(output.contains("scheduler_startup_delay_seconds"));
    assert!(output.contains("30"));
    assert!(output.contains("scheduler_poll_interval_seconds"));
    assert!(output.contains("3600"));
    assert!(output.contains("scheduler_local_archive_dir"));
    assert!(output.contains("alias_encryption_key"));
    assert!(output.contains("alias_fingerprint_key"));
    assert!(!output.contains("service-role-secret"));
    assert!(!output.contains("publishable-secret"));
    assert!(!output.contains("3, 3"));
    assert!(!output.contains("4, 4"));
}

#[tokio::test]
async fn auxiliary_operator_pin_is_explicit_deployment_bound_and_never_falls_back() {
    use mipsorcu::ledger::{AuxiliaryActivation, LedgerChainHead, LedgerHash};
    use mipsorcu::server::supabase::SupabaseClient;
    use serde_json::{Value, json};
    use std::sync::Arc;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    use zeroize::Zeroize;
    const NAME: &str = "MIPSORCU_AUXILIARY_ACTIVATION_PIN";
    let mock = MockServer::start().await;
    let mut dotenv = base_dotenv();
    dotenv.insert("MIPSORCU_SUPABASE_URL".to_owned(), mock.uri());
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).unwrap();
    let key =
        LedgerSigningKey::from_secret_key_bytes(LedgerSignatureKeyVersion::new(2).unwrap(), &bytes)
            .unwrap();
    bytes.zeroize();
    let activation = AuxiliaryActivation::sign(LedgerChainHead::genesis(), &key).unwrap();
    let valid = json!({"schema":"mipsorcu.ledger.auxiliary.operator-pin.v1","deployment_url":mock.uri(),"activation_digest":activation.digest().unwrap().to_hex(),"prior_global_sequence_no":0,"prior_global_entry_hash":"0".repeat(64),"signature_key_version":2,"public_key":hex::encode(key.verification_key().as_bytes())});
    let disabled = load_config_from_sources(&|_| None, &dotenv).unwrap();
    assert!(disabled.auxiliary_runtime_pin.is_none());
    dotenv.insert(NAME.to_owned(), valid.to_string());
    let config = load_config_from_sources(&|_| None, &dotenv).unwrap();
    assert_eq!(
        config
            .auxiliary_runtime_pin
            .as_ref()
            .unwrap()
            .activation_digest,
        activation.digest().unwrap()
    );
    let mut bad = vec![
        "".to_owned(),
        "null".to_owned(),
        "{}".to_owned(),
        "x".repeat(4097),
        valid.to_string().replace(
            "\"signature_key_version\":2",
            "\"signature_key_version\":2,\"signature_key_version\":2",
        ),
    ];
    for (name, value) in [
        ("deployment_url", json!("https://another.example")),
        ("schema", json!("unknown")),
        ("signature_key_version", json!(0)),
        ("signature_key_version", json!(2147483648u32)),
        ("signature_key_version", json!(1)),
        ("prior_global_sequence_no", json!(9223372036854775808u64)),
        ("prior_global_entry_hash", json!("1".repeat(64))),
        ("activation_digest", json!("A".repeat(64))),
        ("public_key", json!("0".repeat(64))),
        ("unexpected", Value::Bool(true)),
    ] {
        let mut v = valid.clone();
        v[name] = value;
        bad.push(v.to_string());
    }
    for value in bad {
        let err = load_config_from_sources(
            &|n| if n == NAME { Some(value.clone()) } else { None },
            &dotenv,
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::InvalidValue { name: NAME, .. }));
    }
    const REGISTRY: &str = "MIPSORCU_AUXILIARY_VERIFICATION_KEYS";
    let valid_registry = json!({"schema":"mipsorcu.ledger.auxiliary.operator-keys.v1","deployment_url":mock.uri(),"keys":[{"signature_key_version":2,"public_key":hex::encode(key.verification_key().as_bytes())}]});
    let mut registry_dotenv = dotenv.clone();
    registry_dotenv.insert(REGISTRY.to_owned(), valid_registry.to_string());
    assert_eq!(
        load_config_from_sources(&|_| None, &registry_dotenv)
            .unwrap()
            .auxiliary_verification_keys
            .unwrap()
            .len(),
        1
    );
    let mut invalid_registry = vec![Value::Null, json!({})];
    let mut duplicate = valid_registry.clone();
    duplicate["keys"]
        .as_array_mut()
        .unwrap()
        .push(valid_registry["keys"][0].clone());
    invalid_registry.push(duplicate);
    let mut wrong = valid_registry.clone();
    wrong["keys"][0]["signature_key_version"] = json!(3);
    invalid_registry.push(wrong);
    let mut wrong = valid_registry.clone();
    wrong["deployment_url"] = json!("https://other.example");
    invalid_registry.push(wrong);
    for value in invalid_registry {
        assert!(
            load_config_from_sources(
                &|name| if name == REGISTRY {
                    Some(value.to_string())
                } else {
                    None
                },
                &registry_dotenv
            )
            .is_err()
        );
    }
    registry_dotenv.remove(NAME);
    let plan_config = load_config_from_sources(&|_| None, &registry_dotenv).unwrap();
    assert!(plan_config.auxiliary_runtime_pin.is_none());
    assert_eq!(plan_config.auxiliary_verification_keys.unwrap().len(), 1);
    // A valid independent pin selects the active-only snapshot path even
    // before DB qualification. A blocked snapshot must never trigger a
    // legacy chain read or a write. No actual database is involved.
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_auxiliary_ledger_head_snapshot"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&mock)
        .await;
    let client = Arc::new(SupabaseClient::new(
        reqwest::Client::new(),
        mock.uri(),
        "service-role-secret",
        "publishable-secret",
    ));
    let appender = config.ledger_appender(client);
    use mipsorcu::server::ledger_appender::{LedgerAppendDraft, LedgerAppendDraftParts};
    use mipsorcu::{
        LedgerEntryId, LedgerEntryType, LedgerPayload, LedgerResult, RequestId, SourceEventAt,
    };
    let draft=LedgerAppendDraft::new(LedgerAppendDraftParts{ledger_entry_id:LedgerEntryId::generate().unwrap(),entry_type:LedgerEntryType::IntegrityCheckCompleted,source_event_at:SourceEventAt::now_utc().unwrap(),request_id:RequestId::generate().unwrap(),source_event_id:None,target_secret_id:None,target_secret_version_id:None,actor_user_id:None,actor_device_id:None,result:LedgerResult::Success,error_code:None,payload:LedgerPayload::new(LedgerEntryType::IntegrityCheckCompleted,json!({"checked_audit_event_count":0,"checked_secret_count":0,"checked_secret_version_count":0,"duration_ms":0,"violation_count":0})).unwrap()}).unwrap();
    assert!(appender.append(&draft).await.is_err());
    let requests = mock.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].url.path(),
        "/rest/v1/rpc/rpc_auxiliary_ledger_head_snapshot"
    );
    assert_ne!(activation.digest().unwrap(), LedgerHash::genesis());
}
