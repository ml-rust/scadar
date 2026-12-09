use crate::auth::AuthConfig;

#[test]
fn partial_auth_config_fills_defaults() -> Result<(), Box<dyn std::error::Error>> {
    let cfg: AuthConfig = serde_json::from_str(r#"{"idle_timeout_ms": 60000}"#)?;
    assert_eq!(cfg.idle_timeout_ms, 60_000);
    assert_eq!(
        cfg.break_glass_ttl_ms,
        AuthConfig::default().break_glass_ttl_ms
    );
    assert_eq!(cfg.hasher, AuthConfig::default().hasher);
    cfg.validate()?;
    Ok(())
}
