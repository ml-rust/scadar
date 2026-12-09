use crate::security::{AggregatorConfig, BurstConfig, FailureBurstDetector, TimeSyncConfig};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn configs_round_trip_through_serde() -> TestResult {
    let agg = AggregatorConfig {
        window_ms: 1_000,
        max_per_window: 2,
        max_keys: 8,
    };
    let burst = BurstConfig {
        threshold: 3,
        window_ms: 500,
        escalate_at: 9,
    };
    let time = TimeSyncConfig::ptp();
    assert_eq!(
        serde_json::from_str::<AggregatorConfig>(&serde_json::to_string(&agg)?)?,
        agg
    );
    assert_eq!(
        serde_json::from_str::<BurstConfig>(&serde_json::to_string(&burst)?)?,
        burst
    );
    assert_eq!(
        serde_json::from_str::<TimeSyncConfig>(&serde_json::to_string(&time)?)?,
        time
    );
    Ok(())
}

#[test]
fn partial_input_uses_defaults_and_unknown_fields_fail() -> TestResult {
    let burst: BurstConfig = serde_json::from_str(r#"{"threshold": 7}"#)?;
    assert_eq!(burst.threshold, 7);
    assert_eq!(burst.window_ms, BurstConfig::default().window_ms);
    assert!(serde_json::from_str::<TimeSyncConfig>(r#"{"bogus": 1}"#).is_err());
    assert!(serde_json::from_str::<AggregatorConfig>(r#"{"bogus": 1}"#).is_err());
    Ok(())
}

#[test]
fn burst_defaults_match_detector_and_from_config_validates() -> TestResult {
    let d = BurstConfig::default();
    assert_eq!((d.threshold, d.window_ms, d.escalate_at), (5, 60_000, 20));
    assert!(FailureBurstDetector::from_config(&d).is_ok());
    let bad = BurstConfig {
        threshold: 5,
        escalate_at: 5,
        ..d
    };
    assert!(FailureBurstDetector::from_config(&bad).is_err());
    Ok(())
}
