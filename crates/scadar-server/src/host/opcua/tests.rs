//! Quality to OPC UA status mapping.

use opcua::types::StatusCode;
use scadar_core::Quality;

use super::space::status;

#[test]
fn quality_maps_to_status_codes() {
    for (q, s) in [
        (Quality::Good, StatusCode::Good),
        (Quality::Uncertain, StatusCode::Uncertain),
        (Quality::BadCommFailure, StatusCode::BadCommunicationError),
        (Quality::BadSensorFailure, StatusCode::BadSensorFailure),
        (Quality::Stale, StatusCode::UncertainLastUsableValue),
        (Quality::ConfigError, StatusCode::BadConfigurationError),
        (Quality::Substituted, StatusCode::GoodLocalOverride),
    ] {
        assert_eq!(status(q), s, "{q:?}");
    }
}
