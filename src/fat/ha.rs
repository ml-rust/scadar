//! Lease-fenced HA failover and split-brain fencing check (`FAT-04`).

use scadar_core::{CoreError, FencingGuard, HaConfig, HaController, HaRole, HaTransitionKind};

/// Verify lease-fenced failover, write-socket gating, and stale-term rejection.
pub(super) fn run_fat_04_ha_failover_fencing() -> Result<String, String> {
    let mut node_a = HaController::new(HaConfig {
        node_id: "fat-node-a".to_owned(),
        ..HaConfig::default()
    })
    .map_err(|e| format!("failed to construct node_a: {e}"))?;
    let mut node_b = HaController::new(HaConfig {
        node_id: "fat-node-b".to_owned(),
        ..HaConfig::default()
    })
    .map_err(|e| format!("failed to construct node_b: {e}"))?;

    node_a
        .update_connectivity(4, 4, true, 10_000)
        .map_err(|e| format!("node_a connectivity failed: {e}"))?;
    node_b
        .update_connectivity(4, 4, true, 10_000)
        .map_err(|e| format!("node_b connectivity failed: {e}"))?;

    let promo_a = node_a
        .promote(10_000)
        .map_err(|e| format!("node_a initial promote failed: {e}"))?;
    if promo_a.term != 1 || !node_a.can_open_plc_write_socket(10_000) {
        return Err("node_a failed to assume active term 1 write authority".to_owned());
    }
    let token_a = node_a
        .fencing_token()
        .ok_or_else(|| "node_a missing fencing token after promotion".to_owned())?;

    // Standby tracks peer lease and stays blocked from PLC writes and premature promotion.
    let exp_a = node_a
        .lease_expires_at_ms()
        .ok_or_else(|| "node_a missing active lease expiration".to_owned())?;
    node_b
        .observe_peer_lease("fat-node-a", token_a.term, exp_a, 10_500)
        .map_err(|e| format!("node_b observe_peer_lease failed: {e}"))?;
    if node_b.can_open_plc_write_socket(10_500) {
        return Err("standby node_b permitted PLC write socket".to_owned());
    }

    let during_skew = node_b.promote(20_500);
    if !matches!(during_skew, Err(CoreError::LeaseNotExpired { .. })) {
        return Err(format!(
            "expected LeaseNotExpired during clock-skew window, got {during_skew:?}"
        ));
    }

    // Failover succeeds once lease + clock-skew margin expires (20_000 + 1_500 = 21_500).
    let promo_b = node_b
        .promote(21_500)
        .map_err(|e| format!("node_b failover promote failed: {e}"))?;
    if promo_b.term != 2 || !node_b.can_open_plc_write_socket(21_500) {
        return Err("node_b failed to assume active term 2 write authority".to_owned());
    }
    let token_b = node_b
        .fencing_token()
        .ok_or_else(|| "node_b missing fencing token after failover".to_owned())?;

    // Southbound FencingGuard accepts term 1 -> term 2 and rejects stale term 1 writes.
    let mut guard = FencingGuard::new();
    guard
        .validate_write(token_a.term)
        .map_err(|e| format!("guard rejected initial term 1 write: {e}"))?;
    guard
        .validate_write(token_b.term)
        .map_err(|e| format!("guard rejected failover term 2 write: {e}"))?;
    let stale_err = guard.validate_write(token_a.term);
    if !matches!(
        stale_err,
        Err(CoreError::StaleFencingToken {
            token_term: 1,
            highest_seen_term: 2,
        })
    ) {
        return Err(format!(
            "expected StaleFencingToken for stale term 1 write, got {stale_err:?}"
        ));
    }

    // Partition heals: stale Active node_a observes term 2 lease and self-fences immediately.
    let exp_b = node_b
        .lease_expires_at_ms()
        .ok_or_else(|| "node_b missing active lease expiration".to_owned())?;
    let fence_tx = node_a
        .observe_peer_lease("fat-node-b", token_b.term, exp_b, 21_600)
        .map_err(|e| format!("node_a observe_peer_lease failed: {e}"))?
        .ok_or_else(|| "expected node_a to fence on higher-term peer lease".to_owned())?;

    if fence_tx.kind != HaTransitionKind::Fence
        || node_a.role() != HaRole::Fenced
        || !node_a.is_fenced()
        || node_a.can_open_plc_write_socket(21_600)
    {
        return Err("node_a failed to enter Fenced state and close PLC write socket".to_owned());
    }

    let fence_json = fence_tx
        .audit
        .to_canonical_json()
        .map_err(|e| format!("failed to serialize HA fence audit payload: {e}"))?;
    if !fence_json.contains("\"kind\":\"fence\"") {
        return Err("HA fence audit JSON missing expected transition kind".to_owned());
    }

    Ok("verified lease+skew failover (term 1 -> term 2), Standby write-socket block, FencingGuard stale-term rejection, and split-brain Fence".to_owned())
}
