mod config;
mod controller;
mod fencing;
mod promotion;
mod term;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_term;
mod transition;

pub use config::{
    DEFAULT_CLOCK_SKEW_MARGIN_MS, DEFAULT_LEASE_DURATION_MS, DEFAULT_MIN_PLC_REACHABILITY_PCT,
    HaConfig, HaRole,
};
pub use controller::HaController;
pub use fencing::FencingGuard;
pub use term::TermSlot;
pub use transition::{FencingToken, HaAuditPayload, HaTransition, HaTransitionKind};
