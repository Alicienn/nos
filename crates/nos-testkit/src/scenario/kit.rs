//! Call to the conformance kit from a scenario.
use crate::conformance::{
    self, DeviceAccess, GnmiProbe, KitControl, OptionsAudit, ProfilePath, RestconfDriver,
    TargetTransport, Verdict, VerificationTarget,
};
use crate::sim_gnmi::{GnmiSimulatorHandle, TlsControlVerification};
use std::path::Path;

/// Runs the requested checks, without recording any result in the registry.
pub(super) async fn execute(
    profile: &Path,
    checks: &[String],
    sim: std::sync::Arc<GnmiSimulatorHandle>,
) -> Result<(Vec<(String, String)>, String), String> {
    let mut access = DeviceAccess::new(
        "scenario",
        TargetTransport::Gnmi,
        &sim.address().to_string(),
    );
    access.tls_name = Some("localhost".into());
    access.verification_tls = Some(TlsControlVerification::Fingerprint(
        sim.fingerprint_certificate(),
    ));
    let probe = GnmiProbe::simulator(access.clone(), sim);
    let target = VerificationTarget::TestkitSimulator(access);
    let driver = RestconfDriver::new("https://127.0.0.1/", "", "NOS_SCENARIO_JETON");
    let mut options = OptionsAudit::by_default();
    let mut selection = Vec::new();
    for code in checks {
        selection
            .push(KitControl::from_code(code).ok_or_else(|| format!("unknown control: {code}"))?);
    }
    options.checks = Some(selection);
    let report = conformance::audit(
        &ProfilePath::new(profile),
        &target,
        &probe,
        &driver,
        &options,
    )
    .await
    .map_err(|e| e.to_string())?;
    let verdicts = report
        .checks()
        .iter()
        .map(|r| {
            (
                r.control.code(),
                match r.verdict {
                    Verdict::Succeeded => "succeeded",
                    Verdict::Failed => "echoue",
                    Verdict::NotApplicable => "non-applicable",
                }
                .to_string(),
            )
        })
        .collect();
    Ok((verdicts, report.level_reached().text().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    // requirement: BRIEF-PROD-4
    #[test]
    fn known_codes_kit() {
        assert!(KitControl::from_code("KIT-01").is_some());
        assert!(KitControl::from_code("KIT-99").is_none());
    }
}
