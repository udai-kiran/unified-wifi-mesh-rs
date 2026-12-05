// SPDX-License-Identifier: Apache-2.0

//! The file is installed by `docker/entrypoint.sh` in `HARNESS_MODE=s2a` and used by
//! `docker/run-phase-a.sh` (0014 D11, D13); this test keeps it loadable.

const PHASE_A: &str = include_str!("../../../docker/Reset-phase-a.json");

#[test]
fn phase_a_reset_file_loads_with_its_policy_and_networks() {
    let config = em_db::load_config_str(PHASE_A).expect("Phase A reset file should load");
    assert_eq!(config.networks.len(), 5);

    let policy = config
        .policy
        .expect("Phase A reset file should have a policy");
    assert!(policy.profile("home").is_some());
    assert!(policy.profile("five").is_some());
    assert!(policy.devices.is_empty());
    assert_eq!(policy.admission.discovery_timeout_secs, 60);
    assert_eq!(policy.admission.admin_uid, Some(1000));
    assert_eq!(policy.admission.admin_group.as_deref(), Some("emadmin"));
}

#[test]
fn phase_a_reset_file_fits_shared_with_upstream_limit() {
    assert!(PHASE_A.len() <= 4031);
}
