//! Acceptance tests for NACM equipment command authorization.

use nos_north::erreurs::{ErreurNord, EtiquetteErreur, TypeErreur};
use nos_north::tls::{DemandeEquipement, FicheEquipementNord, Identite, Methode, Porte};
use nos_server::nacm_equipements::NacmEquipements;
use nos_store::moteur::IdEquipement;

fn parse_yaml(source: &str) -> yaml_serde::Value {
    match yaml_serde::from_str(source) {
        Ok(value) => value,
        Err(error) => panic!("invalid test YAML: {error}"),
    }
}

fn identity(user: &str) -> Identite {
    Identite::nouvelle(
        user,
        Methode::MotDePasse,
        std::net::IpAddr::from([127, 0, 0, 1]),
        Porte::Cli,
    )
}

fn device_id(name: &str) -> IdEquipement {
    match IdEquipement::nouveau(name) {
        Ok(id) => id,
        Err(error) => panic!("invalid test equipment id: {error}"),
    }
}

fn requests() -> Vec<DemandeEquipement> {
    vec![
        DemandeEquipement::Declarer(FicheEquipementNord {
            id: device_id("sros1"),
            adresse: Some("192.0.2.10".to_owned()),
            port: Some(830),
            profil: Some("sample".to_owned()),
            identifiants: Some(("DEVICE_USER".to_owned(), "DEVICE_PASSWORD".to_owned())),
        }),
        DemandeEquipement::Retirer(device_id("sros1")),
        DemandeEquipement::RecupererClesHote(device_id("sros1")),
        DemandeEquipement::SyncFrom(device_id("sros1")),
        DemandeEquipement::CheckSync(device_id("sros1")),
        DemandeEquipement::CompareConfig(device_id("sros1")),
    ]
}

const FULL_POLICY: &str = r#"
enable_nacm: true
cmd_read_default: permit
cmd_exec_default: deny
groups:
  admins: [alice]
  lecteurs: [bob]
rules:
  - name: lecteurs-lecture
    groups: [lecteurs]
    command: [devices, device, "*", check-sync]
    access: read
    action: permit
"#;

#[test]
fn nacmeq_depuis_yaml_lit_groupes_regles_et_defauts() {
    // exigence: NSO-OPS-NACM-02
    let value = parse_yaml(FULL_POLICY);
    let parsed = NacmEquipements::depuis_yaml(&value);
    assert!(
        parsed.is_ok(),
        "a complete policy must be accepted: {parsed:?}"
    );
}

#[test]
fn nacmeq_depuis_yaml_refuse_une_valeur_inconnue() {
    // exigence: NSO-OPS-NACM-03
    let value = parse_yaml(
        "enable_nacm: true\nunknown_setting: 1\nrules: [{name: bad, command: [], access: read, action: peut-etre}]\n",
    );
    let result = NacmEquipements::depuis_yaml(&value);
    assert!(
        result.is_err()
            && result
                .as_ref()
                .err()
                .is_some_and(|error| error.to_string().contains("unknown_setting")),
        "invalid policy must name its offending key: {result:?}"
    );
}

#[test]
fn nacmeq_groupe_admins_peut_tout_faire() {
    // exigence: NSO-OPS-NACM-02
    let policy = NacmEquipements::depuis_yaml(&parse_yaml(FULL_POLICY));
    assert!(
        policy.is_ok(),
        "policy should load before checking admin grants: {policy:?}"
    );
    let policy = match policy {
        Ok(policy) => policy,
        Err(_) => return,
    };
    assert!(
        requests()
            .iter()
            .all(|request| policy.autoriser(&identity("alice"), request).is_ok()),
        "admins must be allowed all six commands"
    );
}

#[test]
fn nacmeq_groupe_lecteurs_lit_mais_ne_synchronise_pas() {
    // exigence: NSO-OPS-NACM-03
    let policy = NacmEquipements::depuis_yaml(&parse_yaml(FULL_POLICY));
    assert!(
        policy.is_ok(),
        "policy should load before checking reader rules: {policy:?}"
    );
    let policy = match policy {
        Ok(policy) => policy,
        Err(_) => return,
    };
    let commands = requests();
    assert!(policy.autoriser(&identity("bob"), &commands[4]).is_ok());
    assert!(policy.autoriser(&identity("bob"), &commands[5]).is_ok());
    assert!(
        commands[..4]
            .iter()
            .all(|request| policy.autoriser(&identity("bob"), request).is_err()),
        "readers must not execute write commands"
    );
}

#[test]
fn nacmeq_utilisateur_sans_groupe_recoit_les_valeurs_par_defaut() {
    // exigence: NSO-OPS-NACM-06
    let policy_yaml = parse_yaml("cmd_read_default: permit\ncmd_exec_default: deny\n");
    let policy = NacmEquipements::depuis_yaml(&policy_yaml);
    assert!(
        policy.is_ok(),
        "defaults-only policy should load: {policy:?}"
    );
    let policy = match policy {
        Ok(policy) => policy,
        Err(_) => return,
    };
    let commands = requests();
    assert!(policy.autoriser(&identity("carol"), &commands[3]).is_err());
    assert!(policy.autoriser(&identity("carol"), &commands[4]).is_ok());
}

#[test]
fn nacmeq_defauts_permit_quand_ils_ne_sont_pas_precises() {
    // exigence: NSO-OPS-NACM-06
    let policy = NacmEquipements::depuis_yaml(&parse_yaml("enable_nacm: true\n"));
    assert!(
        policy.is_ok(),
        "policy with implicit defaults should load: {policy:?}"
    );
    let policy = match policy {
        Ok(policy) => policy,
        Err(_) => return,
    };
    assert!(
        requests()
            .iter()
            .all(|request| policy.autoriser(&identity("carol"), request).is_ok()),
        "both command defaults must permit when omitted"
    );
}

#[test]
fn nacmeq_enable_nacm_false_permet_tout() {
    // exigence: NSO-OPS-NACM-01
    let policy = NacmEquipements::depuis_yaml(&parse_yaml(
        "enable_nacm: false\ncmd_exec_default: deny\nrules: [{name: block, command: [devices, device, '*', '*'], access: '*', action: deny}]\n",
    ));
    assert!(
        policy.is_ok(),
        "disabled NACM policy should load: {policy:?}"
    );
    let policy = match policy {
        Ok(policy) => policy,
        Err(_) => return,
    };
    assert!(
        requests()
            .iter()
            .all(|request| policy.autoriser(&identity("carol"), request).is_ok()),
        "disabled NACM must permit commands despite deny rules"
    );
}

#[test]
fn nacmeq_la_premiere_regle_qui_correspond_decide() {
    // exigence: NSO-OPS-NACM-04
    let policy = NacmEquipements::depuis_yaml(&parse_yaml(
        "cmd_exec_default: deny\ngroups: {admins: [alice]}\nrules:\n  - {name: one, groups: [admins], command: [devices, device, sros1, sync-from], access: exec, action: deny}\n  - {name: broad, groups: [admins], command: [devices, device, '*', sync-from], access: exec, action: permit}\n",
    ));
    assert!(policy.is_ok(), "ordered policy should load: {policy:?}");
    let policy = match policy {
        Ok(policy) => policy,
        Err(_) => return,
    };
    assert!(
        policy
            .autoriser(
                &identity("alice"),
                &DemandeEquipement::SyncFrom(device_id("sros1"))
            )
            .is_err()
    );
    assert!(
        policy
            .autoriser(
                &identity("alice"),
                &DemandeEquipement::SyncFrom(device_id("sros2"))
            )
            .is_ok()
    );
}

#[test]
fn nacmeq_les_jetons_d_une_demande() {
    // exigence: NSO-OPS-NACM-03
    let expected = [
        "declare",
        "remove",
        "fetch-host-keys",
        "sync-from",
        "check-sync",
        "compare-config",
    ];
    let actual: Vec<Vec<String>> = requests().iter().map(NacmEquipements::jetons).collect();
    assert_eq!(
        actual,
        expected
            .iter()
            .map(|verb| vec![
                "devices".to_owned(),
                "device".to_owned(),
                "sros1".to_owned(),
                (*verb).to_owned()
            ])
            .collect::<Vec<_>>()
    );
}

#[test]
fn nacmeq_le_refus_ne_nomme_ni_utilisateur_ni_secret() {
    // exigence: BRIEF-SEC-5
    let policy = NacmEquipements::depuis_yaml(&parse_yaml("cmd_exec_default: deny\n"));
    assert!(policy.is_ok(), "policy should load: {policy:?}");
    let policy = match policy {
        Ok(policy) => policy,
        Err(_) => return,
    };
    let result = policy.autoriser(&identity("sensitive-user"), &requests()[3]);
    assert!(
        matches!(
            result,
            Err(ErreurNord::Protocole {
                type_erreur: TypeErreur::Application,
                etiquette: EtiquetteErreur::AccessDenied,
                ..
            })
        ),
        "deny must be an AccessDenied protocol error: {result:?}"
    );
    let message = result
        .err()
        .map(|error| error.to_string())
        .unwrap_or_default();
    assert!(
        !message.contains("sensitive-user") && !message.contains("DEVICE_PASSWORD"),
        "denial must not disclose identity or credentials: {message:?}"
    );
}
