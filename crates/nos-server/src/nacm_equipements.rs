//! Contrôle NACM des commandes de gestion des équipements.

use std::collections::BTreeMap;

use nos_north::erreurs::{ErreurNord, EtiquetteErreur, TypeErreur};
use nos_north::nacm::{
    DecisionNacm, DemandeNacm, ListeReglesNacm, MoteurNacm, RegleNacm, ReglesEnVigueur,
    SessionNacm, TypeAcces, TypeRegleNacm,
};
use nos_north::tls::{DemandeEquipement, Identite};

/// Politique NACM appliquée aux commandes de gestion des équipements.
#[derive(Debug)]
pub struct NacmEquipements {
    moteur: MoteurNacm,
    groupes_utilisateur: BTreeMap<String, Vec<String>>,
}

impl NacmEquipements {
    /// Lit et valide la section `nacm:` de la configuration du serveur.
    pub fn depuis_yaml(valeur: &yaml_serde::Value) -> Result<NacmEquipements, ErreurNord> {
        let racine = as_mapping(valeur, "nacm")?;
        validate_keys(
            racine,
            &[
                "enable_nacm",
                "cmd_read_default",
                "cmd_exec_default",
                "groups",
                "rules",
            ],
        )?;
        let actif = parse_bool(racine.get("enable_nacm"), "enable_nacm", true)?;
        let lecture_defaut = parse_decision(
            racine.get("cmd_read_default"),
            "cmd_read_default",
            DecisionNacm::Permis,
        )?;
        let exec_defaut = parse_decision(
            racine.get("cmd_exec_default"),
            "cmd_exec_default",
            DecisionNacm::Permis,
        )?;
        let mut groupes_utilisateur = BTreeMap::<String, Vec<String>>::new();
        if let Some(groupes) = racine.get("groups") {
            let groupes = as_mapping(groupes, "groups")?;
            for (cle, utilisateurs) in groupes {
                let Some(nom_groupe) = cle.as_str() else {
                    return Err(yaml_error("groups"));
                };
                let utilisateurs = string_sequence(utilisateurs, "groups")?;
                for utilisateur in utilisateurs {
                    groupes_utilisateur
                        .entry(utilisateur)
                        .or_default()
                        .push(nom_groupe.to_owned());
                }
            }
        }
        let mut regles = Vec::new();
        if let Some(valeur_regles) = racine.get("rules") {
            let Some(liste) = valeur_regles.as_sequence() else {
                return Err(yaml_error("rules"));
            };
            for (index, valeur_regle) in liste.iter().enumerate() {
                regles.push(parse_rule(valeur_regle, index)?);
            }
        }
        let mut groupes = racine
            .get("groups")
            .and_then(yaml_serde::Value::as_mapping)
            .map(|map| {
                map.keys()
                    .filter_map(yaml_serde::Value::as_str)
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if groupes.iter().any(|groupe| groupe == "admins") {
            regles.push(RegleNacm {
                nom: "admins-all-equipment-commands".to_owned(),
                module: "nos-north".to_owned(),
                chemin: None,
                rpc: None,
                acces: Vec::new(),
                tous_acces: true,
                groupes: vec!["admins".to_owned()],
                commande: Some(vec![
                    "devices".to_owned(),
                    "device".to_owned(),
                    "*".to_owned(),
                    "*".to_owned(),
                ]),
                decision: DecisionNacm::Permis,
                type_regle: Some(TypeRegleNacm::OperationProtocole),
            });
        }
        // Ce groupe rend aussi évaluables les règles sans `groups`, y compris sans groupe déclaré.
        groupes.push("__nacm_all_users__".to_owned());
        let moteur = MoteurNacm::charger(
            ReglesEnVigueur {
                generation: 1,
                actif,
                configuration_operationnelle: true,
                groupes_externes_actifs: false,
                exec_defaut,
                lecture_defaut,
                ecriture_defaut: DecisionNacm::Permis,
                listes: vec![ListeReglesNacm {
                    groupes,
                    regles,
                    utilisateurs: Vec::new(),
                    groupes_externes: Vec::new(),
                }],
            },
            None,
        )
        .map_err(|_| yaml_error("rules"))?;
        Ok(NacmEquipements {
            moteur,
            groupes_utilisateur,
        })
    }

    /// Renvoie les quatre jetons normalisés d'une commande d'équipement.
    pub fn jetons(demande: &DemandeEquipement) -> Vec<String> {
        let verbe = match demande {
            DemandeEquipement::Declarer(_) => "declare",
            DemandeEquipement::Retirer(_) => "remove",
            DemandeEquipement::RecupererClesHote(_) => "fetch-host-keys",
            DemandeEquipement::SyncFrom(_) => "sync-from",
            DemandeEquipement::CheckSync(_) => "check-sync",
            DemandeEquipement::CompareConfig(_) => "compare-config",
        };
        vec![
            "devices".to_owned(),
            "device".to_owned(),
            demande.equipement().to_string(),
            verbe.to_owned(),
        ]
    }

    /// Autorise ou refuse l'opération avec un refus générique qui ne révèle aucune identité.
    pub fn autoriser(
        &self,
        identite: &Identite,
        demande: &DemandeEquipement,
    ) -> Result<(), ErreurNord> {
        let jetons = Self::jetons(demande);
        let groupes = self
            .groupes_utilisateur
            .get(&identite.nom)
            .cloned()
            .unwrap_or_default();
        let mut groupes_session = groupes;
        groupes_session.push("__nacm_all_users__".to_owned());
        let session = SessionNacm::authentifiee(identite.nom.clone(), groupes_session);
        let acces = match demande.action() {
            nos_north::tls::ActionAcces::Lecture => TypeAcces::Read,
            nos_north::tls::ActionAcces::Ecriture => TypeAcces::Exec,
            nos_north::tls::ActionAcces::Execution => TypeAcces::Exec,
        };
        let requete = DemandeNacm {
            module: "nos-north".to_owned(),
            chemin_ou_operation: jetons.join(" "),
            acces,
            default_deny_all: false,
            commande_tokenisee: Some(jetons),
            type_regle: Some(TypeRegleNacm::OperationProtocole),
            default_deny_write: false,
            close_session: false,
            operation_protegee: false,
            module_annonce: true,
        };
        match self.moteur.autoriser_operation(&session, &requete) {
            Ok(DecisionNacm::Permis) => Ok(()),
            Ok(DecisionNacm::Refuse) => Err(denied()),
            Err(_) => Err(denied()),
        }
    }
}

fn yaml_error(cle: &str) -> ErreurNord {
    ErreurNord::Usage {
        message: format!("configuration NACM invalide près de la clé `{cle}`"),
    }
}

fn as_mapping<'a>(
    valeur: &'a yaml_serde::Value,
    cle: &str,
) -> Result<&'a yaml_serde::Mapping, ErreurNord> {
    valeur.as_mapping().ok_or_else(|| yaml_error(cle))
}

fn validate_keys(mapping: &yaml_serde::Mapping, autorisees: &[&str]) -> Result<(), ErreurNord> {
    for cle in mapping.keys() {
        let Some(nom) = cle.as_str() else {
            return Err(yaml_error("<clé non textuelle>"));
        };
        if !autorisees.contains(&nom) {
            return Err(yaml_error(nom));
        }
    }
    Ok(())
}

fn parse_bool(
    valeur: Option<&yaml_serde::Value>,
    cle: &str,
    defaut: bool,
) -> Result<bool, ErreurNord> {
    match valeur {
        None => Ok(defaut),
        Some(valeur) => valeur.as_bool().ok_or_else(|| yaml_error(cle)),
    }
}

fn parse_decision(
    valeur: Option<&yaml_serde::Value>,
    cle: &str,
    defaut: DecisionNacm,
) -> Result<DecisionNacm, ErreurNord> {
    match valeur.and_then(yaml_serde::Value::as_str) {
        None if valeur.is_none() => Ok(defaut),
        Some("permit") => Ok(DecisionNacm::Permis),
        Some("deny") => Ok(DecisionNacm::Refuse),
        _ => Err(yaml_error(cle)),
    }
}

fn string_sequence(valeur: &yaml_serde::Value, cle: &str) -> Result<Vec<String>, ErreurNord> {
    let Some(sequence) = valeur.as_sequence() else {
        return Err(yaml_error(cle));
    };
    sequence
        .iter()
        .map(|v| v.as_str().map(str::to_owned).ok_or_else(|| yaml_error(cle)))
        .collect()
}

fn parse_rule(value: &yaml_serde::Value, index: usize) -> Result<RegleNacm, ErreurNord> {
    let context_key = format!("rules[{index}]");
    let mapping = as_mapping(value, &context_key)?;
    validate_keys(mapping, &["name", "groups", "command", "access", "action"])?;
    let nom = mapping
        .get("name")
        .and_then(yaml_serde::Value::as_str)
        .ok_or_else(|| yaml_error("name"))?
        .to_owned();
    let groupes = match mapping.get("groups") {
        Some(v) => string_sequence(v, "groups")?,
        None => Vec::new(),
    };
    let commande = string_sequence(
        mapping
            .get("command")
            .ok_or_else(|| yaml_error("command"))?,
        "command",
    )?;
    if commande.is_empty() {
        return Err(yaml_error("command"));
    }
    let (acces, tous_acces) = match mapping.get("access").and_then(yaml_serde::Value::as_str) {
        Some("read") => (vec![TypeAcces::Read], false),
        Some("exec") => (vec![TypeAcces::Exec], false),
        Some("*") => (Vec::new(), true),
        _ => return Err(yaml_error("access")),
    };
    let decision = match mapping.get("action").and_then(yaml_serde::Value::as_str) {
        Some("permit") => DecisionNacm::Permis,
        Some("deny") => DecisionNacm::Refuse,
        _ => return Err(yaml_error("action")),
    };
    Ok(RegleNacm {
        nom,
        module: "nos-north".to_owned(),
        chemin: None,
        rpc: None,
        acces,
        tous_acces,
        groupes,
        commande: Some(commande),
        decision,
        type_regle: Some(TypeRegleNacm::OperationProtocole),
    })
}

fn denied() -> ErreurNord {
    ErreurNord::Protocole {
        type_erreur: TypeErreur::Application,
        etiquette: EtiquetteErreur::AccessDenied,
        chemin: None,
        message: "accès refusé".to_owned(),
        app_tag: None,
        info: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_north::tls::{Methode, Porte};

    fn yaml(source: &str) -> yaml_serde::Value {
        yaml_serde::from_str(source).expect("valid test YAML")
    }

    fn identity(name: &str) -> Identite {
        Identite::nouvelle(
            name,
            Methode::MotDePasse,
            std::net::IpAddr::from([127, 0, 0, 1]),
            Porte::Cli,
        )
    }

    fn sync_request(name: &str) -> DemandeEquipement {
        DemandeEquipement::SyncFrom(
            nos_store::moteur::IdEquipement::nouveau(name).expect("valid id"),
        )
    }

    #[test]
    fn parses_and_applies_a_group_deny_rule() {
        let valeur = yaml(
            "enable_nacm: true\ncmd_exec_default: permit\ngroups: {lecteurs: [bob]}\nrules: [{name: bloque, groups: [lecteurs], command: [devices, device, '*', sync-from], access: exec, action: deny}]\n",
        );
        let Ok(nacm) = NacmEquipements::depuis_yaml(&valeur) else {
            panic!("politique valide");
        };
        assert!(
            nacm.autoriser(&identity("bob"), &sync_request("r1"))
                .is_err()
        );
        assert!(
            nacm.autoriser(&identity("alice"), &sync_request("r1"))
                .is_ok()
        );
    }

    #[test]
    fn rejects_unknown_key_without_copying_its_value() {
        let valeur = yaml("cmd_exec_default: permit\nsecret-config: valeur-confidentielle\n");
        let Err(erreur) = NacmEquipements::depuis_yaml(&valeur) else {
            panic!("clé inconnue acceptée");
        };
        let texte = erreur.to_string();
        assert!(texte.contains("secret-config"));
        assert!(!texte.contains("valeur-confidentielle"));
    }

    #[test]
    fn maps_public_command_tokens() {
        let demande = sync_request("sros1");
        assert_eq!(
            NacmEquipements::jetons(&demande),
            ["devices", "device", "sros1", "sync-from"].map(str::to_owned)
        );
    }
}
