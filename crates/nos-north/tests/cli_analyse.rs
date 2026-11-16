//! Tests d'acceptation verrouillés (WP418T) : analyse des lignes de la CLI interactive de style C et
//! complétion depuis YANG (`parse_line`, `complete_now`, `targeted_device`).
//!
//! Écrits contre le CONTRAT WP402 (types et grammaire de `cli_interactive/analysis.rs`) et la spec
//! WP418T. Tout est pur : aucun réseau, aucun cœur. Les schémas d'exemple sont écrits ici (aucun
//! contenu Cisco ni NSO) et chargés par le constructeur de contexte de `nos-yang`.
//!
//! Schéma d'exemple :
//! - module `example` : conteneur racine `example` (le mot `example` des lignes d'exemple) > `top` (feuilles `name`,
//!   `note`, `description`, `active` (`empty`), `verbose` (`boolean`), `priorite` (`uint8`), `mode`
//!   (enum), leaf-list `tags`, choix `ip` / `host`, listes `item` (clé `name`, action `restart_server`),
//!   `link` (clés `de` et `to`), `port` (clé entière `id`), conteneur `state` en `config false`) ;
//!   conteneur racine `common` ;
//! - module `aut` : racines `common` (même nom que celle de `example`) et `zone` (nom unique) ;
//! - module `ncs` : `devices/device[name]` (les équipements) ;
//! - schéma d'équipement (module `eq`) : `interfaces/interface[name]`.
//!
//! Écarts avec la spec WP418T, tous motivés dans le rapport `agentwork/reports/wp418t.md` :
//! - le mot `example` des lignes d'exemple est un conteneur racine du module `example` (chemin
//!   `/example:example/top/...`) : `example` est aussi un préfixe de `exit`, la correspondance exacte doit gagner ;
//! - la liste `item` a une clé texte (`a`) ; les intervalles d'entiers portent sur la liste `port` ;
//! - le contrat n'a pas de type pour une action, une cible multiple, `display`, `tab`, `select`,
//!   `include -c`, une feuille à plusieurs valeurs, et `parse_line` ne reçoit pas la
//!   configuration (`*`, clés existantes) : ces cas sont testés par `is_ok` / `is_err` seulement.

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    use nos_data::path::DataPath;
    use nos_north::cli_interactive::analysis::{
        CliCommand, CliContext, AnalysisError, OutputFilter, ProposalKind, ModeCli,
        Proposal, SourceShow, parse_line, complete_now, targeted_device,
    };
    use nos_north::tls::NorthboundTarget;
    use nos_store::engine::{DeviceId, CommitNumber};
    use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
    use proptest::prelude::{ProptestConfig, Strategy, any, prop, prop_assert, proptest};

    const YANG_EXAMPLE: &str = r#"
module ex {
  yang-version 1.1;
  namespace "urn:test:ex";
  prefix ex;

  container ex {
    description "Racine de l'exemple.";
    container top {
      description "Conteneur principal.";
      leaf name { type string; description "Nom du top. Deuxième phrase ignorée."; }
      leaf note { type string; description "Note libre."; }
      leaf description { type string; description "Texte libre."; }
      leaf actif { type empty; description "Drapeau d'activité."; }
      leaf verbeux { type boolean; description "Mode bavard."; }
      leaf priorite { type uint8; description "Priorité de 0 à 255."; }
      leaf mode {
        type enumeration { enum normal; enum maintenance; enum arret; }
        description "Mode de marche.";
      }
      leaf-list tags { type string; description "Étiquettes."; }
      choice adresse {
        leaf ip { type string; description "Adresse IP."; }
        leaf hote { type string; description "Nom d'hôte."; }
      }
      list item {
        key "nom";
        description "Éléments nommés.";
        leaf nom { type string; description "Nom de l'élément."; }
        leaf mtu { type uint16; description "Taille maximale."; }
        leaf actif { type empty; description "Actif."; }
        leaf description { type string; description "Texte libre."; }
        action redemarrer {
          description "Redémarre l'élément.";
          input { leaf delai { type uint8; description "Délai en secondes."; } }
          output { leaf accepte { type boolean; } }
        }
      }
      list lien {
        key "de vers";
        description "Liens entre deux éléments.";
        leaf de { type string; description "Origine."; }
        leaf vers { type string; description "Destination."; }
        leaf cout { type uint32; description "Coût."; }
      }
      list port {
        key "id";
        description "Ports numérotés.";
        leaf id { type uint32; description "Numéro."; }
        leaf mtu { type uint16; description "Taille maximale."; }
      }
      container etat {
        config false;
        description "État opérationnel.";
        leaf compteur { type uint32; description "Compteur."; }
      }
    }
  }
  container commun {
    description "Racine partagée (module ex).";
    leaf v1 { type string; description "Valeur 1."; }
  }
}
"#;

    const YANG_AUT: &str = r#"
module aut {
  yang-version 1.1;
  namespace "urn:test:aut";
  prefix aut;

  container commun {
    description "Racine partagée (module aut).";
    leaf v2 { type string; description "Valeur 2."; }
  }
  container zone {
    description "Zone unique.";
    leaf x { type uint8; description "Valeur x."; }
  }
}
"#;

    const YANG_NCS: &str = r#"
module ncs {
  yang-version 1.1;
  namespace "urn:test:ncs";
  prefix ncs;

  container devices {
    description "Équipements.";
    list device {
      key "name";
      description "Un équipement.";
      leaf name { type string; description "Nom de l'équipement."; }
      leaf comment { type string; description "Commentaire."; }
    }
  }
}
"#;

    const YANG_DEV: &str = r#"
module eq {
  yang-version 1.1;
  namespace "urn:test:eq";
  prefix eq;

  container interfaces {
    description "Interfaces.";
    list interface {
      key "name";
      description "Une interface.";
      leaf name { type string; description "Nom."; }
      leaf mtu { type uint16; description "Taille maximale."; }
    }
  }
}
"#;

    /// Schéma du serveur (modules `example`, `aut`, `ncs`).
    fn server() -> &'static YangContext {
        static S: OnceLock<YangContext> = OnceLock::new();
        S.get_or_init(|| {
            ContextBuilder::new()
                .add_module_text(YANG_EXAMPLE, FormatSource::Yang)
                .and_then(|b| b.add_module_text(YANG_AUT, FormatSource::Yang))
                .and_then(|b| b.add_module_text(YANG_NCS, FormatSource::Yang))
                .and_then(ContextBuilder::compile)
                .expect("schéma d'exemple du serveur")
        })
    }

    /// Schéma d'un équipement (module `eq`).
    fn device() -> &'static YangContext {
        static S: OnceLock<YangContext> = OnceLock::new();
        S.get_or_init(|| {
            ContextBuilder::new()
                .add_module_text(YANG_DEV, FormatSource::Yang)
                .and_then(ContextBuilder::compile)
                .expect("schéma d'exemple de l'équipement")
        })
    }

    fn cfg() -> CliContext {
        CliContext {
            mode: ModeCli::Configuration,
            position: None,
        }
    }

    fn op() -> CliContext {
        CliContext::new()
    }

    /// Chemin normalisé du serveur (par la résolution M2 du schéma).
    fn server_path(text: &str) -> DataPath {
        DataPath::parse(text)
            .and_then(|c| c.resolve(server()).map(|(n, _)| n))
            .expect("chemin d'exemple du serveur")
    }

    fn target(text: &str) -> NorthboundTarget {
        NorthboundTarget::Server(server_path(text))
    }

    fn id(text: &str) -> DeviceId {
        DeviceId::new(text).expect("identifiant d'exemple")
    }

    fn analysis(line: &str, ctx: &CliContext) -> Result<CliCommand, AnalysisError> {
        parse_line(line, ctx, server(), None)
    }

    fn ok(line: &str, ctx: &CliContext) -> CliCommand {
        match analysis(line, ctx) {
            Ok(c) => c,
            Err(e) => panic!("la ligne {line:?} devrait être acceptée : {e}"),
        }
    }

    fn err(line: &str, ctx: &CliContext) -> AnalysisError {
        match analysis(line, ctx) {
            Err(e) => e,
            Ok(c) => panic!("la ligne {line:?} devrait être refusée, obtenu {c:?}"),
        }
    }

    fn define(path: &str, value: Option<&str>) -> CliCommand {
        CliCommand::Define {
            target: target(path),
            value: value.map(str::to_owned),
        }
    }

    /// `(source, target, filters)` d'un `show`.
    fn show(c: &CliCommand) -> (SourceShow, Option<NorthboundTarget>, Vec<OutputFilter>) {
        match c {
            CliCommand::Show {
                source,
                target,
                filters,
                ..
            } => (*source, target.clone(), filters.clone()),
            other => panic!("un show était attendu, obtenu {other:?}"),
        }
    }

    fn filters(line: &str) -> Vec<OutputFilter> {
        show(&ok(line, &op())).2
    }

    /// Chemin et valeur écrits par un `Define`, sur un seul texte (le contrat ne fixe pas si la
    /// valeur d'une `leaf-list` est dans le chemin ou dans la valeur).
    fn written(c: &CliCommand) -> String {
        match c {
            CliCommand::Define { target, value } => {
                format!("{} {}", target.path(), value.clone().unwrap_or_default())
            }
            other => panic!("un Definir était attendu, obtenu {other:?}"),
        }
    }

    fn texts(proposals: &[Proposal]) -> Vec<String> {
        proposals.iter().map(|p| p.text.clone()).collect()
    }

    fn words(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    fn propose(line: &str, ctx: &CliContext) -> Vec<Proposal> {
        complete_now(line, ctx, server(), None)
    }

    /// Texte des propositions et de leur aide, en minuscules (pour y chercher le type attendu).
    fn complete_text(proposals: &[Proposal]) -> String {
        proposals
            .iter()
            .map(|x| format!("{} {}", x.text, x.help.clone().unwrap_or_default()))
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase()
    }

    fn is_sorted(v: &[String]) -> bool {
        v.windows(2).all(|w| w[0] <= w[1])
    }

    const BOUND: Duration = Duration::from_secs(5);

    // ------------------------------------------------------------------ analyse, configuration

    #[test]
    fn parse_leaf_assignment() {
        // exigence: NSO-CLI-CONFIG-01
        assert_eq!(
            ok("ex top name R1", &cfg()),
            define("/ex:ex/top/name", Some("R1"))
        );
        // Les espaces multiples entre les mots n'ont aucun effet.
        assert_eq!(
            ok("  ex   top  name   R1  ", &cfg()),
            define("/ex:ex/top/name", Some("R1"))
        );
        // Un mot de plus que la feuille n'en prend est une erreur au mot en trop.
        let e = err("ex top name R1 R2", &cfg());
        assert_eq!(e.position, "ex top name R1 ".len());
    }

    #[test]
    fn parse_list_one_key() {
        // exigence: NSO-CLI-CONFIG-01
        assert_eq!(
            ok("ex top item a mtu 1500", &cfg()),
            define("/ex:ex/top/item[nom='a']/mtu", Some("1500"))
        );
        // La clé est lue après le nom de la liste, pas après la feuille.
        assert_eq!(
            ok("ex top item b mtu 1400", &cfg()),
            define("/ex:ex/top/item[nom='b']/mtu", Some("1400"))
        );
    }

    #[test]
    fn parse_list_two_keys() {
        // exigence: NSO-CLI-CONFIG-01
        assert_eq!(
            ok("ex top lien a b cout 5", &cfg()),
            define("/ex:ex/top/lien[de='a'][vers='b']/cout", Some("5"))
        );
        // L'ordre des clés est celui de `key` : (a, b) et (b, a) sont deux entrées distinctes.
        assert_eq!(
            ok("ex top lien b a cout 5", &cfg()),
            define("/ex:ex/top/lien[de='b'][vers='a']/cout", Some("5"))
        );
        // Une seule clé sur deux : erreur (il manque la seconde clé en fin de ligne).
        let e = err("ex top lien a", &cfg());
        assert!(e.position <= "ex top lien a".len());
    }

    #[test]
    fn parse_list_entry_in_sub_mode() {
        // exigence: NSO-CLI-CONFIG-13
        assert_eq!(
            ok("ex top item a", &cfg()),
            define("/ex:ex/top/item[nom='a']", None)
        );
        assert_eq!(
            ok("ex top lien a b", &cfg()),
            define("/ex:ex/top/lien[de='a'][vers='b']", None)
        );
        // Un conteneur seul : entrée dans le conteneur, sans valeur.
        assert_eq!(ok("ex top", &cfg()), define("/ex:ex/top", None));
    }

    #[test]
    fn parse_deletion_no() {
        // exigence: NSO-CLI-CONFIG-13
        assert_eq!(
            ok("no ex top item a", &cfg()),
            CliCommand::Delete {
                target: target("/ex:ex/top/item[nom='a']")
            }
        );
        assert_eq!(
            ok("no ex top name", &cfg()),
            CliCommand::Delete {
                target: target("/ex:ex/top/name")
            }
        );
        // `no` seul : erreur.
        assert!(analysis("no", &cfg()).is_err());
    }

    #[test]
    fn parse_leaf_list() {
        // exigence: NSO-CLI-CONFIG-01
        // Une valeur : elle apparaît dans le chemin (`tags[.='rouge']`) ou dans la valeur.
        let sole = ok("ex top tags rouge", &cfg());
        assert!(written(&sole).contains("rouge"), "{}", written(&sole));
        // Deux valeurs entre crochets : acceptées. Le contrat n'a pas de forme pour plusieurs
        // valeurs : seul `Ok` est vérifié (voir le rapport).
        assert!(analysis("ex top tags [ rouge vert ]", &cfg()).is_ok());
        assert!(analysis("ex top tags [rouge vert]", &cfg()).is_ok());
    }

    #[test]
    fn parse_leaf_empty() {
        // exigence: NSO-CLI-CONFIG-01
        assert_eq!(
            ok("ex top actif", &cfg()),
            define("/ex:ex/top/actif", None)
        );
        // Une valeur après une feuille `empty` : refusée, au mot en trop.
        let e = err("ex top actif oui", &cfg());
        assert_eq!(e.position, "ex top actif ".len());
        // Dans une entrée de liste aussi.
        assert_eq!(
            ok("ex top item a actif", &cfg()),
            define("/ex:ex/top/item[nom='a']/actif", None)
        );
    }

    #[test]
    fn parse_unknown_enum_position() {
        // exigence: NSO-CLI-CONFIG-01
        let line = "ex top mode bleu";
        let e = err(line, &cfg());
        assert_eq!(e.position, line.find("bleu").expect("mot"));
        assert!(is_sorted(&e.expected_all), "{:?}", e.expected_all);
        for v in ["arret", "maintenance", "normal"] {
            assert!(
                e.expected_all.iter().any(|a| a == v),
                "{v} absent : {:?}",
                e.expected_all
            );
        }
        // Une valeur valide passe.
        assert_eq!(
            ok("ex top mode maintenance", &cfg()),
            define("/ex:ex/top/mode", Some("maintenance"))
        );
    }

    #[test]
    fn parse_position_out_of_range() {
        // exigence: NSO-CLI-CONFIG-01
        let line = "ex top priorite 300";
        let e = err(line, &cfg());
        assert_eq!(e.position, line.find("300").expect("mot"));
        let e = err("ex top priorite -1", &cfg());
        assert_eq!(e.position, "ex top priorite ".len());
        let e = err("ex top priorite abc", &cfg());
        assert_eq!(e.position, "ex top priorite ".len());
        assert_eq!(
            ok("ex top priorite 255", &cfg()),
            define("/ex:ex/top/priorite", Some("255"))
        );
        assert_eq!(
            ok("ex top priorite 0", &cfg()),
            define("/ex:ex/top/priorite", Some("0"))
        );
    }

    #[test]
    fn parse_unknown_word_position() {
        // exigence: NSO-CLI-CONFIG-01
        let line = "ex top inconnu";
        let e = err(line, &cfg());
        assert_eq!(e.position, line.find("inconnu").expect("mot"));
        assert!(is_sorted(&e.expected_all), "{:?}", e.expected_all);
        assert!(e.expected_all.iter().any(|a| a == "name"), "{:?}", e.expected_all);
        // Mot inconnu dès le premier mot.
        let e = err("zzz top", &cfg());
        assert_eq!(e.position, 0);
        // Mot inconnu après une clé de liste.
        let line = "ex top item a bidule 1";
        let e = err(line, &cfg());
        assert_eq!(e.position, line.find("bidule").expect("mot"));
    }

    #[test]
    fn parse_unique_and_ambiguous_abbreviation() {
        // exigence: NSO-CLI-COMPLETION-01
        // Abréviations uniques : comme la forme complète.
        assert_eq!(ok("ex to na R1", &cfg()), ok("ex top name R1", &cfg()));
        assert_eq!(
            ok("ex top it a mt 1500", &cfg()),
            ok("ex top item a mtu 1500", &cfg())
        );
        // `n` : `name` et `note` commencent par `n`.
        let e = err("ex top n R1", &cfg());
        assert_eq!(e.position, "ex top ".len());
        assert!(is_sorted(&e.expected_all), "{:?}", e.expected_all);
        assert!(e.expected_all.iter().any(|a| a == "name"), "{:?}", e.expected_all);
        assert!(e.expected_all.iter().any(|a| a == "note"), "{:?}", e.expected_all);
        assert!(!e.expected_all.iter().any(|a| a == "item"), "{:?}", e.expected_all);
        // `p` : `port` et `priorite`.
        let e = err("ex top p 5", &cfg());
        assert!(e.expected_all.iter().any(|a| a == "port"), "{:?}", e.expected_all);
        assert!(
            e.expected_all.iter().any(|a| a == "priorite"),
            "{:?}",
            e.expected_all
        );
        // Un mot exact gagne sur un préfixe plus long : `example` est aussi un préfixe de `exit`.
        assert_eq!(
            ok("ex top name R1", &cfg()),
            define("/ex:ex/top/name", Some("R1"))
        );
        assert_eq!(ok("exit", &cfg()), CliCommand::Exit);
    }

    #[test]
    fn parse_node_other_module() {
        // exigence: NSO-CLI-MODE-01
        // `zone` n'existe que dans `aut` : nom simple.
        assert_eq!(ok("zone x 5", &cfg()), define("/aut:zone/x", Some("5")));
        // `common` existe dans `example` et dans `aut` : ambigu sans préfixe, avec les deux formes
        // préfixées parmi les mots permis.
        let e = err("commun v1 a", &cfg());
        assert_eq!(e.position, 0);
        assert!(
            e.expected_all.iter().any(|a| a == "ex:commun"),
            "{:?}",
            e.expected_all
        );
        assert!(
            e.expected_all.iter().any(|a| a == "aut:commun"),
            "{:?}",
            e.expected_all
        );
        // Avec le préfixe : accepté.
        assert_eq!(
            ok("ex:commun v1 a", &cfg()),
            define("/ex:commun/v1", Some("a"))
        );
        assert_eq!(
            ok("aut:commun v2 b", &cfg()),
            define("/aut:commun/v2", Some("b"))
        );
        // Un préfixe de module inconnu : erreur au premier mot.
        let e = err("zzz:commun v1 a", &cfg());
        assert_eq!(e.position, 0);
    }

    #[test]
    fn parse_config_false_refused() {
        // exigence: NSO-CLI-MODE-04
        let line = "ex top etat compteur 3";
        let e = err(line, &cfg());
        assert_eq!(e.position, line.find("etat").expect("mot"));
        // Le conteneur seul est refusé aussi, et la suppression de donnée d'état également.
        assert!(analysis("ex top etat", &cfg()).is_err());
        assert!(analysis("no ex top etat", &cfg()).is_err());
    }

    #[test]
    fn parse_current_position() {
        // exigence: NSO-CLI-MODE-08
        let in_item = CliContext {
            mode: ModeCli::Configuration,
            position: Some(target("/ex:ex/top/item[nom='a']")),
        };
        assert_eq!(
            ok("mtu 1400", &in_item),
            define("/ex:ex/top/item[nom='a']/mtu", Some("1400"))
        );
        assert_eq!(
            ok("no mtu", &in_item),
            CliCommand::Delete {
                target: target("/ex:ex/top/item[nom='a']/mtu")
            }
        );
        // Un nœud d'un autre parent n'existe pas à cette position.
        let e = err("name R1", &in_item);
        assert_eq!(e.position, 0);
        // Depuis la racine, le même mot n'existe pas non plus : il faut le chemin complet.
        assert!(analysis("mtu 1400", &cfg()).is_err());
        // Dans le conteneur `top`.
        let in_top = CliContext {
            mode: ModeCli::Configuration,
            position: Some(target("/ex:ex/top")),
        };
        assert_eq!(
            ok("item a mtu 1400", &in_top),
            define("/ex:ex/top/item[nom='a']/mtu", Some("1400"))
        );
        // `top` et `up` gardent leur sens de commande intégrée.
        assert_eq!(ok("top", &in_item), CliCommand::Root);
        assert_eq!(ok("up", &in_item), CliCommand::Mount);
    }

    #[test]
    fn parse_integrated_configuration_commands() {
        // exigence: NSO-CLI-MODE-03, NSO-CLI-MODE-07, NSO-CLI-MODE-08, NSO-CLI-CONFIG-03, NSO-CLI-CONFIG-05, NSO-CLI-CONFIG-08, NSO-CLI-AFFICHAGE-04
        let c = cfg();
        assert_eq!(
            ok("commit", &c),
            CliCommand::Commit {
                confirmed: None,
                comment: None,
                label: None,
                without_effect: false
            }
        );
        assert_eq!(
            ok("commit dry-run", &c),
            CliCommand::Commit {
                confirmed: None,
                comment: None,
                label: None,
                without_effect: true
            }
        );
        assert_eq!(
            ok("commit confirmed 5", &c),
            CliCommand::Commit {
                confirmed: Some(5),
                comment: None,
                label: None,
                without_effect: false
            }
        );
        assert!(matches!(
            ok("commit confirmed", &c),
            CliCommand::Commit {
                confirmed: Some(_),
                ..
            }
        ));
        assert_eq!(
            ok("commit comment \"bon travail\" label l1", &c),
            CliCommand::Commit {
                confirmed: None,
                comment: Some("bon travail".to_owned()),
                label: Some("l1".to_owned()),
                without_effect: false
            }
        );
        // `commit check` et `validate` : validation sans publication.
        assert_eq!(ok("commit check", &c), CliCommand::Validate);
        assert_eq!(ok("validate", &c), CliCommand::Validate);
        // `abort` et `revert` : abandon des changements non commités.
        assert_eq!(ok("abort", &c), CliCommand::Abandon);
        assert_eq!(ok("revert", &c), CliCommand::Abandon);
        // Navigation.
        assert_eq!(ok("top", &c), CliCommand::Root);
        assert_eq!(ok("up", &c), CliCommand::Mount);
        assert_eq!(ok("exit", &c), CliCommand::Exit);
        assert_eq!(ok("end", &c), CliCommand::Exit);
        assert_eq!(
            ok("rollback configuration 3", &c),
            CliCommand::Back(CommitNumber(3))
        );
        // `show` en mode configuration affiche `candidate`.
        let (source, path, f) = show(&ok("show configuration", &c));
        assert_eq!((source, path, f), (SourceShow::Candidate, None, vec![]));
        let (source, path, _) = show(&ok("show full-configuration", &c));
        assert_eq!((source, path), (SourceShow::Candidate, None));
        let (source, path, _) = show(&ok("show full-configuration ex top", &c));
        assert_eq!(
            (source, path),
            (SourceShow::Candidate, Some(target("/ex:ex/top")))
        );
        // `do` : la commande opérationnelle, analysée comme en mode opérationnel.
        assert_eq!(
            ok("do show running-config", &c),
            ok("show running-config", &op())
        );
        // Une commande qui n'existe pas dans ce mode.
        assert!(analysis("configure", &c).is_err());
        // Une commande mal formée.
        assert!(analysis("commit confirmed abc", &c).is_err());
        assert!(analysis("rollback configuration x", &c).is_err());
    }

    // ------------------------------------------------------------------ analyse, opérationnel

    #[test]
    fn parse_operational_mode() {
        // exigence: NSO-CLI-MODE-02, NSO-CLI-MODE-03, NSO-CLI-MODE-07
        let o = op();
        assert_eq!(ok("configure", &o), CliCommand::Configure);
        assert_eq!(ok("conf", &o), CliCommand::Configure);
        assert_eq!(ok("", &o), CliCommand::Empty);
        assert_eq!(ok("   ", &o), CliCommand::Empty);
        let (source, path, f) = show(&ok("show running-config", &o));
        assert_eq!((source, path, f), (SourceShow::Running, None, vec![]));
        let (source, path, _) = show(&ok("show running-config ex top", &o));
        assert_eq!(
            (source, path),
            (SourceShow::Running, Some(target("/ex:ex/top")))
        );
        let (source, path, _) = show(&ok("show configuration", &o));
        assert_eq!((source, path), (SourceShow::Running, None));
        let (source, _, _) = show(&ok("show configuration commit changes", &o));
        assert_eq!(source, SourceShow::Differences);
        match ok("show history 5", &o) {
            CliCommand::Show { source, limit, .. } => {
                assert_eq!((source, limit), (SourceShow::History, Some(5)));
            }
            other => panic!("un show était attendu : {other:?}"),
        }
        assert_eq!(ok("exit", &o), CliCommand::Exit);
        assert_eq!(ok("quit", &o), CliCommand::Exit);
        assert_eq!(ok("?", &o), CliCommand::Help);
        assert_eq!(ok("help", &o), CliCommand::Help);
        // Les commandes de configuration n'existent pas en mode opérationnel.
        let e = err("commit", &o);
        assert_eq!(e.position, 0);
        assert!(analysis("abort", &o).is_err());
        assert!(analysis("validate", &o).is_err());
        assert!(analysis("show history x", &o).is_err());
    }

    #[test]
    fn parse_show_state() {
        // exigence: NSO-CLI-MODE-05
        let (_, path, _) = show(&ok("show ex top etat", &op()));
        assert_eq!(path, Some(target("/ex:ex/top/etat")));
        let (_, path, _) = show(&ok("show ex top etat compteur", &op()));
        assert_eq!(path, Some(target("/ex:ex/top/etat/compteur")));
        // Un nœud de configuration se montre aussi.
        let (_, path, _) = show(&ok("show ex top item a", &op()));
        assert_eq!(path, Some(target("/ex:ex/top/item[nom='a']")));
        // Un nœud qui n'existe pas : erreur à ce mot.
        let line = "show ex top bidule";
        assert_eq!(
            err(line, &op()).position,
            line.find("bidule").expect("mot")
        );
    }

    #[test]
    fn parse_yang_action() {
        // exigence: NSO-CLI-COMMANDE-10
        // Le contrat n'a pas de variante pour l'appel d'une action : seul `Ok` est vérifié.
        assert!(analysis("ex top item a redemarrer delai 5", &op()).is_ok());
        assert!(analysis("ex top item a redemarrer", &op()).is_ok());
        // L'entrée de l'action est validée par son type (`uint8`), à la position de la valeur.
        let line = "ex top item a redemarrer delai 300";
        let e = err(line, &op());
        assert_eq!(e.position, line.find("300").expect("mot"));
        // Une entrée inconnue.
        let line = "ex top item a redemarrer bidule 1";
        let e = err(line, &op());
        assert_eq!(e.position, line.find("bidule").expect("mot"));
        // Une action sur une entrée sans clé : erreur.
        assert!(analysis("ex top item redemarrer", &op()).is_err());
    }

    #[test]
    fn parse_assignment_refused_in_operational() {
        // exigence: NSO-CLI-MODE-04
        let line = "ex top name R1";
        let e = err(line, &op());
        assert!(e.position <= line.len());
        assert!(analysis("no ex top name", &op()).is_err());
        // La même ligne passe en mode configuration.
        assert!(analysis(line, &cfg()).is_ok());
    }

    // ------------------------------------------------------------------ guillemets, commentaires

    #[test]
    fn parse_quotes() {
        // exigence: NSO-CLI-COMPLETION-05, NSO-CLI-ECHAPPEMENT-01
        assert_eq!(
            ok("ex top description \"deux mots\"", &cfg()),
            define("/ex:ex/top/description", Some("deux mots"))
        );
        // Les espaces multiples dans les guillemets sont conservés.
        assert_eq!(
            ok("ex top description \"a   b\"", &cfg()),
            define("/ex:ex/top/description", Some("a   b"))
        );
        // Guillemets simples.
        assert_eq!(
            ok("ex top description 'deux mots'", &cfg()),
            define("/ex:ex/top/description", Some("deux mots"))
        );
        // Chaîne vide.
        assert_eq!(
            ok("ex top description \"\"", &cfg()),
            define("/ex:ex/top/description", Some(""))
        );
        // `|` dans une chaîne n'est pas un tube.
        assert_eq!(
            ok("ex top description \"a | count\"", &cfg()),
            define("/ex:ex/top/description", Some("a | count"))
        );
    }

    #[test]
    fn parse_escaped_space() {
        // exigence: NSO-CLI-COMPLETION-05
        assert_eq!(
            ok("ex top description deux\\ mots", &cfg()),
            define("/ex:ex/top/description", Some("deux mots"))
        );
        assert_eq!(
            ok("ex top description deux\\ mots", &cfg()),
            ok("ex top description \"deux mots\"", &cfg())
        );
    }

    #[test]
    fn parse_unclosed_quote() {
        // exigence: NSO-CLI-ECHAPPEMENT-01
        let t = Instant::now();
        let line = "ex top description \"deux mots";
        let e = err(line, &cfg());
        assert!(e.position <= line.len());
        assert!(analysis("ex top description 'deux", &cfg()).is_err());
        assert!(analysis("\"", &cfg()).is_err());
        assert!(analysis("\"", &op()).is_err());
        assert!(t.elapsed() < BOUND);
    }

    #[test]
    fn parse_comment_exclamation_point() {
        // exigence: NSO-CLI-ANNOTATION-01
        assert_eq!(ok("! une remarque", &cfg()), CliCommand::Empty);
        assert_eq!(ok("!", &cfg()), CliCommand::Empty);
        assert_eq!(ok("! ex top name R1", &cfg()), CliCommand::Empty);
        assert_eq!(ok("! une remarque", &op()), CliCommand::Empty);
        // Le texte après `!` hors guillemets est ignoré.
        assert_eq!(
            ok("ex top name R1 ! ceci est ignoré {[|", &cfg()),
            define("/ex:ex/top/name", Some("R1"))
        );
        // Dans des guillemets, `!` est un caractère comme un autre.
        assert_eq!(
            ok("ex top description \"a ! b\"", &cfg()),
            define("/ex:ex/top/description", Some("a ! b"))
        );
    }

    #[test]
    fn parse_escaped_quote() {
        // exigence: NSO-CLI-ECHAPPEMENT-02
        assert_eq!(
            ok("ex top description \"dit \\\"oui\\\"\"", &cfg()),
            define("/ex:ex/top/description", Some("dit \"oui\""))
        );
        // Une barre oblique inverse échappée.
        assert_eq!(
            ok("ex top description \"a\\\\b\"", &cfg()),
            define("/ex:ex/top/description", Some("a\\b"))
        );
    }

    #[test]
    fn parse_comment_slash_star() {
        // exigence: NSO-CLI-ANNOTATION-02
        assert_eq!(
            ok("ex top /* une note */ name R1", &cfg()),
            define("/ex:ex/top/name", Some("R1"))
        );
        assert_eq!(
            ok("ex /* a */ top /* b */ name R1", &cfg()),
            define("/ex:ex/top/name", Some("R1"))
        );
        // Non fermé : erreur, sans blocage.
        let t = Instant::now();
        let line = "ex top /* jamais fermé name R1";
        let e = err(line, &cfg());
        assert!(e.position <= line.len());
        assert!(t.elapsed() < BOUND);
        // Dans des guillemets, `/*` est du texte.
        assert_eq!(
            ok("ex top description \"a /* b\"", &cfg()),
            define("/ex:ex/top/description", Some("a /* b"))
        );
    }

    #[test]
    fn parse_octal() {
        // exigence: NSO-CLI-ECHAPPEMENT-04
        assert_eq!(
            ok("ex top description \\123", &cfg()),
            define("/ex:ex/top/description", Some("S"))
        );
        assert_eq!(
            ok("ex top description \"a\\101b\"", &cfg()),
            define("/ex:ex/top/description", Some("aAb"))
        );
        // Moins de trois chiffres : refusé, sans panique.
        assert!(analysis("ex top description \\12", &cfg()).is_err());
    }

    #[test]
    fn parse_line_cut_by_backslash() {
        // exigence: NSO-CLI-COMPLETION-04
        assert_eq!(
            ok("ex top \\\n  name R1", &cfg()),
            define("/ex:ex/top/name", Some("R1"))
        );
        assert_eq!(
            ok("ex top name \\\nR1", &cfg()),
            define("/ex:ex/top/name", Some("R1"))
        );
    }

    // ------------------------------------------------------------------ filtres de sortie

    #[test]
    fn filters_count_include_exclude_display() {
        // exigence: NSO-CLI-PIPE-03, NSO-CLI-PIPE-04, NSO-CLI-AFFICHAGE-08
        assert_eq!(
            filters("show running-config | count"),
            vec![OutputFilter::Tally]
        );
        assert_eq!(
            filters("show running-config | include mtu"),
            vec![OutputFilter::Include("mtu".to_owned())]
        );
        assert_eq!(
            filters("show running-config | exclude mtu"),
            vec![OutputFilter::Exclude("mtu".to_owned())]
        );
        assert_eq!(
            filters("show running-config | nomore"),
            vec![OutputFilter::WithoutPagination]
        );
        // `show` garde sa cible et sa source avec un filtre.
        let (source, path, _) = show(&ok("show running-config ex top | count", &op()));
        assert_eq!(
            (source, path),
            (SourceShow::Running, Some(target("/ex:ex/top")))
        );
        // `display` : cinq formats. Le contrat n'a pas de variante pour ce filtre : `Ok` seulement.
        for format in ["json", "xml", "keypath", "xpath", "curly-braces"] {
            let line = format!("show running-config | display {format}");
            assert!(analysis(&line, &op()).is_ok(), "{line}");
        }
        assert!(analysis("show running-config | display bidule", &op()).is_err());
        assert!(analysis("show running-config | display", &op()).is_err());
        // `include` sans texte : erreur.
        assert!(analysis("show running-config | include", &op()).is_err());
        assert!(analysis("show running-config | exclude", &op()).is_err());
    }

    #[test]
    fn chained_filters() {
        // exigence: NSO-CLI-PIPE-02
        assert_eq!(
            filters("show running-config | include a | count"),
            vec![OutputFilter::Include("a".to_owned()), OutputFilter::Tally]
        );
        assert_eq!(
            filters("show running-config | exclude a | include b | nomore"),
            vec![
                OutputFilter::Exclude("a".to_owned()),
                OutputFilter::Include("b".to_owned()),
                OutputFilter::WithoutPagination
            ]
        );
        // Un tube vide au milieu : erreur.
        assert!(analysis("show running-config | include a | | count", &op()).is_err());
    }

    #[test]
    fn filter_unknown_error() {
        // exigence: NSO-CLI-PIPE-01
        let line = "show running-config | bidule";
        let e = err(line, &op());
        assert_eq!(e.position, line.find("bidule").expect("mot"));
        assert!(is_sorted(&e.expected_all), "{:?}", e.expected_all);
        assert!(e.expected_all.iter().any(|a| a == "count"), "{:?}", e.expected_all);
        assert!(
            e.expected_all.iter().any(|a| a == "include"),
            "{:?}",
            e.expected_all
        );
        // Rien après le tube : erreur.
        assert!(analysis("show running-config |", &op()).is_err());
        assert!(analysis("show running-config | ", &op()).is_err());
        // Un filtre se tape en entier ou en abréviation unique : `cou` vaut `count`.
        assert_eq!(
            filters("show running-config | cou"),
            vec![OutputFilter::Tally]
        );
    }

    #[test]
    fn filter_include_context() {
        // exigence: NSO-CLI-PIPE-05
        // Le contrat n'a pas de forme pour le contexte : seul `Ok` / `Err` est vérifié.
        assert!(analysis("show running-config | include -c 1 mtu", &op()).is_ok());
        assert!(analysis("show running-config | include -c 0 mtu", &op()).is_ok());
        assert!(analysis("show running-config | include -c x mtu", &op()).is_err());
        assert!(analysis("show running-config | include -c 1", &op()).is_err());
    }

    #[test]
    fn filter_tab() {
        // exigence: NSO-CLI-PIPE-06, NSO-CLI-AFFICHAGE-03
        // Sur une liste : accepté.
        assert!(analysis("show running-config ex top item | tab", &op()).is_ok());
        assert!(analysis("show running-config ex top port | tab", &op()).is_ok());
        // Sur un élément imbriqué (conteneur) : refusé, le tableau ne convient qu'aux listes.
        let e = err("show running-config ex top | tab", &op());
        assert!(e.position <= "show running-config ex top | tab".len());
        assert!(analysis("show running-config ex top name | tab", &op()).is_err());
    }

    #[test]
    fn filters_select_and_deselect() {
        // exigence: NSO-CLI-AFFICHAGE-07, NSO-CLI-PIPE-02
        assert!(
            analysis(
                "show running-config ex top item | select mtu | select actif",
                &op()
            )
            .is_ok()
        );
        assert!(analysis("show running-config ex top item | de-select mtu", &op()).is_ok());
        // `select` sans champ : erreur.
        assert!(analysis("show running-config ex top item | select", &op()).is_err());
        // `select` après autre chose qu'un `show` : erreur.
        let line = "commit dry-run | select mtu";
        let e = err(line, &cfg());
        assert!(e.position <= line.len());
        assert!(analysis("commit dry-run | de-select mtu", &cfg()).is_err());
    }

    #[test]
    fn filter_regular_expressions() {
        // exigence: NSO-CLI-PIPE-08
        // Les motifs sont gardés tels quels dans le filtre (le texte du motif ne change pas).
        for pattern in ["a+", "a*b", "ab?c", "(ab)+c", "(a|b)c"] {
            let line = format!("show running-config | include \"{pattern}\"");
            assert_eq!(
                filters(&line),
                vec![OutputFilter::Include(pattern.to_owned())],
                "{line}"
            );
            let line = format!("show running-config | exclude \"{pattern}\"");
            assert_eq!(
                filters(&line),
                vec![OutputFilter::Exclude(pattern.to_owned())],
                "{line}"
            );
        }
        // `|` entre guillemets est l'alternance, pas un tube : un seul filtre.
        assert_eq!(filters("show running-config | include \"a|b\"").len(), 1);
        // Motif mal formé ou à retour arrière exponentiel : erreur ou accepté, mais en temps borné.
        for pattern in ["(a+)+b", "(a*)*b", "(a|a)*b", "(a", "a)", "[a", "*a", "a**"] {
            let t = Instant::now();
            let line = format!("show running-config | include \"{pattern}\"");
            let _ = analysis(&line, &op());
            assert!(t.elapsed() < BOUND, "{line} : trop long");
        }
        // Un motif long à analyser ne bloque pas non plus.
        let t = Instant::now();
        let long = format!("show running-config | include \"{}b\"", "(a+)+".repeat(200));
        let _ = analysis(&long, &op());
        assert!(t.elapsed() < BOUND);
    }

    #[test]
    fn filter_help_lists_targets() {
        // exigence: NSO-CLI-PIPE-01, NSO-CLI-PIPE-02
        // Après `show` : tous les tubes de J4.
        let after_show = texts(&propose("show running-config | ", &op()));
        assert_eq!(
            after_show,
            words(&[
                "count",
                "de-select",
                "display",
                "exclude",
                "include",
                "more",
                "nomore",
                "select",
                "tab"
            ])
        );
        // Dans une ligne de configuration autre que `show` : sans `select` ni `de-select`.
        let after_other = texts(&propose("commit dry-run | ", &cfg()));
        assert_eq!(
            after_other,
            words(&[
                "count", "display", "exclude", "include", "more", "nomore", "tab"
            ])
        );
        // Un préfixe ne garde que les tubes qui le portent.
        assert_eq!(
            texts(&propose("show running-config | de", &op())),
            words(&["de-select"])
        );
        assert_eq!(
            texts(&propose("show running-config | in", &op())),
            words(&["include"])
        );
    }

    // ------------------------------------------------------------------ intervalles

    #[test]
    fn interval_integers() {
        // exigence: NSO-CLI-INTERVALLE-01, NSO-CLI-INTERVALLE-02
        // Le contrat n'a pas de type pour plusieurs cibles : seul `Ok` est vérifié (voir le
        // rapport). La même ligne avec une clé simple rend bien une seule cible.
        assert_eq!(
            ok("ex top port 5 mtu 1400", &cfg()),
            define("/ex:ex/top/port[id='5']/mtu", Some("1400"))
        );
        assert!(analysis("ex top port 1..3,7 mtu 1400", &cfg()).is_ok());
        assert!(analysis("ex top port 1..3", &cfg()).is_ok());
        assert!(analysis("ex top port 2,4,6 mtu 1400", &cfg()).is_ok());
        assert!(analysis("ex top port 5..5 mtu 1400", &cfg()).is_ok());
        assert!(analysis("no ex top port 1..3,7", &cfg()).is_ok());
        assert!(analysis("show running-config ex top port 1..3", &op()).is_ok());
        // Une valeur hors du type de la clé (`uint32`) dans un intervalle : refusée.
        assert!(analysis("ex top port 1..3,-2 mtu 1400", &cfg()).is_err());
        assert!(analysis("ex top port 1..a mtu 1400", &cfg()).is_err());
        // La valeur d'une feuille est validée après l'intervalle.
        assert!(analysis("ex top port 1..3 mtu 70000", &cfg()).is_err());
    }

    #[test]
    fn interval_device_names() {
        // exigence: NSO-CLI-INTERVALLE-04
        assert!(analysis("show running-config devices device ce0..1,3", &op()).is_ok());
        assert!(analysis("show running-config devices device ce7", &op()).is_ok());
        assert!(analysis("show running-config devices device ce0..3", &op()).is_ok());
        // Intervalle inversé sur les noms.
        assert!(analysis("show running-config devices device ce3..1", &op()).is_err());
        // Une clé qui n'a pas le motif `lettres + count` : erreur.
        assert!(analysis("show running-config ex top item a..c", &op()).is_err());
        assert!(analysis("show running-config devices device r..x", &op()).is_err());
        // Des préfixes de lettres différents ne forment pas un intervalle.
        assert!(analysis("show running-config devices device ce0..pe3", &op()).is_err());
    }

    #[test]
    fn interval_invalid_and_bounded() {
        // exigence: NSO-CLI-INTERVALLE-01
        // Inversé, vide, ou mal formé.
        for line in [
            "ex top port 3..1 mtu 1",
            "ex top port 1.. mtu 1",
            "ex top port ..3 mtu 1",
            "ex top port 1,, mtu 1",
            "ex top port ,1 mtu 1",
            "ex top port 1...3 mtu 1",
            "ex top port 1..3..5 mtu 1",
        ] {
            let e = err(line, &cfg());
            assert!(e.position <= line.len(), "{line}");
        }
        // Borne de 100 000 éléments : 100 000 passe, 100 001 est refusé, sans énumération coûteuse.
        let t = Instant::now();
        assert!(analysis("ex top port 1..100000 mtu 1", &cfg()).is_ok());
        let e = err("ex top port 1..100001 mtu 1", &cfg());
        assert!(e.position <= "ex top port 1..100001 mtu 1".len());
        // Une borne géante ne fait ni dépasser la mémoire ni durer.
        assert!(analysis("ex top port 0..4294967295 mtu 1", &cfg()).is_err());
        assert!(analysis("ex top port 0..99999999999999999999999 mtu 1", &cfg()).is_err());
        // Deux intervalles dont la somme dépasse la borne.
        assert!(analysis("ex top port 1..60000,70000..130000 mtu 1", &cfg()).is_err());
        assert!(t.elapsed() < BOUND);
    }

    #[test]
    fn interval_command_with_multiple_targets() {
        // exigence: NSO-CLI-INTERVALLE-05
        // Une écriture sur un intervalle est une commande analysée (`Ok`) ; le contrat n'a pas de
        // type pour la liste des cibles (voir le rapport). La même écriture sur une seule instance
        // est bien un `Define`.
        assert!(matches!(
            ok("ex top port 5 mtu 1400", &cfg()),
            CliCommand::Define { .. }
        ));
        assert!(analysis("ex top port 1..3 mtu 1400", &cfg()).is_ok());
        // L'intervalle sur un sous-mode (entrée dans les instances) : accepté aussi.
        assert!(analysis("ex top port 1..3", &cfg()).is_ok());
        // En mode opérationnel, une écriture avec un intervalle reste refusée.
        assert!(analysis("ex top port 1..3 mtu 1400", &op()).is_err());
    }

    // ------------------------------------------------------------------ complétion et aide

    #[test]
    fn completion_prefix_unique() {
        // exigence: NSO-CLI-COMPLETION-01
        let p = propose("ex to", &cfg());
        assert_eq!(texts(&p), words(&["top"]));
        assert_eq!(p[0].kind, ProposalKind::Node);
        // `na` : `name` seul (`note` commence par `no`).
        assert_eq!(texts(&propose("ex top na", &cfg())), words(&["name"]));
        // Un préfixe qui ne porte aucun mot : aucune proposition.
        assert!(propose("ex top zzz", &cfg()).is_empty());
        // Un mot complet unique : lui-même.
        assert_eq!(texts(&propose("ex top", &cfg())), words(&["top"]));
        // Un préfixe ambigu : toutes les propositions qui le portent, triées, sans doublon.
        assert_eq!(
            texts(&propose("ex top n", &cfg())),
            words(&["name", "note"])
        );
        assert_eq!(
            texts(&propose("ex top p", &cfg())),
            words(&["port", "priorite"])
        );
    }

    #[test]
    fn completion_children_with_description() {
        // exigence: NSO-CLI-COMPLETION-01, NSO-CLI-COMPLETION-06
        let p = propose("ex top ", &cfg());
        assert_eq!(
            texts(&p),
            words(&[
                "actif",
                "description",
                "hote",
                "ip",
                "item",
                "lien",
                "mode",
                "name",
                "note",
                "port",
                "priorite",
                "tags",
                "verbeux"
            ])
        );
        for prop in &p {
            assert_eq!(prop.kind, ProposalKind::Node, "{}", prop.text);
            assert!(prop.help.is_some(), "{} sans aide", prop.text);
        }
        // La description est la première phrase de celle du modèle.
        let name = p.iter().find(|x| x.text == "name").expect("name");
        let help = name.help.clone().expect("aide");
        assert!(help.starts_with("Nom du top"), "{help}");
        assert!(!help.contains("Deuxième"), "{help}");
        let item = p.iter().find(|x| x.text == "item").expect("item");
        assert!(
            item.help
                .clone()
                .expect("aide")
                .starts_with("Éléments nommés")
        );
        // `state` (config false) n'est pas proposé en configuration, il l'est en `show`.
        assert!(!texts(&p).iter().any(|t| t == "etat"));
        let p = propose("show ex top ", &op());
        assert!(texts(&p).iter().any(|t| t == "etat"), "{:?}", texts(&p));
        assert!(texts(&p).iter().any(|t| t == "name"), "{:?}", texts(&p));
        // Les enfants d'un autre parent ne sont pas proposés.
        let p = texts(&propose("ex top item a ", &cfg()));
        assert!(p.iter().any(|t| t == "mtu"), "{p:?}");
        assert!(p.iter().any(|t| t == "description"), "{p:?}");
        assert!(!p.iter().any(|t| t == "name"), "{p:?}");
        assert!(!p.iter().any(|t| t == "cout"), "{p:?}");
        // Deux modules : un nom unique est simple, un nom partagé est préfixé.
        let root = texts(&propose("", &cfg()));
        assert!(root.iter().any(|t| t == "zone"), "{root:?}");
        assert!(root.iter().any(|t| t == "ex:commun"), "{root:?}");
        assert!(root.iter().any(|t| t == "aut:commun"), "{root:?}");
        assert!(!root.iter().any(|t| t == "commun"), "{root:?}");
    }

    #[test]
    fn completion_existing_keys() {
        // exigence: NSO-CLI-COMPLETION-01
        // `complete_now` ne reçoit pas la configuration : les clés existantes ne sont pas testables
        // avec le contrat actuel (voir le rapport). Ce qui l'est : après le nom d'une liste, on
        // attend une clé, donc aucun nœud enfant n'est proposé, et l'indication d'une clé à saisir
        // est présente.
        let p = propose("ex top item ", &cfg());
        assert!(!p.is_empty(), "aucune indication de clé");
        let t = texts(&p);
        assert!(!t.iter().any(|x| x == "mtu" || x == "description"), "{t:?}");
        // Même chose pour une liste à deux clés, avant la seconde clé.
        let p = propose("ex top lien a ", &cfg());
        assert!(!p.is_empty());
        assert!(!texts(&p).iter().any(|x| x == "cout"));
        // Une fois toutes les clés données, les enfants de l'entrée.
        let t = texts(&propose("ex top lien a b ", &cfg()));
        assert!(t.iter().any(|x| x == "cout"), "{t:?}");
    }

    #[test]
    fn completion_enum_and_boolean() {
        // exigence: NSO-CLI-COMPLETION-01
        let p = propose("ex top mode ", &cfg());
        assert_eq!(texts(&p), words(&["arret", "maintenance", "normal"]));
        assert!(p.iter().all(|x| x.kind == ProposalKind::DataValue));
        assert_eq!(
            texts(&propose("ex top mode ma", &cfg())),
            words(&["maintenance"])
        );
        let p = propose("ex top verbeux ", &cfg());
        assert_eq!(texts(&p), words(&["false", "true"]));
        assert!(p.iter().all(|x| x.kind == ProposalKind::DataValue));
        assert_eq!(
            texts(&propose("ex top verbeux t", &cfg())),
            words(&["true"])
        );
        // Une feuille `empty` n'attend rien après elle.
        assert!(propose("ex top actif ", &cfg()).is_empty());
    }

    #[test]
    fn completion_not_in_quotes() {
        // exigence: NSO-CLI-COMPLETION-02
        assert!(propose("ex top description \"ex to", &cfg()).is_empty());
        assert!(propose("ex top name \"", &cfg()).is_empty());
        assert!(propose("ex top description 'ex to", &cfg()).is_empty());
        // Même quand le texte entre guillemets ressemble à un mot de commande.
        assert!(propose("ex top description \"co", &op()).is_empty());
        assert!(propose("show \"run", &op()).is_empty());
    }

    #[test]
    fn help_question_mark() {
        // exigence: NSO-CLI-COMPLETION-06
        // `?` après `example top ` : la même liste que la complétion de `example top `.
        let list = propose("ex top ", &cfg());
        assert_eq!(propose("ex top ?", &cfg()), list);
        for prop in &list {
            assert!(prop.help.is_some(), "{} sans aide", prop.text);
        }
        // Quand une valeur est attendue, le type attendu est donné dans l'aide.
        let p = propose("ex top priorite ", &cfg());
        assert!(!p.is_empty(), "aucune aide pour une valeur attendue");
        let everything = complete_text(&p);
        assert!(everything.contains("uint8"), "type attendu absent : {everything}");
        let p = propose("ex top item a mtu ", &cfg());
        let everything = complete_text(&p);
        assert!(everything.contains("uint16"), "type attendu absent : {everything}");
    }

    #[test]
    fn completion_integrated_commands_operational() {
        // exigence: NSO-CLI-COMPLETION-01
        let p = propose("", &op());
        let t = texts(&p);
        for command in ["configure", "show", "exit", "help"] {
            assert!(t.iter().any(|x| x == command), "{command} absent : {t:?}");
        }
        // Les commandes de configuration ne sont pas proposées en mode opérationnel.
        for command in ["commit", "abort", "validate"] {
            assert!(
                !t.iter().any(|x| x == command),
                "{command} présent : {t:?}"
            );
        }
        let command_kind = |text: &str| {
            p.iter()
                .find(|x| x.text == text)
                .map(|x| x.kind == ProposalKind::Command)
        };
        assert_eq!(command_kind("configure"), Some(true));
        assert_eq!(command_kind("show"), Some(true));
        // Préfixe unique.
        assert_eq!(texts(&propose("conf", &op())), words(&["configure"]));
        // La liste est triée et sans doublon.
        assert!(is_sorted(&t));
        let mut uniques = t.clone();
        uniques.dedup();
        assert_eq!(uniques, t);
        // En mode configuration : les commandes de configuration.
        let t = texts(&propose("", &cfg()));
        for command in [
            "commit", "abort", "validate", "top", "exit", "end", "no", "show",
        ] {
            assert!(t.iter().any(|x| x == command), "{command} absent : {t:?}");
        }
    }

    // ------------------------------------------------------------------ première passe

    #[test]
    fn targeted_device_first_pass() {
        // exigence: NSO-CLI-MODE-01
        // Hors équipement : aucun.
        assert_eq!(targeted_device("ex top name R1", &cfg()), Ok(None));
        assert_eq!(targeted_device("", &cfg()), Ok(None));
        // Dans `devices device <id> config` : l'équipement.
        assert_eq!(
            targeted_device("devices device r1 config", &cfg()),
            Ok(Some(id("r1")))
        );
        assert_eq!(
            targeted_device(
                "devices device r1 config interfaces interface eth0 mtu 1500",
                &cfg()
            ),
            Ok(Some(id("r1")))
        );
        // Depuis la position courante.
        let in_r1 = CliContext {
            mode: ModeCli::Configuration,
            position: Some(NorthboundTarget::Device {
                id: id("r1"),
                path: DataPath::root(),
            }),
        };
        assert_eq!(targeted_device("interfaces", &in_r1), Ok(Some(id("r1"))));
        // Identifiant mal écrit : erreur.
        let line = "devices device \"a b\" config";
        let e = targeted_device(line, &cfg()).expect_err("identifiant invalide");
        assert!(e.position <= line.len());
    }

    #[test]
    fn parse_line_in_device() {
        // exigence: NSO-CLI-MODE-01
        let line = "devices device r1 config interfaces interface eth0 mtu 1500";
        let expected_path = DataPath::parse("/eq:interfaces/interface[name='eth0']/mtu")
            .and_then(|c| c.resolve(device()).map(|(n, _)| n))
            .expect("chemin de l'équipement");
        assert_eq!(
            parse_line(line, &cfg(), server(), Some(device())),
            Ok(CliCommand::Define {
                target: NorthboundTarget::Device {
                    id: id("r1"),
                    path: expected_path.clone()
                },
                value: Some("1500".to_owned())
            })
        );
        // Depuis la position courante dans l'équipement.
        let in_r1 = CliContext {
            mode: ModeCli::Configuration,
            position: Some(NorthboundTarget::Device {
                id: id("r1"),
                path: DataPath::root(),
            }),
        };
        assert_eq!(
            parse_line(
                "interfaces interface eth0 mtu 1500",
                &in_r1,
                server(),
                Some(device())
            ),
            Ok(CliCommand::Define {
                target: NorthboundTarget::Device {
                    id: id("r1"),
                    path: expected_path
                },
                value: Some("1500".to_owned())
            })
        );
        // Un nœud de l'arbre du serveur n'existe pas dans le schéma de l'équipement.
        assert!(parse_line("ex top name R1", &in_r1, server(), Some(device())).is_err());
        // Une valeur hors plage du schéma de l'équipement : refusée à la position de la valeur.
        let line = "interfaces interface eth0 mtu 70000";
        let e =
            parse_line(line, &in_r1, server(), Some(device())).expect_err("hors plage");
        assert_eq!(e.position, line.find("70000").expect("mot"));
    }

    // ------------------------------------------------------------------ robustesse

    fn token() -> impl Strategy<Value = String> {
        prop::sample::select(vec![
            "ex",
            "top",
            "name",
            "show",
            "running-config",
            "|",
            "\"",
            "'",
            "\\",
            "[",
            "]",
            "!",
            "/*",
            "*/",
            "..",
            ",",
            "no",
            "commit",
            "?",
            "é",
            "\n",
            "\\123",
            "1..3",
            "\0",
            "include",
            "(a+)+b",
            "devices",
            "device",
            "ce0..1,3",
            "item",
            "port",
            "mtu",
            "-c",
            "do",
            "configure",
            "tab",
            "select",
            "display",
            "\u{202e}",
            "日本語",
        ])
        .prop_map(String::from)
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 64, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn analyse_lignes_aleatoires_sans_panique(
            tokens in prop::collection::vec(token(), 0..14),
            raw in "\\PC{0,300}",
            avec_brut in any::<bool>(),
            config in any::<bool>(),
            equipement_present in any::<bool>(),
        ) {
            // exigence: BRIEF-TEST-7
            let mut line = tokens.join(" ");
            if avec_brut {
                line.push_str(&raw);
            }
            let context = if config { cfg() } else { op() };
            let schema_dev = if equipement_present { Some(device()) } else { None };
            let t = Instant::now();
            if let Err(e) = parse_line(&line, &context, server(), schema_dev) {
                prop_assert!(e.position <= line.len(), "position {} hors ligne", e.position);
                prop_assert!(line.is_char_boundary(e.position), "position hors frontière");
                prop_assert!(is_sorted(&e.expected_all), "attendus non triés : {:?}", e.expected_all);
            }
            let proposals = complete_now(&line, &context, server(), schema_dev);
            let mut uniques = texts(&proposals);
            uniques.sort();
            let prior = uniques.len();
            uniques.dedup();
            prop_assert!(uniques.len() == prior, "doublons dans les propositions");
            let _ = targeted_device(&line, &context);
            prop_assert!(t.elapsed() < BOUND, "trop long : {:?}", t.elapsed());
        }
    }

    #[test]
    fn parse_line_1_mib_limit() {
        // exigence: BRIEF-TEST-7
        let t = Instant::now();
        let long_word = format!("ex top name {}", "x".repeat(1 << 20));
        let e = err(&long_word, &cfg());
        assert!(e.position <= long_word.len());
        let many_words = "a ".repeat(1 << 19);
        assert!(analysis(&many_words, &cfg()).is_err());
        let only_spaces = " ".repeat(1 << 20);
        assert!(analysis(&only_spaces, &op()).is_err());
        // La complétion sur une ligne géante : rend sans panique et sans durer.
        let _ = complete_now(&long_word, &cfg(), server(), None);
        let _ = targeted_device(&long_word, &cfg());
        assert!(t.elapsed() < BOUND, "trop long : {:?}", t.elapsed());
        // Une ligne de taille raisonnable reste acceptée.
        assert!(analysis(&format!("ex top name {}", "x".repeat(1000)), &cfg()).is_ok());
    }
}
