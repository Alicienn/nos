//! Tests d'acceptation verrouillés (WP418T) : analyse des lignes de la CLI interactive de style C et
//! complétion depuis YANG (`analyser_ligne`, `completer`, `equipement_vise`).
//!
//! Écrits contre le CONTRAT WP402 (types et grammaire de `cli_interactive/analyse.rs`) et la spec
//! WP418T. Tout est pur : aucun réseau, aucun cœur. Les schémas d'exemple sont écrits ici (aucun
//! contenu Cisco ni NSO) et chargés par le constructeur de contexte de `nos-yang`.
//!
//! Schéma d'exemple :
//! - module `ex` : conteneur racine `ex` (le mot `ex` des lignes d'exemple) > `top` (feuilles `name`,
//!   `note`, `description`, `actif` (`empty`), `verbeux` (`boolean`), `priorite` (`uint8`), `mode`
//!   (enum), leaf-list `tags`, choix `ip` / `hote`, listes `item` (clé `nom`, action `redemarrer`),
//!   `lien` (clés `de` et `vers`), `port` (clé entière `id`), conteneur `etat` en `config false`) ;
//!   conteneur racine `commun` ;
//! - module `aut` : racines `commun` (même nom que celle de `ex`) et `zone` (nom unique) ;
//! - module `ncs` : `devices/device[name]` (les équipements) ;
//! - schéma d'équipement (module `eq`) : `interfaces/interface[name]`.
//!
//! Écarts avec la spec WP418T, tous motivés dans le rapport `agentwork/reports/wp418t.md` :
//! - le mot `ex` des lignes d'exemple est un conteneur racine du module `ex` (chemin
//!   `/ex:ex/top/...`) : `ex` est aussi un préfixe de `exit`, la correspondance exacte doit gagner ;
//! - la liste `item` a une clé texte (`a`) ; les intervalles d'entiers portent sur la liste `port` ;
//! - le contrat n'a pas de type pour une action, une cible multiple, `display`, `tab`, `select`,
//!   `include -c`, une feuille à plusieurs valeurs, et `analyser_ligne` ne reçoit pas la
//!   configuration (`*`, clés existantes) : ces cas sont testés par `is_ok` / `is_err` seulement.

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    use nos_data::chemin::CheminDonnees;
    use nos_north::cli_interactive::analyse::{
        CommandeCli, ContexteCli, ErreurAnalyse, FiltreSortie, GenreProposition, ModeCli,
        Proposition, SourceShow, analyser_ligne, completer, equipement_vise,
    };
    use nos_north::tls::CibleNord;
    use nos_store::moteur::{IdEquipement, NumeroCommit};
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
    use proptest::prelude::{ProptestConfig, Strategy, any, prop, prop_assert, proptest};

    const YANG_EX: &str = r#"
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

    const YANG_EQ: &str = r#"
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

    /// Schéma du serveur (modules `ex`, `aut`, `ncs`).
    fn serveur() -> &'static ContexteYang {
        static S: OnceLock<ContexteYang> = OnceLock::new();
        S.get_or_init(|| {
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(YANG_EX, FormatSource::Yang)
                .and_then(|b| b.ajouter_module_texte(YANG_AUT, FormatSource::Yang))
                .and_then(|b| b.ajouter_module_texte(YANG_NCS, FormatSource::Yang))
                .and_then(ConstructeurContexte::compiler)
                .expect("schéma d'exemple du serveur")
        })
    }

    /// Schéma d'un équipement (module `eq`).
    fn equipement() -> &'static ContexteYang {
        static S: OnceLock<ContexteYang> = OnceLock::new();
        S.get_or_init(|| {
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(YANG_EQ, FormatSource::Yang)
                .and_then(ConstructeurContexte::compiler)
                .expect("schéma d'exemple de l'équipement")
        })
    }

    fn cfg() -> ContexteCli {
        ContexteCli {
            mode: ModeCli::Configuration,
            position: None,
        }
    }

    fn op() -> ContexteCli {
        ContexteCli::nouveau()
    }

    /// Chemin normalisé du serveur (par la résolution M2 du schéma).
    fn chemin_serveur(texte: &str) -> CheminDonnees {
        CheminDonnees::analyser(texte)
            .and_then(|c| c.resoudre(serveur()).map(|(n, _)| n))
            .expect("chemin d'exemple du serveur")
    }

    fn cible(texte: &str) -> CibleNord {
        CibleNord::Serveur(chemin_serveur(texte))
    }

    fn id(texte: &str) -> IdEquipement {
        IdEquipement::nouveau(texte).expect("identifiant d'exemple")
    }

    fn analyse(ligne: &str, ctx: &ContexteCli) -> Result<CommandeCli, ErreurAnalyse> {
        analyser_ligne(ligne, ctx, serveur(), None)
    }

    fn ok(ligne: &str, ctx: &ContexteCli) -> CommandeCli {
        match analyse(ligne, ctx) {
            Ok(c) => c,
            Err(e) => panic!("la ligne {ligne:?} devrait être acceptée : {e}"),
        }
    }

    fn err(ligne: &str, ctx: &ContexteCli) -> ErreurAnalyse {
        match analyse(ligne, ctx) {
            Err(e) => e,
            Ok(c) => panic!("la ligne {ligne:?} devrait être refusée, obtenu {c:?}"),
        }
    }

    fn definir(chemin: &str, valeur: Option<&str>) -> CommandeCli {
        CommandeCli::Definir {
            cible: cible(chemin),
            valeur: valeur.map(str::to_owned),
        }
    }

    /// `(source, cible, filtres)` d'un `show`.
    fn show(c: &CommandeCli) -> (SourceShow, Option<CibleNord>, Vec<FiltreSortie>) {
        match c {
            CommandeCli::Show {
                source,
                cible,
                filtres,
                ..
            } => (*source, cible.clone(), filtres.clone()),
            autre => panic!("un show était attendu, obtenu {autre:?}"),
        }
    }

    fn filtres(ligne: &str) -> Vec<FiltreSortie> {
        show(&ok(ligne, &op())).2
    }

    /// Chemin et valeur écrits par un `Definir`, sur un seul texte (le contrat ne fixe pas si la
    /// valeur d'une `leaf-list` est dans le chemin ou dans la valeur).
    fn ecrit(c: &CommandeCli) -> String {
        match c {
            CommandeCli::Definir { cible, valeur } => {
                format!("{} {}", cible.chemin(), valeur.clone().unwrap_or_default())
            }
            autre => panic!("un Definir était attendu, obtenu {autre:?}"),
        }
    }

    fn textes(propositions: &[Proposition]) -> Vec<String> {
        propositions.iter().map(|p| p.texte.clone()).collect()
    }

    fn mots(liste: &[&str]) -> Vec<String> {
        liste.iter().map(|s| (*s).to_owned()).collect()
    }

    fn propose(ligne: &str, ctx: &ContexteCli) -> Vec<Proposition> {
        completer(ligne, ctx, serveur(), None)
    }

    /// Texte des propositions et de leur aide, en minuscules (pour y chercher le type attendu).
    fn texte_complet(propositions: &[Proposition]) -> String {
        propositions
            .iter()
            .map(|x| format!("{} {}", x.texte, x.aide.clone().unwrap_or_default()))
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase()
    }

    fn est_trie(v: &[String]) -> bool {
        v.windows(2).all(|w| w[0] <= w[1])
    }

    const BORNE: Duration = Duration::from_secs(5);

    // ------------------------------------------------------------------ analyse, configuration

    #[test]
    fn analyse_affectation_feuille() {
        // exigence: NSO-CLI-CONFIG-01
        assert_eq!(
            ok("ex top name R1", &cfg()),
            definir("/ex:ex/top/name", Some("R1"))
        );
        // Les espaces multiples entre les mots n'ont aucun effet.
        assert_eq!(
            ok("  ex   top  name   R1  ", &cfg()),
            definir("/ex:ex/top/name", Some("R1"))
        );
        // Un mot de plus que la feuille n'en prend est une erreur au mot en trop.
        let e = err("ex top name R1 R2", &cfg());
        assert_eq!(e.position, "ex top name R1 ".len());
    }

    #[test]
    fn analyse_liste_une_cle() {
        // exigence: NSO-CLI-CONFIG-01
        assert_eq!(
            ok("ex top item a mtu 1500", &cfg()),
            definir("/ex:ex/top/item[nom='a']/mtu", Some("1500"))
        );
        // La clé est lue après le nom de la liste, pas après la feuille.
        assert_eq!(
            ok("ex top item b mtu 1400", &cfg()),
            definir("/ex:ex/top/item[nom='b']/mtu", Some("1400"))
        );
    }

    #[test]
    fn analyse_liste_deux_cles() {
        // exigence: NSO-CLI-CONFIG-01
        assert_eq!(
            ok("ex top lien a b cout 5", &cfg()),
            definir("/ex:ex/top/lien[de='a'][vers='b']/cout", Some("5"))
        );
        // L'ordre des clés est celui de `key` : (a, b) et (b, a) sont deux entrées distinctes.
        assert_eq!(
            ok("ex top lien b a cout 5", &cfg()),
            definir("/ex:ex/top/lien[de='b'][vers='a']/cout", Some("5"))
        );
        // Une seule clé sur deux : erreur (il manque la seconde clé en fin de ligne).
        let e = err("ex top lien a", &cfg());
        assert!(e.position <= "ex top lien a".len());
    }

    #[test]
    fn analyse_entree_de_liste_sous_mode() {
        // exigence: NSO-CLI-CONFIG-13
        assert_eq!(
            ok("ex top item a", &cfg()),
            definir("/ex:ex/top/item[nom='a']", None)
        );
        assert_eq!(
            ok("ex top lien a b", &cfg()),
            definir("/ex:ex/top/lien[de='a'][vers='b']", None)
        );
        // Un conteneur seul : entrée dans le conteneur, sans valeur.
        assert_eq!(ok("ex top", &cfg()), definir("/ex:ex/top", None));
    }

    #[test]
    fn analyse_suppression_no() {
        // exigence: NSO-CLI-CONFIG-13
        assert_eq!(
            ok("no ex top item a", &cfg()),
            CommandeCli::Supprimer {
                cible: cible("/ex:ex/top/item[nom='a']")
            }
        );
        assert_eq!(
            ok("no ex top name", &cfg()),
            CommandeCli::Supprimer {
                cible: cible("/ex:ex/top/name")
            }
        );
        // `no` seul : erreur.
        assert!(analyse("no", &cfg()).is_err());
    }

    #[test]
    fn analyse_leaf_list() {
        // exigence: NSO-CLI-CONFIG-01
        // Une valeur : elle apparaît dans le chemin (`tags[.='rouge']`) ou dans la valeur.
        let seule = ok("ex top tags rouge", &cfg());
        assert!(ecrit(&seule).contains("rouge"), "{}", ecrit(&seule));
        // Deux valeurs entre crochets : acceptées. Le contrat n'a pas de forme pour plusieurs
        // valeurs : seul `Ok` est vérifié (voir le rapport).
        assert!(analyse("ex top tags [ rouge vert ]", &cfg()).is_ok());
        assert!(analyse("ex top tags [rouge vert]", &cfg()).is_ok());
    }

    #[test]
    fn analyse_feuille_empty() {
        // exigence: NSO-CLI-CONFIG-01
        assert_eq!(
            ok("ex top actif", &cfg()),
            definir("/ex:ex/top/actif", None)
        );
        // Une valeur après une feuille `empty` : refusée, au mot en trop.
        let e = err("ex top actif oui", &cfg());
        assert_eq!(e.position, "ex top actif ".len());
        // Dans une entrée de liste aussi.
        assert_eq!(
            ok("ex top item a actif", &cfg()),
            definir("/ex:ex/top/item[nom='a']/actif", None)
        );
    }

    #[test]
    fn analyse_enum_inconnue_position() {
        // exigence: NSO-CLI-CONFIG-01
        let ligne = "ex top mode bleu";
        let e = err(ligne, &cfg());
        assert_eq!(e.position, ligne.find("bleu").expect("mot"));
        assert!(est_trie(&e.attendus), "{:?}", e.attendus);
        for v in ["arret", "maintenance", "normal"] {
            assert!(
                e.attendus.iter().any(|a| a == v),
                "{v} absent : {:?}",
                e.attendus
            );
        }
        // Une valeur valide passe.
        assert_eq!(
            ok("ex top mode maintenance", &cfg()),
            definir("/ex:ex/top/mode", Some("maintenance"))
        );
    }

    #[test]
    fn analyse_hors_plage_position() {
        // exigence: NSO-CLI-CONFIG-01
        let ligne = "ex top priorite 300";
        let e = err(ligne, &cfg());
        assert_eq!(e.position, ligne.find("300").expect("mot"));
        let e = err("ex top priorite -1", &cfg());
        assert_eq!(e.position, "ex top priorite ".len());
        let e = err("ex top priorite abc", &cfg());
        assert_eq!(e.position, "ex top priorite ".len());
        assert_eq!(
            ok("ex top priorite 255", &cfg()),
            definir("/ex:ex/top/priorite", Some("255"))
        );
        assert_eq!(
            ok("ex top priorite 0", &cfg()),
            definir("/ex:ex/top/priorite", Some("0"))
        );
    }

    #[test]
    fn analyse_mot_inconnu_position() {
        // exigence: NSO-CLI-CONFIG-01
        let ligne = "ex top inconnu";
        let e = err(ligne, &cfg());
        assert_eq!(e.position, ligne.find("inconnu").expect("mot"));
        assert!(est_trie(&e.attendus), "{:?}", e.attendus);
        assert!(e.attendus.iter().any(|a| a == "name"), "{:?}", e.attendus);
        // Mot inconnu dès le premier mot.
        let e = err("zzz top", &cfg());
        assert_eq!(e.position, 0);
        // Mot inconnu après une clé de liste.
        let ligne = "ex top item a bidule 1";
        let e = err(ligne, &cfg());
        assert_eq!(e.position, ligne.find("bidule").expect("mot"));
    }

    #[test]
    fn analyse_abreviation_unique_et_ambigue() {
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
        assert!(est_trie(&e.attendus), "{:?}", e.attendus);
        assert!(e.attendus.iter().any(|a| a == "name"), "{:?}", e.attendus);
        assert!(e.attendus.iter().any(|a| a == "note"), "{:?}", e.attendus);
        assert!(!e.attendus.iter().any(|a| a == "item"), "{:?}", e.attendus);
        // `p` : `port` et `priorite`.
        let e = err("ex top p 5", &cfg());
        assert!(e.attendus.iter().any(|a| a == "port"), "{:?}", e.attendus);
        assert!(
            e.attendus.iter().any(|a| a == "priorite"),
            "{:?}",
            e.attendus
        );
        // Un mot exact gagne sur un préfixe plus long : `ex` est aussi un préfixe de `exit`.
        assert_eq!(
            ok("ex top name R1", &cfg()),
            definir("/ex:ex/top/name", Some("R1"))
        );
        assert_eq!(ok("exit", &cfg()), CommandeCli::Sortir);
    }

    #[test]
    fn analyse_noeud_autre_module() {
        // exigence: NSO-CLI-MODE-01
        // `zone` n'existe que dans `aut` : nom simple.
        assert_eq!(ok("zone x 5", &cfg()), definir("/aut:zone/x", Some("5")));
        // `commun` existe dans `ex` et dans `aut` : ambigu sans préfixe, avec les deux formes
        // préfixées parmi les mots permis.
        let e = err("commun v1 a", &cfg());
        assert_eq!(e.position, 0);
        assert!(
            e.attendus.iter().any(|a| a == "ex:commun"),
            "{:?}",
            e.attendus
        );
        assert!(
            e.attendus.iter().any(|a| a == "aut:commun"),
            "{:?}",
            e.attendus
        );
        // Avec le préfixe : accepté.
        assert_eq!(
            ok("ex:commun v1 a", &cfg()),
            definir("/ex:commun/v1", Some("a"))
        );
        assert_eq!(
            ok("aut:commun v2 b", &cfg()),
            definir("/aut:commun/v2", Some("b"))
        );
        // Un préfixe de module inconnu : erreur au premier mot.
        let e = err("zzz:commun v1 a", &cfg());
        assert_eq!(e.position, 0);
    }

    #[test]
    fn analyse_config_false_refuse() {
        // exigence: NSO-CLI-MODE-04
        let ligne = "ex top etat compteur 3";
        let e = err(ligne, &cfg());
        assert_eq!(e.position, ligne.find("etat").expect("mot"));
        // Le conteneur seul est refusé aussi, et la suppression de donnée d'état également.
        assert!(analyse("ex top etat", &cfg()).is_err());
        assert!(analyse("no ex top etat", &cfg()).is_err());
    }

    #[test]
    fn analyse_position_courante() {
        // exigence: NSO-CLI-MODE-08
        let dans_item = ContexteCli {
            mode: ModeCli::Configuration,
            position: Some(cible("/ex:ex/top/item[nom='a']")),
        };
        assert_eq!(
            ok("mtu 1400", &dans_item),
            definir("/ex:ex/top/item[nom='a']/mtu", Some("1400"))
        );
        assert_eq!(
            ok("no mtu", &dans_item),
            CommandeCli::Supprimer {
                cible: cible("/ex:ex/top/item[nom='a']/mtu")
            }
        );
        // Un nœud d'un autre parent n'existe pas à cette position.
        let e = err("name R1", &dans_item);
        assert_eq!(e.position, 0);
        // Depuis la racine, le même mot n'existe pas non plus : il faut le chemin complet.
        assert!(analyse("mtu 1400", &cfg()).is_err());
        // Dans le conteneur `top`.
        let dans_top = ContexteCli {
            mode: ModeCli::Configuration,
            position: Some(cible("/ex:ex/top")),
        };
        assert_eq!(
            ok("item a mtu 1400", &dans_top),
            definir("/ex:ex/top/item[nom='a']/mtu", Some("1400"))
        );
        // `top` et `up` gardent leur sens de commande intégrée.
        assert_eq!(ok("top", &dans_item), CommandeCli::Racine);
        assert_eq!(ok("up", &dans_item), CommandeCli::Monter);
    }

    #[test]
    fn analyse_commandes_integrees_configuration() {
        // exigence: NSO-CLI-MODE-03, NSO-CLI-MODE-07, NSO-CLI-MODE-08, NSO-CLI-CONFIG-03, NSO-CLI-CONFIG-05, NSO-CLI-CONFIG-08, NSO-CLI-AFFICHAGE-04
        let c = cfg();
        assert_eq!(
            ok("commit", &c),
            CommandeCli::Commit {
                confirme: None,
                commentaire: None,
                etiquette: None,
                sans_effet: false
            }
        );
        assert_eq!(
            ok("commit dry-run", &c),
            CommandeCli::Commit {
                confirme: None,
                commentaire: None,
                etiquette: None,
                sans_effet: true
            }
        );
        assert_eq!(
            ok("commit confirmed 5", &c),
            CommandeCli::Commit {
                confirme: Some(5),
                commentaire: None,
                etiquette: None,
                sans_effet: false
            }
        );
        assert!(matches!(
            ok("commit confirmed", &c),
            CommandeCli::Commit {
                confirme: Some(_),
                ..
            }
        ));
        assert_eq!(
            ok("commit comment \"bon travail\" label l1", &c),
            CommandeCli::Commit {
                confirme: None,
                commentaire: Some("bon travail".to_owned()),
                etiquette: Some("l1".to_owned()),
                sans_effet: false
            }
        );
        // `commit check` et `validate` : validation sans publication.
        assert_eq!(ok("commit check", &c), CommandeCli::Valider);
        assert_eq!(ok("validate", &c), CommandeCli::Valider);
        // `abort` et `revert` : abandon des changements non commités.
        assert_eq!(ok("abort", &c), CommandeCli::Abandonner);
        assert_eq!(ok("revert", &c), CommandeCli::Abandonner);
        // Navigation.
        assert_eq!(ok("top", &c), CommandeCli::Racine);
        assert_eq!(ok("up", &c), CommandeCli::Monter);
        assert_eq!(ok("exit", &c), CommandeCli::Sortir);
        assert_eq!(ok("end", &c), CommandeCli::Sortir);
        assert_eq!(
            ok("rollback configuration 3", &c),
            CommandeCli::Retour(NumeroCommit(3))
        );
        // `show` en mode configuration affiche `candidate`.
        let (source, chemin, f) = show(&ok("show configuration", &c));
        assert_eq!((source, chemin, f), (SourceShow::Candidate, None, vec![]));
        let (source, chemin, _) = show(&ok("show full-configuration", &c));
        assert_eq!((source, chemin), (SourceShow::Candidate, None));
        let (source, chemin, _) = show(&ok("show full-configuration ex top", &c));
        assert_eq!(
            (source, chemin),
            (SourceShow::Candidate, Some(cible("/ex:ex/top")))
        );
        // `do` : la commande opérationnelle, analysée comme en mode opérationnel.
        assert_eq!(
            ok("do show running-config", &c),
            ok("show running-config", &op())
        );
        // Une commande qui n'existe pas dans ce mode.
        assert!(analyse("configure", &c).is_err());
        // Une commande mal formée.
        assert!(analyse("commit confirmed abc", &c).is_err());
        assert!(analyse("rollback configuration x", &c).is_err());
    }

    // ------------------------------------------------------------------ analyse, opérationnel

    #[test]
    fn analyse_mode_operationnel() {
        // exigence: NSO-CLI-MODE-02, NSO-CLI-MODE-03, NSO-CLI-MODE-07
        let o = op();
        assert_eq!(ok("configure", &o), CommandeCli::Configurer);
        assert_eq!(ok("conf", &o), CommandeCli::Configurer);
        assert_eq!(ok("", &o), CommandeCli::Vide);
        assert_eq!(ok("   ", &o), CommandeCli::Vide);
        let (source, chemin, f) = show(&ok("show running-config", &o));
        assert_eq!((source, chemin, f), (SourceShow::Running, None, vec![]));
        let (source, chemin, _) = show(&ok("show running-config ex top", &o));
        assert_eq!(
            (source, chemin),
            (SourceShow::Running, Some(cible("/ex:ex/top")))
        );
        let (source, chemin, _) = show(&ok("show configuration", &o));
        assert_eq!((source, chemin), (SourceShow::Running, None));
        let (source, _, _) = show(&ok("show configuration commit changes", &o));
        assert_eq!(source, SourceShow::Differences);
        match ok("show history 5", &o) {
            CommandeCli::Show { source, limite, .. } => {
                assert_eq!((source, limite), (SourceShow::Historique, Some(5)));
            }
            autre => panic!("un show était attendu : {autre:?}"),
        }
        assert_eq!(ok("exit", &o), CommandeCli::Sortir);
        assert_eq!(ok("quit", &o), CommandeCli::Sortir);
        assert_eq!(ok("?", &o), CommandeCli::Aide);
        assert_eq!(ok("help", &o), CommandeCli::Aide);
        // Les commandes de configuration n'existent pas en mode opérationnel.
        let e = err("commit", &o);
        assert_eq!(e.position, 0);
        assert!(analyse("abort", &o).is_err());
        assert!(analyse("validate", &o).is_err());
        assert!(analyse("show history x", &o).is_err());
    }

    #[test]
    fn analyse_show_etat() {
        // exigence: NSO-CLI-MODE-05
        let (_, chemin, _) = show(&ok("show ex top etat", &op()));
        assert_eq!(chemin, Some(cible("/ex:ex/top/etat")));
        let (_, chemin, _) = show(&ok("show ex top etat compteur", &op()));
        assert_eq!(chemin, Some(cible("/ex:ex/top/etat/compteur")));
        // Un nœud de configuration se montre aussi.
        let (_, chemin, _) = show(&ok("show ex top item a", &op()));
        assert_eq!(chemin, Some(cible("/ex:ex/top/item[nom='a']")));
        // Un nœud qui n'existe pas : erreur à ce mot.
        let ligne = "show ex top bidule";
        assert_eq!(
            err(ligne, &op()).position,
            ligne.find("bidule").expect("mot")
        );
    }

    #[test]
    fn analyse_action_yang() {
        // exigence: NSO-CLI-COMMANDE-10
        // Le contrat n'a pas de variante pour l'appel d'une action : seul `Ok` est vérifié.
        assert!(analyse("ex top item a redemarrer delai 5", &op()).is_ok());
        assert!(analyse("ex top item a redemarrer", &op()).is_ok());
        // L'entrée de l'action est validée par son type (`uint8`), à la position de la valeur.
        let ligne = "ex top item a redemarrer delai 300";
        let e = err(ligne, &op());
        assert_eq!(e.position, ligne.find("300").expect("mot"));
        // Une entrée inconnue.
        let ligne = "ex top item a redemarrer bidule 1";
        let e = err(ligne, &op());
        assert_eq!(e.position, ligne.find("bidule").expect("mot"));
        // Une action sur une entrée sans clé : erreur.
        assert!(analyse("ex top item redemarrer", &op()).is_err());
    }

    #[test]
    fn analyse_affectation_refusee_en_operationnel() {
        // exigence: NSO-CLI-MODE-04
        let ligne = "ex top name R1";
        let e = err(ligne, &op());
        assert!(e.position <= ligne.len());
        assert!(analyse("no ex top name", &op()).is_err());
        // La même ligne passe en mode configuration.
        assert!(analyse(ligne, &cfg()).is_ok());
    }

    // ------------------------------------------------------------------ guillemets, commentaires

    #[test]
    fn analyse_guillemets() {
        // exigence: NSO-CLI-COMPLETION-05, NSO-CLI-ECHAPPEMENT-01
        assert_eq!(
            ok("ex top description \"deux mots\"", &cfg()),
            definir("/ex:ex/top/description", Some("deux mots"))
        );
        // Les espaces multiples dans les guillemets sont conservés.
        assert_eq!(
            ok("ex top description \"a   b\"", &cfg()),
            definir("/ex:ex/top/description", Some("a   b"))
        );
        // Guillemets simples.
        assert_eq!(
            ok("ex top description 'deux mots'", &cfg()),
            definir("/ex:ex/top/description", Some("deux mots"))
        );
        // Chaîne vide.
        assert_eq!(
            ok("ex top description \"\"", &cfg()),
            definir("/ex:ex/top/description", Some(""))
        );
        // `|` dans une chaîne n'est pas un tube.
        assert_eq!(
            ok("ex top description \"a | count\"", &cfg()),
            definir("/ex:ex/top/description", Some("a | count"))
        );
    }

    #[test]
    fn analyse_espace_echappe() {
        // exigence: NSO-CLI-COMPLETION-05
        assert_eq!(
            ok("ex top description deux\\ mots", &cfg()),
            definir("/ex:ex/top/description", Some("deux mots"))
        );
        assert_eq!(
            ok("ex top description deux\\ mots", &cfg()),
            ok("ex top description \"deux mots\"", &cfg())
        );
    }

    #[test]
    fn analyse_guillemet_non_ferme() {
        // exigence: NSO-CLI-ECHAPPEMENT-01
        let t = Instant::now();
        let ligne = "ex top description \"deux mots";
        let e = err(ligne, &cfg());
        assert!(e.position <= ligne.len());
        assert!(analyse("ex top description 'deux", &cfg()).is_err());
        assert!(analyse("\"", &cfg()).is_err());
        assert!(analyse("\"", &op()).is_err());
        assert!(t.elapsed() < BORNE);
    }

    #[test]
    fn analyse_commentaire_point_d_exclamation() {
        // exigence: NSO-CLI-ANNOTATION-01
        assert_eq!(ok("! une remarque", &cfg()), CommandeCli::Vide);
        assert_eq!(ok("!", &cfg()), CommandeCli::Vide);
        assert_eq!(ok("! ex top name R1", &cfg()), CommandeCli::Vide);
        assert_eq!(ok("! une remarque", &op()), CommandeCli::Vide);
        // Le texte après `!` hors guillemets est ignoré.
        assert_eq!(
            ok("ex top name R1 ! ceci est ignoré {[|", &cfg()),
            definir("/ex:ex/top/name", Some("R1"))
        );
        // Dans des guillemets, `!` est un caractère comme un autre.
        assert_eq!(
            ok("ex top description \"a ! b\"", &cfg()),
            definir("/ex:ex/top/description", Some("a ! b"))
        );
    }

    #[test]
    fn analyse_guillemet_echappe() {
        // exigence: NSO-CLI-ECHAPPEMENT-02
        assert_eq!(
            ok("ex top description \"dit \\\"oui\\\"\"", &cfg()),
            definir("/ex:ex/top/description", Some("dit \"oui\""))
        );
        // Une barre oblique inverse échappée.
        assert_eq!(
            ok("ex top description \"a\\\\b\"", &cfg()),
            definir("/ex:ex/top/description", Some("a\\b"))
        );
    }

    #[test]
    fn analyse_commentaire_barre_etoile() {
        // exigence: NSO-CLI-ANNOTATION-02
        assert_eq!(
            ok("ex top /* une note */ name R1", &cfg()),
            definir("/ex:ex/top/name", Some("R1"))
        );
        assert_eq!(
            ok("ex /* a */ top /* b */ name R1", &cfg()),
            definir("/ex:ex/top/name", Some("R1"))
        );
        // Non fermé : erreur, sans blocage.
        let t = Instant::now();
        let ligne = "ex top /* jamais fermé name R1";
        let e = err(ligne, &cfg());
        assert!(e.position <= ligne.len());
        assert!(t.elapsed() < BORNE);
        // Dans des guillemets, `/*` est du texte.
        assert_eq!(
            ok("ex top description \"a /* b\"", &cfg()),
            definir("/ex:ex/top/description", Some("a /* b"))
        );
    }

    #[test]
    fn analyse_octal() {
        // exigence: NSO-CLI-ECHAPPEMENT-04
        assert_eq!(
            ok("ex top description \\123", &cfg()),
            definir("/ex:ex/top/description", Some("S"))
        );
        assert_eq!(
            ok("ex top description \"a\\101b\"", &cfg()),
            definir("/ex:ex/top/description", Some("aAb"))
        );
        // Moins de trois chiffres : refusé, sans panique.
        assert!(analyse("ex top description \\12", &cfg()).is_err());
    }

    #[test]
    fn analyse_ligne_coupee_par_barre_inverse() {
        // exigence: NSO-CLI-COMPLETION-04
        assert_eq!(
            ok("ex top \\\n  name R1", &cfg()),
            definir("/ex:ex/top/name", Some("R1"))
        );
        assert_eq!(
            ok("ex top name \\\nR1", &cfg()),
            definir("/ex:ex/top/name", Some("R1"))
        );
    }

    // ------------------------------------------------------------------ filtres de sortie

    #[test]
    fn filtres_count_include_exclude_display() {
        // exigence: NSO-CLI-PIPE-03, NSO-CLI-PIPE-04, NSO-CLI-AFFICHAGE-08
        assert_eq!(
            filtres("show running-config | count"),
            vec![FiltreSortie::Compter]
        );
        assert_eq!(
            filtres("show running-config | include mtu"),
            vec![FiltreSortie::Inclure("mtu".to_owned())]
        );
        assert_eq!(
            filtres("show running-config | exclude mtu"),
            vec![FiltreSortie::Exclure("mtu".to_owned())]
        );
        assert_eq!(
            filtres("show running-config | nomore"),
            vec![FiltreSortie::SansPagination]
        );
        // `show` garde sa cible et sa source avec un filtre.
        let (source, chemin, _) = show(&ok("show running-config ex top | count", &op()));
        assert_eq!(
            (source, chemin),
            (SourceShow::Running, Some(cible("/ex:ex/top")))
        );
        // `display` : cinq formats. Le contrat n'a pas de variante pour ce filtre : `Ok` seulement.
        for format in ["json", "xml", "keypath", "xpath", "curly-braces"] {
            let ligne = format!("show running-config | display {format}");
            assert!(analyse(&ligne, &op()).is_ok(), "{ligne}");
        }
        assert!(analyse("show running-config | display bidule", &op()).is_err());
        assert!(analyse("show running-config | display", &op()).is_err());
        // `include` sans texte : erreur.
        assert!(analyse("show running-config | include", &op()).is_err());
        assert!(analyse("show running-config | exclude", &op()).is_err());
    }

    #[test]
    fn filtres_enchaines() {
        // exigence: NSO-CLI-PIPE-02
        assert_eq!(
            filtres("show running-config | include a | count"),
            vec![FiltreSortie::Inclure("a".to_owned()), FiltreSortie::Compter]
        );
        assert_eq!(
            filtres("show running-config | exclude a | include b | nomore"),
            vec![
                FiltreSortie::Exclure("a".to_owned()),
                FiltreSortie::Inclure("b".to_owned()),
                FiltreSortie::SansPagination
            ]
        );
        // Un tube vide au milieu : erreur.
        assert!(analyse("show running-config | include a | | count", &op()).is_err());
    }

    #[test]
    fn filtre_inconnu_erreur() {
        // exigence: NSO-CLI-PIPE-01
        let ligne = "show running-config | bidule";
        let e = err(ligne, &op());
        assert_eq!(e.position, ligne.find("bidule").expect("mot"));
        assert!(est_trie(&e.attendus), "{:?}", e.attendus);
        assert!(e.attendus.iter().any(|a| a == "count"), "{:?}", e.attendus);
        assert!(
            e.attendus.iter().any(|a| a == "include"),
            "{:?}",
            e.attendus
        );
        // Rien après le tube : erreur.
        assert!(analyse("show running-config |", &op()).is_err());
        assert!(analyse("show running-config | ", &op()).is_err());
        // Un filtre se tape en entier ou en abréviation unique : `cou` vaut `count`.
        assert_eq!(
            filtres("show running-config | cou"),
            vec![FiltreSortie::Compter]
        );
    }

    #[test]
    fn filtre_include_contexte() {
        // exigence: NSO-CLI-PIPE-05
        // Le contrat n'a pas de forme pour le contexte : seul `Ok` / `Err` est vérifié.
        assert!(analyse("show running-config | include -c 1 mtu", &op()).is_ok());
        assert!(analyse("show running-config | include -c 0 mtu", &op()).is_ok());
        assert!(analyse("show running-config | include -c x mtu", &op()).is_err());
        assert!(analyse("show running-config | include -c 1", &op()).is_err());
    }

    #[test]
    fn filtre_tab() {
        // exigence: NSO-CLI-PIPE-06, NSO-CLI-AFFICHAGE-03
        // Sur une liste : accepté.
        assert!(analyse("show running-config ex top item | tab", &op()).is_ok());
        assert!(analyse("show running-config ex top port | tab", &op()).is_ok());
        // Sur un élément imbriqué (conteneur) : refusé, le tableau ne convient qu'aux listes.
        let e = err("show running-config ex top | tab", &op());
        assert!(e.position <= "show running-config ex top | tab".len());
        assert!(analyse("show running-config ex top name | tab", &op()).is_err());
    }

    #[test]
    fn filtres_select_et_de_select() {
        // exigence: NSO-CLI-AFFICHAGE-07, NSO-CLI-PIPE-02
        assert!(
            analyse(
                "show running-config ex top item | select mtu | select actif",
                &op()
            )
            .is_ok()
        );
        assert!(analyse("show running-config ex top item | de-select mtu", &op()).is_ok());
        // `select` sans champ : erreur.
        assert!(analyse("show running-config ex top item | select", &op()).is_err());
        // `select` après autre chose qu'un `show` : erreur.
        let ligne = "commit dry-run | select mtu";
        let e = err(ligne, &cfg());
        assert!(e.position <= ligne.len());
        assert!(analyse("commit dry-run | de-select mtu", &cfg()).is_err());
    }

    #[test]
    fn filtre_expressions_regulieres() {
        // exigence: NSO-CLI-PIPE-08
        // Les motifs sont gardés tels quels dans le filtre (le texte du motif ne change pas).
        for motif in ["a+", "a*b", "ab?c", "(ab)+c", "(a|b)c"] {
            let ligne = format!("show running-config | include \"{motif}\"");
            assert_eq!(
                filtres(&ligne),
                vec![FiltreSortie::Inclure(motif.to_owned())],
                "{ligne}"
            );
            let ligne = format!("show running-config | exclude \"{motif}\"");
            assert_eq!(
                filtres(&ligne),
                vec![FiltreSortie::Exclure(motif.to_owned())],
                "{ligne}"
            );
        }
        // `|` entre guillemets est l'alternance, pas un tube : un seul filtre.
        assert_eq!(filtres("show running-config | include \"a|b\"").len(), 1);
        // Motif mal formé ou à retour arrière exponentiel : erreur ou accepté, mais en temps borné.
        for motif in ["(a+)+b", "(a*)*b", "(a|a)*b", "(a", "a)", "[a", "*a", "a**"] {
            let t = Instant::now();
            let ligne = format!("show running-config | include \"{motif}\"");
            let _ = analyse(&ligne, &op());
            assert!(t.elapsed() < BORNE, "{ligne} : trop long");
        }
        // Un motif long à analyser ne bloque pas non plus.
        let t = Instant::now();
        let long = format!("show running-config | include \"{}b\"", "(a+)+".repeat(200));
        let _ = analyse(&long, &op());
        assert!(t.elapsed() < BORNE);
    }

    #[test]
    fn filtre_aide_liste_les_cibles() {
        // exigence: NSO-CLI-PIPE-01, NSO-CLI-PIPE-02
        // Après `show` : tous les tubes de J4.
        let apres_show = textes(&propose("show running-config | ", &op()));
        assert_eq!(
            apres_show,
            mots(&[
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
        let apres_autre = textes(&propose("commit dry-run | ", &cfg()));
        assert_eq!(
            apres_autre,
            mots(&[
                "count", "display", "exclude", "include", "more", "nomore", "tab"
            ])
        );
        // Un préfixe ne garde que les tubes qui le portent.
        assert_eq!(
            textes(&propose("show running-config | de", &op())),
            mots(&["de-select"])
        );
        assert_eq!(
            textes(&propose("show running-config | in", &op())),
            mots(&["include"])
        );
    }

    // ------------------------------------------------------------------ intervalles

    #[test]
    fn intervalle_entiers() {
        // exigence: NSO-CLI-INTERVALLE-01, NSO-CLI-INTERVALLE-02
        // Le contrat n'a pas de type pour plusieurs cibles : seul `Ok` est vérifié (voir le
        // rapport). La même ligne avec une clé simple rend bien une seule cible.
        assert_eq!(
            ok("ex top port 5 mtu 1400", &cfg()),
            definir("/ex:ex/top/port[id='5']/mtu", Some("1400"))
        );
        assert!(analyse("ex top port 1..3,7 mtu 1400", &cfg()).is_ok());
        assert!(analyse("ex top port 1..3", &cfg()).is_ok());
        assert!(analyse("ex top port 2,4,6 mtu 1400", &cfg()).is_ok());
        assert!(analyse("ex top port 5..5 mtu 1400", &cfg()).is_ok());
        assert!(analyse("no ex top port 1..3,7", &cfg()).is_ok());
        assert!(analyse("show running-config ex top port 1..3", &op()).is_ok());
        // Une valeur hors du type de la clé (`uint32`) dans un intervalle : refusée.
        assert!(analyse("ex top port 1..3,-2 mtu 1400", &cfg()).is_err());
        assert!(analyse("ex top port 1..a mtu 1400", &cfg()).is_err());
        // La valeur d'une feuille est validée après l'intervalle.
        assert!(analyse("ex top port 1..3 mtu 70000", &cfg()).is_err());
    }

    #[test]
    fn intervalle_noms_d_equipements() {
        // exigence: NSO-CLI-INTERVALLE-04
        assert!(analyse("show running-config devices device ce0..1,3", &op()).is_ok());
        assert!(analyse("show running-config devices device ce7", &op()).is_ok());
        assert!(analyse("show running-config devices device ce0..3", &op()).is_ok());
        // Intervalle inversé sur les noms.
        assert!(analyse("show running-config devices device ce3..1", &op()).is_err());
        // Une clé qui n'a pas le motif `lettres + nombre` : erreur.
        assert!(analyse("show running-config ex top item a..c", &op()).is_err());
        assert!(analyse("show running-config devices device r..x", &op()).is_err());
        // Des préfixes de lettres différents ne forment pas un intervalle.
        assert!(analyse("show running-config devices device ce0..pe3", &op()).is_err());
    }

    #[test]
    fn intervalle_invalide_et_borne() {
        // exigence: NSO-CLI-INTERVALLE-01
        // Inversé, vide, ou mal formé.
        for ligne in [
            "ex top port 3..1 mtu 1",
            "ex top port 1.. mtu 1",
            "ex top port ..3 mtu 1",
            "ex top port 1,, mtu 1",
            "ex top port ,1 mtu 1",
            "ex top port 1...3 mtu 1",
            "ex top port 1..3..5 mtu 1",
        ] {
            let e = err(ligne, &cfg());
            assert!(e.position <= ligne.len(), "{ligne}");
        }
        // Borne de 100 000 éléments : 100 000 passe, 100 001 est refusé, sans énumération coûteuse.
        let t = Instant::now();
        assert!(analyse("ex top port 1..100000 mtu 1", &cfg()).is_ok());
        let e = err("ex top port 1..100001 mtu 1", &cfg());
        assert!(e.position <= "ex top port 1..100001 mtu 1".len());
        // Une borne géante ne fait ni dépasser la mémoire ni durer.
        assert!(analyse("ex top port 0..4294967295 mtu 1", &cfg()).is_err());
        assert!(analyse("ex top port 0..99999999999999999999999 mtu 1", &cfg()).is_err());
        // Deux intervalles dont la somme dépasse la borne.
        assert!(analyse("ex top port 1..60000,70000..130000 mtu 1", &cfg()).is_err());
        assert!(t.elapsed() < BORNE);
    }

    #[test]
    fn intervalle_commande_a_plusieurs_cibles() {
        // exigence: NSO-CLI-INTERVALLE-05
        // Une écriture sur un intervalle est une commande analysée (`Ok`) ; le contrat n'a pas de
        // type pour la liste des cibles (voir le rapport). La même écriture sur une seule instance
        // est bien un `Definir`.
        assert!(matches!(
            ok("ex top port 5 mtu 1400", &cfg()),
            CommandeCli::Definir { .. }
        ));
        assert!(analyse("ex top port 1..3 mtu 1400", &cfg()).is_ok());
        // L'intervalle sur un sous-mode (entrée dans les instances) : accepté aussi.
        assert!(analyse("ex top port 1..3", &cfg()).is_ok());
        // En mode opérationnel, une écriture avec un intervalle reste refusée.
        assert!(analyse("ex top port 1..3 mtu 1400", &op()).is_err());
    }

    // ------------------------------------------------------------------ complétion et aide

    #[test]
    fn completion_prefixe_unique() {
        // exigence: NSO-CLI-COMPLETION-01
        let p = propose("ex to", &cfg());
        assert_eq!(textes(&p), mots(&["top"]));
        assert_eq!(p[0].genre, GenreProposition::Noeud);
        // `na` : `name` seul (`note` commence par `no`).
        assert_eq!(textes(&propose("ex top na", &cfg())), mots(&["name"]));
        // Un préfixe qui ne porte aucun mot : aucune proposition.
        assert!(propose("ex top zzz", &cfg()).is_empty());
        // Un mot complet unique : lui-même.
        assert_eq!(textes(&propose("ex top", &cfg())), mots(&["top"]));
        // Un préfixe ambigu : toutes les propositions qui le portent, triées, sans doublon.
        assert_eq!(
            textes(&propose("ex top n", &cfg())),
            mots(&["name", "note"])
        );
        assert_eq!(
            textes(&propose("ex top p", &cfg())),
            mots(&["port", "priorite"])
        );
    }

    #[test]
    fn completion_enfants_avec_description() {
        // exigence: NSO-CLI-COMPLETION-01, NSO-CLI-COMPLETION-06
        let p = propose("ex top ", &cfg());
        assert_eq!(
            textes(&p),
            mots(&[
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
            assert_eq!(prop.genre, GenreProposition::Noeud, "{}", prop.texte);
            assert!(prop.aide.is_some(), "{} sans aide", prop.texte);
        }
        // La description est la première phrase de celle du modèle.
        let nom = p.iter().find(|x| x.texte == "name").expect("name");
        let aide = nom.aide.clone().expect("aide");
        assert!(aide.starts_with("Nom du top"), "{aide}");
        assert!(!aide.contains("Deuxième"), "{aide}");
        let item = p.iter().find(|x| x.texte == "item").expect("item");
        assert!(
            item.aide
                .clone()
                .expect("aide")
                .starts_with("Éléments nommés")
        );
        // `etat` (config false) n'est pas proposé en configuration, il l'est en `show`.
        assert!(!textes(&p).iter().any(|t| t == "etat"));
        let p = propose("show ex top ", &op());
        assert!(textes(&p).iter().any(|t| t == "etat"), "{:?}", textes(&p));
        assert!(textes(&p).iter().any(|t| t == "name"), "{:?}", textes(&p));
        // Les enfants d'un autre parent ne sont pas proposés.
        let p = textes(&propose("ex top item a ", &cfg()));
        assert!(p.iter().any(|t| t == "mtu"), "{p:?}");
        assert!(p.iter().any(|t| t == "description"), "{p:?}");
        assert!(!p.iter().any(|t| t == "name"), "{p:?}");
        assert!(!p.iter().any(|t| t == "cout"), "{p:?}");
        // Deux modules : un nom unique est simple, un nom partagé est préfixé.
        let racine = textes(&propose("", &cfg()));
        assert!(racine.iter().any(|t| t == "zone"), "{racine:?}");
        assert!(racine.iter().any(|t| t == "ex:commun"), "{racine:?}");
        assert!(racine.iter().any(|t| t == "aut:commun"), "{racine:?}");
        assert!(!racine.iter().any(|t| t == "commun"), "{racine:?}");
    }

    #[test]
    fn completion_cles_existantes() {
        // exigence: NSO-CLI-COMPLETION-01
        // `completer` ne reçoit pas la configuration : les clés existantes ne sont pas testables
        // avec le contrat actuel (voir le rapport). Ce qui l'est : après le nom d'une liste, on
        // attend une clé, donc aucun nœud enfant n'est proposé, et l'indication d'une clé à saisir
        // est présente.
        let p = propose("ex top item ", &cfg());
        assert!(!p.is_empty(), "aucune indication de clé");
        let t = textes(&p);
        assert!(!t.iter().any(|x| x == "mtu" || x == "description"), "{t:?}");
        // Même chose pour une liste à deux clés, avant la seconde clé.
        let p = propose("ex top lien a ", &cfg());
        assert!(!p.is_empty());
        assert!(!textes(&p).iter().any(|x| x == "cout"));
        // Une fois toutes les clés données, les enfants de l'entrée.
        let t = textes(&propose("ex top lien a b ", &cfg()));
        assert!(t.iter().any(|x| x == "cout"), "{t:?}");
    }

    #[test]
    fn completion_enum_et_boolean() {
        // exigence: NSO-CLI-COMPLETION-01
        let p = propose("ex top mode ", &cfg());
        assert_eq!(textes(&p), mots(&["arret", "maintenance", "normal"]));
        assert!(p.iter().all(|x| x.genre == GenreProposition::Valeur));
        assert_eq!(
            textes(&propose("ex top mode ma", &cfg())),
            mots(&["maintenance"])
        );
        let p = propose("ex top verbeux ", &cfg());
        assert_eq!(textes(&p), mots(&["false", "true"]));
        assert!(p.iter().all(|x| x.genre == GenreProposition::Valeur));
        assert_eq!(
            textes(&propose("ex top verbeux t", &cfg())),
            mots(&["true"])
        );
        // Une feuille `empty` n'attend rien après elle.
        assert!(propose("ex top actif ", &cfg()).is_empty());
    }

    #[test]
    fn completion_pas_dans_les_guillemets() {
        // exigence: NSO-CLI-COMPLETION-02
        assert!(propose("ex top description \"ex to", &cfg()).is_empty());
        assert!(propose("ex top name \"", &cfg()).is_empty());
        assert!(propose("ex top description 'ex to", &cfg()).is_empty());
        // Même quand le texte entre guillemets ressemble à un mot de commande.
        assert!(propose("ex top description \"co", &op()).is_empty());
        assert!(propose("show \"run", &op()).is_empty());
    }

    #[test]
    fn aide_point_d_interrogation() {
        // exigence: NSO-CLI-COMPLETION-06
        // `?` après `ex top ` : la même liste que la complétion de `ex top `.
        let liste = propose("ex top ", &cfg());
        assert_eq!(propose("ex top ?", &cfg()), liste);
        for prop in &liste {
            assert!(prop.aide.is_some(), "{} sans aide", prop.texte);
        }
        // Quand une valeur est attendue, le type attendu est donné dans l'aide.
        let p = propose("ex top priorite ", &cfg());
        assert!(!p.is_empty(), "aucune aide pour une valeur attendue");
        let tout = texte_complet(&p);
        assert!(tout.contains("uint8"), "type attendu absent : {tout}");
        let p = propose("ex top item a mtu ", &cfg());
        let tout = texte_complet(&p);
        assert!(tout.contains("uint16"), "type attendu absent : {tout}");
    }

    #[test]
    fn completion_commandes_integrees_operationnel() {
        // exigence: NSO-CLI-COMPLETION-01
        let p = propose("", &op());
        let t = textes(&p);
        for commande in ["configure", "show", "exit", "help"] {
            assert!(t.iter().any(|x| x == commande), "{commande} absent : {t:?}");
        }
        // Les commandes de configuration ne sont pas proposées en mode opérationnel.
        for commande in ["commit", "abort", "validate"] {
            assert!(
                !t.iter().any(|x| x == commande),
                "{commande} présent : {t:?}"
            );
        }
        let genre_commande = |texte: &str| {
            p.iter()
                .find(|x| x.texte == texte)
                .map(|x| x.genre == GenreProposition::Commande)
        };
        assert_eq!(genre_commande("configure"), Some(true));
        assert_eq!(genre_commande("show"), Some(true));
        // Préfixe unique.
        assert_eq!(textes(&propose("conf", &op())), mots(&["configure"]));
        // La liste est triée et sans doublon.
        assert!(est_trie(&t));
        let mut uniques = t.clone();
        uniques.dedup();
        assert_eq!(uniques, t);
        // En mode configuration : les commandes de configuration.
        let t = textes(&propose("", &cfg()));
        for commande in [
            "commit", "abort", "validate", "top", "exit", "end", "no", "show",
        ] {
            assert!(t.iter().any(|x| x == commande), "{commande} absent : {t:?}");
        }
    }

    // ------------------------------------------------------------------ première passe

    #[test]
    fn equipement_vise_premiere_passe() {
        // exigence: NSO-CLI-MODE-01
        // Hors équipement : aucun.
        assert_eq!(equipement_vise("ex top name R1", &cfg()), Ok(None));
        assert_eq!(equipement_vise("", &cfg()), Ok(None));
        // Dans `devices device <id> config` : l'équipement.
        assert_eq!(
            equipement_vise("devices device r1 config", &cfg()),
            Ok(Some(id("r1")))
        );
        assert_eq!(
            equipement_vise(
                "devices device r1 config interfaces interface eth0 mtu 1500",
                &cfg()
            ),
            Ok(Some(id("r1")))
        );
        // Depuis la position courante.
        let dans_r1 = ContexteCli {
            mode: ModeCli::Configuration,
            position: Some(CibleNord::Equipement {
                id: id("r1"),
                chemin: CheminDonnees::racine(),
            }),
        };
        assert_eq!(equipement_vise("interfaces", &dans_r1), Ok(Some(id("r1"))));
        // Identifiant mal écrit : erreur.
        let ligne = "devices device \"a b\" config";
        let e = equipement_vise(ligne, &cfg()).expect_err("identifiant invalide");
        assert!(e.position <= ligne.len());
    }

    #[test]
    fn analyse_ligne_dans_un_equipement() {
        // exigence: NSO-CLI-MODE-01
        let ligne = "devices device r1 config interfaces interface eth0 mtu 1500";
        let attendu_chemin = CheminDonnees::analyser("/eq:interfaces/interface[name='eth0']/mtu")
            .and_then(|c| c.resoudre(equipement()).map(|(n, _)| n))
            .expect("chemin de l'équipement");
        assert_eq!(
            analyser_ligne(ligne, &cfg(), serveur(), Some(equipement())),
            Ok(CommandeCli::Definir {
                cible: CibleNord::Equipement {
                    id: id("r1"),
                    chemin: attendu_chemin.clone()
                },
                valeur: Some("1500".to_owned())
            })
        );
        // Depuis la position courante dans l'équipement.
        let dans_r1 = ContexteCli {
            mode: ModeCli::Configuration,
            position: Some(CibleNord::Equipement {
                id: id("r1"),
                chemin: CheminDonnees::racine(),
            }),
        };
        assert_eq!(
            analyser_ligne(
                "interfaces interface eth0 mtu 1500",
                &dans_r1,
                serveur(),
                Some(equipement())
            ),
            Ok(CommandeCli::Definir {
                cible: CibleNord::Equipement {
                    id: id("r1"),
                    chemin: attendu_chemin
                },
                valeur: Some("1500".to_owned())
            })
        );
        // Un nœud de l'arbre du serveur n'existe pas dans le schéma de l'équipement.
        assert!(analyser_ligne("ex top name R1", &dans_r1, serveur(), Some(equipement())).is_err());
        // Une valeur hors plage du schéma de l'équipement : refusée à la position de la valeur.
        let ligne = "interfaces interface eth0 mtu 70000";
        let e =
            analyser_ligne(ligne, &dans_r1, serveur(), Some(equipement())).expect_err("hors plage");
        assert_eq!(e.position, ligne.find("70000").expect("mot"));
    }

    // ------------------------------------------------------------------ robustesse

    fn jeton() -> impl Strategy<Value = String> {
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
            jetons in prop::collection::vec(jeton(), 0..14),
            brut in "\\PC{0,300}",
            avec_brut in any::<bool>(),
            config in any::<bool>(),
            equipement_present in any::<bool>(),
        ) {
            // exigence: BRIEF-TEST-7
            let mut ligne = jetons.join(" ");
            if avec_brut {
                ligne.push_str(&brut);
            }
            let contexte = if config { cfg() } else { op() };
            let schema_eq = if equipement_present { Some(equipement()) } else { None };
            let t = Instant::now();
            if let Err(e) = analyser_ligne(&ligne, &contexte, serveur(), schema_eq) {
                prop_assert!(e.position <= ligne.len(), "position {} hors ligne", e.position);
                prop_assert!(ligne.is_char_boundary(e.position), "position hors frontière");
                prop_assert!(est_trie(&e.attendus), "attendus non triés : {:?}", e.attendus);
            }
            let propositions = completer(&ligne, &contexte, serveur(), schema_eq);
            let mut uniques = textes(&propositions);
            uniques.sort();
            let avant = uniques.len();
            uniques.dedup();
            prop_assert!(uniques.len() == avant, "doublons dans les propositions");
            let _ = equipement_vise(&ligne, &contexte);
            prop_assert!(t.elapsed() < BORNE, "trop long : {:?}", t.elapsed());
        }
    }

    #[test]
    fn analyse_ligne_de_1_mio_limite() {
        // exigence: BRIEF-TEST-7
        let t = Instant::now();
        let mot_long = format!("ex top name {}", "x".repeat(1 << 20));
        let e = err(&mot_long, &cfg());
        assert!(e.position <= mot_long.len());
        let beaucoup_de_mots = "a ".repeat(1 << 19);
        assert!(analyse(&beaucoup_de_mots, &cfg()).is_err());
        let seulement_des_espaces = " ".repeat(1 << 20);
        assert!(analyse(&seulement_des_espaces, &op()).is_err());
        // La complétion sur une ligne géante : rend sans panique et sans durer.
        let _ = completer(&mot_long, &cfg(), serveur(), None);
        let _ = equipement_vise(&mot_long, &cfg());
        assert!(t.elapsed() < BORNE, "trop long : {:?}", t.elapsed());
        // Une ligne de taille raisonnable reste acceptée.
        assert!(analyse(&format!("ex top name {}", "x".repeat(1000)), &cfg()).is_ok());
    }
}
