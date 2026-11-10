//! Tests d'acceptation verrouillés (WP015T) : XML, sélecteur, schéma léger, erreurs RPC,
//! filtre de sous-arbre et magasin du simulateur NETCONF (sans réseau).
//!
//! Écrits contre les signatures publiques du contrat `contrats/nos-testkit/testkit.md`
//! (la §13 prime). Convention de lecture : un test ne dit « erreur » que s'il en précise
//! le `error-tag` ; les données sont comparées par leurs valeurs, jamais par leur ordre
//! quand le contrat ne fixe pas l'ordre.

// Exigences non applicables à ce fichier (les autres sont déclarées dans sim_netconf.rs) :
// exigence-na: RFC6241-7.5-MUST-3 le simulateur n'a ni accès SNMP ni accès CLI
// exigence-na: RFC6241-7.9-MUST-1 pas de :confirmed-commit en J0 (capacité non annoncée)

use std::collections::BTreeMap;
use std::sync::Arc;

use nos_testkit::sim_store::{
    AttributXml, CheminLeger, Datastore, DefinitionListe, ErreurRpc, ErreurSchema, ErreurXml,
    FiltreSousArbre, MagasinSimule, NS_NETCONF_BASE, NoeudXml, OperationDefaut, OperationEdition,
    OptionErreur, SchemaLeger, Selecteur, Severite, SourceCopie, TagErreur, TypeErreur,
};
use proptest::prelude::*;

/// Espace de noms des données d'essai.
const NS_IF: &str = "urn:nosopensource:test:if";

#[cfg(test)]
mod aide {
    use super::*;

    pub const INTERFACES_XML: &str = "<interfaces xmlns=\"urn:nosopensource:test:if\">\
<interface><name>e1</name><mtu>1500</mtu><description>un</description></interface>\
<interface><name>e2</name><mtu>9000</mtu><description>deux</description></interface>\
</interfaces>";

    pub const SYSTEME_XML: &str =
        "<systeme xmlns=\"urn:nosopensource:test:if\"><dns>1.1.1.1</dns></systeme>";

    /// `<data>` contenant `contenu`.
    pub fn donnees_xml(contenu: &str) -> NoeudXml {
        NoeudXml::analyser(&format!(
            "<data xmlns=\"{NS_NETCONF_BASE}\">{contenu}</data>"
        ))
        .unwrap()
    }

    /// Configuration initiale : deux interfaces et un système avec un DNS.
    pub fn config_initiale() -> NoeudXml {
        donnees_xml(&format!("{INTERFACES_XML}{SYSTEME_XML}"))
    }

    /// `<config>` contenant `contenu` ; le préfixe `nc` désigne l'espace de noms de base.
    pub fn config_edit(contenu: &str) -> NoeudXml {
        NoeudXml::analyser(&format!(
            "<config xmlns=\"{NS_NETCONF_BASE}\" xmlns:nc=\"{NS_NETCONF_BASE}\">{contenu}</config>"
        ))
        .unwrap()
    }

    /// `<config>` avec des entrées de la liste `interface`.
    pub fn interfaces_edit(entrees: &str) -> NoeudXml {
        config_edit(&format!(
            "<interfaces xmlns=\"{NS_IF}\">{entrees}</interfaces>"
        ))
    }

    fn chemin(segments: &[&str]) -> CheminLeger {
        CheminLeger {
            segments: segments
                .iter()
                .map(|s| (Some(NS_IF.to_string()), (*s).to_string()))
                .collect(),
        }
    }

    /// Schéma léger : la liste `interface` (clé `name`) et la liste de feuilles `dns`.
    pub fn schema() -> SchemaLeger {
        SchemaLeger {
            listes: vec![DefinitionListe {
                chemin: chemin(&["interfaces", "interface"]),
                cles: vec!["name".to_string()],
            }],
            listes_feuilles: vec![chemin(&["systeme", "dns"])],
        }
    }

    pub fn magasin(avec_candidate: bool) -> MagasinSimule {
        MagasinSimule::nouveau(schema(), Some(Arc::new(config_initiale())), avec_candidate).unwrap()
    }

    pub fn running(m: &MagasinSimule) -> NoeudXml {
        m.lire(Datastore::Running, None).unwrap()
    }

    pub fn candidate(m: &MagasinSimule) -> NoeudXml {
        m.lire(Datastore::Candidate, None).unwrap()
    }

    pub type Entrees = BTreeMap<String, BTreeMap<String, String>>;

    /// Entrées de la liste `interface` : nom de l'entrée -> (nom de feuille -> texte).
    pub fn entrees(data: &NoeudXml) -> Entrees {
        let mut resultat = Entrees::new();
        for interfaces in data.enfants_nommes(Some(NS_IF), "interfaces") {
            for entree in interfaces.enfants_nommes(Some(NS_IF), "interface") {
                let nom = entree
                    .enfant(Some(NS_IF), "name")
                    .and_then(|n| n.texte.clone())
                    .unwrap_or_default();
                let feuilles = entree
                    .enfants
                    .iter()
                    .map(|f| (f.nom.clone(), f.texte.clone().unwrap_or_default()))
                    .collect();
                assert!(resultat.insert(nom, feuilles).is_none(), "entrée dupliquée");
            }
        }
        resultat
    }

    /// Entrées attendues : (nom, mtu, description).
    pub fn attendu(liste: &[(&str, Option<&str>, Option<&str>)]) -> Entrees {
        let mut resultat = Entrees::new();
        for (nom, mtu, description) in liste {
            let mut feuilles = BTreeMap::new();
            feuilles.insert("name".to_string(), (*nom).to_string());
            if let Some(m) = mtu {
                feuilles.insert("mtu".to_string(), (*m).to_string());
            }
            if let Some(d) = description {
                feuilles.insert("description".to_string(), (*d).to_string());
            }
            resultat.insert((*nom).to_string(), feuilles);
        }
        resultat
    }

    /// Les deux entrées de départ.
    pub fn initial() -> Entrees {
        attendu(&[
            ("e1", Some("1500"), Some("un")),
            ("e2", Some("9000"), Some("deux")),
        ])
    }

    /// Valeurs triées de la liste de feuilles `systeme/dns`.
    pub fn dns(data: &NoeudXml) -> Vec<String> {
        let mut valeurs: Vec<String> = data
            .enfants_nommes(Some(NS_IF), "systeme")
            .iter()
            .flat_map(|s| s.enfants_nommes(Some(NS_IF), "dns"))
            .map(|d| d.texte.clone().unwrap_or_default())
            .collect();
        valeurs.sort();
        valeurs
    }

    /// Élément d'essai dans l'espace de noms `NS_IF`.
    pub fn el(nom: &str) -> NoeudXml {
        NoeudXml::element(Some(NS_IF), nom)
    }

    /// Filtre de sous-arbre dont les enfants sont `enfants`.
    pub fn filtre(enfants: Vec<NoeudXml>) -> FiltreSousArbre {
        let mut f = NoeudXml::element(Some(NS_NETCONF_BASE), "filter")
            .avec_attribut(None, "type", "subtree");
        for e in enfants {
            f = f.avec_enfant(e);
        }
        FiltreSousArbre::analyser(&f).unwrap()
    }

    /// Descendants (à tout niveau) portant ce nom local.
    pub fn descendants<'a>(n: &'a NoeudXml, nom: &str, sortie: &mut Vec<&'a NoeudXml>) {
        for e in &n.enfants {
            if e.nom == nom {
                sortie.push(e);
            }
            descendants(e, nom, sortie);
        }
    }

    /// Ajoute `e8` (name, mtu, description) à `ds` au nom de `session`.
    pub fn ajouter_e8(m: &mut MagasinSimule, session: u32, ds: Datastore) {
        m.editer(
            session,
            ds,
            &interfaces_edit(
                "<interface><name>e8</name><mtu>800</mtu><description>huit</description></interface>",
            ),
            OperationDefaut::Merge,
            OptionErreur::StopOnError,
        )
        .unwrap();
    }

    /// Contrôle qu'une erreur unique a ce `error-tag`.
    pub fn un_seul_tag(erreurs: &[ErreurRpc], tag: TagErreur) {
        assert_eq!(erreurs.len(), 1, "une seule erreur attendue");
        assert_eq!(erreurs[0].tag, tag);
    }
}
use aide::*;

// ---------------------------------------------------------------------------
// XML
// ---------------------------------------------------------------------------

// exigence: BRIEF-BANC-2
#[test]
fn xml_constructeurs_chainables() {
    let n = NoeudXml::element(Some("urn:x"), "a")
        .avec_texte("t")
        .avec_attribut(None, "k", "v")
        .avec_enfant(NoeudXml::element(None, "b"))
        .avec_enfant(NoeudXml::element(None, "b").avec_texte("2"))
        .avec_enfant(NoeudXml::element(Some("urn:y"), "b"));
    assert_eq!(n.espace_noms.as_deref(), Some("urn:x"));
    assert_eq!(n.nom, "a");
    assert_eq!(n.texte.as_deref(), Some("t"));
    assert_eq!(
        n.attributs,
        vec![AttributXml {
            espace_noms: None,
            nom: "k".to_string(),
            valeur: "v".to_string()
        }]
    );
    assert_eq!(n.enfants.len(), 3);
    // `enfant` rend le premier ; `enfants_nommes` rend tous les homonymes du même espace.
    assert_eq!(n.enfant(None, "b"), Some(&n.enfants[0]));
    assert_eq!(n.enfants_nommes(None, "b").len(), 2);
    assert_eq!(n.enfants_nommes(Some("urn:y"), "b").len(), 1);
    assert!(n.enfant(Some("urn:x"), "b").is_none());
    assert!(n.enfants_nommes(None, "absent").is_empty());
}

// exigence: BRIEF-BANC-2
#[test]
fn xml_espaces_noms_resolus() {
    let a = NoeudXml::analyser("<a xmlns=\"urn:x\"><p:b xmlns:p=\"urn:y\"/></a>").unwrap();
    assert_eq!(a.espace_noms.as_deref(), Some("urn:x"));
    assert_eq!(a.nom, "a");
    assert!(
        a.attributs.is_empty(),
        "les déclarations xmlns ne sont pas des attributs"
    );
    assert_eq!(a.enfants.len(), 1);
    assert_eq!(a.enfants[0].espace_noms.as_deref(), Some("urn:y"));
    assert_eq!(a.enfants[0].nom, "b");
    assert!(a.enfant(Some("urn:y"), "b").is_some());
    assert!(a.enfant(Some("urn:x"), "b").is_none());
}

// exigence: BRIEF-BANC-2
#[test]
fn xml_prefixes_differents_meme_arbre() {
    let un = NoeudXml::analyser("<p:a xmlns:p=\"urn:x\"><p:b>1</p:b></p:a>").unwrap();
    let deux = NoeudXml::analyser("<a xmlns=\"urn:x\"><b>1</b></a>").unwrap();
    assert_eq!(un, deux);
}

// exigence: BRIEF-BANC-2
#[test]
fn xml_attributs_et_entites() {
    let a =
        NoeudXml::analyser("<a xmlns:p=\"urn:y\" p:k=\"v\" l=\"1&amp;2\">t &lt; u</a>").unwrap();
    // L'ordre des attributs n'est pas fixé par le contrat : on trie par nom.
    let mut attributs = a.attributs.clone();
    attributs.sort_by(|x, y| x.nom.cmp(&y.nom));
    assert_eq!(
        attributs,
        vec![
            AttributXml {
                espace_noms: Some("urn:y".to_string()),
                nom: "k".to_string(),
                valeur: "v".to_string()
            },
            AttributXml {
                espace_noms: None,
                nom: "l".to_string(),
                valeur: "1&2".to_string()
            },
        ]
    );
    assert_eq!(a.texte.as_deref(), Some("t < u"));
}

// exigence: BRIEF-BANC-2
#[test]
fn xml_declaration_commentaires_cdata_et_blancs() {
    let a = NoeudXml::analyser(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!-- un commentaire -->\n<a>\n  <b> x </b>\n  <c><![CDATA[<y>]]></c>\n  <d/>\n</a>\n",
    )
    .unwrap();
    assert_eq!(a.nom, "a");
    assert_eq!(a.texte, None, "les nœuds de texte blancs sont supprimés");
    assert_eq!(a.enfants.len(), 3);
    assert_eq!(
        a.enfants[0].texte.as_deref(),
        Some(" x "),
        "texte des feuilles conservé tel quel"
    );
    assert_eq!(
        a.enfants[1].texte.as_deref(),
        Some("<y>"),
        "CDATA devient du texte"
    );
    assert_eq!(a.enfants[2].texte, None);
}

// exigence: BRIEF-BANC-2
#[test]
fn xml_prefixe_inconnu() {
    assert_eq!(
        NoeudXml::analyser("<p:a/>"),
        Err(ErreurXml::PrefixeInconnu {
            prefixe: "p".to_string()
        })
    );
}

// exigence: RFC6241-3.2-MUST-1
#[test]
fn xml_dtd_refusee() {
    // RFC 6241 §3.2 : pas de déclaration de type de document dans le contenu NETCONF.
    let doc = "<!DOCTYPE a [<!ENTITY x \"y\">]><a>&x;</a>";
    assert_eq!(NoeudXml::analyser(doc), Err(ErreurXml::DtdInterdite));
    let avec_declaration = "<?xml version=\"1.0\"?><!DOCTYPE a><a/>";
    assert_eq!(
        NoeudXml::analyser(avec_declaration),
        Err(ErreurXml::DtdInterdite)
    );
}

// exigence: BRIEF-BANC-2
#[test]
fn xml_racine_multiple() {
    assert_eq!(
        NoeudXml::analyser("<a/><b/>"),
        Err(ErreurXml::RacineMultiple)
    );
}

// exigence: BRIEF-BANC-2
#[test]
fn xml_vide() {
    assert_eq!(NoeudXml::analyser(""), Err(ErreurXml::Vide));
    assert_eq!(NoeudXml::analyser("  \n "), Err(ErreurXml::Vide));
    assert_eq!(
        NoeudXml::analyser("<?xml version=\"1.0\"?><!-- rien -->"),
        Err(ErreurXml::Vide)
    );
}

// exigence: BRIEF-BANC-2
#[test]
fn xml_syntaxe() {
    for mauvais in ["<a><b></a>", "<a", "<a></b>", "<a attr=1/>"] {
        assert!(
            matches!(NoeudXml::analyser(mauvais), Err(ErreurXml::Syntaxe { .. })),
            "devrait être une erreur de syntaxe : {mauvais}"
        );
    }
}

// exigence: BRIEF-BANC-2
#[test]
fn xml_serialisation_une_ligne_deterministe() {
    let n = NoeudXml::analyser("<a xmlns=\"urn:x\" k=\"v\"><b>1</b><c/></a>").unwrap();
    let premier = n.serialiser();
    assert_eq!(premier, n.serialiser());
    assert!(!premier.contains('\n'));
    assert!(premier.contains("<b>1</b>"));
    assert_eq!(NoeudXml::analyser(&premier).unwrap(), n);
}

// exigence: BRIEF-BANC-2
#[test]
fn xml_lignes_indentees() {
    // Un conteneur prend deux lignes (ouverture, fermeture), une feuille une seule :
    // a et b sont des conteneurs, c et d des feuilles, soit 2 + 2 + 1 + 1 = 6 lignes
    // (voir l'exemple a > b du contrat : 3 lignes).
    let n = NoeudXml::analyser("<a><b><c>1</c><d>2</d></b></a>").unwrap();
    let texte = n.serialiser_indente();
    let lignes: Vec<&str> = texte.lines().map(str::trim).collect();
    assert_eq!(
        lignes,
        vec!["<a>", "<b>", "<c>1</c>", "<d>2</d>", "</b>", "</a>"]
    );
    assert_eq!(texte.lines().count(), 6);
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, cases: 64, ..ProptestConfig::default() })]

    // exigence: BRIEF-BANC-2
    #[test]
    fn prop_xml_aller_retour(n in arbre()) {
        // exigence: BRIEF-BANC-2
        let reparse = NoeudXml::analyser(&n.serialiser());
        prop_assert_eq!(reparse, Ok(n.clone()));
        let indente = NoeudXml::analyser(&n.serialiser_indente());
        prop_assert_eq!(indente, Ok(n));
    }
}

fn ns_alea() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("urn:essai:un".to_string()),
        Just("urn:essai:deux".to_string())
    ]
}

fn nom_alea() -> impl Strategy<Value = String> {
    "[a-wyz][a-z]{0,3}"
}

fn texte_alea() -> impl Strategy<Value = String> {
    // Au moins un caractère non blanc ; espaces de bord possibles ; pas de caractère de contrôle.
    "[a-zé0-9<>& ]{0,3}[a-zé0-9<>&]{1,6}[a-zé0-9<>& ]{0,3}"
}

fn feuille_alea() -> impl Strategy<Value = NoeudXml> {
    (
        ns_alea(),
        nom_alea(),
        proptest::option::of(texte_alea()),
        proptest::option::of(("[a-wyz][a-z]{0,2}", "[a-z0-9<>& ]{1,5}")),
    )
        .prop_map(|(ns, nom, texte, attribut)| {
            let mut n = NoeudXml::element(Some(&ns), &nom);
            if let Some((a, v)) = attribut {
                n = n.avec_attribut(None, &a, &v);
            }
            if let Some(t) = texte {
                n = n.avec_texte(&t);
            }
            n
        })
}

/// Arbres de profondeur au plus 4, de 0 à 5 enfants par nœud, avec deux espaces de noms.
fn arbre() -> impl Strategy<Value = NoeudXml> {
    feuille_alea().prop_recursive(4, 40, 5, |interieur| {
        (
            ns_alea(),
            nom_alea(),
            proptest::collection::vec(interieur, 0..=5),
        )
            .prop_map(|(ns, nom, enfants)| {
                let mut n = NoeudXml::element(Some(&ns), &nom);
                for e in enfants {
                    n = n.avec_enfant(e);
                }
                n
            })
    })
}

// ---------------------------------------------------------------------------
// Sélecteur et schéma léger
// ---------------------------------------------------------------------------

// exigence: BRIEF-BANC-2
#[test]
fn selecteur_predicat() {
    let data = config_initiale();
    let s = Selecteur::analyser("/interfaces/interface[name='e1']/mtu").unwrap();
    assert_eq!(s.etapes.len(), 3);
    assert_eq!(s.etapes[0].nom, "interfaces");
    assert_eq!(s.etapes[0].predicat, None);
    assert_eq!(
        s.etapes[1].predicat,
        Some(("name".to_string(), "e1".to_string()))
    );
    let trouves = s.selectionner(&data);
    assert_eq!(trouves.len(), 1);
    assert_eq!(trouves[0].nom, "mtu");
    assert_eq!(trouves[0].texte.as_deref(), Some("1500"));

    // Sans prédicat : les deux interfaces, dans l'ordre du document.
    let toutes = Selecteur::analyser("/interfaces/interface/name")
        .unwrap()
        .selectionner(&data);
    let noms: Vec<_> = toutes.iter().map(|n| n.texte.clone().unwrap()).collect();
    assert_eq!(noms, vec!["e1".to_string(), "e2".to_string()]);

    // Aucune correspondance.
    let aucune = Selecteur::analyser("/interfaces/interface[name='e9']/mtu")
        .unwrap()
        .selectionner(&data);
    assert!(aucune.is_empty());
}

// exigence: BRIEF-BANC-2
#[test]
fn selecteur_ne_nomme_pas_la_racine() {
    // La première étape désigne un enfant de la racine fournie (contrat §9 et §13).
    let data = config_initiale();
    let avec_racine = Selecteur::analyser("/data/interfaces/interface/mtu")
        .unwrap()
        .selectionner(&data);
    assert!(avec_racine.is_empty());
    let sans_racine = Selecteur::analyser("/interfaces/interface/mtu")
        .unwrap()
        .selectionner(&data);
    assert_eq!(sans_racine.len(), 2);
}

// exigence: BRIEF-BANC-2
#[test]
fn selecteur_syntaxe_invalide() {
    for mauvais in ["interfaces", "/a[b=c]", "/a[b='c'", "", "/a//b"] {
        assert!(
            matches!(Selecteur::analyser(mauvais), Err(ErreurXml::Syntaxe { .. })),
            "devrait être refusé : {mauvais:?}"
        );
    }
}

// exigence: BRIEF-BANC-2
#[test]
fn chemin_leger_analyse() {
    let c = CheminLeger::analyser("/{urn:x}a/{urn:x}b").unwrap();
    assert_eq!(
        c.segments,
        vec![
            (Some("urn:x".to_string()), "a".to_string()),
            (Some("urn:x".to_string()), "b".to_string())
        ]
    );
    for mauvais in ["a/b", "/{urn:x", "/{urn:x}"] {
        assert!(
            matches!(
                CheminLeger::analyser(mauvais),
                Err(ErreurSchema::Chemin { ref chemin, .. }) if chemin == mauvais
            ),
            "devrait être refusé : {mauvais:?}"
        );
    }
}

// exigence: BRIEF-BANC-2
#[test]
fn schema_leger_yaml() {
    let texte = "listes:\n  - chemin: /{urn:x}a/{urn:x}b\n    cles: [name, id]\nlistes_feuilles:\n  - /{urn:x}a/{urn:x}dns\n";
    let schema = SchemaLeger::depuis_yaml(texte).unwrap();
    assert_eq!(schema.listes.len(), 1);
    assert_eq!(schema.listes_feuilles.len(), 1);
    let liste = CheminLeger::analyser("/{urn:x}a/{urn:x}b").unwrap();
    let feuilles = CheminLeger::analyser("/{urn:x}a/{urn:x}dns").unwrap();
    let autre = CheminLeger::analyser("/{urn:x}a/{urn:x}c").unwrap();
    assert_eq!(
        schema.cles_de(&liste),
        Some(&["name".to_string(), "id".to_string()][..])
    );
    assert_eq!(schema.cles_de(&autre), None);
    assert_eq!(schema.cles_de(&feuilles), None);
    assert!(schema.est_liste_feuilles(&feuilles));
    assert!(!schema.est_liste_feuilles(&liste));
    assert!(!schema.est_liste_feuilles(&autre));

    // Chemin mal formé : l'erreur porte le chemin tel qu'écrit.
    let mauvais = "listes:\n  - chemin: pas-un-chemin\n    cles: [name]\n";
    assert!(matches!(
        SchemaLeger::depuis_yaml(mauvais),
        Err(ErreurSchema::Chemin { ref chemin, .. }) if chemin == "pas-un-chemin"
    ));
    // YAML invalide.
    assert!(matches!(
        SchemaLeger::depuis_yaml("listes: [: :"),
        Err(ErreurSchema::Yaml { .. })
    ));
}

// exigence: BRIEF-BANC-2
#[test]
fn schema_leger_vide() {
    let v = SchemaLeger::vide();
    assert!(v.listes.is_empty());
    assert!(v.listes_feuilles.is_empty());
    let chemin = CheminLeger::analyser("/{urn:x}a").unwrap();
    assert_eq!(v.cles_de(&chemin), None);
    assert!(!v.est_liste_feuilles(&chemin));
}

// ---------------------------------------------------------------------------
// Erreurs RPC
// ---------------------------------------------------------------------------

fn erreur_complete() -> ErreurRpc {
    ErreurRpc {
        type_erreur: TypeErreur::Application,
        tag: TagErreur::LockDenied,
        severite: Severite::Error,
        app_tag: Some("mon-app-tag".to_string()),
        chemin: Some("/interfaces/interface[name='e1']".to_string()),
        message: Some("verrou tenu < par & autrui".to_string()),
        info: vec![NoeudXml::element(Some(NS_NETCONF_BASE), "session-id").avec_texte("3")],
    }
}

// exigence: RFC6241-4.3-MUST-1
#[test]
fn erreur_rpc_aller_retour() {
    let e = erreur_complete();
    let xml = e.vers_xml();
    assert_eq!(xml.nom, "rpc-error");
    assert_eq!(xml.espace_noms.as_deref(), Some(NS_NETCONF_BASE));
    let texte = |nom: &str| {
        xml.enfant(Some(NS_NETCONF_BASE), nom)
            .and_then(|n| n.texte.clone())
    };
    assert_eq!(texte("error-type").as_deref(), Some("application"));
    assert_eq!(texte("error-tag").as_deref(), Some(e.tag.comme_texte()));
    assert_eq!(texte("error-tag").as_deref(), Some("lock-denied"));
    assert_eq!(texte("error-severity").as_deref(), Some("error"));
    assert_eq!(texte("error-app-tag").as_deref(), Some("mon-app-tag"));
    assert_eq!(
        texte("error-path").as_deref(),
        Some("/interfaces/interface[name='e1']")
    );
    assert_eq!(
        texte("error-message").as_deref(),
        Some("verrou tenu < par & autrui")
    );
    let info = xml.enfant(Some(NS_NETCONF_BASE), "error-info").unwrap();
    assert_eq!(info.enfants.len(), 1);
    assert_eq!(info.enfants[0].nom, "session-id");
    assert_eq!(info.enfants[0].texte.as_deref(), Some("3"));

    assert_eq!(ErreurRpc::depuis_xml(&xml), Ok(e.clone()));
    // Après un passage par le texte.
    let relu = NoeudXml::analyser(&xml.serialiser()).unwrap();
    assert_eq!(ErreurRpc::depuis_xml(&relu), Ok(e));
}

// exigence: RFC6241-4.3-MUST-1
#[test]
fn erreur_rpc_minimale_et_severites() {
    for (type_erreur, texte_type) in [
        (TypeErreur::Transport, "transport"),
        (TypeErreur::Rpc, "rpc"),
        (TypeErreur::Protocol, "protocol"),
        (TypeErreur::Application, "application"),
    ] {
        for (severite, texte_sev) in [(Severite::Error, "error"), (Severite::Warning, "warning")] {
            let e = ErreurRpc {
                type_erreur,
                tag: TagErreur::DataMissing,
                severite,
                app_tag: None,
                chemin: None,
                message: None,
                info: vec![],
            };
            let xml = e.vers_xml();
            let lire = |nom: &str| {
                xml.enfant(Some(NS_NETCONF_BASE), nom)
                    .and_then(|n| n.texte.clone())
            };
            assert_eq!(lire("error-type").as_deref(), Some(texte_type));
            assert_eq!(lire("error-severity").as_deref(), Some(texte_sev));
            assert_eq!(lire("error-tag").as_deref(), Some("data-missing"));
            assert!(xml.enfant(Some(NS_NETCONF_BASE), "error-app-tag").is_none());
            assert!(xml.enfant(Some(NS_NETCONF_BASE), "error-path").is_none());
            assert!(xml.enfant(Some(NS_NETCONF_BASE), "error-message").is_none());
            assert_eq!(ErreurRpc::depuis_xml(&xml), Ok(e));
        }
    }
}

// exigence: RFC6241-4.3-MUST-1
#[test]
fn erreur_rpc_champ_invalide() {
    let element =
        |nom: &str, texte: &str| NoeudXml::element(Some(NS_NETCONF_BASE), nom).avec_texte(texte);
    // error-tag manquant.
    let sans_tag = NoeudXml::element(Some(NS_NETCONF_BASE), "rpc-error")
        .avec_enfant(element("error-type", "protocol"))
        .avec_enfant(element("error-severity", "error"));
    assert!(matches!(
        ErreurRpc::depuis_xml(&sans_tag),
        Err(ErreurXml::ChampInvalide { ref champ, .. }) if champ == "error-tag"
    ));
    // error-tag inconnu.
    let tag_inconnu = NoeudXml::element(Some(NS_NETCONF_BASE), "rpc-error")
        .avec_enfant(element("error-type", "protocol"))
        .avec_enfant(element("error-tag", "pas-un-tag"))
        .avec_enfant(element("error-severity", "error"));
    assert!(matches!(
        ErreurRpc::depuis_xml(&tag_inconnu),
        Err(ErreurXml::ChampInvalide { ref champ, .. }) if champ == "error-tag"
    ));
    // error-type inconnu.
    let type_inconnu = NoeudXml::element(Some(NS_NETCONF_BASE), "rpc-error")
        .avec_enfant(element("error-type", "autre"))
        .avec_enfant(element("error-tag", "in-use"))
        .avec_enfant(element("error-severity", "error"));
    assert!(matches!(
        ErreurRpc::depuis_xml(&type_inconnu),
        Err(ErreurXml::ChampInvalide { ref champ, .. }) if champ == "error-type"
    ));
    // error-severity manquant.
    let sans_severite = NoeudXml::element(Some(NS_NETCONF_BASE), "rpc-error")
        .avec_enfant(element("error-type", "protocol"))
        .avec_enfant(element("error-tag", "in-use"));
    assert!(matches!(
        ErreurRpc::depuis_xml(&sans_severite),
        Err(ErreurXml::ChampInvalide { ref champ, .. }) if champ == "error-severity"
    ));
}

// exigence: RFC6241-4.3-MUST-1
#[test]
fn tag_texte_annexe_a() {
    let tous = [
        (TagErreur::InUse, "in-use"),
        (TagErreur::InvalidValue, "invalid-value"),
        (TagErreur::TooBig, "too-big"),
        (TagErreur::MissingAttribute, "missing-attribute"),
        (TagErreur::BadAttribute, "bad-attribute"),
        (TagErreur::UnknownAttribute, "unknown-attribute"),
        (TagErreur::MissingElement, "missing-element"),
        (TagErreur::BadElement, "bad-element"),
        (TagErreur::UnknownElement, "unknown-element"),
        (TagErreur::UnknownNamespace, "unknown-namespace"),
        (TagErreur::AccessDenied, "access-denied"),
        (TagErreur::LockDenied, "lock-denied"),
        (TagErreur::ResourceDenied, "resource-denied"),
        (TagErreur::RollbackFailed, "rollback-failed"),
        (TagErreur::DataExists, "data-exists"),
        (TagErreur::DataMissing, "data-missing"),
        (TagErreur::OperationNotSupported, "operation-not-supported"),
        (TagErreur::OperationFailed, "operation-failed"),
        (TagErreur::PartialOperation, "partial-operation"),
        (TagErreur::MalformedMessage, "malformed-message"),
    ];
    for (tag, texte) in tous {
        assert_eq!(tag.comme_texte(), texte);
        assert_eq!(TagErreur::depuis_texte(texte), Some(tag));
    }
    assert_eq!(TagErreur::depuis_texte("In-Use"), None);
    assert_eq!(TagErreur::depuis_texte(""), None);
    assert_eq!(TagErreur::depuis_texte("pas-un-tag"), None);
}

// exigence: BRIEF-BANC-2
#[test]
fn operation_edition_textes() {
    // RFC 6241 §7.2, attribut operation
    assert_eq!(OperationEdition::Merge.comme_texte(), "merge");
    assert_eq!(OperationEdition::Replace.comme_texte(), "replace");
    assert_eq!(OperationEdition::Create.comme_texte(), "create");
    assert_eq!(OperationEdition::Delete.comme_texte(), "delete");
    assert_eq!(OperationEdition::Remove.comme_texte(), "remove");
}

// ---------------------------------------------------------------------------
// Filtre de sous-arbre (RFC 6241 §6)
// ---------------------------------------------------------------------------

// exigence: BRIEF-BANC-2
#[test]
fn filtre_absent() {
    // RFC 6241 §7.1 et §6.4.1 : sans filtre, toute la configuration.
    let m = magasin(true);
    let tout = m.lire(Datastore::Running, None).unwrap();
    assert_eq!(tout, config_initiale());
    assert_eq!(tout.nom, "data");
    assert_eq!(entrees(&tout), initial());
    assert_eq!(dns(&tout), vec!["1.1.1.1".to_string()]);
}

// exigence: RFC6241-6.2.1-MUST-1
#[test]
fn filtre_vide() {
    // RFC 6241 §6.4.2 : un filtre vide ne retient rien.
    let filtre = filtre(vec![]);
    let resultat = filtre.appliquer(&config_initiale());
    assert_eq!(resultat.nom, "data");
    assert!(resultat.enfants.is_empty());
    assert!(resultat.texte.is_none());
    let m = magasin(true);
    let lu = m.lire(Datastore::Running, Some(&filtre)).unwrap();
    assert_eq!(lu.nom, "data");
    assert!(lu.enfants.is_empty());
}

// exigence: RFC6241-6.2.1-MUST-1
#[test]
fn filtre_espace_noms() {
    // Un élément d'un espace de noms absent de la configuration ne retient rien.
    let autre = NoeudXml::element(Some("urn:autre"), "interfaces");
    let resultat = filtre(vec![autre]).appliquer(&config_initiale());
    assert_eq!(resultat.nom, "data");
    assert!(resultat.enfants.is_empty());
}

// exigence: RFC6241-6.2.1-MUST-2
#[test]
fn filtre_element_sans_espace_noms() {
    // Un élément du filtre sans espace de noms est évalué dans tous les espaces de noms
    // que le serveur connaît.
    let sans_ns = NoeudXml::element(None, "interfaces");
    let resultat = filtre(vec![sans_ns]).appliquer(&config_initiale());
    assert_eq!(entrees(&resultat), initial());
    assert!(dns(&resultat).is_empty());
}

// exigence: BRIEF-BANC-2
#[test]
fn filtre_conteneur() {
    // RFC 6241 §6.2.3 : un nœud conteneur seul retient tout son sous-arbre.
    let data = config_initiale();
    let resultat = filtre(vec![el("interfaces")]).appliquer(&data);
    assert_eq!(resultat.nom, "data");
    assert_eq!(resultat.enfants.len(), 1);
    assert_eq!(resultat.enfants[0], data.enfants[0]);
    assert_eq!(entrees(&resultat), initial());
    assert!(resultat.enfant(Some(NS_IF), "systeme").is_none());
}

// exigence: BRIEF-BANC-2
#[test]
fn filtre_selection() {
    // RFC 6241 §6.2.4 : un nœud de sélection ne retient que ses homonymes.
    let f = filtre(vec![
        el("interfaces").avec_enfant(el("interface").avec_enfant(el("name"))),
    ]);
    let resultat = f.appliquer(&config_initiale());
    assert_eq!(
        entrees(&resultat),
        attendu(&[("e1", None, None), ("e2", None, None)])
    );
    assert!(resultat.enfant(Some(NS_IF), "systeme").is_none());
}

// exigence: RFC6241-6.2.5-MUST-1, RFC6241-6.2.5-MUST-2
#[test]
fn filtre_contenu() {
    // RFC 6241 §6.4.5 : une correspondance de contenu retient l'entrée entière, pas les autres.
    let f =
        filtre(vec![el("interfaces").avec_enfant(
            el("interface").avec_enfant(el("name").avec_texte("e1")),
        )]);
    let resultat = f.appliquer(&config_initiale());
    assert_eq!(
        entrees(&resultat),
        attendu(&[("e1", Some("1500"), Some("un"))])
    );
    // Aucune correspondance : pas d'entrée.
    let f =
        filtre(vec![el("interfaces").avec_enfant(
            el("interface").avec_enfant(el("name").avec_texte("e9")),
        )]);
    let vide = f.appliquer(&config_initiale());
    assert!(entrees(&vide).is_empty());
}

// exigence: BRIEF-BANC-2
#[test]
fn filtre_contenu_et_selection() {
    // RFC 6241 §6.4.6 : avec un nœud de contenu et un nœud de sélection, l'entrée retenue
    // montre la clé et les feuilles demandées, pas les autres.
    let f = filtre(vec![
        el("interfaces").avec_enfant(
            el("interface")
                .avec_enfant(el("name").avec_texte("e1"))
                .avec_enfant(el("mtu")),
        ),
    ]);
    let resultat = f.appliquer(&config_initiale());
    assert_eq!(entrees(&resultat), attendu(&[("e1", Some("1500"), None)]));
}

// exigence: RFC6241-6.2.2-MUST-1
#[test]
fn filtre_attribut() {
    // RFC 6241 §6.2.2 et §6.4.8 : seuls les éléments dont l'attribut a la valeur demandée.
    let data = NoeudXml::analyser(&format!(
        "<data xmlns=\"{NS_NETCONF_BASE}\" xmlns:t=\"{NS_IF}\"><t:top>\
<t:user t:groupe=\"admin\"><t:name>a</t:name></t:user>\
<t:user t:groupe=\"invite\"><t:name>b</t:name></t:user>\
</t:top></data>"
    ))
    .unwrap();
    let demande = |valeur: &str| {
        filtre(vec![el("top").avec_enfant(el("user").avec_attribut(
            Some(NS_IF),
            "groupe",
            valeur,
        ))])
        .appliquer(&data)
    };
    let admin = demande("admin");
    let top = admin.enfant(Some(NS_IF), "top").unwrap();
    let utilisateurs = top.enfants_nommes(Some(NS_IF), "user");
    assert_eq!(utilisateurs.len(), 1);
    assert_eq!(
        utilisateurs[0]
            .enfant(Some(NS_IF), "name")
            .unwrap()
            .texte
            .as_deref(),
        Some("a")
    );
    assert_eq!(
        utilisateurs[0].attributs,
        vec![AttributXml {
            espace_noms: Some(NS_IF.to_string()),
            nom: "groupe".to_string(),
            valeur: "admin".to_string()
        }]
    );
    let inconnu = demande("inconnu");
    let mut trouves = Vec::new();
    descendants(&inconnu, "user", &mut trouves);
    assert!(trouves.is_empty());
}

// exigence: BRIEF-BANC-2
#[test]
fn filtre_multiples_sous_arbres() {
    // RFC 6241 §6.4.7 : plusieurs sous-arbres demandés, tous rendus.
    let f = filtre(vec![
        el("interfaces").avec_enfant(el("interface").avec_enfant(el("name").avec_texte("e2"))),
        el("systeme"),
    ]);
    let resultat = f.appliquer(&config_initiale());
    assert_eq!(
        entrees(&resultat),
        attendu(&[("e2", Some("9000"), Some("deux"))])
    );
    assert_eq!(dns(&resultat), vec!["1.1.1.1".to_string()]);
}

// ---------------------------------------------------------------------------
// Magasin : création
// ---------------------------------------------------------------------------

// exigence: BRIEF-BANC-2
#[test]
fn magasin_racine_invalide() {
    // Contrat §13 : la racine de la configuration initiale doit être <data>.
    let mauvaise = Arc::new(config_edit(INTERFACES_XML));
    let erreur = MagasinSimule::nouveau(schema(), Some(mauvaise), true).unwrap_err();
    assert_eq!(erreur.tag, TagErreur::BadElement);
    assert_eq!(erreur.type_erreur, TypeErreur::Protocol);
}

// exigence: BRIEF-BANC-2
#[test]
fn magasin_sans_configuration_initiale() {
    let m = MagasinSimule::nouveau(SchemaLeger::vide(), None, true).unwrap();
    let data = running(&m);
    assert_eq!(data.nom, "data");
    assert!(data.enfants.is_empty());
    assert_eq!(candidate(&m), data);
    assert!(!m.candidate_modifiee());
}

// exigence: BRIEF-BANC-2
#[test]
fn datastore_absent() {
    // Contrat : un datastore absent répond partout operation-not-supported.
    let mut m = magasin(false);
    assert!(!m.possede_candidate());
    assert!(magasin(true).possede_candidate());
    let erreur = m.lire(Datastore::Candidate, None).unwrap_err();
    assert_eq!(erreur.tag, TagErreur::OperationNotSupported);
    let erreurs = m
        .editer(
            1,
            Datastore::Candidate,
            &interfaces_edit("<interface><name>e8</name></interface>"),
            OperationDefaut::Merge,
            OptionErreur::StopOnError,
        )
        .unwrap_err();
    un_seul_tag(&erreurs, TagErreur::OperationNotSupported);
    let erreur = m
        .copier(
            1,
            Datastore::Candidate,
            SourceCopie::Datastore(Datastore::Running),
        )
        .unwrap_err();
    assert_eq!(erreur.tag, TagErreur::OperationNotSupported);
    let erreur = m.verrouiller(Datastore::Candidate, 1).unwrap_err();
    assert_eq!(erreur.tag, TagErreur::OperationNotSupported);
    let erreur = m.valider_candidate(1).unwrap_err();
    assert_eq!(erreur.tag, TagErreur::OperationNotSupported);
    // Sans erreur possible : <data/> vide, 0 ligne, pas de détenteur, pas de modification.
    let vide = m.instantane(Datastore::Candidate);
    assert_eq!(vide.nom, "data");
    assert!(vide.enfants.is_empty());
    assert_eq!(m.nombre_lignes(Datastore::Candidate), 0);
    assert_eq!(m.detenteur_verrou(Datastore::Candidate), None);
    assert!(!m.candidate_modifiee());
    m.abandonner_candidate(1);
    // Running est intact.
    assert_eq!(running(&m), config_initiale());
}

// ---------------------------------------------------------------------------
// Magasin : edit-config
// ---------------------------------------------------------------------------

// exigence: RFC6241-7.2-MUST-1, RFC6241-7.2-MUST-2
#[test]
fn edit_merge_cree_et_fusionne() {
    // RFC 6241 §7.2, attribut operation : merge crée ce qui manque et fusionne le reste.
    let mut m = magasin(true);
    m.editer(
        1,
        Datastore::Running,
        &interfaces_edit("<interface><name>e3</name><mtu>1200</mtu></interface>"),
        OperationDefaut::Merge,
        OptionErreur::StopOnError,
    )
    .unwrap();
    let mut attendu_1 = initial();
    attendu_1.extend(attendu(&[("e3", Some("1200"), None)]));
    assert_eq!(entrees(&running(&m)), attendu_1);

    // Une feuille d'une entrée existante : remplacée ; les autres feuilles restent.
    m.editer(
        1,
        Datastore::Running,
        &interfaces_edit("<interface><name>e1</name><mtu>1400</mtu></interface>"),
        OperationDefaut::Merge,
        OptionErreur::StopOnError,
    )
    .unwrap();
    let mut attendu_2 = attendu_1;
    attendu_2.extend(attendu(&[("e1", Some("1400"), Some("un"))]));
    assert_eq!(entrees(&running(&m)), attendu_2);
    // Le reste de la configuration n'a pas bougé ; candidate non plus.
    assert_eq!(dns(&running(&m)), vec!["1.1.1.1".to_string()]);
    assert_eq!(candidate(&m), config_initiale());
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_replace() {
    // RFC 6241 §7.2, attribut operation : replace ne garde que le contenu fourni.
    let mut m = magasin(true);
    m.editer(
        1,
        Datastore::Running,
        &interfaces_edit(
            "<interface nc:operation=\"replace\"><name>e1</name><mtu>1300</mtu></interface>",
        ),
        OperationDefaut::Merge,
        OptionErreur::StopOnError,
    )
    .unwrap();
    let mut attendu_1 = initial();
    attendu_1.extend(attendu(&[("e1", Some("1300"), None)]));
    assert_eq!(entrees(&running(&m)), attendu_1);
    // replace d'une entrée absente : elle est créée.
    m.editer(
        1,
        Datastore::Running,
        &interfaces_edit(
            "<interface nc:operation=\"replace\"><name>e9</name><mtu>9</mtu></interface>",
        ),
        OperationDefaut::Merge,
        OptionErreur::StopOnError,
    )
    .unwrap();
    attendu_1.extend(attendu(&[("e9", Some("9"), None)]));
    assert_eq!(entrees(&running(&m)), attendu_1);
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_create_existant() {
    // RFC 6241 §7.2, attribut operation : create sur une donnée existante.
    let mut m = magasin(true);
    let avant = m.instantane(Datastore::Running);
    let erreurs = m
        .editer(
            1,
            Datastore::Running,
            &interfaces_edit(
                "<interface nc:operation=\"create\"><name>e1</name><mtu>1</mtu></interface>",
            ),
            OperationDefaut::Merge,
            OptionErreur::StopOnError,
        )
        .unwrap_err();
    un_seul_tag(&erreurs, TagErreur::DataExists);
    assert_eq!(erreurs[0].severite, Severite::Error);
    assert_eq!(m.instantane(Datastore::Running), avant);
    // create d'une entrée absente : créée.
    m.editer(
        1,
        Datastore::Running,
        &interfaces_edit("<interface nc:operation=\"create\"><name>e5</name></interface>"),
        OperationDefaut::Merge,
        OptionErreur::StopOnError,
    )
    .unwrap();
    assert!(entrees(&running(&m)).contains_key("e5"));
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_delete_absent() {
    // RFC 6241 §7.2, attribut operation : delete d'une donnée absente.
    let mut m = magasin(true);
    let avant = m.instantane(Datastore::Running);
    let erreurs = m
        .editer(
            1,
            Datastore::Running,
            &interfaces_edit("<interface nc:operation=\"delete\"><name>e9</name></interface>"),
            OperationDefaut::Merge,
            OptionErreur::StopOnError,
        )
        .unwrap_err();
    un_seul_tag(&erreurs, TagErreur::DataMissing);
    assert_eq!(m.instantane(Datastore::Running), avant);
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_delete_et_remove_existants() {
    // RFC 6241 §7.2, attribut operation : delete et remove retirent une donnée présente.
    let mut m = magasin(true);
    m.editer(
        1,
        Datastore::Running,
        &interfaces_edit("<interface nc:operation=\"delete\"><name>e1</name></interface>"),
        OperationDefaut::Merge,
        OptionErreur::StopOnError,
    )
    .unwrap();
    assert_eq!(
        entrees(&running(&m)),
        attendu(&[("e2", Some("9000"), Some("deux"))])
    );
    m.editer(
        1,
        Datastore::Running,
        &interfaces_edit("<interface nc:operation=\"remove\"><name>e2</name></interface>"),
        OperationDefaut::Merge,
        OptionErreur::StopOnError,
    )
    .unwrap();
    assert!(entrees(&running(&m)).is_empty());
    assert_eq!(dns(&running(&m)), vec!["1.1.1.1".to_string()]);

    // Suppression d'une feuille seulement.
    let mut m = magasin(true);
    m.editer(
        1,
        Datastore::Running,
        &interfaces_edit("<interface><name>e1</name><mtu nc:operation=\"delete\"/></interface>"),
        OperationDefaut::Merge,
        OptionErreur::StopOnError,
    )
    .unwrap();
    let mut attendu_1 = initial();
    attendu_1.extend(attendu(&[("e1", None, Some("un"))]));
    assert_eq!(entrees(&running(&m)), attendu_1);
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_remove_absent() {
    // RFC 6241 §7.2, attribut operation : remove d'une donnée absente réussit sans rien changer.
    let mut m = magasin(true);
    let avant = m.instantane(Datastore::Running);
    m.editer(
        1,
        Datastore::Running,
        &interfaces_edit("<interface nc:operation=\"remove\"><name>e9</name></interface>"),
        OperationDefaut::Merge,
        OptionErreur::StopOnError,
    )
    .unwrap();
    assert_eq!(m.instantane(Datastore::Running), avant);
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_defaut_aucune() {
    // RFC 6241 §7.2, default-operation none (contrat §16.6) : sur un emplacement existant,
    // un élément sans attribut operation ne modifie rien.
    let mut m = magasin(true);
    let avant = m.instantane(Datastore::Running);
    m.editer(
        1,
        Datastore::Running,
        &interfaces_edit("<interface><name>e1</name><mtu>1</mtu></interface>"),
        OperationDefaut::Aucune,
        OptionErreur::StopOnError,
    )
    .unwrap();
    assert_eq!(m.instantane(Datastore::Running), avant);
    assert_eq!(entrees(&running(&m)), initial());
    // Sur un emplacement absent : data-missing (type application), datastore inchangé.
    let erreurs = m
        .editer(
            1,
            Datastore::Running,
            &interfaces_edit("<interface><name>e7</name><mtu>7</mtu></interface>"),
            OperationDefaut::Aucune,
            OptionErreur::StopOnError,
        )
        .unwrap_err();
    un_seul_tag(&erreurs, TagErreur::DataMissing);
    assert_eq!(erreurs[0].type_erreur, TypeErreur::Application);
    assert_eq!(m.instantane(Datastore::Running), avant);
    // Une entrée portant un attribut operation est, elle, appliquée.
    m.editer(
        1,
        Datastore::Running,
        &interfaces_edit(
            "<interface nc:operation=\"merge\"><name>e1</name><mtu>1</mtu></interface>",
        ),
        OperationDefaut::Aucune,
        OptionErreur::StopOnError,
    )
    .unwrap();
    let mut attendu_1 = initial();
    attendu_1.extend(attendu(&[("e1", Some("1"), Some("un"))]));
    assert_eq!(entrees(&running(&m)), attendu_1);
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_defaut_replace() {
    // RFC 6241 §7.2, default-operation replace : tout le datastore est remplacé.
    let mut m = magasin(true);
    m.editer(
        1,
        Datastore::Running,
        &interfaces_edit("<interface><name>e5</name></interface>"),
        OperationDefaut::Replace,
        OptionErreur::StopOnError,
    )
    .unwrap();
    let data = running(&m);
    assert_eq!(entrees(&data), attendu(&[("e5", None, None)]));
    assert!(data.enfant(Some(NS_IF), "systeme").is_none());
}

fn deux_changements(premier: &str, second: &str) -> NoeudXml {
    interfaces_edit(&format!("{premier}{second}"))
}

const CREATE_E1: &str = "<interface nc:operation=\"create\"><name>e1</name></interface>";
const CREATE_E2: &str = "<interface nc:operation=\"create\"><name>e2</name></interface>";
const CREATE_E8: &str =
    "<interface nc:operation=\"create\"><name>e8</name><mtu>800</mtu></interface>";

// exigence: BRIEF-BANC-2
#[test]
fn edit_stop_on_error() {
    // RFC 6241 §7.2, error-option stop-on-error : la première erreur arrête tout.
    let mut m = magasin(true);
    let avant = m.instantane(Datastore::Running);
    let erreurs = m
        .editer(
            1,
            Datastore::Running,
            &deux_changements(CREATE_E1, CREATE_E8),
            OperationDefaut::Merge,
            OptionErreur::StopOnError,
        )
        .unwrap_err();
    un_seul_tag(&erreurs, TagErreur::DataExists);
    assert_eq!(m.instantane(Datastore::Running), avant);
    assert!(!entrees(&running(&m)).contains_key("e8"));
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_stop_on_error_garde_les_precedents() {
    // Contrat : stop-on-error garde les modifications déjà faites avant l'erreur.
    let mut m = magasin(true);
    let erreurs = m
        .editer(
            1,
            Datastore::Running,
            &deux_changements(CREATE_E8, CREATE_E1),
            OperationDefaut::Merge,
            OptionErreur::StopOnError,
        )
        .unwrap_err();
    un_seul_tag(&erreurs, TagErreur::DataExists);
    let mut attendu_1 = initial();
    attendu_1.extend(attendu(&[("e8", Some("800"), None)]));
    assert_eq!(entrees(&running(&m)), attendu_1);
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_continue_on_error() {
    // RFC 6241 §7.2, error-option continue-on-error : le reste est appliqué, toutes les
    // erreurs sont rendues.
    let mut m = magasin(true);
    let erreurs = m
        .editer(
            1,
            Datastore::Running,
            &deux_changements(CREATE_E1, CREATE_E8),
            OperationDefaut::Merge,
            OptionErreur::ContinueOnError,
        )
        .unwrap_err();
    un_seul_tag(&erreurs, TagErreur::DataExists);
    let mut attendu_1 = initial();
    attendu_1.extend(attendu(&[("e8", Some("800"), None)]));
    assert_eq!(entrees(&running(&m)), attendu_1);

    // Deux erreurs, un succès.
    let mut m = magasin(true);
    let erreurs = m
        .editer(
            1,
            Datastore::Running,
            &interfaces_edit(&format!("{CREATE_E1}{CREATE_E2}{CREATE_E8}")),
            OperationDefaut::Merge,
            OptionErreur::ContinueOnError,
        )
        .unwrap_err();
    assert_eq!(erreurs.len(), 2);
    assert!(erreurs.iter().all(|e| e.tag == TagErreur::DataExists));
    assert!(entrees(&running(&m)).contains_key("e8"));
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_rollback_on_error() {
    // La capacité :rollback-on-error n'est pas annoncée en J0, mais le magasin sait déjà
    // l'appliquer : dès qu'une erreur survient, rien n'est modifié (même les changements
    // réussis qui précèdent).
    let mut m = magasin(true);
    let avant = m.instantane(Datastore::Running);
    let erreurs = m
        .editer(
            1,
            Datastore::Running,
            &deux_changements(CREATE_E8, CREATE_E1),
            OperationDefaut::Merge,
            OptionErreur::RollbackOnError,
        )
        .unwrap_err();
    assert!(!erreurs.is_empty());
    assert_eq!(erreurs[0].tag, TagErreur::DataExists);
    assert_eq!(m.instantane(Datastore::Running), avant);
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_racine_invalide() {
    // Contrat : une racine qui n'est pas <config> donne bad-element.
    let mut m = magasin(true);
    let avant = m.instantane(Datastore::Running);
    let erreurs = m
        .editer(
            1,
            Datastore::Running,
            &config_initiale(),
            OperationDefaut::Merge,
            OptionErreur::StopOnError,
        )
        .unwrap_err();
    assert!(!erreurs.is_empty());
    assert_eq!(erreurs[0].tag, TagErreur::BadElement);
    assert_eq!(m.instantane(Datastore::Running), avant);
}

// exigence: BRIEF-BANC-2
#[test]
fn liste_feuilles() {
    // Une liste de feuilles : les entrées sont identifiées par leur texte, sans doublon.
    let mut m = magasin(true);
    m.editer(
        1,
        Datastore::Running,
        &config_edit(&format!(
            "<systeme xmlns=\"{NS_IF}\"><dns>8.8.8.8</dns><dns>1.1.1.1</dns></systeme>"
        )),
        OperationDefaut::Merge,
        OptionErreur::StopOnError,
    )
    .unwrap();
    assert_eq!(
        dns(&running(&m)),
        vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()]
    );
    // Le même merge une seconde fois ne change rien.
    let avant = m.instantane(Datastore::Running);
    m.editer(
        1,
        Datastore::Running,
        &config_edit(&format!(
            "<systeme xmlns=\"{NS_IF}\"><dns>8.8.8.8</dns></systeme>"
        )),
        OperationDefaut::Merge,
        OptionErreur::StopOnError,
    )
    .unwrap();
    assert_eq!(m.instantane(Datastore::Running), avant);
}

// ---------------------------------------------------------------------------
// Magasin : copy-config, delete-config
// ---------------------------------------------------------------------------

// exigence: RFC6241-7.3-MUST-1
#[test]
fn copie_meme_source_cible() {
    let mut m = magasin(true);
    let avant = m.instantane(Datastore::Running);
    let erreur = m
        .copier(
            1,
            Datastore::Running,
            SourceCopie::Datastore(Datastore::Running),
        )
        .unwrap_err();
    assert_eq!(erreur.tag, TagErreur::InvalidValue);
    let erreur = m
        .copier(
            1,
            Datastore::Candidate,
            SourceCopie::Datastore(Datastore::Candidate),
        )
        .unwrap_err();
    assert_eq!(erreur.tag, TagErreur::InvalidValue);
    assert_eq!(m.instantane(Datastore::Running), avant);
}

// exigence: BRIEF-BANC-2
#[test]
fn copie_config_vers_candidate() {
    // RFC 6241 §7.3 : la cible prend le contenu fourni.
    let mut m = magasin(true);
    let config = interfaces_edit("<interface><name>e9</name><mtu>9</mtu></interface>");
    m.copier(1, Datastore::Candidate, SourceCopie::Config(config.clone()))
        .unwrap();
    let data = candidate(&m);
    assert_eq!(data.nom, "data");
    assert_eq!(data.enfants, config.enfants);
    assert_eq!(entrees(&data), attendu(&[("e9", Some("9"), None)]));
    assert!(m.candidate_modifiee());
    assert_eq!(running(&m), config_initiale(), "running ne bouge pas");
}

// exigence: BRIEF-BANC-2
#[test]
fn copie_config_vers_running() {
    // RFC 6241 §7.3 : toute la configuration est remplacée, pas fusionnée.
    let mut m = magasin(true);
    let config = interfaces_edit("<interface><name>e9</name><mtu>9</mtu></interface>");
    m.copier(1, Datastore::Running, SourceCopie::Config(config))
        .unwrap();
    let data = running(&m);
    assert_eq!(entrees(&data), attendu(&[("e9", Some("9"), None)]));
    assert!(dns(&data).is_empty());
}

// exigence: BRIEF-BANC-2
#[test]
fn copie_datastore_vers_datastore() {
    // RFC 6241 §7.3 : copie de running vers candidate.
    let mut m = magasin(true);
    ajouter_e8(&mut m, 1, Datastore::Running);
    assert!(
        m.candidate_modifiee(),
        "running a changé, candidate est restée derrière"
    );
    m.copier(
        1,
        Datastore::Candidate,
        SourceCopie::Datastore(Datastore::Running),
    )
    .unwrap();
    assert_eq!(candidate(&m), running(&m));
    assert!(entrees(&candidate(&m)).contains_key("e8"));
    assert!(!m.candidate_modifiee());
}

// exigence: RFC6241-7.5-MUST-2
#[test]
fn copie_bloquee_par_verrou() {
    let mut m = magasin(true);
    m.verrouiller(Datastore::Running, 1).unwrap();
    let avant = m.instantane(Datastore::Running);
    let erreur = m
        .copier(
            2,
            Datastore::Running,
            SourceCopie::Config(interfaces_edit("<interface><name>e9</name></interface>")),
        )
        .unwrap_err();
    assert_eq!(erreur.tag, TagErreur::InUse);
    assert_eq!(m.instantane(Datastore::Running), avant);
    // La session qui tient le verrou peut écrire.
    m.copier(
        1,
        Datastore::Running,
        SourceCopie::Config(interfaces_edit("<interface><name>e9</name></interface>")),
    )
    .unwrap();
    assert_eq!(entrees(&running(&m)), attendu(&[("e9", None, None)]));
}

// exigence: BRIEF-BANC-2
#[test]
fn supprimer_running() {
    // RFC 6241 §7.4 : on ne supprime pas running.
    let mut m = magasin(true);
    let erreur = m.supprimer(1, Datastore::Running).unwrap_err();
    assert_eq!(erreur.tag, TagErreur::OperationNotSupported);
    assert_eq!(running(&m), config_initiale());
}

// exigence: RFC6241-7.5-MUST-2
#[test]
fn supprimer_candidate_verrouille() {
    let mut m = magasin(true);
    m.verrouiller(Datastore::Candidate, 1).unwrap();
    let erreur = m.supprimer(2, Datastore::Candidate).unwrap_err();
    assert_eq!(erreur.tag, TagErreur::InUse);
    assert_eq!(candidate(&m), config_initiale());
}

// ---------------------------------------------------------------------------
// Magasin : candidate
// ---------------------------------------------------------------------------

// exigence: RFC6241-8.3.4.1-MUST-2
#[test]
fn candidate_commit() {
    let mut m = magasin(true);
    ajouter_e8(&mut m, 1, Datastore::Candidate);
    assert!(m.candidate_modifiee());
    assert_eq!(
        running(&m),
        config_initiale(),
        "running ne bouge pas avant le commit"
    );
    assert!(!entrees(&running(&m)).contains_key("e8"));
    m.valider_candidate(1).unwrap();
    assert!(entrees(&running(&m)).contains_key("e8"));
    assert_eq!(running(&m), candidate(&m));
    assert!(!m.candidate_modifiee());
}

// exigence: BRIEF-BANC-2
#[test]
fn candidate_discard() {
    // RFC 6241 §8.3.4.2 : discard-changes remet candidate à l'état de running.
    let mut m = magasin(true);
    ajouter_e8(&mut m, 1, Datastore::Candidate);
    assert!(m.candidate_modifiee());
    m.abandonner_candidate(1);
    assert_eq!(candidate(&m), running(&m));
    assert_eq!(running(&m), config_initiale());
    assert!(!m.candidate_modifiee());
}

// exigence: RFC6241-8.3.4.1-MUST-3
#[test]
fn commit_running_verrouille_par_autre_session() {
    let mut m = magasin(true);
    ajouter_e8(&mut m, 1, Datastore::Candidate);
    m.verrouiller(Datastore::Running, 2).unwrap();
    let erreur = m.valider_candidate(1).unwrap_err();
    assert_eq!(erreur.tag, TagErreur::InUse);
    assert_eq!(running(&m), config_initiale());
    // La session qui tient le verrou de running peut valider.
    m.valider_candidate(2).unwrap();
    assert!(entrees(&running(&m)).contains_key("e8"));
}

// exigence: RFC6241-8.3.4.1-MUST-3
#[test]
fn verrou_commit_autre_session() {
    // Le verrou de candidate tenu par la session 1 empêche la session 2 de valider.
    let mut m = magasin(true);
    m.verrouiller(Datastore::Candidate, 1).unwrap();
    let erreur = m.valider_candidate(2).unwrap_err();
    assert_eq!(erreur.tag, TagErreur::InUse);
    assert_eq!(erreur.type_erreur, TypeErreur::Protocol);
    assert_eq!(running(&m), config_initiale());
    m.valider_candidate(1).unwrap();
}

// ---------------------------------------------------------------------------
// Magasin : verrous
// ---------------------------------------------------------------------------

// exigence: RFC6241-7.5-MUST-1, RFC6241-7.5-MUST-4
#[test]
fn verrou_refuse() {
    let mut m = magasin(true);
    assert_eq!(m.detenteur_verrou(Datastore::Running), None);
    m.verrouiller(Datastore::Running, 1).unwrap();
    assert_eq!(m.detenteur_verrou(Datastore::Running), Some(1));
    let erreur = m.verrouiller(Datastore::Running, 2).unwrap_err();
    assert_eq!(erreur.tag, TagErreur::LockDenied);
    assert_eq!(erreur.severite, Severite::Error);
    assert!(
        erreur
            .info
            .iter()
            .any(|n| n.nom == "session-id" && n.texte.as_deref() == Some("1")),
        "error-info doit porter le session-id du détenteur"
    );
    // La session détentrice ne peut pas non plus reprendre son propre verrou.
    let erreur = m.verrouiller(Datastore::Running, 1).unwrap_err();
    assert_eq!(erreur.tag, TagErreur::LockDenied);
    assert!(
        erreur
            .info
            .iter()
            .any(|n| n.nom == "session-id" && n.texte.as_deref() == Some("1"))
    );
    // Les deux datastores ont des verrous distincts.
    m.verrouiller(Datastore::Candidate, 2).unwrap();
    assert_eq!(m.detenteur_verrou(Datastore::Candidate), Some(2));
    assert_eq!(m.detenteur_verrou(Datastore::Running), Some(1));
}

// exigence: RFC6241-7.5-MUST-2
#[test]
fn verrou_bloque_ecriture() {
    let mut m = magasin(true);
    m.verrouiller(Datastore::Running, 1).unwrap();
    let avant = m.instantane(Datastore::Running);
    let erreurs = m
        .editer(
            2,
            Datastore::Running,
            &interfaces_edit(CREATE_E8),
            OperationDefaut::Merge,
            OptionErreur::StopOnError,
        )
        .unwrap_err();
    un_seul_tag(&erreurs, TagErreur::InUse);
    assert_eq!(m.instantane(Datastore::Running), avant);
    // La lecture reste permise à tous.
    assert_eq!(running(&m), avant);
    // La session détentrice écrit sans obstacle.
    m.editer(
        1,
        Datastore::Running,
        &interfaces_edit(CREATE_E8),
        OperationDefaut::Merge,
        OptionErreur::StopOnError,
    )
    .unwrap();
    assert!(entrees(&running(&m)).contains_key("e8"));
    // Le verrou de running ne bloque pas candidate.
    ajouter_e8(&mut m, 2, Datastore::Candidate);
}

// exigence: RFC6241-7.6-MUST-1
#[test]
fn deverrou_par_autre_session() {
    let mut m = magasin(true);
    m.verrouiller(Datastore::Running, 1).unwrap();
    let erreur = m.deverrouiller(Datastore::Running, 2).unwrap_err();
    assert_eq!(erreur.tag, TagErreur::OperationFailed);
    assert_eq!(m.detenteur_verrou(Datastore::Running), Some(1));
    // Déverrouiller sans verrou : même erreur.
    let erreur = m.deverrouiller(Datastore::Candidate, 1).unwrap_err();
    assert_eq!(erreur.tag, TagErreur::OperationFailed);
}

// exigence: RFC6241-7.6-MUST-1
#[test]
fn deverrou_libere() {
    let mut m = magasin(true);
    m.verrouiller(Datastore::Running, 1).unwrap();
    m.deverrouiller(Datastore::Running, 1).unwrap();
    assert_eq!(m.detenteur_verrou(Datastore::Running), None);
    m.verrouiller(Datastore::Running, 2).unwrap();
    assert_eq!(m.detenteur_verrou(Datastore::Running), Some(2));
}

// exigence: BRIEF-BANC-2
#[test]
fn deverrou_candidate_abandonne() {
    // Contrat §13 (RFC 6241 §8.3.5.2) : rendre le verrou de candidate abandonne ses changements.
    let mut m = magasin(true);
    m.verrouiller(Datastore::Candidate, 1).unwrap();
    ajouter_e8(&mut m, 1, Datastore::Candidate);
    assert!(m.candidate_modifiee());
    m.deverrouiller(Datastore::Candidate, 1).unwrap();
    assert!(!m.candidate_modifiee());
    assert_eq!(candidate(&m), running(&m));
}

// exigence: RFC6241-7.5-MUST-4
#[test]
fn verrou_candidate_modifiee() {
    // RFC 6241 §7.5 : pas de verrou sur candidate si elle contient des changements non validés.
    // Le contrat WP014 fixe le tag : operation-failed (lock-denied est réservé au verrou déjà tenu).
    let mut m = magasin(true);
    ajouter_e8(&mut m, 2, Datastore::Candidate);
    let erreur = m.verrouiller(Datastore::Candidate, 1).unwrap_err();
    assert_eq!(erreur.tag, TagErreur::OperationFailed);
    assert_eq!(m.detenteur_verrou(Datastore::Candidate), None);
    // Une fois les changements abandonnés, le verrou est accordé.
    m.abandonner_candidate(2);
    m.verrouiller(Datastore::Candidate, 1).unwrap();
    assert_eq!(m.detenteur_verrou(Datastore::Candidate), Some(1));
}

// exigence: RFC6241-2.1-MUST-2
#[test]
fn fin_session_libere() {
    // RFC 6241 §2.1 : les ressources d'une connexion sont libérées à sa fermeture.
    let mut m = magasin(true);
    m.verrouiller(Datastore::Running, 1).unwrap();
    m.verrouiller(Datastore::Candidate, 1).unwrap();
    ajouter_e8(&mut m, 1, Datastore::Candidate);
    assert!(m.candidate_modifiee());
    m.liberer_session(1);
    assert_eq!(m.detenteur_verrou(Datastore::Running), None);
    assert_eq!(m.detenteur_verrou(Datastore::Candidate), None);
    // Les changements de candidate faits sous verrou sont abandonnés.
    assert!(!m.candidate_modifiee());
    assert_eq!(candidate(&m), running(&m));
    // Les verrous sont pris par la session suivante sans erreur.
    m.verrouiller(Datastore::Running, 2).unwrap();
    m.verrouiller(Datastore::Candidate, 2).unwrap();
}

// exigence: BRIEF-BANC-2
#[test]
fn fin_session_sans_verrou_conserve_candidate() {
    // Une session qui ne tenait pas le verrou de candidate n'abandonne rien en partant ;
    // elle ne libère pas non plus les verrous des autres.
    let mut m = magasin(true);
    m.verrouiller(Datastore::Running, 2).unwrap();
    ajouter_e8(&mut m, 3, Datastore::Candidate);
    m.liberer_session(1);
    assert!(m.candidate_modifiee());
    assert!(entrees(&candidate(&m)).contains_key("e8"));
    assert_eq!(m.detenteur_verrou(Datastore::Running), Some(2));
}

// ---------------------------------------------------------------------------
// Magasin : instantané et lignes
// ---------------------------------------------------------------------------

// exigence: BRIEF-BANC-2
#[test]
fn instantane_est_une_copie() {
    let mut m = magasin(true);
    let avant = m.instantane(Datastore::Running);
    assert_eq!(avant, config_initiale());
    ajouter_e8(&mut m, 1, Datastore::Running);
    assert_eq!(
        avant,
        config_initiale(),
        "l'instantané ne suit pas le magasin"
    );
    assert_ne!(m.instantane(Datastore::Running), avant);
}

// exigence: BRIEF-BANC-2
#[test]
fn magasin_partage_la_config_initiale() {
    // La configuration initiale est partagée par Arc et copiée à la première modification :
    // modifier un magasin ne doit jamais changer l'autre ni la configuration partagée.
    let partagee = Arc::new(config_initiale());
    let mut a = MagasinSimule::nouveau(schema(), Some(Arc::clone(&partagee)), true).unwrap();
    let b = MagasinSimule::nouveau(schema(), Some(Arc::clone(&partagee)), true).unwrap();
    ajouter_e8(&mut a, 1, Datastore::Running);
    assert!(entrees(&running(&a)).contains_key("e8"));
    assert_eq!(running(&b), config_initiale());
    assert_eq!(*partagee, config_initiale());
}

// exigence: BRIEF-BANC-2
#[test]
fn nombre_lignes() {
    let mut m = magasin(true);
    let compte = |m: &MagasinSimule| {
        m.instantane(Datastore::Running)
            .serialiser_indente()
            .lines()
            .count()
    };
    assert_eq!(m.nombre_lignes(Datastore::Running), compte(&m));
    // data (2) + interfaces (2) + 2 interfaces de 2 + 3 lignes + systeme (2) + dns (1).
    assert_eq!(m.nombre_lignes(Datastore::Running), 17);
    ajouter_e8(&mut m, 1, Datastore::Running);
    assert_eq!(m.nombre_lignes(Datastore::Running), compte(&m));
    assert_eq!(m.nombre_lignes(Datastore::Running), 22);
    // candidate n'a pas changé.
    assert_eq!(m.nombre_lignes(Datastore::Candidate), 17);
}
