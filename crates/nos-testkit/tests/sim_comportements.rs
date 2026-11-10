//! Tests d'acceptation (WP016T) : réglages du simulateur (latence, pannes, particularités,
//! générateur de configuration) et effets observés par SSH sur un simulateur réel.
//!
//! Le client SSH ci-dessous est volontairement brut : sous-système `netconf`, trames `]]>]]>`
//! découpées par le test, sans `client_netconf` (WP017). Les identifiants sont générés à
//! l'exécution.

use std::collections::HashSet;
use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nos_testkit::sim_comportements::{
    Alea, Comportements, Declencheur, Effet, ErreurComportements, EtatPannes, GenerateurConfig,
    Latence, Panne, Particularites, Repetition,
};
use nos_testkit::sim_netconf::{
    Authentification, ConfigSimulateur, PoigneeSimulateur, Simulateur, VersionBase,
};
use nos_testkit::sim_store::{
    Datastore, MagasinSimule, NS_NETCONF_BASE, NoeudXml, OperationDefaut, OptionErreur, TagErreur,
};
use proptest::prelude::*;
use russh::keys::PublicKeyOrCertificate;
use russh::{Channel, ChannelMsg, client};

type Res<T> = Result<T, Box<dyn Error>>;

const NS: &str = "urn:nosopensource:testkit:exemple";
const NS_SYNTHETIQUE: &str = "urn:nosopensource:testkit:synthetique";
const BASE_1_0: &str = "urn:ietf:params:netconf:base:1.0";
const GET_CONFIG: &str = "<get-config><source><running/></source></get-config>";
const HELLO_CLIENT: &str = "<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>";

// ---------------------------------------------------------------- aides générales

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn aleatoire_hex() -> String {
    use std::hash::{BuildHasher, Hasher, RandomState};
    let mut h = RandomState::new().build_hasher();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    h.write_u128(nanos);
    format!("{:016x}", h.finish())
}

#[derive(Clone)]
struct Id {
    utilisateur: String,
    mot_de_passe: String,
}

fn identifiants() -> Id {
    Id {
        utilisateur: format!("u{}", aleatoire_hex()),
        mot_de_passe: format!("m{}{}", aleatoire_hex(), aleatoire_hex()),
    }
}

fn panne(declencheur: Declencheur, effet: Effet, repetition: Repetition) -> Panne {
    Panne {
        declencheur,
        effet,
        repetition,
    }
}

fn comportements_avec(pannes: Vec<Panne>) -> Comportements {
    Comportements {
        pannes,
        ..Comportements::default()
    }
}

fn config_initiale() -> Res<NoeudXml> {
    let texte = format!(
        "<data xmlns=\"{NS_NETCONF_BASE}\"><systeme xmlns=\"{NS}\"><nom>initial</nom></systeme></data>"
    );
    Ok(NoeudXml::analyser(&texte)?)
}

fn contenu_systeme(valeur: &str) -> String {
    format!("<systeme xmlns=\"{NS}\"><nom>{valeur}</nom></systeme>")
}

fn edit_config(cible: &str, valeur: &str) -> String {
    format!(
        "<edit-config><target><{cible}/></target><config>{}</config></edit-config>",
        contenu_systeme(valeur)
    )
}

fn nom_systeme(data: &NoeudXml) -> Option<String> {
    data.enfant(Some(NS), "systeme")?
        .enfant(Some(NS), "nom")?
        .texte
        .clone()
}

fn configuration(nom: &str, id: &Id, comportements: Comportements) -> Res<ConfigSimulateur> {
    let mut config = ConfigSimulateur::nouvelle(
        nom,
        Authentification::MotDePasse {
            utilisateur: id.utilisateur.clone(),
            mot_de_passe: id.mot_de_passe.clone(),
        },
    );
    config.config_initiale = Some(Arc::new(config_initiale()?));
    config.comportements = comportements;
    Ok(config)
}

async fn demarrer(comportements: Comportements) -> Res<(PoigneeSimulateur, Id)> {
    let id = identifiants();
    let config = configuration("sim-test", &id, comportements)?;
    let sim = Simulateur::demarrer(config).await?;
    Ok((sim, id))
}

async fn attendre_sessions(sim: &PoigneeSimulateur, attendu: usize) -> bool {
    let limite = Instant::now() + Duration::from_secs(3);
    while Instant::now() < limite {
        if sim.sessions_ouvertes() == attendu {
            return true;
        }
        tokio::time::sleep(ms(25)).await;
    }
    sim.sessions_ouvertes() == attendu
}

// ---------------------------------------------------------------- réponses XML

fn analyser(texte: &str) -> Res<NoeudXml> {
    Ok(NoeudXml::analyser(texte)?)
}

fn identifiant_message(reponse: &NoeudXml) -> Option<&str> {
    reponse
        .attributs
        .iter()
        .find(|a| a.nom == "message-id")
        .map(|a| a.valeur.as_str())
}

fn est_ok(reponse: &NoeudXml) -> bool {
    reponse.nom == "rpc-reply"
        && reponse.espace_noms.as_deref() == Some(NS_NETCONF_BASE)
        && reponse.enfant(Some(NS_NETCONF_BASE), "ok").is_some()
}

fn donnees(reponse: &NoeudXml) -> Option<&NoeudXml> {
    reponse.enfant(Some(NS_NETCONF_BASE), "data")
}

fn erreur(reponse: &NoeudXml) -> Option<&NoeudXml> {
    reponse.enfant(Some(NS_NETCONF_BASE), "rpc-error")
}

fn champ<'a>(noeud: &'a NoeudXml, nom: &str) -> Option<&'a str> {
    noeud.enfant(Some(NS_NETCONF_BASE), nom)?.texte.as_deref()
}

fn verifier_erreur(reponse: &NoeudXml, tag: &str, message: &str, identifiant: &str) -> Res<()> {
    assert_eq!(reponse.nom, "rpc-reply");
    assert_eq!(identifiant_message(reponse), Some(identifiant));
    let e = erreur(reponse).ok_or("<rpc-error> attendue")?;
    assert_eq!(champ(e, "error-type"), Some("protocol"));
    assert_eq!(champ(e, "error-tag"), Some(tag));
    assert_eq!(champ(e, "error-severity"), Some("error"));
    assert_eq!(champ(e, "error-message"), Some(message));
    assert!(donnees(reponse).is_none() && !est_ok(reponse));
    Ok(())
}

// ---------------------------------------------------------------- client SSH brut

struct Hote;

impl client::Handler for Hote {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _cle: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

#[derive(Debug)]
enum Lecture {
    Message(String),
    Ferme,
    Silence,
}

struct Ssh {
    _handle: client::Handle<Hote>,
    canal: Channel<client::Msg>,
    tampon: Vec<u8>,
    compteur: u32,
}

fn extraire(tampon: &mut Vec<u8>) -> Option<String> {
    let marque = b"]]>]]>";
    let position = tampon.windows(marque.len()).position(|f| f == marque)?;
    let reste = tampon.split_off(position + marque.len());
    let mut message = std::mem::replace(tampon, reste);
    message.truncate(position);
    Some(String::from_utf8_lossy(&message).into_owned())
}

impl Ssh {
    async fn connecter_interne(adresse: SocketAddr, id: &Id) -> Res<Ssh> {
        let config = Arc::new(client::Config::default());
        let mut handle = client::connect(config, adresse, Hote).await?;
        let auth = handle
            .authenticate_password(id.utilisateur.clone(), id.mot_de_passe.clone())
            .await?;
        if !auth.success() {
            return Err("authentification refusée".into());
        }
        let canal = handle.channel_open_session().await?;
        canal.request_subsystem(true, "netconf").await?;
        Ok(Ssh {
            _handle: handle,
            canal,
            tampon: Vec::new(),
            compteur: 0,
        })
    }

    async fn connecter(adresse: SocketAddr, id: &Id) -> Res<Ssh> {
        match tokio::time::timeout(
            Duration::from_secs(20),
            Self::connecter_interne(adresse, id),
        )
        .await
        {
            Ok(resultat) => resultat,
            Err(_) => Err("délai de connexion SSH dépassé".into()),
        }
    }

    async fn envoyer(&mut self, message: &str) -> Res<()> {
        let mut octets = message.as_bytes().to_vec();
        octets.extend_from_slice(b"]]>]]>");
        self.canal.data(&octets[..]).await?;
        Ok(())
    }

    async fn lire(&mut self, delai: Duration) -> Lecture {
        let limite = Instant::now() + delai;
        loop {
            if let Some(message) = extraire(&mut self.tampon) {
                return Lecture::Message(message);
            }
            let reste = limite.saturating_duration_since(Instant::now());
            match tokio::time::timeout(reste, self.canal.wait()).await {
                Err(_) => return Lecture::Silence,
                Ok(None) => return Lecture::Ferme,
                Ok(Some(ChannelMsg::Data { data })) => self.tampon.extend_from_slice(&data),
                Ok(Some(
                    ChannelMsg::Eof
                    | ChannelMsg::Close
                    | ChannelMsg::Failure
                    | ChannelMsg::OpenFailure(_),
                )) => return Lecture::Ferme,
                Ok(Some(_)) => {}
            }
        }
    }

    /// Lit le `<hello>` du serveur, envoie celui du client (base 1.0 seulement) et renvoie
    /// le texte du `<hello>` du serveur.
    async fn hello(&mut self) -> Res<String> {
        let serveur = attendre(
            self.lire(Duration::from_secs(10)).await,
            "<hello> du serveur",
        )?;
        self.envoyer(HELLO_CLIENT).await?;
        Ok(serveur)
    }

    /// Ouvre une session complète (SSH, sous-système, échange des `<hello>`).
    async fn ouvrir(adresse: SocketAddr, id: &Id) -> Res<Ssh> {
        let mut ssh = Self::connecter(adresse, id).await?;
        ssh.hello().await?;
        Ok(ssh)
    }

    /// Envoie un `<rpc>` et renvoie son `message-id`.
    async fn envoyer_rpc(&mut self, corps: &str) -> Res<String> {
        self.compteur += 1;
        let identifiant = self.compteur.to_string();
        let message =
            format!("<rpc xmlns=\"{NS_NETCONF_BASE}\" message-id=\"{identifiant}\">{corps}</rpc>");
        self.envoyer(&message).await?;
        Ok(identifiant)
    }

    async fn rpc(&mut self, corps: &str, delai: Duration) -> Res<(String, Lecture)> {
        let identifiant = self.envoyer_rpc(corps).await?;
        Ok((identifiant, self.lire(delai).await))
    }

    /// Envoie un `<rpc>` et exige une réponse analysée, dans un délai de 10 s.
    async fn rpc_reponse(&mut self, corps: &str) -> Res<(String, NoeudXml)> {
        let (identifiant, lecture) = self.rpc(corps, Duration::from_secs(10)).await?;
        let texte = attendre(lecture, corps)?;
        Ok((identifiant, analyser(&texte)?))
    }
}

fn attendre(lecture: Lecture, contexte: &str) -> Res<String> {
    match lecture {
        Lecture::Message(m) => Ok(m),
        Lecture::Ferme => Err(format!("canal fermé : {contexte}").into()),
        Lecture::Silence => Err(format!("aucune réponse : {contexte}").into()),
    }
}

fn capacites_du_hello(hello: &str) -> Res<Vec<String>> {
    let noeud = analyser(hello)?;
    assert_eq!(noeud.nom, "hello");
    let capacites = noeud
        .enfant(Some(NS_NETCONF_BASE), "capabilities")
        .ok_or("<capabilities> attendu")?;
    Ok(capacites
        .enfants_nommes(Some(NS_NETCONF_BASE), "capability")
        .iter()
        .filter_map(|c| c.texte.clone())
        .collect())
}

// ================================================================ réglages : défaut et YAML

// exigence: BRIEF-BANC-2
#[test]
fn comportements_defaut_neutre() -> Res<()> {
    let c = Comportements::default();
    assert_eq!(c.latence, Latence::default());
    assert_eq!(c.latence.fixe, Duration::ZERO);
    assert_eq!(c.latence.gigue, Duration::ZERO);
    assert_eq!(c.latence.par_kio, Duration::ZERO);
    assert!(c.pannes.is_empty());
    assert_eq!(c.particularites, Particularites::default());
    assert!(c.particularites.capacites.is_none());
    assert!(c.particularites.versions_base.is_none());
    assert!(c.particularites.avec_candidate.is_none());
    assert!(c.particularites.running_modifiable.is_none());
    assert!(c.particularites.prefixe_reponse.is_none());
    assert!(c.particularites.attributs_reponse.is_empty());
    assert_eq!(c.graine, 0);

    // La latence neutre ne retarde jamais, quelle que soit la taille.
    let mut alea = Alea::nouveau(c.graine);
    assert_eq!(c.latence.calculer(0, &mut alea), Duration::ZERO);
    assert_eq!(
        c.latence.calculer(10 * 1024 * 1024, &mut alea),
        Duration::ZERO
    );

    // Aucune panne ne se déclenche.
    let mut etat = EtatPannes::nouveau(&c.pannes);
    for _ in 0..10 {
        assert_eq!(etat.sur_connexion(), None);
        assert_eq!(etat.sur_message("commit"), None);
    }

    // Des particularités neutres ne changent rien à la configuration.
    let id = identifiants();
    let mut config = configuration("sim-neutre", &id, Comportements::default())?;
    let avant = config.clone();
    c.particularites.appliquer(&mut config);
    assert_eq!(config.nom, avant.nom);
    assert_eq!(config.ecoute, avant.ecoute);
    assert_eq!(config.versions_base, avant.versions_base);
    assert_eq!(config.avec_candidate, avant.avec_candidate);
    assert_eq!(config.running_modifiable, avant.running_modifiable);
    assert_eq!(
        config.capacites_supplementaires,
        avant.capacites_supplementaires
    );
    Ok(())
}

const YAML_COMPLET: &str = r#"
graine: 7
latence: {fixe_ms: 20, gigue_ms: 5, par_kio_ms: 1}
pannes:
  - declencheur: {apres_messages: 3}
    effet: muet
    repetition: une_fois
  - declencheur: {operation: commit}
    effet: {erreur_rpc: {tag: operation-failed, message: "échec simulé"}}
    repetition: toujours
particularites:
  capacites: ["urn:exemple:cap-a", "urn:exemple:cap-b"]
  versions_base: ["1.1", "1.0"]
  avec_candidate: false
  running_modifiable: false
  prefixe_reponse: nc
  attributs_reponse: [["xmlns:x", "urn:x"], ["x:y", "1"]]
"#;

// exigence: BRIEF-BANC-2
#[test]
fn yaml_complet() -> Res<()> {
    let attendu = Comportements {
        latence: Latence {
            fixe: ms(20),
            gigue: ms(5),
            par_kio: ms(1),
        },
        pannes: vec![
            panne(
                Declencheur::ApresMessages(3),
                Effet::Muet,
                Repetition::UneFois,
            ),
            panne(
                Declencheur::Operation("commit".into()),
                Effet::ErreurRpc {
                    tag: TagErreur::OperationFailed,
                    message: "échec simulé".into(),
                },
                Repetition::Toujours,
            ),
        ],
        particularites: Particularites {
            capacites: Some(vec!["urn:exemple:cap-a".into(), "urn:exemple:cap-b".into()]),
            versions_base: Some(vec![VersionBase::V1_1, VersionBase::V1_0]),
            avec_candidate: Some(false),
            running_modifiable: Some(false),
            prefixe_reponse: Some("nc".into()),
            attributs_reponse: vec![
                ("xmlns:x".into(), "urn:x".into()),
                ("x:y".into(), "1".into()),
            ],
        },
        graine: 7,
    };
    assert_eq!(Comportements::depuis_yaml(YAML_COMPLET)?, attendu);
    Ok(())
}

// exigence: BRIEF-BANC-2
#[test]
fn yaml_tous_declencheurs_et_effets() -> Res<()> {
    let texte = r#"
pannes:
  - {declencheur: toujours, effet: couper_connexion, repetition: toujours}
  - {declencheur: {apres_messages: 5}, effet: muet, repetition: une_fois}
  - {declencheur: {operation: edit-config}, effet: {delai_ms: 1500}, repetition: toujours}
  - {declencheur: {apres_connexions: 2}, effet: refuser_connexion, repetition: une_fois}
  - {declencheur: toujours, effet: fermer_apres_reponse, repetition: une_fois}
  - {declencheur: {operation: commit}, effet: {erreur_rpc: {tag: in-use, message: "occupé"}}, repetition: toujours}
"#;
    let attendu = vec![
        panne(
            Declencheur::Toujours,
            Effet::CouperConnexion,
            Repetition::Toujours,
        ),
        panne(
            Declencheur::ApresMessages(5),
            Effet::Muet,
            Repetition::UneFois,
        ),
        panne(
            Declencheur::Operation("edit-config".into()),
            Effet::Delai(ms(1500)),
            Repetition::Toujours,
        ),
        panne(
            Declencheur::ApresConnexions(2),
            Effet::RefuserConnexion,
            Repetition::UneFois,
        ),
        panne(
            Declencheur::Toujours,
            Effet::FermerApresReponse,
            Repetition::UneFois,
        ),
        panne(
            Declencheur::Operation("commit".into()),
            Effet::ErreurRpc {
                tag: TagErreur::InUse,
                message: "occupé".into(),
            },
            Repetition::Toujours,
        ),
    ];
    let lu = Comportements::depuis_yaml(texte)?;
    assert_eq!(lu.pannes, attendu);
    // Les autres clés sont absentes : valeurs neutres.
    assert_eq!(lu.latence, Latence::default());
    assert_eq!(lu.particularites, Particularites::default());
    assert_eq!(lu.graine, 0);
    Ok(())
}

// exigence: BRIEF-BANC-2
#[test]
fn yaml_tags_erreur_annexe_a() -> Res<()> {
    let tags = [
        ("in-use", TagErreur::InUse),
        ("invalid-value", TagErreur::InvalidValue),
        ("too-big", TagErreur::TooBig),
        ("missing-attribute", TagErreur::MissingAttribute),
        ("bad-attribute", TagErreur::BadAttribute),
        ("unknown-attribute", TagErreur::UnknownAttribute),
        ("missing-element", TagErreur::MissingElement),
        ("bad-element", TagErreur::BadElement),
        ("unknown-element", TagErreur::UnknownElement),
        ("unknown-namespace", TagErreur::UnknownNamespace),
        ("access-denied", TagErreur::AccessDenied),
        ("lock-denied", TagErreur::LockDenied),
        ("resource-denied", TagErreur::ResourceDenied),
        ("rollback-failed", TagErreur::RollbackFailed),
        ("data-exists", TagErreur::DataExists),
        ("data-missing", TagErreur::DataMissing),
        ("operation-not-supported", TagErreur::OperationNotSupported),
        ("operation-failed", TagErreur::OperationFailed),
        ("partial-operation", TagErreur::PartialOperation),
        ("malformed-message", TagErreur::MalformedMessage),
    ];
    for (texte, tag) in tags {
        let yaml = format!(
            "pannes:\n  - declencheur: toujours\n    effet:\n      erreur_rpc:\n        tag: {texte}\n        message: m\n    repetition: toujours\n"
        );
        let lu = Comportements::depuis_yaml(&yaml)?;
        assert_eq!(
            lu.pannes,
            vec![panne(
                Declencheur::Toujours,
                Effet::ErreurRpc {
                    tag,
                    message: "m".into()
                },
                Repetition::Toujours
            )],
            "tag {texte}"
        );
    }
    Ok(())
}

// exigence: BRIEF-BANC-2
#[test]
fn yaml_cles_absentes() -> Res<()> {
    assert_eq!(Comportements::depuis_yaml("{}")?, Comportements::default());
    assert_eq!(
        Comportements::depuis_yaml("graine: 3\n")?,
        Comportements {
            graine: 3,
            ..Comportements::default()
        }
    );
    assert_eq!(
        Comportements::depuis_yaml("latence:\n  par_kio_ms: 2\n")?,
        Comportements {
            latence: Latence {
                par_kio: ms(2),
                ..Latence::default()
            },
            ..Comportements::default()
        }
    );
    assert_eq!(
        Comportements::depuis_yaml("particularites:\n  avec_candidate: false\n")?,
        Comportements {
            particularites: Particularites {
                avec_candidate: Some(false),
                ..Particularites::default()
            },
            ..Comportements::default()
        }
    );
    Ok(())
}

// exigence: BRIEF-BANC-2
#[test]
fn yaml_invalide() {
    // YAML mal formé : variante `Yaml`.
    for texte in [
        "graine: [1, 2\n",
        "latence: {fixe_ms: 20\n",
        "pannes: [\n  - {declencheur: toujours\n",
    ] {
        let r = Comportements::depuis_yaml(texte);
        assert!(
            matches!(r, Err(ErreurComportements::Yaml { .. })),
            "YAML mal formé accepté ou mal classé : {texte:?} -> {r:?}"
        );
    }

    // Valeurs refusées : variante `Valeur`, avec le champ nommé.
    let valeurs: [(&str, &str); 9] = [
        (
            "pannes:\n  - declencheur: toujours\n    effet:\n      erreur_rpc:\n        tag: frob\n        message: x\n    repetition: une_fois\n",
            "tag",
        ),
        ("latence:\n  fixe_ms: -5\n", "fixe"),
        ("latence:\n  gigue_ms: -1\n", "gigue"),
        ("latence:\n  par_kio_ms: -1\n", "par_kio"),
        (
            "pannes:\n  - declencheur: toujours\n    effet:\n      delai_ms: -1\n    repetition: toujours\n",
            "delai",
        ),
        (
            "particularites:\n  versions_base: [\"2.0\"]\n",
            "versions_base",
        ),
        (
            "pannes:\n  - declencheur: parfois\n    effet: muet\n    repetition: toujours\n",
            "declencheur",
        ),
        (
            "pannes:\n  - declencheur: toujours\n    effet: explose\n    repetition: toujours\n",
            "effet",
        ),
        (
            "pannes:\n  - declencheur: toujours\n    effet: muet\n    repetition: deux_fois\n",
            "repetition",
        ),
    ];
    for (texte, fragment) in valeurs {
        match Comportements::depuis_yaml(texte) {
            Err(ErreurComportements::Valeur { champ, .. }) => assert!(
                champ.contains(fragment),
                "le champ « {champ} » devrait nommer « {fragment} » ({texte:?})"
            ),
            autre => panic!("Valeur attendue pour {texte:?}, obtenu {autre:?}"),
        }
    }
}

// ================================================================ Alea

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, cases: 64, ..ProptestConfig::default() })]

    // exigence: BRIEF-BANC-2
    #[test]
    fn prop_alea_deterministe(graine in any::<u64>(), a in any::<u64>(), b in any::<u64>()) {
        let mut x = Alea::nouveau(graine);
        let mut y = Alea::nouveau(graine);
        for _ in 0..100 {
            prop_assert_eq!(x.suivant(), y.suivant());
        }

        let (min, max) = (a.min(b), a.max(b));
        let mut z = Alea::nouveau(graine);
        let mut w = Alea::nouveau(graine);
        for _ in 0..100 {
            let v = z.entre(min, max);
            prop_assert!((min..=max).contains(&v), "{} hors de [{}, {}]", v, min, max);
            prop_assert_eq!(v, w.entre(min, max));
        }

        // Bornes échangées : le résultat reste dans l'intervalle.
        let mut s = Alea::nouveau(graine);
        for _ in 0..20 {
            let v = s.entre(max, min);
            prop_assert!((min..=max).contains(&v));
        }

        // Bornes égales.
        prop_assert_eq!(Alea::nouveau(graine).entre(a, a), a);
        assert_eq!(Alea::nouveau(graine).entre(a, a), a);
    }
}

// exigence: BRIEF-BANC-2
#[test]
fn alea_graines_differentes() {
    let suite = |graine: u64| -> Vec<u64> {
        let mut alea = Alea::nouveau(graine);
        (0..100).map(|_| alea.suivant()).collect()
    };
    let un = suite(1);
    let deux = suite(2);
    assert_ne!(un, deux);
    assert_ne!(un.first(), deux.first());
    // Une suite qui varie vraiment (pas un générateur constant).
    assert!(un.iter().collect::<HashSet<_>>().len() >= 95);
    assert!(deux.iter().collect::<HashSet<_>>().len() >= 95);
    // La graine 0 (celle de `Comportements::default()`) ne bloque pas le générateur.
    assert!(suite(0).iter().collect::<HashSet<_>>().len() >= 95);
    // Une même graine redonne la même suite.
    assert_eq!(un, suite(1));
}

// ================================================================ Latence

// exigence: BRIEF-BANC-2
#[test]
fn latence_fixe() {
    let latence = Latence {
        fixe: ms(20),
        ..Latence::default()
    };
    let mut alea = Alea::nouveau(5);
    assert_eq!(latence.calculer(0, &mut alea), ms(20));
    assert_eq!(latence.calculer(5000, &mut alea), ms(20));
    assert_eq!(latence.calculer(1, &mut alea), ms(20));
    // Sans gigue, l'aléa n'est pas consommé.
    assert_eq!(alea.suivant(), Alea::nouveau(5).suivant());
}

// exigence: BRIEF-BANC-2
#[test]
fn latence_gigue() {
    let latence = Latence {
        fixe: ms(10),
        gigue: ms(30),
        ..Latence::default()
    };
    let tirer = |graine: u64| -> Vec<Duration> {
        let mut alea = Alea::nouveau(graine);
        (0..1000).map(|_| latence.calculer(0, &mut alea)).collect()
    };
    let durees = tirer(3);
    assert_eq!(durees.len(), 1000);
    for d in &durees {
        assert!(
            *d >= ms(10) && *d <= ms(40),
            "latence {d:?} hors de [10 ms, 40 ms]"
        );
    }
    let distinctes: HashSet<&Duration> = durees.iter().collect();
    assert!(
        distinctes.len() >= 100,
        "gigue trop peu variée : {}",
        distinctes.len()
    );
    // La gigue couvre l'intervalle, sans se limiter à un côté.
    assert!(durees.iter().any(|d| *d < ms(20)));
    assert!(durees.iter().any(|d| *d > ms(30)));
    // Déterministe pour une graine donnée.
    assert_eq!(durees, tirer(3));
}

// exigence: BRIEF-BANC-2
#[test]
fn latence_taille() {
    let latence = Latence {
        par_kio: ms(1),
        ..Latence::default()
    };
    let mut alea = Alea::nouveau(9);
    assert_eq!(latence.calculer(4096, &mut alea), ms(4));
    assert_eq!(latence.calculer(0, &mut alea), Duration::ZERO);
    assert_eq!(latence.calculer(1, &mut alea), ms(1));
    assert_eq!(latence.calculer(1024, &mut alea), ms(1));
    // Chaque Kio entamé compte.
    assert_eq!(latence.calculer(1025, &mut alea), ms(2));
    assert_eq!(latence.calculer(4097, &mut alea), ms(5));
    // Avec un délai fixe, les deux s'additionnent.
    let avec_fixe = Latence {
        fixe: ms(3),
        par_kio: ms(1),
        ..Latence::default()
    };
    assert_eq!(avec_fixe.calculer(4096, &mut alea), ms(7));
}

// exigence: BRIEF-BANC-2
#[test]
fn latence_sature() {
    let mut alea = Alea::nouveau(1);
    let fixe_max = Latence {
        fixe: Duration::MAX,
        gigue: Duration::ZERO,
        par_kio: Duration::from_secs(1),
    };
    assert_eq!(fixe_max.calculer(4096, &mut alea), Duration::MAX);
    let par_kio_max = Latence {
        fixe: Duration::ZERO,
        gigue: Duration::ZERO,
        par_kio: Duration::MAX,
    };
    assert_eq!(par_kio_max.calculer(2048, &mut alea), Duration::MAX);
}

// ================================================================ Pannes

// exigence: BRIEF-BANC-2
#[test]
fn panne_apres_messages_une_fois() {
    let pannes = [panne(
        Declencheur::ApresMessages(2),
        Effet::Muet,
        Repetition::UneFois,
    )];
    let mut etat = EtatPannes::nouveau(&pannes);
    assert_eq!(etat.sur_message("get-config"), None);
    assert_eq!(etat.sur_message("get-config"), None);
    assert_eq!(etat.sur_message("get-config"), Some(Effet::Muet));
    assert_eq!(etat.sur_message("get-config"), None);
    assert_eq!(etat.sur_message("get-config"), None);
}

// exigence: BRIEF-BANC-2
#[test]
fn panne_apres_messages_toujours() {
    let pannes = [panne(
        Declencheur::ApresMessages(2),
        Effet::Muet,
        Repetition::Toujours,
    )];
    let mut etat = EtatPannes::nouveau(&pannes);
    assert_eq!(etat.sur_message("get-config"), None);
    assert_eq!(etat.sur_message("get-config"), None);
    assert_eq!(etat.sur_message("get-config"), Some(Effet::Muet));
    assert_eq!(etat.sur_message("get-config"), Some(Effet::Muet));
    assert_eq!(etat.sur_message("commit"), Some(Effet::Muet));
}

// exigence: BRIEF-BANC-2
#[test]
fn panne_operation() {
    let effet = Effet::ErreurRpc {
        tag: TagErreur::OperationFailed,
        message: "m".into(),
    };
    let toujours = [panne(
        Declencheur::Operation("commit".into()),
        effet.clone(),
        Repetition::Toujours,
    )];
    let mut etat = EtatPannes::nouveau(&toujours);
    assert_eq!(etat.sur_message("get-config"), None);
    assert_eq!(etat.sur_message("edit-config"), None);
    assert_eq!(etat.sur_message("commit"), Some(effet.clone()));
    assert_eq!(etat.sur_message("discard-changes"), None);
    assert_eq!(etat.sur_message("commit"), Some(effet.clone()));
    assert_eq!(etat.sur_message("get-config"), None);

    // Une seule fois : la deuxième opération `commit` passe.
    let une_fois = [panne(
        Declencheur::Operation("commit".into()),
        effet.clone(),
        Repetition::UneFois,
    )];
    let mut etat = EtatPannes::nouveau(&une_fois);
    assert_eq!(etat.sur_message("get-config"), None);
    assert_eq!(etat.sur_message("commit"), Some(effet));
    assert_eq!(etat.sur_message("commit"), None);
}

// exigence: BRIEF-BANC-2
#[test]
fn panne_connexion() {
    // Une fois : la deuxième connexion est refusée, pas les suivantes.
    let une_fois = [panne(
        Declencheur::ApresConnexions(1),
        Effet::RefuserConnexion,
        Repetition::UneFois,
    )];
    let mut etat = EtatPannes::nouveau(&une_fois);
    assert_eq!(etat.sur_connexion(), None);
    assert_eq!(etat.sur_connexion(), Some(Effet::RefuserConnexion));
    assert_eq!(etat.sur_connexion(), None);

    // Toujours : la deuxième connexion et toutes les suivantes.
    let toujours = [panne(
        Declencheur::ApresConnexions(1),
        Effet::RefuserConnexion,
        Repetition::Toujours,
    )];
    let mut etat = EtatPannes::nouveau(&toujours);
    assert_eq!(etat.sur_connexion(), None);
    assert_eq!(etat.sur_connexion(), Some(Effet::RefuserConnexion));
    assert_eq!(etat.sur_connexion(), Some(Effet::RefuserConnexion));

    // `Toujours` avec `RefuserConnexion` : à chaque connexion, jamais à un message.
    let refus = [panne(
        Declencheur::Toujours,
        Effet::RefuserConnexion,
        Repetition::Toujours,
    )];
    let mut etat = EtatPannes::nouveau(&refus);
    assert_eq!(etat.sur_message("get-config"), None);
    assert_eq!(etat.sur_connexion(), Some(Effet::RefuserConnexion));
    assert_eq!(etat.sur_connexion(), Some(Effet::RefuserConnexion));
    assert_eq!(etat.sur_message("get-config"), None);

    // Une panne de messages ne concerne pas les connexions.
    let messages = [panne(
        Declencheur::ApresMessages(0),
        Effet::Muet,
        Repetition::Toujours,
    )];
    let mut etat = EtatPannes::nouveau(&messages);
    assert_eq!(etat.sur_connexion(), None);
    assert_eq!(etat.sur_connexion(), None);
    assert_eq!(etat.sur_message("get-config"), Some(Effet::Muet));
}

// exigence: BRIEF-BANC-2
#[test]
fn panne_premiere_de_la_liste() {
    let delai = Effet::Delai(Duration::from_secs(1));
    let pannes = [
        panne(
            Declencheur::Operation("commit".into()),
            Effet::Muet,
            Repetition::UneFois,
        ),
        panne(Declencheur::Toujours, delai.clone(), Repetition::Toujours),
    ];
    let mut etat = EtatPannes::nouveau(&pannes);
    // Les deux se déclenchent : la première de la liste l'emporte.
    assert_eq!(etat.sur_message("commit"), Some(Effet::Muet));
    // La première est épuisée : la seconde s'applique.
    assert_eq!(etat.sur_message("commit"), Some(delai.clone()));
    assert_eq!(etat.sur_message("get-config"), Some(delai));
}

// ================================================================ Particularités

// exigence: BRIEF-BANC-2
#[test]
fn particularites_appliquer() -> Res<()> {
    let id = identifiants();
    let mut config = configuration("sim-part", &id, Comportements::default())?;
    config.capacites_supplementaires = vec!["urn:avant".into()];
    let initiale = config.clone();

    // Tout est remplacé.
    let remplace = Particularites {
        capacites: Some(vec!["urn:exemple:cap-a".into(), "urn:exemple:cap-b".into()]),
        versions_base: Some(vec![VersionBase::V1_0]),
        avec_candidate: Some(false),
        running_modifiable: Some(false),
        ..Particularites::default()
    };
    remplace.appliquer(&mut config);
    assert_eq!(
        config.capacites_supplementaires,
        vec![
            "urn:exemple:cap-a".to_string(),
            "urn:exemple:cap-b".to_string()
        ]
    );
    assert_eq!(config.versions_base, vec![VersionBase::V1_0]);
    assert!(!config.avec_candidate);
    assert!(!config.running_modifiable);
    assert_eq!(config.nom, initiale.nom);
    assert_eq!(config.ecoute, initiale.ecoute);

    // Les champs `None` ne changent rien : un seul champ remplacé à la fois.
    let mut config = initiale.clone();
    Particularites {
        avec_candidate: Some(false),
        ..Particularites::default()
    }
    .appliquer(&mut config);
    assert!(!config.avec_candidate);
    assert_eq!(
        config.capacites_supplementaires,
        initiale.capacites_supplementaires
    );
    assert_eq!(config.versions_base, initiale.versions_base);
    assert_eq!(config.running_modifiable, initiale.running_modifiable);

    let mut config = initiale.clone();
    Particularites {
        running_modifiable: Some(false),
        ..Particularites::default()
    }
    .appliquer(&mut config);
    assert!(!config.running_modifiable);
    assert_eq!(config.avec_candidate, initiale.avec_candidate);
    assert_eq!(config.versions_base, initiale.versions_base);

    let mut config = initiale.clone();
    Particularites {
        versions_base: Some(vec![VersionBase::V1_1]),
        ..Particularites::default()
    }
    .appliquer(&mut config);
    assert_eq!(config.versions_base, vec![VersionBase::V1_1]);
    assert_eq!(
        config.capacites_supplementaires,
        initiale.capacites_supplementaires
    );

    // `Some(vide)` remplace aussi : plus aucune capacité supplémentaire.
    let mut config = initiale.clone();
    Particularites {
        capacites: Some(Vec::new()),
        ..Particularites::default()
    }
    .appliquer(&mut config);
    assert!(config.capacites_supplementaires.is_empty());
    assert_eq!(config.versions_base, initiale.versions_base);
    assert_eq!(config.avec_candidate, initiale.avec_candidate);
    Ok(())
}

// ================================================================ Générateur de configuration

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, cases: 48, ..ProptestConfig::default() })]

    // exigence: BRIEF-BANC-2
    #[test]
    fn prop_generateur_lignes(cible in 10usize..=5000, graine in any::<u64>()) {
        let (config, _schema) = GenerateurConfig { lignes_cible: cible, graine }.generer();
        let lignes = config.serialiser_indente().lines().count();
        prop_assert!(
            (cible..=cible + 9).contains(&lignes),
            "{} lignes pour une cible de {}", lignes, cible
        );
        prop_assert_eq!(config.nom.as_str(), "data");
        prop_assert_eq!(config.espace_noms.as_deref(), Some(NS_NETCONF_BASE));
        assert!((cible..=cible + 9).contains(&lignes));
    }
}

// exigence: BRIEF-BANC-2
#[test]
fn generateur_deterministe() {
    let g = GenerateurConfig {
        lignes_cible: 200,
        graine: 11,
    };
    let (config_a, schema_a) = g.generer();
    let (config_b, schema_b) = g.generer();
    assert_eq!(config_a, config_b);
    assert_eq!(schema_a, schema_b);
    assert_eq!(config_a.serialiser(), config_b.serialiser());

    let (config_c, _) = GenerateurConfig {
        lignes_cible: 200,
        graine: 12,
    }
    .generer();
    assert_ne!(config_a, config_c);
}

fn noeuds_au_chemin<'a>(
    racine: &'a NoeudXml,
    segments: &[(Option<String>, String)],
) -> Vec<&'a NoeudXml> {
    let mut courants = vec![racine];
    for (espace, nom) in segments {
        courants = courants
            .into_iter()
            .flat_map(|n| n.enfants.iter())
            .filter(|e| e.espace_noms == *espace && e.nom == *nom)
            .collect();
    }
    courants
}

fn texte_enfant<'a>(noeud: &'a NoeudXml, nom: &str) -> Option<&'a str> {
    noeud
        .enfants
        .iter()
        .find(|e| e.nom == nom)?
        .texte
        .as_deref()
}

// exigence: BRIEF-BANC-2
#[test]
fn generateur_schema() -> Res<()> {
    let (config, schema) = GenerateurConfig {
        lignes_cible: 300,
        graine: 4,
    }
    .generer();
    assert_eq!(config.nom, "data");
    assert_eq!(config.espace_noms.as_deref(), Some(NS_NETCONF_BASE));
    assert!(!config.enfants.is_empty());
    for enfant in &config.enfants {
        assert_eq!(enfant.espace_noms.as_deref(), Some(NS_SYNTHETIQUE));
    }

    // La liste la moins profonde du schéma : ses ancêtres sont des conteneurs.
    let definition = schema
        .listes
        .iter()
        .min_by_key(|d| d.chemin.segments.len())
        .ok_or("le schéma généré ne décrit aucune liste")?;
    let segments = &definition.chemin.segments;
    let cles = &definition.cles;
    assert!(!cles.is_empty(), "une liste du schéma doit avoir une clé");

    let avant = noeuds_au_chemin(&config, segments);
    let entree = avant
        .first()
        .ok_or("la configuration générée ne contient aucune entrée de cette liste")?;
    let nombre_entrees = avant.len();
    let lignes_avant = config.serialiser_indente().lines().count();

    // Édition : mêmes clés, une feuille hors clé changée (ou ajoutée s'il n'y en a pas).
    let nouvelle = format!("modifie-{}", aleatoire_hex());
    let feuille_existante = entree
        .enfants
        .iter()
        .find(|e| !cles.contains(&e.nom) && e.enfants.is_empty() && e.texte.is_some());
    let (nom_feuille, espace_feuille) = match feuille_existante {
        Some(f) => (f.nom.clone(), f.espace_noms.clone()),
        None => ("marque-test".to_string(), entree.espace_noms.clone()),
    };
    let mut modifie = NoeudXml::element(entree.espace_noms.as_deref(), &entree.nom);
    for cle in cles {
        let noeud_cle = entree
            .enfants
            .iter()
            .find(|e| &e.nom == cle)
            .ok_or("clé absente de l'entrée générée")?;
        modifie = modifie.avec_enfant(noeud_cle.clone());
    }
    modifie = modifie.avec_enfant(
        NoeudXml::element(espace_feuille.as_deref(), &nom_feuille).avec_texte(&nouvelle),
    );
    let mut courant = modifie;
    for (espace, nom) in segments[..segments.len() - 1].iter().rev() {
        courant = NoeudXml::element(espace.as_deref(), nom).avec_enfant(courant);
    }
    let edition = NoeudXml::element(Some(NS_NETCONF_BASE), "config").avec_enfant(courant);

    let mut magasin =
        MagasinSimule::nouveau(schema.clone(), Some(Arc::new(config.clone())), false)?;
    magasin
        .editer(
            1,
            Datastore::Running,
            &edition,
            OperationDefaut::Merge,
            OptionErreur::StopOnError,
        )
        .map_err(|e| format!("{e:?}"))?;

    let apres = magasin.instantane(Datastore::Running);
    let entrees = noeuds_au_chemin(&apres, segments);
    assert_eq!(
        entrees.len(),
        nombre_entrees,
        "le merge d'une entrée existante ne doit pas la dupliquer"
    );
    let memes_cles: Vec<&&NoeudXml> = entrees
        .iter()
        .filter(|e| {
            cles.iter().all(|k| {
                texte_enfant(e, k).is_some() && texte_enfant(e, k) == texte_enfant(entree, k)
            })
        })
        .collect();
    assert_eq!(memes_cles.len(), 1, "une seule entrée par jeu de clés");
    assert_eq!(
        texte_enfant(memes_cles[0], &nom_feuille),
        Some(nouvelle.as_str())
    );
    if feuille_existante.is_some() {
        assert_eq!(magasin.nombre_lignes(Datastore::Running), lignes_avant);
    }
    Ok(())
}

// ================================================================ Effets sur un simulateur réel

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn effet_latence_reelle() -> Res<()> {
    let comportements = Comportements {
        latence: Latence {
            fixe: ms(200),
            ..Latence::default()
        },
        ..Comportements::default()
    };
    let (sim, id) = demarrer(comportements).await?;
    let mut ssh = Ssh::ouvrir(sim.adresse(), &id).await?;

    let debut = Instant::now();
    let (identifiant, lecture) = ssh.rpc(GET_CONFIG, Duration::from_secs(10)).await?;
    let ecoule = debut.elapsed();
    let reponse = analyser(&attendre(lecture, "get-config")?)?;
    assert!(
        ecoule >= ms(200),
        "réponse en {ecoule:?}, avant les 200 ms demandées"
    );
    assert!(
        ecoule < ms(700),
        "réponse en {ecoule:?}, bien après les 200 ms demandées"
    );
    assert_eq!(identifiant_message(&reponse), Some(identifiant.as_str()));
    let data = donnees(&reponse).ok_or("<data> attendu")?;
    assert_eq!(nom_systeme(data).as_deref(), Some("initial"));
    sim.arreter().await;
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn effet_muet() -> Res<()> {
    let comportements = comportements_avec(vec![panne(
        Declencheur::ApresMessages(1),
        Effet::Muet,
        Repetition::Toujours,
    )]);
    let (sim, id) = demarrer(comportements).await?;
    let mut ssh = Ssh::ouvrir(sim.adresse(), &id).await?;

    // Premier RPC : réponse normale.
    let (identifiant, reponse) = ssh.rpc_reponse(GET_CONFIG).await?;
    assert_eq!(identifiant_message(&reponse), Some(identifiant.as_str()));
    assert!(donnees(&reponse).is_some());

    // Deuxième et troisième RPC : aucune réponse en 1 s, connexion toujours ouverte.
    for _ in 0..2 {
        let (_, lecture) = ssh.rpc(GET_CONFIG, Duration::from_secs(1)).await?;
        assert!(
            matches!(lecture, Lecture::Silence),
            "équipement muet : aucune réponse ni fermeture attendue, obtenu {lecture:?}"
        );
    }
    assert_eq!(sim.sessions_ouvertes(), 1);
    sim.arreter().await;
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn effet_compteur_par_simulateur() -> Res<()> {
    let comportements = comportements_avec(vec![panne(
        Declencheur::ApresMessages(1),
        Effet::Muet,
        Repetition::Toujours,
    )]);
    let (sim, id) = demarrer(comportements).await?;

    let mut premiere = Ssh::ouvrir(sim.adresse(), &id).await?;
    let (_, reponse) = premiere.rpc_reponse(GET_CONFIG).await?;
    assert!(donnees(&reponse).is_some());

    // Le compteur est celui du simulateur, pas de la connexion : le premier RPC de la
    // deuxième session est déjà le deuxième du simulateur.
    let mut seconde = Ssh::ouvrir(sim.adresse(), &id).await?;
    let (_, lecture) = seconde.rpc(GET_CONFIG, Duration::from_secs(1)).await?;
    assert!(matches!(lecture, Lecture::Silence), "obtenu {lecture:?}");
    sim.arreter().await;
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn effet_coupure() -> Res<()> {
    let comportements = comportements_avec(vec![panne(
        Declencheur::Operation("edit-config".into()),
        Effet::CouperConnexion,
        Repetition::Toujours,
    )]);
    let (sim, id) = demarrer(comportements).await?;
    let mut ssh = Ssh::ouvrir(sim.adresse(), &id).await?;

    // Une opération non visée passe normalement.
    let (_, reponse) = ssh.rpc_reponse(GET_CONFIG).await?;
    assert!(donnees(&reponse).is_some());

    let (_, lecture) = ssh
        .rpc(&edit_config("running", "coupe"), Duration::from_secs(5))
        .await?;
    assert!(
        matches!(lecture, Lecture::Ferme),
        "le canal doit se fermer sans réponse, obtenu {lecture:?}"
    );
    assert_eq!(
        nom_systeme(&sim.config(Datastore::Running)).as_deref(),
        Some("initial"),
        "la config ne doit pas être modifiée"
    );
    assert!(
        attendre_sessions(&sim, 0).await,
        "la session doit être fermée"
    );
    sim.arreter().await;
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn effet_erreur_rpc() -> Res<()> {
    let comportements = comportements_avec(vec![panne(
        Declencheur::Operation("commit".into()),
        Effet::ErreurRpc {
            tag: TagErreur::OperationFailed,
            message: "échec de commit simulé".into(),
        },
        Repetition::Toujours,
    )]);
    let (sim, id) = demarrer(comportements).await?;
    let mut ssh = Ssh::ouvrir(sim.adresse(), &id).await?;

    let (_, reponse) = ssh
        .rpc_reponse(&edit_config("candidate", "candidat"))
        .await?;
    assert!(
        est_ok(&reponse),
        "edit-config sur candidate : <ok/> attendu"
    );

    for _ in 0..2 {
        let (identifiant, reponse) = ssh.rpc_reponse("<commit/>").await?;
        verifier_erreur(
            &reponse,
            "operation-failed",
            "échec de commit simulé",
            &identifiant,
        )?;
    }
    // `running` n'a pas changé, `candidate` garde sa modification.
    assert_eq!(
        nom_systeme(&sim.config(Datastore::Running)).as_deref(),
        Some("initial")
    );
    assert_eq!(
        nom_systeme(&sim.config(Datastore::Candidate)).as_deref(),
        Some("candidat")
    );
    // Une opération non visée reste normale.
    let (_, reponse) = ssh.rpc_reponse(GET_CONFIG).await?;
    assert!(donnees(&reponse).is_some() && erreur(&reponse).is_none());
    sim.arreter().await;
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn effet_delai() -> Res<()> {
    let comportements = comportements_avec(vec![panne(
        Declencheur::Operation("get-config".into()),
        Effet::Delai(ms(300)),
        Repetition::Toujours,
    )]);
    let (sim, id) = demarrer(comportements).await?;
    let mut ssh = Ssh::ouvrir(sim.adresse(), &id).await?;

    let debut = Instant::now();
    let (identifiant, lecture) = ssh.rpc(GET_CONFIG, Duration::from_secs(10)).await?;
    let ecoule = debut.elapsed();
    let reponse = analyser(&attendre(lecture, "get-config")?)?;
    assert!(
        ecoule >= ms(300),
        "réponse en {ecoule:?}, avant les 300 ms du délai"
    );
    assert!(
        ecoule < ms(800),
        "réponse en {ecoule:?}, bien après les 300 ms du délai"
    );
    assert_eq!(identifiant_message(&reponse), Some(identifiant.as_str()));
    assert!(donnees(&reponse).is_some());

    // Une opération non visée n'est pas retardée.
    let debut = Instant::now();
    let (_, reponse) = ssh.rpc_reponse(&edit_config("running", "rapide")).await?;
    assert!(est_ok(&reponse));
    assert!(
        debut.elapsed() < ms(300),
        "edit-config retardé : {:?}",
        debut.elapsed()
    );
    sim.arreter().await;
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn effet_refus_connexion() -> Res<()> {
    let comportements = comportements_avec(vec![panne(
        Declencheur::ApresConnexions(0),
        Effet::RefuserConnexion,
        Repetition::Toujours,
    )]);
    let (sim, id) = demarrer(comportements).await?;
    for essai in 1..=2 {
        let r = Ssh::ouvrir(sim.adresse(), &id).await;
        assert!(r.is_err(), "la connexion {essai} aurait dû être refusée");
    }
    assert_eq!(sim.sessions_ouvertes(), 0);
    sim.arreter().await;

    // Témoin : le même scénario sans panne réussit (les identifiants sont bons).
    let (temoin, id) = demarrer(Comportements::default()).await?;
    let mut ssh = Ssh::ouvrir(temoin.adresse(), &id).await?;
    let (_, reponse) = ssh.rpc_reponse(GET_CONFIG).await?;
    assert!(donnees(&reponse).is_some());
    temoin.arreter().await;
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn effet_fermer_apres_reponse() -> Res<()> {
    let comportements = comportements_avec(vec![panne(
        Declencheur::Operation("get-config".into()),
        Effet::FermerApresReponse,
        Repetition::Toujours,
    )]);
    let (sim, id) = demarrer(comportements).await?;
    let mut ssh = Ssh::ouvrir(sim.adresse(), &id).await?;

    let (identifiant, reponse) = ssh.rpc_reponse(GET_CONFIG).await?;
    assert_eq!(identifiant_message(&reponse), Some(identifiant.as_str()));
    let data = donnees(&reponse).ok_or("<data> attendu avant la fermeture")?;
    assert_eq!(nom_systeme(data).as_deref(), Some("initial"));

    let suite = ssh.lire(Duration::from_secs(5)).await;
    assert!(
        matches!(suite, Lecture::Ferme),
        "le canal doit se fermer après la réponse, obtenu {suite:?}"
    );
    assert!(
        attendre_sessions(&sim, 0).await,
        "la session doit être fermée"
    );
    sim.arreter().await;
    Ok(())
}

// ================================================================ Particularités observées

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn particularite_prefixe() -> Res<()> {
    let comportements = Comportements {
        particularites: Particularites {
            prefixe_reponse: Some("nc".into()),
            ..Particularites::default()
        },
        ..Comportements::default()
    };
    let (sim, id) = demarrer(comportements).await?;
    let mut ssh = Ssh::ouvrir(sim.adresse(), &id).await?;

    for corps in [GET_CONFIG.to_string(), edit_config("running", "prefixe")] {
        let identifiant = ssh.envoyer_rpc(&corps).await?;
        let texte = attendre(ssh.lire(Duration::from_secs(10)).await, &corps)?;
        let debut = texte.trim_start();
        assert!(debut.starts_with("<nc:rpc-reply"), "réponse : {texte}");
        assert!(
            texte.contains("xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\""),
            "réponse : {texte}"
        );
        assert!(
            texte.trim_end().ends_with("</nc:rpc-reply>"),
            "réponse : {texte}"
        );
        assert!(!texte.contains("<rpc-reply"), "réponse : {texte}");

        // Elle reste valide : le préfixe se résout dans l'espace de noms de base.
        let reponse = analyser(&texte)?;
        assert_eq!(reponse.nom, "rpc-reply");
        assert_eq!(reponse.espace_noms.as_deref(), Some(NS_NETCONF_BASE));
        assert_eq!(identifiant_message(&reponse), Some(identifiant.as_str()));
        assert!(donnees(&reponse).is_some() || est_ok(&reponse));
    }
    sim.arreter().await;
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn particularite_attributs() -> Res<()> {
    let comportements = Comportements {
        particularites: Particularites {
            attributs_reponse: vec![
                ("xmlns:x".into(), "urn:x".into()),
                ("x:y".into(), "1".into()),
            ],
            ..Particularites::default()
        },
        ..Comportements::default()
    };
    let (sim, id) = demarrer(comportements).await?;
    let mut ssh = Ssh::ouvrir(sim.adresse(), &id).await?;

    for corps in [
        GET_CONFIG.to_string(),
        "<get/>".to_string(),
        edit_config("running", "attributs"),
    ] {
        let (identifiant, reponse) = ssh.rpc_reponse(&corps).await?;
        assert_eq!(reponse.nom, "rpc-reply");
        assert_eq!(identifiant_message(&reponse), Some(identifiant.as_str()));
        let present = reponse
            .attributs
            .iter()
            .any(|a| a.espace_noms.as_deref() == Some("urn:x") && a.nom == "y" && a.valeur == "1");
        assert!(present, "attribut x:y=\"1\" absent de la réponse à {corps}");
    }
    sim.arreter().await;
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn particularite_capacites() -> Res<()> {
    let capacites = vec![
        "urn:nosopensource:testkit:capacite-a".to_string(),
        "urn:nosopensource:testkit:capacite-b".to_string(),
    ];
    let comportements = Comportements {
        particularites: Particularites {
            capacites: Some(capacites.clone()),
            versions_base: Some(vec![VersionBase::V1_0]),
            avec_candidate: Some(false),
            running_modifiable: Some(false),
            ..Particularites::default()
        },
        ..Comportements::default()
    };
    let (sim, id) = demarrer(comportements).await?;
    let mut ssh = Ssh::connecter(sim.adresse(), &id).await?;
    let hello = ssh.hello().await?;

    let mut attendues = vec![BASE_1_0.to_string()];
    attendues.extend(capacites);
    assert_eq!(capacites_du_hello(&hello)?, attendues);
    assert_eq!(sim.capacites(), attendues);
    sim.arreter().await;
    Ok(())
}

// ================================================================ Injection d'erreur sur une opération

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn injection_erreur_operation_choisie() -> Res<()> {
    let comportements = Comportements::depuis_yaml(
        "pannes:\n  - {declencheur: {operation: commit}, effet: {erreur_rpc: {tag: operation-failed, message: x}}, repetition: une_fois}\n",
    )?;
    let (sim, id) = demarrer(comportements).await?;
    let mut ssh = Ssh::ouvrir(sim.adresse(), &id).await?;

    // `edit-config` : normal.
    let (identifiant, reponse) = ssh
        .rpc_reponse(&edit_config("candidate", "injecte"))
        .await?;
    assert_eq!(identifiant_message(&reponse), Some(identifiant.as_str()));
    assert!(est_ok(&reponse), "edit-config doit réussir");

    // Premier `commit` : erreur injectée, `running` inchangé.
    let (identifiant, reponse) = ssh.rpc_reponse("<commit/>").await?;
    verifier_erreur(&reponse, "operation-failed", "x", &identifiant)?;
    assert_eq!(
        nom_systeme(&sim.config(Datastore::Running)).as_deref(),
        Some("initial")
    );

    // Second `commit` : normal, la modification arrive dans `running`.
    let (identifiant, reponse) = ssh.rpc_reponse("<commit/>").await?;
    assert_eq!(identifiant_message(&reponse), Some(identifiant.as_str()));
    assert!(est_ok(&reponse), "le second commit doit réussir");
    assert_eq!(
        nom_systeme(&sim.config(Datastore::Running)).as_deref(),
        Some("injecte")
    );
    sim.arreter().await;
    Ok(())
}
