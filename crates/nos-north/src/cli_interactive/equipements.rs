//! Lignes de la CLI qui gèrent les équipements : `devices device <id> address|port|profil|identifiants`,
//! `no devices device <id>`, `devices device <id> ssh fetch-host-keys|sync-from|check-sync|compare-config`.
//!
//! Analyse pure, sans réseau : [`analyser`] rend `None` si la ligne n'est pas de cette famille (elle suit
//! alors le chemin habituel de la session, par exemple `devices device r1 config ...`).
//!
//! Les identifiants sont des **noms** de variables d'environnement ; une valeur qui n'a pas la forme d'un
//! nom de variable est refusée **sans être répétée** (BRIEF-SEC-1) et la ligne n'entre pas dans
//! l'historique ([`ligne_sensible`]).

use super::analyse::{GenreProposition, ModeCli, Proposition};
use crate::tls::{DemandeEquipement, FicheEquipementNord};
use nos_store::moteur::IdEquipement;

/// Une ligne reconnue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LigneEquipement {
    /// Un champ à mettre en attente jusqu'au `commit`.
    Champ {
        /// Équipement.
        id: IdEquipement,
        /// Le champ.
        champ: ChampEquipement,
    },
    /// `no devices device <id>` : retrait en attente jusqu'au `commit`.
    Retrait(IdEquipement),
    /// Une action immédiate (clés d'hôte, sync-from, check-sync, compare-config).
    Action(DemandeEquipement),
}

/// Un champ de la fiche.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChampEquipement {
    /// `address`.
    Adresse(String),
    /// `port`.
    Port(u16),
    /// `profil`.
    Profil(String),
    /// `identifiants <variable utilisateur> <variable mot de passe>`.
    Identifiants(String, String),
}

/// Vrai si `nom` est un nom de variable d'environnement : `[A-Za-z_][A-Za-z0-9_]*`, 64 caractères au plus.
pub fn nom_variable_valide(nom: &str) -> bool {
    let mut it = nom.chars();
    matches!(it.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && it.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && nom.len() <= 64
}

fn mots(ligne: &str) -> Vec<&str> {
    ligne.split_whitespace().collect()
}

/// Propose les équipements, champs et actions de la famille `devices device`.
/// `None` signifie que la ligne doit être traitée par le compléteur habituel.
pub fn completer_equipements(
    ligne_avant_curseur: &str,
    mode: ModeCli,
    noms: &[IdEquipement],
    ecriture_permise: bool,
) -> Option<Vec<Proposition>> {
    let tokens = mots(ligne_avant_curseur);
    let debut = usize::from(
        tokens
            .first()
            .is_some_and(|mot| mot.eq_ignore_ascii_case("no")),
    );
    if tokens.len() < debut + 2
        || !tokens[debut].eq_ignore_ascii_case("devices")
        || !tokens[debut + 1].eq_ignore_ascii_case("device")
    {
        return None;
    }
    if debut == 1 && mode != ModeCli::Configuration {
        return Some(Vec::new());
    }
    let termine_espace = ligne_avant_curseur
        .chars()
        .last()
        .is_some_and(char::is_whitespace);
    let reste = &tokens[debut + 2..];
    let complet = |mots: &[&str], prefixe: &str, genre| {
        mots.iter()
            .filter(|mot| mot.starts_with(prefixe))
            .map(|mot| Proposition {
                texte: (*mot).to_owned(),
                aide: None,
                genre,
            })
            .collect::<Vec<_>>()
    };
    if reste.is_empty() || (reste.len() == 1 && !termine_espace) {
        let prefixe = if termine_espace {
            ""
        } else {
            reste.first().copied().unwrap_or("")
        };
        return Some(
            noms.iter()
                .map(ToString::to_string)
                .filter(|nom| nom.starts_with(prefixe))
                .map(|texte| Proposition {
                    texte,
                    aide: None,
                    genre: GenreProposition::Noeud,
                })
                .collect(),
        );
    }
    let suite = &reste[1..];
    if suite.is_empty() || (suite.len() == 1 && !termine_espace) {
        let prefixe = if termine_espace {
            ""
        } else {
            suite.first().copied().unwrap_or("")
        };
        let mut propositions = Vec::new();
        if mode == ModeCli::Configuration {
            if ecriture_permise {
                propositions.extend(complet(
                    &["address", "port", "profil", "identifiants"],
                    prefixe,
                    GenreProposition::Noeud,
                ));
            }
            propositions.extend(complet(&["config"], prefixe, GenreProposition::Commande));
        }
        let mut actions = vec!["check-sync", "compare-config"];
        if ecriture_permise {
            actions.extend(["ssh", "sync-from"]);
        }
        propositions.extend(complet(&actions, prefixe, GenreProposition::Commande));
        return Some(propositions);
    }
    if suite[0].eq_ignore_ascii_case("config") {
        return None;
    }
    if suite[0].eq_ignore_ascii_case("ssh") {
        let prefixe = suite.get(1).copied().unwrap_or("");
        return Some(if ecriture_permise {
            complet(&["fetch-host-keys"], prefixe, GenreProposition::Commande)
        } else {
            Vec::new()
        });
    }
    let reste_actions = suite.len() == 1 && !termine_espace;
    if reste_actions {
        return Some(Vec::new());
    }
    Some(Vec::new())
}

/// Vrai pour une ligne `... identifiants ...` dont un argument n'a pas la forme d'un nom de variable :
/// elle peut contenir un secret et ne doit entrer ni dans l'historique ni dans une réponse.
pub fn ligne_sensible(ligne: &str) -> bool {
    let m = mots(ligne);
    let debut = if m.first().is_some_and(|x| x.eq_ignore_ascii_case("no")) {
        1
    } else {
        0
    };
    m.len() > debut + 3
        && m[debut].eq_ignore_ascii_case("devices")
        && m[debut + 1].eq_ignore_ascii_case("device")
        && m[debut + 3].eq_ignore_ascii_case("identifiants")
        && m[debut + 4..].iter().any(|a| !nom_variable_valide(a))
}

fn id(texte: &str) -> Result<IdEquipement, String> {
    IdEquipement::nouveau(texte).map_err(|_| {
        "nom d'équipement invalide (lettres, chiffres, « . », « _ » et « - » seulement)".to_owned()
    })
}

/// Analyse une ligne. `None` : pas une ligne de gestion d'équipement. `Some(Err(message))` : usage
/// incorrect ; le message ne répète jamais un argument d'`identifiants`.
///
/// ```
/// use nos_north::cli_interactive::equipements::{analyser, LigneEquipement};
///
/// assert!(analyser("devices device r1 config ex top").is_none());
/// assert!(matches!(analyser("devices device r1 sync-from"), Some(Ok(LigneEquipement::Action(_)))));
/// ```
pub fn analyser(ligne: &str) -> Option<Result<LigneEquipement, String>> {
    let m = mots(ligne);
    let (retrait, m) = match m.split_first() {
        Some((premier, reste)) if premier.eq_ignore_ascii_case("no") => (true, reste.to_vec()),
        _ => (false, m),
    };
    if m.len() < 3 || !m[0].eq_ignore_ascii_case("devices") || !m[1].eq_ignore_ascii_case("device")
    {
        return None;
    }
    let suite = &m[3..];
    let mot = suite.first().map(|s| s.to_ascii_lowercase());
    if retrait {
        if !suite.is_empty() {
            // `no devices device r1 config ...` : chemin habituel.
            return None;
        }
        return Some(id(m[2]).map(LigneEquipement::Retrait));
    }
    let mot = mot?;
    let kind = match mot.as_str() {
        "address" | "port" | "profil" | "identifiants" | "ssh" | "sync-from" | "check-sync"
        | "compare-config" => mot.as_str(),
        _ => return None,
    };
    Some(analyser_famille(m[2], kind, &suite[1..]))
}

fn analyser_famille(nom: &str, kind: &str, args: &[&str]) -> Result<LigneEquipement, String> {
    let ident = id(nom)?;
    let usage = |forme: &str| format!("usage : {forme}");
    let champ = |c| {
        Ok(LigneEquipement::Champ {
            id: ident.clone(),
            champ: c,
        })
    };
    match kind {
        "address" => match args {
            [valeur] if !valeur.chars().any(|c| c.is_control() || c == '/') && valeur.len() <= 255 => {
                champ(ChampEquipement::Adresse((*valeur).to_owned()))
            }
            _ => Err(usage("devices device <nom> address <adresse>")),
        },
        "port" => match args {
            [valeur] => match valeur.parse::<u16>() {
                Ok(p) if p != 0 => champ(ChampEquipement::Port(p)),
                _ => Err("port invalide (1 à 65535)".to_owned()),
            },
            _ => Err(usage("devices device <nom> port <1-65535>")),
        },
        "profil" => match args {
            [valeur] if !valeur.is_empty() && valeur.len() <= 64 => {
                champ(ChampEquipement::Profil((*valeur).to_owned()))
            }
            _ => Err(usage("devices device <nom> profil <profil>")),
        },
        "identifiants" => match args {
            [u, p] if nom_variable_valide(u) && nom_variable_valide(p) => {
                champ(ChampEquipement::Identifiants((*u).to_owned(), (*p).to_owned()))
            }
            [_, _] => Err(
                "identifiants : un nom de variable d'environnement est attendu (lettres, chiffres et « _ ») ; jamais le secret lui-même"
                    .to_owned(),
            ),
            _ => Err(usage(
                "devices device <nom> identifiants <VARIABLE_UTILISATEUR> <VARIABLE_MOT_DE_PASSE>",
            )),
        },
        "ssh" => match args {
            [a] if a.eq_ignore_ascii_case("fetch-host-keys") => Ok(LigneEquipement::Action(
                DemandeEquipement::RecupererClesHote(ident),
            )),
            _ => Err(usage("devices device <nom> ssh fetch-host-keys")),
        },
        "sync-from" | "check-sync" | "compare-config" if !args.is_empty() => {
            Err(usage(&format!("devices device <nom> {kind}")))
        }
        "sync-from" => Ok(LigneEquipement::Action(DemandeEquipement::SyncFrom(ident))),
        "check-sync" => Ok(LigneEquipement::Action(DemandeEquipement::CheckSync(ident))),
        _ => Ok(LigneEquipement::Action(DemandeEquipement::CompareConfig(
            ident,
        ))),
    }
}

/// Changements en attente d'un `commit`, par équipement, dans l'ordre d'arrivée.
#[derive(Debug, Default, Clone)]
pub struct Attente {
    elements: Vec<(IdEquipement, Element)>,
}

#[derive(Debug, Clone)]
enum Element {
    Fiche(FicheEquipementNord),
    Retrait,
}

impl Attente {
    /// Rien en attente.
    pub fn est_vide(&self) -> bool {
        self.elements.is_empty()
    }

    /// Abandonne tout.
    pub fn vider(&mut self) {
        self.elements.clear();
    }

    fn position(&self, id: &IdEquipement) -> Option<usize> {
        self.elements.iter().position(|(i, _)| i == id)
    }

    /// Note un champ ; un retrait en attente pour le même équipement est remplacé.
    pub fn champ(&mut self, id: IdEquipement, champ: ChampEquipement) {
        let pos = match self.position(&id) {
            Some(p) => p,
            None => {
                self.elements.push((
                    id.clone(),
                    Element::Fiche(FicheEquipementNord {
                        id: id.clone(),
                        adresse: None,
                        port: None,
                        profil: None,
                        identifiants: None,
                    }),
                ));
                self.elements.len() - 1
            }
        };
        if matches!(self.elements[pos].1, Element::Retrait) {
            self.elements[pos].1 = Element::Fiche(FicheEquipementNord {
                id,
                adresse: None,
                port: None,
                profil: None,
                identifiants: None,
            });
        }
        if let Element::Fiche(f) = &mut self.elements[pos].1 {
            match champ {
                ChampEquipement::Adresse(a) => f.adresse = Some(a),
                ChampEquipement::Port(p) => f.port = Some(p),
                ChampEquipement::Profil(p) => f.profil = Some(p),
                ChampEquipement::Identifiants(u, m) => f.identifiants = Some((u, m)),
            }
        }
    }

    /// Note un retrait (remplace les champs en attente du même équipement).
    pub fn retrait(&mut self, id: IdEquipement) {
        match self.position(&id) {
            Some(p) => self.elements[p].1 = Element::Retrait,
            None => self.elements.push((id, Element::Retrait)),
        }
    }

    /// Les demandes dans l'ordre d'arrivée.
    pub fn demandes(&self) -> Vec<DemandeEquipement> {
        self.elements
            .iter()
            .map(|(id, e)| match e {
                Element::Fiche(f) => DemandeEquipement::Declarer(f.clone()),
                Element::Retrait => DemandeEquipement::Retirer(id.clone()),
            })
            .collect()
    }

    /// Retire de l'attente les équipements dont la demande a réussi.
    pub fn retirer_faits(&mut self, faits: &[IdEquipement]) {
        self.elements.retain(|(i, _)| !faits.contains(i));
    }

    /// Texte de `commit dry-run` : une ligne par équipement, sans aucune valeur d'identifiant.
    pub fn apercu(&self) -> String {
        let mut s = String::new();
        for (id, e) in &self.elements {
            match e {
                Element::Retrait => s.push_str(&format!("devices device {id} : retrait\r\n")),
                Element::Fiche(f) => {
                    let mut parts = Vec::new();
                    if let Some(a) = &f.adresse {
                        parts.push(format!("address {a}"));
                    }
                    if let Some(p) = f.port {
                        parts.push(format!("port {p}"));
                    }
                    if let Some(p) = &f.profil {
                        parts.push(format!("profil {p}"));
                    }
                    if let Some((u, m)) = &f.identifiants {
                        parts.push(format!("identifiants {u} {m}"));
                    }
                    s.push_str(&format!("devices device {id} : {}\r\n", parts.join(", ")));
                }
            }
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equipment_completion_filters_names_and_hides_writes() {
        let Ok(id) = IdEquipement::nouveau("sros1") else {
            return;
        };
        let noms = vec![id];
        let Some(propositions) =
            completer_equipements("devices device sr", ModeCli::Operationnel, &noms, false)
        else {
            panic!("famille d'équipement reconnue");
        };
        assert_eq!(propositions[0].texte, "sros1");
        let Some(propositions) = completer_equipements(
            "devices device sros1 ",
            ModeCli::Configuration,
            &noms,
            false,
        ) else {
            panic!("famille d'équipement reconnue");
        };
        let textes = propositions
            .iter()
            .map(|p| p.texte.as_str())
            .collect::<Vec<_>>();
        assert!(textes.contains(&"check-sync"));
        assert!(!textes.contains(&"sync-from"));
    }

    #[test]
    fn config_path_uses_the_regular_completer() {
        let Ok(id) = IdEquipement::nouveau("sros1") else {
            return;
        };
        assert!(
            completer_equipements(
                "devices device sros1 config ex",
                ModeCli::Configuration,
                &[id],
                true,
            )
            .is_none()
        );
    }

    #[test]
    fn analyse_les_champs_et_les_actions() {
        assert!(matches!(
            analyser("devices device r1 address 10.0.0.1"),
            Some(Ok(LigneEquipement::Champ { .. }))
        ));
        assert!(analyser("show devices device r1 config").is_none());
        assert!(analyser("no devices device r1 config ex").is_none());
        assert!(matches!(
            analyser("no devices device r1"),
            Some(Ok(LigneEquipement::Retrait(_)))
        ));
        assert!(matches!(analyser("devices device r1 port 0"), Some(Err(_))));
    }

    #[test]
    fn ligne_sensible_seulement_si_argument_invalide() {
        assert!(ligne_sensible("devices device r1 identifiants U hunter2!"));
        assert!(!ligne_sensible("devices device r1 identifiants U P"));
        assert!(!ligne_sensible("devices device r1 address x"));
    }

    #[test]
    fn attente_fusionne_les_champs() {
        let Ok(r1) = IdEquipement::nouveau("r1") else {
            return;
        };
        let mut a = Attente::default();
        a.champ(r1.clone(), ChampEquipement::Port(830));
        a.champ(r1.clone(), ChampEquipement::Adresse("h".into()));
        assert_eq!(a.demandes().len(), 1);
        a.retrait(r1);
        assert!(matches!(a.demandes()[0], DemandeEquipement::Retirer(_)));
    }
}
