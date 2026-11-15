//! Journal d'audit des changements (J7 ; contrat WP701 §2, corps WP711).
//!
//! Le journal garde, pour chaque opération, **qui** (utilisateur, porte d'entrée, adresse source,
//! session), **quand** (horodatage UTC en millisecondes, fourni par l'appelant), **quoi** (genre,
//! chemins touchés, résultat), et l'identifiant de transaction et de trace (`BRIEF-SIG-3`,
//! `BRIEF-SIG-4`, `NSO-OPS-AUDIT-02`, `NSO-OPS-AUDIT-07`).
//!
//! # Rangement
//!
//! Les entrées sont des **annexes** du [`Magasin`] (préfixe `audit/`) : c'est ce qui permet
//! d'écrire un commit de config et ses entrées d'audit dans **une seule** transaction `redb`
//! ([`JournalAudit::valider_commit_audite`]). Clés publiques : [`cle_annexe_entree`],
//! [`CLE_ANNEXE_TETE`], [`CLE_ANNEXE_ANCRE`]. Les index secondaires (sous `audit/index/`) sont
//! libres pour WP711 et toujours dérivés des entrées.
//!
//! # Chaînage
//!
//! `empreinte(N) = SHA-256("nos-audit-v1" | empreinte(N-1) | octets de l'entrée N sans ses deux
//! champs d'empreinte)`, avec `empreinte(0) =` [`Empreinte::ZERO`]. L'encodage d'une entrée est
//! déterministe ([`EntreeAudit::empreinte_attendue`]).
//!
//! # Masquage
//!
//! Fait **avant** l'encodage et le chaînage : aucun secret n'est jamais écrit
//! ([`ReglesMasquage`], [`masquer_texte`] ; `NSO-OPS-AUDIT-06` pour les traces NED brutes).
//! Les rendus `Debug` expurgent identités, chemins, valeurs, causes et textes libres ; les erreurs
//! d'audit n'incluent pas les chaînes brutes reçues.
//!
//! # Échec fermé
//!
//! Si l'audit ne peut pas être écrit, l'opération auditée est refusée.
//!
//! ```
//! use nos_store::audit::{cle_annexe_entree, CLE_ANNEXE_TETE};
//!
//! assert_eq!(cle_annexe_entree(42), "audit/entree/00000000000000000042");
//! assert_eq!(CLE_ANNEXE_TETE, "audit/tete");
//! ```

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::erreurs::ErreurAudit;
use crate::moteur::{Horodatage, IdEquipement, Magasin, NouveauCommit, NumeroCommit};

/// Clé d'annexe de la tête de chaîne (dernier index, empreinte de tête, octets utilisés).
pub const CLE_ANNEXE_TETE: &str = "audit/tete";

/// Clé d'annexe de l'ancre laissée par la dernière purge.
pub const CLE_ANNEXE_ANCRE: &str = "audit/ancre";

/// Préfixe de toutes les annexes d'audit.
pub const PREFIXE_ANNEXE_AUDIT: &str = "audit/";

/// Étiquette de domaine du hachage d'une entrée.
pub const ETIQUETTE_CHAINE: &str = "nos-audit-v1";

/// Taille maximale par défaut d'un événement encodé (1 Mio).
pub const TAILLE_EVENEMENT_MAX: usize = 1024 * 1024;

/// Nombre maximal d'entrées par page de [`JournalAudit::lister`] (défaut de [`ConfigAudit`]).
pub const PAGE_MAX: usize = 1000;

/// Plafond absolu pour les pages d'audit et d'utilisateurs.
pub const PAGE_ABSOLU_MAX: usize = 1000;

/// Nombre maximal d'événements dans un lot.
pub const LOT_MAX: usize = 10_000;
/// Taille maximale totale, en octets encodés, d'un lot d'audit.
pub const LOT_AUDIT_MAX_OCTETS: usize = 16 * 1024 * 1024;

fn erreur_format(raison: &str) -> ErreurAudit {
    ErreurAudit::FormatInvalide {
        raison: raison.to_owned(),
    }
}

fn ecrire_chaine(sortie: &mut Vec<u8>, valeur: &str) -> Result<(), ErreurAudit> {
    let n = u32::try_from(valeur.len()).map_err(|_| ErreurAudit::Encodage {
        raison: "champ trop long".to_owned(),
    })?;
    sortie.extend_from_slice(&n.to_le_bytes());
    sortie.extend_from_slice(valeur.as_bytes());
    Ok(())
}

fn lire_u32(entree: &[u8], position: &mut usize) -> Result<u32, ErreurAudit> {
    let fin = position
        .checked_add(4)
        .ok_or_else(|| erreur_format("décalage invalide"))?;
    let octets = entree
        .get(*position..fin)
        .ok_or_else(|| erreur_format("champ tronqué"))?;
    *position = fin;
    Ok(u32::from_le_bytes([
        octets[0], octets[1], octets[2], octets[3],
    ]))
}

fn lire_u64(entree: &[u8], position: &mut usize) -> Result<u64, ErreurAudit> {
    let fin = position
        .checked_add(8)
        .ok_or_else(|| erreur_format("décalage invalide"))?;
    let octets = entree
        .get(*position..fin)
        .ok_or_else(|| erreur_format("champ tronqué"))?;
    *position = fin;
    let mut brut = [0; 8];
    brut.copy_from_slice(octets);
    Ok(u64::from_le_bytes(brut))
}

fn lire_chaine(entree: &[u8], position: &mut usize, maximum: usize) -> Result<String, ErreurAudit> {
    let n = lire_u32(entree, position)? as usize;
    if n > maximum {
        return Err(erreur_format("longueur de texte supérieure à la limite"));
    }
    let fin = position
        .checked_add(n)
        .ok_or_else(|| erreur_format("décalage invalide"))?;
    let octets = entree
        .get(*position..fin)
        .ok_or_else(|| erreur_format("texte tronqué"))?;
    let texte = std::str::from_utf8(octets)
        .map_err(|_| erreur_format("texte UTF-8 invalide"))?
        .to_owned();
    *position = fin;
    Ok(texte)
}

fn encoder_entree(e: &EntreeAudit) -> Result<Vec<u8>, ErreurAudit> {
    let mut b = Vec::new();
    b.extend_from_slice(&e.index.to_le_bytes());
    b.extend_from_slice(&e.evenement.horodatage.0.to_le_bytes());
    ecrire_chaine(&mut b, &e.evenement.acteur.utilisateur)?;
    b.push(e.evenement.acteur.porte as u8);
    match e.evenement.acteur.adresse_source {
        Some(a) => {
            b.push(1);
            ecrire_chaine(&mut b, &a.to_string())?;
        }
        None => b.push(0),
    }
    match &e.evenement.acteur.session {
        Some(s) => {
            b.push(1);
            ecrire_chaine(&mut b, s)?;
        }
        None => b.push(0),
    }
    b.push(e.evenement.genre as u8);
    for option in [&e.evenement.transaction, &e.evenement.trace] {
        match option {
            Some(s) => {
                b.push(1);
                ecrire_chaine(&mut b, s)?;
            }
            None => b.push(0),
        }
    }
    match e.evenement.commit {
        Some(c) => {
            b.push(1);
            b.extend_from_slice(&c.0.to_le_bytes());
        }
        None => b.push(0),
    }
    let n =
        u32::try_from(e.evenement.chemins.len()).map_err(|_| erreur_format("trop de chemins"))?;
    b.extend_from_slice(&n.to_le_bytes());
    for c in &e.evenement.chemins {
        match &c.equipement {
            Some(id) => {
                b.push(1);
                ecrire_chaine(&mut b, id.as_str())?;
            }
            None => b.push(0),
        };
        ecrire_chaine(&mut b, &c.chemin)?;
        b.push(c.operation as u8);
        match &c.valeur {
            Some(v) => {
                b.push(1);
                ecrire_chaine(&mut b, v)?;
            }
            None => b.push(0),
        }
    }
    match &e.evenement.resultat {
        Resultat::Succes => b.push(0),
        Resultat::Echec { cause } => {
            b.push(1);
            ecrire_chaine(&mut b, cause)?;
        }
    }
    let n =
        u32::try_from(e.evenement.details.len()).map_err(|_| erreur_format("trop de détails"))?;
    b.extend_from_slice(&n.to_le_bytes());
    for d in &e.evenement.details {
        ecrire_chaine(&mut b, d)?;
    }
    b.extend_from_slice(e.empreinte_precedente.octets());
    b.extend_from_slice(e.empreinte.octets());
    Ok(b)
}

fn hacher(
    index: u64,
    evenement: &EvenementAudit,
    precedente: Empreinte,
) -> Result<Empreinte, ErreurAudit> {
    let entree = EntreeAudit {
        index,
        evenement: evenement.clone(),
        empreinte_precedente: precedente,
        empreinte: Empreinte::ZERO,
    };
    let mut b = encoder_entree(&entree)?;
    b.truncate(b.len().saturating_sub(64));
    let mut h = Sha256::new();
    h.update(ETIQUETTE_CHAINE.as_bytes());
    h.update(precedente.octets());
    h.update(&b);
    let brut: [u8; 32] = h.finalize().into();
    Ok(Empreinte(brut))
}

fn lire_octet(b: &[u8], p: &mut usize) -> Result<u8, ErreurAudit> {
    let x = *b.get(*p).ok_or_else(|| erreur_format("champ tronqué"))?;
    *p += 1;
    Ok(x)
}
fn lire_option_chaine(b: &[u8], p: &mut usize, max: usize) -> Result<Option<String>, ErreurAudit> {
    if lire_octet(b, p)? == 0 {
        Ok(None)
    } else {
        Ok(Some(lire_chaine(b, p, max)?))
    }
}
fn enum_porte(n: u8) -> Result<PorteEntree, ErreurAudit> {
    match n {
        0 => Ok(PorteEntree::Netconf),
        1 => Ok(PorteEntree::Restconf),
        2 => Ok(PorteEntree::Cli),
        3 => Ok(PorteEntree::JsonRpc),
        4 => Ok(PorteEntree::Python),
        5 => Ok(PorteEntree::Interne),
        _ => Err(erreur_format("porte inconnue")),
    }
}
fn enum_genre(n: u8) -> Result<GenreEvenement, ErreurAudit> {
    match n {
        0 => Ok(GenreEvenement::Commit),
        1 => Ok(GenreEvenement::Connexion),
        2 => Ok(GenreEvenement::Deconnexion),
        3 => Ok(GenreEvenement::EchecAuthentification),
        4 => Ok(GenreEvenement::Action),
        5 => Ok(GenreEvenement::Derogation),
        6 => Ok(GenreEvenement::Proposition),
        7 => Ok(GenreEvenement::Vague),
        8 => Ok(GenreEvenement::RetourArriere),
        9 => Ok(GenreEvenement::Purge),
        _ => Err(erreur_format("genre inconnu")),
    }
}
fn decoder_entree(b: &[u8]) -> Result<EntreeAudit, ErreurAudit> {
    let mut p = 0;
    let index = lire_u64(b, &mut p)?;
    let horodatage = Horodatage(lire_u64(b, &mut p)?);
    let utilisateur = lire_chaine(b, &mut p, 256)?;
    let porte = enum_porte(lire_octet(b, &mut p)?)?;
    let adresse = if lire_octet(b, &mut p)? == 0 {
        None
    } else {
        let s = lire_chaine(b, &mut p, 64)?;
        Some(s.parse().map_err(|_| erreur_format("adresse invalide"))?)
    };
    let session = lire_option_chaine(b, &mut p, 128)?;
    let genre = enum_genre(lire_octet(b, &mut p)?)?;
    let transaction = lire_option_chaine(b, &mut p, 128)?;
    let trace = lire_option_chaine(b, &mut p, 32)?;
    let commit = if lire_octet(b, &mut p)? == 0 {
        None
    } else {
        Some(NumeroCommit(lire_u64(b, &mut p)?))
    };
    let n = lire_u32(b, &mut p)? as usize;
    if n > CHEMINS_EVENEMENT_MAX {
        return Err(erreur_format("trop de chemins"));
    }
    let mut chemins = Vec::with_capacity(n);
    for _ in 0..n {
        let equipement = if lire_octet(b, &mut p)? == 0 {
            None
        } else {
            Some(
                IdEquipement::nouveau(&lire_chaine(b, &mut p, 64)?)
                    .map_err(|_| erreur_format("identifiant invalide"))?,
            )
        };
        let chemin = lire_chaine(b, &mut p, 4096)?;
        let operation = match lire_octet(b, &mut p)? {
            0 => OperationChemin::Creer,
            1 => OperationChemin::Modifier,
            2 => OperationChemin::Supprimer,
            3 => OperationChemin::Action,
            _ => return Err(erreur_format("opération inconnue")),
        };
        let valeur = lire_option_chaine(b, &mut p, 16 * 1024)?;
        chemins.push(CheminTouche {
            equipement,
            chemin,
            operation,
            valeur,
        });
    }
    let resultat = match lire_octet(b, &mut p)? {
        0 => Resultat::Succes,
        1 => Resultat::Echec {
            cause: lire_chaine(b, &mut p, 1024)?,
        },
        _ => return Err(erreur_format("résultat inconnu")),
    };
    let n = lire_u32(b, &mut p)? as usize;
    if n > DETAILS_EVENEMENT_MAX {
        return Err(erreur_format("trop de détails"));
    }
    let mut details = Vec::with_capacity(n);
    for _ in 0..n {
        details.push(lire_chaine(b, &mut p, 1024)?);
    }
    let fin = p
        .checked_add(64)
        .ok_or_else(|| erreur_format("décalage invalide"))?;
    let hashes = b
        .get(p..fin)
        .ok_or_else(|| erreur_format("empreintes tronquées"))?;
    if fin != b.len() {
        return Err(erreur_format("octets surnuméraires"));
    }
    let mut precedent = [0; 32];
    precedent.copy_from_slice(&hashes[..32]);
    let mut empreinte = [0; 32];
    empreinte.copy_from_slice(&hashes[32..]);
    Ok(EntreeAudit {
        index,
        evenement: EvenementAudit {
            horodatage,
            acteur: IdentiteActeur {
                utilisateur,
                porte,
                adresse_source: adresse,
                session,
            },
            genre,
            transaction,
            trace,
            commit,
            chemins,
            resultat,
            details,
        },
        empreinte_precedente: Empreinte(precedent),
        empreinte: Empreinte(empreinte),
    })
}

fn encoder_tete(index: u64, empreinte: Empreinte, octets: u64) -> Vec<u8> {
    let mut b = Vec::with_capacity(48);
    b.extend_from_slice(&index.to_le_bytes());
    b.extend_from_slice(empreinte.octets());
    b.extend_from_slice(&octets.to_le_bytes());
    b
}
fn decoder_tete(b: &[u8]) -> Result<(u64, Empreinte, u64), ErreurAudit> {
    if b.len() != 48 {
        return Err(erreur_format("tête illisible"));
    }
    let mut p = 0;
    let i = lire_u64(b, &mut p)?;
    let mut h = [0; 32];
    h.copy_from_slice(&b[8..40]);
    let n = lire_u64(b, &mut p)?;
    Ok((i, Empreinte(h), n))
}
fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        use std::fmt::Write;
        let _ = write!(&mut s, "{x:02x}");
    }
    s
}
fn etiquette_utilisateur(utilisateur: &str) -> String {
    let hash = Sha256::digest(utilisateur.as_bytes());
    hex(&hash)
}
fn cle_index_utilisateur(utilisateur: &str, index: u64) -> String {
    cle_index_utilisateur_bloc(utilisateur, index.saturating_sub(1) / 16)
}
fn cle_index_utilisateur_bloc(utilisateur: &str, bloc: u64) -> String {
    format!(
        "audit/index/utilisateur/{}/{:020}",
        etiquette_utilisateur(utilisateur),
        bloc
    )
}
fn lire_index_utilisateur(m: &Magasin, cle: &str) -> Result<Vec<(u64, Vec<u8>)>, ErreurAudit> {
    decoder_index(m.lire_annexe(cle).map_err(erreur_lecture)?)
}
fn decoder_index(raw: Option<Vec<u8>>) -> Result<Vec<(u64, Vec<u8>)>, ErreurAudit> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    if raw.len() > LOT_AUDIT_MAX_OCTETS {
        return Err(erreur_format("index utilisateur trop volumineux"));
    }
    let mut p = 0;
    let n = lire_u32(&raw, &mut p)? as usize;
    if n > 16 {
        return Err(erreur_format("trop d'entrées dans un bloc d'index"));
    }
    let mut valeurs = Vec::with_capacity(n);
    for _ in 0..n {
        let index = lire_u64(&raw, &mut p)?;
        let len = lire_u32(&raw, &mut p)? as usize;
        if len > TAILLE_EVENEMENT_MAX.saturating_add(1024) {
            return Err(erreur_format("entrée d'index trop longue"));
        }
        let fin = p
            .checked_add(len)
            .ok_or_else(|| erreur_format("index tronqué"))?;
        let bytes = raw
            .get(p..fin)
            .ok_or_else(|| erreur_format("index tronqué"))?
            .to_vec();
        p = fin;
        valeurs.push((index, bytes));
    }
    if p != raw.len() {
        return Err(erreur_format("octets surnuméraires dans l'index"));
    }
    Ok(valeurs)
}
fn encoder_index(valeurs: &[(u64, Vec<u8>)]) -> Result<Vec<u8>, ErreurAudit> {
    let mut raw = Vec::new();
    raw.extend_from_slice(
        &u32::try_from(valeurs.len())
            .map_err(|_| erreur_format("index trop long"))?
            .to_le_bytes(),
    );
    for (index, bytes) in valeurs {
        raw.extend_from_slice(&index.to_le_bytes());
        raw.extend_from_slice(
            &u32::try_from(bytes.len())
                .map_err(|_| erreur_format("entrée d'index trop longue"))?
                .to_le_bytes(),
        );
        raw.extend_from_slice(bytes);
    }
    if raw.len() > LOT_AUDIT_MAX_OCTETS {
        return Err(ErreurAudit::LimiteDepassee {
            champ: "index".to_owned(),
            maximum: LOT_AUDIT_MAX_OCTETS,
        });
    }
    Ok(raw)
}
fn erreur_lecture(e: crate::erreurs::ErreurStockage) -> ErreurAudit {
    ErreurAudit::Lecture {
        message: e.to_string(),
    }
}
fn erreur_ecriture(e: crate::erreurs::ErreurStockage) -> ErreurAudit {
    match e {
        crate::erreurs::ErreurStockage::EspaceInsuffisant { .. } => ErreurAudit::DisquePlein {
            message: "stockage sans espace".to_owned(),
        },
        crate::erreurs::ErreurStockage::Moteur { ref message }
            if message.contains("déjà ouverte") =>
        {
            ErreurAudit::Verrouille
        }
        _ => ErreurAudit::Ecriture {
            message: e.to_string(),
        },
    }
}
fn prepares_auteur(events: &[EvenementAudit]) -> String {
    events
        .first()
        .map(|e| e.acteur.utilisateur.clone())
        .unwrap_or_else(|| "audit".to_owned())
}
fn preparer_evenements(
    events: &[EvenementAudit],
    config: &ConfigAudit,
) -> Result<Vec<EntreeAudit>, ErreurAudit> {
    let mut out = Vec::with_capacity(events.len());
    let mut total = 0usize;
    for e in events {
        if e.acteur.utilisateur.is_empty()
            || e.acteur.utilisateur.len() > 256
            || e.acteur.utilisateur.chars().any(char::is_control)
        {
            return Err(erreur_format("utilisateur invalide"));
        }
        if e.acteur
            .session
            .as_ref()
            .is_some_and(|s| s.len() > 128 || s.chars().any(char::is_control))
        {
            return Err(erreur_format("session invalide"));
        }
        if e.transaction.as_ref().is_some_and(|x| x.len() > 128)
            || e.details.len() > DETAILS_EVENEMENT_MAX
            || e.chemins.len() > CHEMINS_EVENEMENT_MAX
        {
            return Err(erreur_format("limite de champs dépassée"));
        }
        if matches!(&e.resultat, Resultat::Echec { cause } if cause.len() > 1024) {
            return Err(erreur_format("cause trop longue"));
        }
        if e.trace
            .as_ref()
            .is_some_and(|t| t.len() != 32 || !t.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(erreur_format("trace invalide"));
        }
        let mut ev = e.clone();
        if let Resultat::Echec { cause } = &e.resultat {
            ev.resultat = Resultat::Echec {
                cause: masquer_texte(cause, &config.masquage),
            };
        }
        for c in &mut ev.chemins {
            if c.chemin.len() > 4096 || c.valeur.as_ref().is_some_and(|v| v.len() > 16 * 1024) {
                return Err(erreur_format("chemin ou valeur trop long"));
            }
            if !config.consigner_valeurs {
                c.valeur = None;
            } else if c.valeur.is_some() && config.masquage.est_sensible(&c.chemin) {
                c.valeur = Some("***".to_owned());
            }
        }
        for d in &mut ev.details {
            if d.len() > 1024 {
                return Err(erreur_format("détail trop long"));
            }
            *d = masquer_texte(d, &config.masquage);
        }
        let ent = EntreeAudit {
            index: 0,
            evenement: ev,
            empreinte_precedente: Empreinte::ZERO,
            empreinte: Empreinte::ZERO,
        };
        let n = encoder_entree(&ent)?.len();
        if n > config.taille_evenement_max {
            return Err(erreur_format("événement au-delà de la taille configurée"));
        }
        total = total
            .checked_add(n)
            .ok_or_else(|| ErreurAudit::LimiteDepassee {
                champ: "lot".to_owned(),
                maximum: LOT_AUDIT_MAX_OCTETS,
            })?;
        if total > LOT_AUDIT_MAX_OCTETS {
            return Err(ErreurAudit::LimiteDepassee {
                champ: "lot".to_owned(),
                maximum: LOT_AUDIT_MAX_OCTETS,
            });
        }
        out.push(ent);
    }
    Ok(out)
}
fn correspond(e: &EntreeAudit, f: &FiltreAudit) -> bool {
    let ev = &e.evenement;
    f.depuis.is_none_or(|x| ev.horodatage >= x)
        && f.jusqu_a.is_none_or(|x| ev.horodatage <= x)
        && f.utilisateur
            .as_ref()
            .is_none_or(|x| ev.acteur.utilisateur == *x)
        && f.porte.is_none_or(|x| ev.acteur.porte == x)
        && f.genre.is_none_or(|x| ev.genre == x)
        && f.transaction
            .as_ref()
            .is_none_or(|x| ev.transaction.as_ref() == Some(x))
        && f.resultat_succes
            .is_none_or(|x| matches!(ev.resultat, Resultat::Succes) == x)
        && f.equipement
            .as_ref()
            .is_none_or(|x| ev.chemins.iter().any(|c| c.equipement.as_ref() == Some(x)))
        && f.prefixe_chemin
            .as_ref()
            .is_none_or(|x| ev.chemins.iter().any(|c| c.chemin.starts_with(x)))
}
fn charger_ancre(m: &Magasin) -> Result<Option<AncreIntegrite>, ErreurAudit> {
    let Some(b) = m.lire_annexe(CLE_ANNEXE_ANCRE).map_err(erreur_lecture)? else {
        return Ok(None);
    };
    if b.len() != 48 {
        return Err(erreur_format("ancre illisible"));
    }
    let i = u64::from_le_bytes(
        b[..8]
            .try_into()
            .map_err(|_| erreur_format("ancre tronquée"))?,
    );
    let t = u64::from_le_bytes(
        b[8..16]
            .try_into()
            .map_err(|_| erreur_format("ancre tronquée"))?,
    );
    let mut h = [0; 32];
    h.copy_from_slice(&b[16..]);
    Ok(Some(AncreIntegrite {
        index_purge: i,
        horodatage: Horodatage(t),
        empreinte_derniere_purgee: Empreinte(h),
    }))
}

/// Nombre maximal de chemins touchés par événement, vérifié avant copie ou encodage.
pub const CHEMINS_EVENEMENT_MAX: usize = 10_000;

/// Nombre maximal de détails par événement, vérifié avant copie ou encodage.
pub const DETAILS_EVENEMENT_MAX: usize = 256;

/// Taille maximale d'un champ texte d'événement, en octets UTF-8.
pub const TEXTE_EVENEMENT_MAX: usize = 16 * 1024;

/// Clé d'annexe de l'entrée `index` : `audit/entree/` suivi de l'index sur 20 chiffres (l'ordre des
/// clés est donc l'ordre des index).
///
/// ```
/// assert_eq!(nos_store::audit::cle_annexe_entree(1), "audit/entree/00000000000000000001");
/// ```
pub fn cle_annexe_entree(index: u64) -> String {
    format!("audit/entree/{index:020}")
}

/// Porte d'entrée par laquelle l'acteur est arrivé.
///
/// ```
/// use nos_store::audit::PorteEntree;
/// assert_eq!(PorteEntree::Restconf.to_string(), "restconf");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PorteEntree {
    /// Serveur NETCONF.
    Netconf,
    /// RESTCONF.
    Restconf,
    /// CLI interactive ou commande.
    Cli,
    /// JSON-RPC.
    JsonRpc,
    /// API Python (processus séparé).
    Python,
    /// Le serveur lui-même (reprise, retour automatique, purge planifiée).
    Interne,
}

impl fmt::Display for PorteEntree {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PorteEntree::Netconf => "netconf",
            PorteEntree::Restconf => "restconf",
            PorteEntree::Cli => "cli",
            PorteEntree::JsonRpc => "json-rpc",
            PorteEntree::Python => "python",
            PorteEntree::Interne => "interne",
        })
    }
}

/// Qui agit. **Aucun secret** : ni jeton, ni mot de passe.
///
/// `utilisateur` : 1 à 256 octets UTF-8 sans caractère de contrôle ; `session` : au plus 128 octets
/// sans caractère de contrôle (contrôlés par [`IdentiteActeur::nouvelle`] et
/// [`IdentiteActeur::avec_session`]).
///
/// ```no_run
/// use nos_store::audit::{IdentiteActeur, PorteEntree};
/// # fn exemple() -> Result<(), nos_store::erreurs::ErreurAudit> {
/// let alice = IdentiteActeur::nouvelle("alice", PorteEntree::Cli)?;
/// assert_eq!(alice.utilisateur, "alice");
/// # Ok(()) }
/// ```
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct IdentiteActeur {
    /// Nom de l'utilisateur authentifié.
    pub utilisateur: String,
    /// Porte d'entrée.
    pub porte: PorteEntree,
    /// Adresse IP source, si connue (`NSO-OPS-AUDIT-07`).
    pub adresse_source: Option<IpAddr>,
    /// Identifiant de session, si connu.
    pub session: Option<String>,
}

impl fmt::Debug for IdentiteActeur {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentiteActeur")
            .field("utilisateur", &"[EXPURGE]")
            .field("porte", &self.porte)
            .field("adresse_source", &"[EXPURGEE]")
            .field("session_presente", &self.session.is_some())
            .finish()
    }
}

impl IdentiteActeur {
    /// Valide et construit une identité sans adresse ni session.
    ///
    /// # Erreurs
    ///
    /// [`ErreurAudit::FormatInvalide`] : utilisateur vide, de plus de 256 octets, ou avec un
    /// caractère de contrôle.
    ///
    /// ```no_run
    /// use nos_store::audit::{IdentiteActeur, PorteEntree};
    /// assert!(IdentiteActeur::nouvelle("", PorteEntree::Cli).is_err());
    /// ```
    pub fn nouvelle(utilisateur: &str, porte: PorteEntree) -> Result<IdentiteActeur, ErreurAudit> {
        if utilisateur.is_empty()
            || utilisateur.len() > 256
            || utilisateur.chars().any(char::is_control)
        {
            return Err(erreur_format(
                "utilisateur invalide : longueur ou caractère de contrôle",
            ));
        }
        Ok(IdentiteActeur {
            utilisateur: utilisateur.to_owned(),
            porte,
            adresse_source: None,
            session: None,
        })
    }

    /// Ajoute l'adresse source.
    ///
    /// ```no_run
    /// # use nos_store::audit::IdentiteActeur;
    /// # fn exemple(a: IdentiteActeur) {
    /// let a = a.avec_adresse("192.0.2.1".parse().ok());
    /// # }
    /// ```
    pub fn avec_adresse(mut self, adresse: Option<IpAddr>) -> IdentiteActeur {
        self.adresse_source = adresse;
        self
    }

    /// Ajoute l'identifiant de session.
    ///
    /// # Erreurs
    ///
    /// [`ErreurAudit::FormatInvalide`] : plus de 128 octets ou caractère de contrôle.
    ///
    /// ```no_run
    /// # use nos_store::audit::IdentiteActeur;
    /// # fn exemple(a: IdentiteActeur) -> Result<(), nos_store::erreurs::ErreurAudit> {
    /// let _a = a.avec_session("s-42")?;
    /// # Ok(()) }
    /// ```
    pub fn avec_session(mut self, session: &str) -> Result<IdentiteActeur, ErreurAudit> {
        if session.len() > 128 || session.chars().any(char::is_control) {
            return Err(erreur_format(
                "session invalide : longueur ou caractère de contrôle",
            ));
        }
        self.session = Some(session.to_owned());
        Ok(self)
    }
}

/// Genre d'un événement d'audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GenreEvenement {
    /// Commit de configuration.
    Commit,
    /// Connexion réussie.
    Connexion,
    /// Déconnexion.
    Deconnexion,
    /// Échec d'authentification.
    EchecAuthentification,
    /// Action (RPC, commande sans écriture de config).
    Action,
    /// Dérogation à une règle de sécurité.
    Derogation,
    /// Étape d'une proposition (création, commentaire, avis, déploiement, péremption).
    Proposition,
    /// Étape d'un déploiement par vagues.
    Vague,
    /// Retour en arrière.
    RetourArriere,
    /// Purge de l'audit.
    Purge,
}

/// Opération sur un chemin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OperationChemin {
    /// Création.
    Creer,
    /// Modification d'une valeur ou d'un déplacement.
    Modifier,
    /// Suppression.
    Supprimer,
    /// Action YANG.
    Action,
}

/// Un chemin touché par l'opération auditée.
#[derive(Clone, PartialEq, Eq)]
pub struct CheminTouche {
    /// Équipement, ou `None` pour une donnée de service.
    pub equipement: Option<IdEquipement>,
    /// Forme texte du chemin (`CheminDonnees`).
    pub chemin: String,
    /// Opération.
    pub operation: OperationChemin,
    /// Nouvelle valeur d'une feuille, **masquée** si sensible ; `None` si
    /// `ConfigAudit::consigner_valeurs` est faux ou s'il n'y a pas de valeur.
    pub valeur: Option<String>,
}

impl fmt::Debug for CheminTouche {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheminTouche")
            .field("equipement_present", &self.equipement.is_some())
            .field("chemin_octets", &self.chemin.len())
            .field("operation", &self.operation)
            .field("valeur_presente", &self.valeur.is_some())
            .finish()
    }
}

/// Résultat de l'opération auditée.
#[derive(Clone, PartialEq, Eq)]
pub enum Resultat {
    /// Réussite.
    Succes,
    /// Échec ; `cause` est masquée et bornée à 1 024 octets à l'écriture.
    Echec {
        /// Cause avant masquage ; elle n'est jamais rendue par `Debug` ou `Display`.
        cause: String,
    },
}

impl fmt::Debug for Resultat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Resultat::Succes => f.write_str("Succes"),
            Resultat::Echec { .. } => f.write_str("Echec { cause: [EXPURGEE] }"),
        }
    }
}

/// Ce que l'appelant demande d'auditer.
#[derive(Clone, PartialEq, Eq)]
pub struct EvenementAudit {
    /// Heure UTC, millisecondes (fournie par l'appelant ; le journal ne lit pas l'horloge).
    pub horodatage: Horodatage,
    /// Qui.
    pub acteur: IdentiteActeur,
    /// Genre.
    pub genre: GenreEvenement,
    /// Identifiant de transaction (texte de `IdTransaction`), si l'opération en a un.
    pub transaction: Option<String>,
    /// Identifiant de trace OpenTelemetry (32 chiffres hexadécimaux), si connu.
    pub trace: Option<String>,
    /// Commit du magasin lié ; remplacé par le numéro du commit dans
    /// [`JournalAudit::valider_commit_audite`].
    pub commit: Option<NumeroCommit>,
    /// Chemins touchés, dans l'ordre du plan.
    pub chemins: Vec<CheminTouche>,
    /// Résultat.
    pub resultat: Resultat,
    /// Textes libres (messages, trace NED) ; au plus 256 éléments de 1 Kio, masqués avant écriture.
    pub details: Vec<String>,
}

impl fmt::Debug for EvenementAudit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EvenementAudit")
            .field("horodatage", &self.horodatage)
            .field("genre", &self.genre)
            .field("acteur", &"[EXPURGE]")
            .field("transaction_presente", &self.transaction.is_some())
            .field("trace_presente", &self.trace.is_some())
            .field("commit_present", &self.commit.is_some())
            .field("nombre_chemins", &self.chemins.len())
            .field("resultat", &self.resultat)
            .field("nombre_details", &self.details.len())
            .finish()
    }
}

impl EvenementAudit {
    /// Événement minimal : aucun chemin, aucun détail, succès.
    ///
    /// ```no_run
    /// # use nos_store::audit::*;
    /// # use nos_store::moteur::Horodatage;
    /// # fn exemple(a: IdentiteActeur) {
    /// let e = EvenementAudit::nouveau(Horodatage(1), a, GenreEvenement::Connexion);
    /// assert!(e.chemins.is_empty());
    /// # }
    /// ```
    pub fn nouveau(
        horodatage: Horodatage,
        acteur: IdentiteActeur,
        genre: GenreEvenement,
    ) -> EvenementAudit {
        EvenementAudit {
            horodatage,
            acteur,
            genre,
            transaction: None,
            trace: None,
            commit: None,
            chemins: Vec::new(),
            resultat: Resultat::Succes,
            details: Vec::new(),
        }
    }
}

/// Empreinte SHA-256 d'une entrée (32 octets). `Display` : 64 chiffres hexadécimaux minuscules.
///
/// ```
/// use nos_store::audit::Empreinte;
/// assert_eq!(Empreinte::ZERO.to_string(), "0".repeat(64));
/// assert_eq!(Empreinte::depuis_octets([0xab; 32]).octets()[0], 0xab);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Empreinte([u8; 32]);

impl Empreinte {
    /// Empreinte « précédente » de la toute première entrée.
    pub const ZERO: Empreinte = Empreinte([0; 32]);

    /// Construit depuis 32 octets.
    pub fn depuis_octets(octets: [u8; 32]) -> Empreinte {
        Empreinte(octets)
    }

    /// Les 32 octets.
    pub fn octets(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Empreinte {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for o in &self.0 {
            write!(f, "{o:02x}")?;
        }
        Ok(())
    }
}

/// Une entrée relue : l'événement **masqué**, son index et ses empreintes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntreeAudit {
    /// Index (1, 2, 3… sans trou dans l'ordre d'écriture).
    pub index: u64,
    /// Événement tel qu'écrit (masqué, `commit` rempli pour une écriture atomique).
    pub evenement: EvenementAudit,
    /// Empreinte de l'entrée précédente (ou de l'ancre, ou [`Empreinte::ZERO`]).
    pub empreinte_precedente: Empreinte,
    /// Empreinte de cette entrée.
    pub empreinte: Empreinte,
}

impl EntreeAudit {
    /// Recalcule l'empreinte que cette entrée doit avoir derrière `precedente` (fonction pure,
    /// formule du module).
    ///
    /// # Erreurs
    ///
    /// [`ErreurAudit::Encodage`] : un champ dépasse la taille encodable.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_store::audit::EntreeAudit) -> Result<(), nos_store::erreurs::ErreurAudit> {
    /// assert_eq!(e.empreinte_attendue(&e.empreinte_precedente)?, e.empreinte);
    /// # Ok(()) }
    /// ```
    pub fn empreinte_attendue(&self, precedente: &Empreinte) -> Result<Empreinte, ErreurAudit> {
        hacher(self.index, &self.evenement, *precedente)
    }
}

/// Ce qui reste d'un segment purgé.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AncreIntegrite {
    /// Dernier index purgé.
    pub index_purge: u64,
    /// Horodatage de cette entrée.
    pub horodatage: Horodatage,
    /// Empreinte de cette entrée : l'entrée suivante doit la porter comme précédente.
    pub empreinte_derniere_purgee: Empreinte,
}

/// Preuve d'un segment de chaîne (une entrée écrite, ou un segment vérifié).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreuveIntegrite {
    /// Premier index du segment.
    pub premier_index: u64,
    /// Dernier index du segment.
    pub dernier_index: u64,
    /// Nombre d'entrées du segment.
    pub nombre: u64,
    /// Empreinte de la dernière entrée du segment.
    pub empreinte_tete: Empreinte,
    /// Ancre de départ, si le journal a été purgé.
    pub ancre: Option<AncreIntegrite>,
}

/// Critères de recherche, combinés par **ET** ; sortie en ordre chronologique (index croissant).
///
/// ```
/// use nos_store::audit::FiltreAudit;
/// let f = FiltreAudit::page(100);
/// assert_eq!(f.limite, 100);
/// assert!(f.utilisateur.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FiltreAudit {
    /// Horodatage minimal (inclus).
    pub depuis: Option<Horodatage>,
    /// Horodatage maximal (inclus).
    pub jusqu_a: Option<Horodatage>,
    /// Utilisateur exact.
    pub utilisateur: Option<String>,
    /// Équipement touché.
    pub equipement: Option<IdEquipement>,
    /// Préfixe de chemin (texte) d'au moins un chemin touché.
    pub prefixe_chemin: Option<String>,
    /// Porte d'entrée.
    pub porte: Option<PorteEntree>,
    /// Genre.
    pub genre: Option<GenreEvenement>,
    /// `Some(true)` : succès seulement ; `Some(false)` : échecs seulement.
    pub resultat_succes: Option<bool>,
    /// Identifiant de transaction exact.
    pub transaction: Option<String>,
    /// Curseur : entrées d'index **strictement** supérieur.
    pub apres_index: Option<u64>,
    /// Nombre maximal d'entrées rendues (1 à `ConfigAudit::page_max`).
    pub limite: usize,
}

impl FiltreAudit {
    /// Filtre sans critère, limité à `limite` entrées.
    pub fn page(limite: usize) -> FiltreAudit {
        FiltreAudit {
            depuis: None,
            jusqu_a: None,
            utilisateur: None,
            equipement: None,
            prefixe_chemin: None,
            porte: None,
            genre: None,
            resultat_succes: None,
            transaction: None,
            apres_index: None,
            limite,
        }
    }
}

/// Règles de masquage des valeurs sensibles.
///
/// Une valeur est remplacée par `***` si le nom local d'une étape de son chemin contient un mot-clé
/// (casse ignorée), ou si son chemin correspond à un motif (`*` : une étape, `**` : zéro ou
/// plusieurs étapes).
///
/// ```
/// use nos_store::audit::ReglesMasquage;
/// let r = ReglesMasquage::par_defaut();
/// assert!(r.mots_cles.iter().any(|m| m == "password"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReglesMasquage {
    /// Mots-clés (minuscules).
    pub mots_cles: Vec<String>,
    /// Motifs de chemins supplémentaires.
    pub motifs_chemins: Vec<String>,
}

impl ReglesMasquage {
    /// Mots-clés `password`, `passwd`, `secret`, `key`, `community`, `token`, `psk`, `private`,
    /// `credential`, `mot-de-passe` ; aucun motif.
    pub fn par_defaut() -> ReglesMasquage {
        ReglesMasquage {
            mots_cles: [
                "password",
                "passwd",
                "secret",
                "key",
                "community",
                "token",
                "psk",
                "private",
                "credential",
                "mot-de-passe",
            ]
            .iter()
            .map(|m| (*m).to_owned())
            .collect(),
            motifs_chemins: Vec::new(),
        }
    }

    /// `true` si la valeur au chemin `chemin` (forme texte) doit être masquée.
    ///
    /// ```no_run
    /// use nos_store::audit::ReglesMasquage;
    /// let r = ReglesMasquage::par_defaut();
    /// assert!(r.est_sensible("/sys:system/user[name='a']/password"));
    /// assert!(!r.est_sensible("/if:interfaces/interface[name='e1']/mtu"));
    /// ```
    pub fn est_sensible(&self, chemin: &str) -> bool {
        let segments: Vec<&str> = chemin.split('/').filter(|s| !s.is_empty()).collect();
        if segments.iter().any(|segment| {
            let local = segment
                .split(':')
                .next_back()
                .unwrap_or(segment)
                .split('[')
                .next()
                .unwrap_or(segment)
                .to_lowercase();
            self.mots_cles
                .iter()
                .any(|m| local.contains(&m.to_lowercase()))
        }) {
            return true;
        }
        self.motifs_chemins.iter().any(|motif| {
            let parts: Vec<&str> = motif.split('/').filter(|s| !s.is_empty()).collect();
            motif_correspond(&parts, &segments)
        })
    }
}

/// Masque un texte libre : sur chaque ligne, tout ce qui suit un mot-clé (casse ignorée) jusqu'à la
/// fin de la ligne devient ` ***`. Pure et déterministe.
///
/// ```no_run
/// use nos_store::audit::{masquer_texte, ReglesMasquage};
/// let t = masquer_texte("user admin password s3cr3t\nmtu 1500", &ReglesMasquage::par_defaut());
/// assert_eq!(t, "user admin password ***\nmtu 1500");
/// ```
pub fn masquer_texte(texte: &str, regles: &ReglesMasquage) -> String {
    texte
        .lines()
        .map(|ligne| {
            let lower = ligne.to_lowercase();
            let trouve = regles
                .mots_cles
                .iter()
                .filter_map(|m| lower.find(&m.to_lowercase()).map(|i| (i, m.len())))
                .min_by_key(|(i, _)| *i);
            match trouve {
                Some((i, n)) => format!("{} ***", ligne.get(..i.saturating_add(n)).unwrap_or("")),
                None => ligne.to_owned(),
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn motif_correspond(motif: &[&str], chemin: &[&str]) -> bool {
    if motif.is_empty() {
        return chemin.is_empty();
    }
    if motif[0] == "**" {
        return motif_correspond(&motif[1..], chemin)
            || (!chemin.is_empty() && motif_correspond(motif, &chemin[1..]));
    }
    !chemin.is_empty()
        && (motif[0] == "*" || motif[0] == chemin[0])
        && motif_correspond(&motif[1..], &chemin[1..])
}

/// Réglages du journal.
///
/// ```
/// use nos_store::audit::ConfigAudit;
/// let c = ConfigAudit::default();
/// assert!(c.quota_octets.is_none() && c.consigner_valeurs);
/// assert_eq!(c.page_max, 1000);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigAudit {
    /// Règles de masquage.
    pub masquage: ReglesMasquage,
    /// Volume maximal des annexes d'audit, en octets ; dépassé : `DisquePlein` sans écriture.
    pub quota_octets: Option<u64>,
    /// Garder les valeurs (masquées) des chemins touchés (`NSO-OPS-AUDIT-04`).
    pub consigner_valeurs: bool,
    /// Limite maximale d'une page de `lister`.
    pub page_max: usize,
    /// Taille maximale d'un événement encodé.
    pub taille_evenement_max: usize,
}

impl Default for ConfigAudit {
    fn default() -> ConfigAudit {
        ConfigAudit {
            masquage: ReglesMasquage::par_defaut(),
            quota_octets: None,
            consigner_valeurs: true,
            page_max: PAGE_MAX,
            taille_evenement_max: TAILLE_EVENEMENT_MAX,
        }
    }
}

/// Le journal d'audit. `Send + Sync` ; toutes les méthodes prennent `&self`.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_store::audit::*;
/// use nos_store::moteur::{Horodatage, Magasin};
/// # fn exemple() -> Result<(), Box<dyn std::error::Error>> {
/// let magasin = Arc::new(Magasin::en_memoire()?);
/// let journal = JournalAudit::ouvrir(magasin, ConfigAudit::default())?;
/// let alice = IdentiteActeur::nouvelle("alice", PorteEntree::Cli)?;
/// let preuve = journal.enregistrer(&EvenementAudit::nouveau(Horodatage(1), alice, GenreEvenement::Connexion))?;
/// assert_eq!(preuve.dernier_index, 1);
/// journal.verifier_chaine(None)?;
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct JournalAudit {
    _magasin: Arc<Magasin>,
    _config: ConfigAudit,
}

const _: fn() = || {
    fn exige_send_sync<T: Send + Sync>() {}
    exige_send_sync::<JournalAudit>();
};

impl JournalAudit {
    /// Ouvre le journal rangé dans `magasin` (tête absente : journal vide). Ne modifie rien.
    /// Refuse `config.page_max` hors de `[1, PAGE_ABSOLU_MAX]` par `FiltreInvalide` avant toute
    /// allocation dépendant de la configuration.
    ///
    /// # Erreurs
    ///
    /// `Ouverture` (lecture refusée), `FormatInvalide` (tête illisible), `FiltreInvalide` (page
    /// configurée hors bornes).
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_store::audit::*;
    /// # fn exemple(m: Arc<nos_store::moteur::Magasin>) -> Result<(), nos_store::erreurs::ErreurAudit> {
    /// let _j = JournalAudit::ouvrir(m, ConfigAudit::default())?;
    /// # Ok(()) }
    /// ```
    pub fn ouvrir(magasin: Arc<Magasin>, config: ConfigAudit) -> Result<JournalAudit, ErreurAudit> {
        if !(1..=PAGE_ABSOLU_MAX).contains(&config.page_max) {
            return Err(ErreurAudit::FiltreInvalide {
                raison: "page maximale configurée hors bornes".to_owned(),
            });
        }
        let octets = magasin
            .lire_annexe(CLE_ANNEXE_TETE)
            .map_err(|e| ErreurAudit::Ouverture {
                message: e.to_string(),
            })?;
        if let Some(b) = octets {
            decoder_tete(&b)?;
        }
        Ok(JournalAudit {
            _magasin: magasin,
            _config: config,
        })
    }

    /// Les réglages.
    ///
    /// ```no_run
    /// # fn exemple(j: &nos_store::audit::JournalAudit) {
    /// let _ = j.config().page_max;
    /// # }
    /// ```
    pub fn config(&self) -> &ConfigAudit {
        &self._config
    }

    /// Masque, chaîne et écrit un événement dans **un** commit du magasin (annexes seules).
    ///
    /// # Erreurs
    ///
    /// `Ecriture`, `DisquePlein` (disque ou quota), `Verrouille`, `FormatInvalide`, `Encodage`.
    ///
    /// ```no_run
    /// # fn exemple(j: &nos_store::audit::JournalAudit, e: &nos_store::audit::EvenementAudit) -> Result<(), nos_store::erreurs::ErreurAudit> {
    /// let preuve = j.enregistrer(e)?;
    /// println!("entrée {} : {}", preuve.dernier_index, preuve.empreinte_tete);
    /// # Ok(()) }
    /// ```
    pub fn enregistrer(&self, evenement: &EvenementAudit) -> Result<PreuveIntegrite, ErreurAudit> {
        let mut r = self.enregistrer_lot(std::slice::from_ref(evenement))?;
        r.pop().ok_or_else(|| erreur_format("preuve absente"))
    }

    /// Comme [`JournalAudit::enregistrer`], un seul commit pour tout le lot (chaîné dans l'ordre) ;
    /// lot vide : aucun commit ; plus de [`LOT_MAX`] événements ou de [`LOT_AUDIT_MAX_OCTETS`]
    /// octets encodés : `LimiteDepassee`. Le total est vérifié avant copie, sérialisation et écriture.
    ///
    /// # Erreurs
    ///
    /// Celles d'`enregistrer`.
    ///
    /// ```no_run
    /// # fn exemple(j: &nos_store::audit::JournalAudit, e: Vec<nos_store::audit::EvenementAudit>) -> Result<(), nos_store::erreurs::ErreurAudit> {
    /// let preuves = j.enregistrer_lot(&e)?;
    /// assert_eq!(preuves.len(), e.len());
    /// # Ok(()) }
    /// ```
    pub fn enregistrer_lot(
        &self,
        evenements: &[EvenementAudit],
    ) -> Result<Vec<PreuveIntegrite>, ErreurAudit> {
        if evenements.is_empty() {
            return Ok(Vec::new());
        }
        if evenements.len() > LOT_MAX {
            return Err(ErreurAudit::LimiteDepassee {
                champ: "lot".to_owned(),
                maximum: LOT_MAX,
            });
        }
        let prepares = preparer_evenements(evenements, &self._config)?;
        let octets_prepares = prepares
            .iter()
            .try_fold(0usize, |s, e| s.checked_add(encoder_entree(e).ok()?.len()))
            .ok_or_else(|| ErreurAudit::LimiteDepassee {
                champ: "lot".to_owned(),
                maximum: LOT_AUDIT_MAX_OCTETS,
            })?;
        if octets_prepares > LOT_AUDIT_MAX_OCTETS {
            return Err(ErreurAudit::LimiteDepassee {
                champ: "lot".to_owned(),
                maximum: LOT_AUDIT_MAX_OCTETS,
            });
        }
        let mut tx = self._magasin.ecriture().map_err(erreur_ecriture)?;
        let courant = self
            ._magasin
            .lire_annexe(CLE_ANNEXE_TETE)
            .map_err(erreur_lecture)?;
        let (mut index, mut precedent, mut octets) = match courant {
            Some(b) => decoder_tete(&b)?,
            None => (0, Empreinte::ZERO, 0),
        };
        if let Some(q) = self._config.quota_octets
            && octets.saturating_add(octets_prepares as u64) > q
        {
            return Err(ErreurAudit::DisquePlein {
                message: "quota d'audit atteint".to_owned(),
            });
        }
        let mut preuves = Vec::with_capacity(prepares.len());
        let mut index_utilisateurs: std::collections::BTreeMap<String, Vec<(u64, Vec<u8>)>> =
            std::collections::BTreeMap::new();
        for mut e in prepares {
            index = index
                .checked_add(1)
                .ok_or_else(|| erreur_format("index épuisé"))?;
            e.index = index;
            e.empreinte_precedente = precedent;
            e.empreinte = hacher(index, &e.evenement, precedent)?;
            let raw = encoder_entree(&e)?;
            octets = octets.saturating_add(raw.len() as u64);
            precedent = e.empreinte;
            let cle_index = cle_index_utilisateur(&e.evenement.acteur.utilisateur, index);
            if !index_utilisateurs.contains_key(&cle_index) {
                index_utilisateurs.insert(
                    cle_index.clone(),
                    lire_index_utilisateur(&self._magasin, &cle_index)?,
                );
            }
            if let Some(indices) = index_utilisateurs.get_mut(&cle_index) {
                indices.push((index, raw.clone()));
            }
            tx.ajouter(crate::moteur::ChangementEquipement::Annexe {
                cle: cle_annexe_entree(index),
                octets: Some(raw),
            })
            .map_err(erreur_ecriture)?;
            preuves.push(PreuveIntegrite {
                premier_index: index,
                dernier_index: index,
                nombre: 1,
                empreinte_tete: precedent,
                ancre: None,
            });
        }
        for (cle, indices) in index_utilisateurs {
            let raw = encoder_index(&indices)?;
            tx.ajouter(crate::moteur::ChangementEquipement::Annexe {
                cle,
                octets: Some(raw),
            })
            .map_err(erreur_ecriture)?;
        }
        tx.ajouter(crate::moteur::ChangementEquipement::Annexe {
            cle: CLE_ANNEXE_TETE.to_owned(),
            octets: Some(encoder_tete(index, precedent, octets)),
        })
        .map_err(erreur_ecriture)?;
        let auteur = prepares_auteur(evenements);
        tx.valider(
            auteur,
            format!("audit {:?}", evenements[0].genre),
            evenements[0].horodatage,
        )
        .map_err(erreur_ecriture)?;
        Ok(preuves)
    }

    /// Écrit `commit` **et** les entrées d'audit dans une seule transaction du magasin : tout ou
    /// rien. Le champ `commit` de chaque entrée reçoit le numéro du commit.
    ///
    /// # Erreurs
    ///
    /// `LotVide` si aucun événement n'est fourni ; `Stockage` (un changement du commit est refusé :
    /// rien n'est écrit), puis celles d'`enregistrer` (le commit n'est pas écrit). Le total du lot
    /// est vérifié avant toute copie/sérialisation ou ouverture d'écriture.
    ///
    /// ```no_run
    /// # fn exemple(j: &nos_store::audit::JournalAudit, c: nos_store::moteur::NouveauCommit, e: &[nos_store::audit::EvenementAudit]) -> Result<(), nos_store::erreurs::ErreurAudit> {
    /// let (numero, _preuves) = j.valider_commit_audite(c, e)?;
    /// println!("commit {numero}");
    /// # Ok(()) }
    /// ```
    pub fn valider_commit_audite(
        &self,
        commit: NouveauCommit,
        evenements: &[EvenementAudit],
    ) -> Result<(NumeroCommit, Vec<PreuveIntegrite>), ErreurAudit> {
        if evenements.is_empty() {
            return Err(ErreurAudit::LotVide);
        }
        if evenements.len() > LOT_MAX {
            return Err(ErreurAudit::LimiteDepassee {
                champ: "lot".to_owned(),
                maximum: LOT_MAX,
            });
        }
        let prepares = preparer_evenements(evenements, &self._config)?;
        let estimation = prepares
            .iter()
            .try_fold(0usize, |s, e| s.checked_add(encoder_entree(e).ok()?.len()))
            .ok_or_else(|| ErreurAudit::LimiteDepassee {
                champ: "lot".to_owned(),
                maximum: LOT_AUDIT_MAX_OCTETS,
            })?;
        if estimation > LOT_AUDIT_MAX_OCTETS {
            return Err(ErreurAudit::LimiteDepassee {
                champ: "lot".to_owned(),
                maximum: LOT_AUDIT_MAX_OCTETS,
            });
        }
        let mut tx = self._magasin.ecriture().map_err(erreur_ecriture)?;
        let courant = self
            ._magasin
            .lire_annexe(CLE_ANNEXE_TETE)
            .map_err(erreur_lecture)?;
        let (mut index, mut precedent, mut octets) = match courant {
            Some(b) => decoder_tete(&b)?,
            None => (0, Empreinte::ZERO, 0),
        };
        if self
            ._config
            .quota_octets
            .is_some_and(|q| octets.saturating_add(estimation as u64) > q)
        {
            return Err(ErreurAudit::DisquePlein {
                message: "quota d'audit atteint".to_owned(),
            });
        }
        let numero = tx.numero();
        for changement in commit.changements {
            tx.ajouter(changement).map_err(ErreurAudit::Stockage)?;
        }
        let mut preuves = Vec::with_capacity(prepares.len());
        let mut index_utilisateurs: std::collections::BTreeMap<String, Vec<(u64, Vec<u8>)>> =
            std::collections::BTreeMap::new();
        for mut e in prepares {
            e.evenement.commit = Some(numero);
            index = index
                .checked_add(1)
                .ok_or_else(|| erreur_format("index épuisé"))?;
            e.index = index;
            e.empreinte_precedente = precedent;
            e.empreinte = hacher(index, &e.evenement, precedent)?;
            let raw = encoder_entree(&e)?;
            octets = octets.saturating_add(raw.len() as u64);
            precedent = e.empreinte;
            let cle_index = cle_index_utilisateur(&e.evenement.acteur.utilisateur, index);
            if !index_utilisateurs.contains_key(&cle_index) {
                index_utilisateurs.insert(
                    cle_index.clone(),
                    lire_index_utilisateur(&self._magasin, &cle_index)?,
                );
            }
            if let Some(indices) = index_utilisateurs.get_mut(&cle_index) {
                indices.push((index, raw.clone()));
            }
            tx.ajouter(crate::moteur::ChangementEquipement::Annexe {
                cle: cle_annexe_entree(index),
                octets: Some(raw),
            })
            .map_err(erreur_ecriture)?;
            preuves.push(PreuveIntegrite {
                premier_index: index,
                dernier_index: index,
                nombre: 1,
                empreinte_tete: precedent,
                ancre: None,
            });
        }
        for (cle, indices) in index_utilisateurs {
            let raw = encoder_index(&indices)?;
            tx.ajouter(crate::moteur::ChangementEquipement::Annexe {
                cle,
                octets: Some(raw),
            })
            .map_err(erreur_ecriture)?;
        }
        tx.ajouter(crate::moteur::ChangementEquipement::Annexe {
            cle: CLE_ANNEXE_TETE.to_owned(),
            octets: Some(encoder_tete(index, precedent, octets)),
        })
        .map_err(erreur_ecriture)?;
        let num = tx
            .valider(commit.auteur, commit.message, commit.horodatage)
            .map_err(ErreurAudit::Stockage)?;
        Ok((num, preuves))
    }

    /// Une page d'entrées, ordre chronologique, mémoire bornée par `filtre.limite`.
    ///
    /// # Erreurs
    ///
    /// `Lecture`, `FiltreInvalide`.
    ///
    /// ```no_run
    /// # fn exemple(j: &nos_store::audit::JournalAudit) -> Result<(), nos_store::erreurs::ErreurAudit> {
    /// let mut filtre = nos_store::audit::FiltreAudit::page(100);
    /// filtre.utilisateur = Some("alice".to_owned());
    /// for e in j.lister(&filtre)? {
    ///     println!("{} {}", e.index, e.evenement.acteur.utilisateur);
    /// }
    /// # Ok(()) }
    /// ```
    pub fn lister(&self, filtre: &FiltreAudit) -> Result<Vec<EntreeAudit>, ErreurAudit> {
        if filtre.limite == 0
            || filtre.limite > self._config.page_max
            || filtre
                .depuis
                .zip(filtre.jusqu_a)
                .is_some_and(|(a, b)| a > b)
        {
            return Err(ErreurAudit::FiltreInvalide {
                raison: "limite ou intervalle temporel invalide".to_owned(),
            });
        }
        let vue = self._magasin.lecture().map_err(erreur_lecture)?;
        let index_ancre = match vue.lire_annexe(CLE_ANNEXE_ANCRE).map_err(erreur_lecture)? {
            Some(raw) if raw.len() >= 8 => {
                let mut b = [0; 8];
                b.copy_from_slice(&raw[..8]);
                u64::from_le_bytes(b)
            }
            Some(_) => return Err(erreur_format("ancre illisible")),
            None => 0,
        };
        let mut out = Vec::with_capacity(filtre.limite);
        let tete = match vue.lire_annexe(CLE_ANNEXE_TETE).map_err(erreur_lecture)? {
            Some(b) => decoder_tete(&b)?.0,
            None => 0,
        };
        if let Some(utilisateur) = &filtre.utilisateur {
            let premier_bloc = filtre.apres_index.map(|i| i / 16).unwrap_or(0);
            let dernier_bloc = tete.saturating_sub(1) / 16;
            for bloc in premier_bloc..=dernier_bloc {
                let cle = cle_index_utilisateur_bloc(utilisateur, bloc);
                let candidats = decoder_index(vue.lire_annexe(&cle).map_err(erreur_lecture)?)?;
                for (index, raw) in candidats {
                    if filtre.apres_index.is_some_and(|x| index <= x) || index <= index_ancre {
                        continue;
                    }
                    let e = decoder_entree(&raw)?;
                    if correspond(&e, filtre) {
                        out.push(e);
                        if out.len() >= filtre.limite {
                            return Ok(out);
                        }
                    }
                }
            }
        } else {
            let keys = vue.cles_annexes("audit/entree/").map_err(erreur_lecture)?;
            for key in keys {
                let index = key
                    .rsplit('/')
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .ok_or_else(|| erreur_format("clé d'entrée invalide"))?;
                if filtre.apres_index.is_some_and(|x| index <= x) || index <= index_ancre {
                    continue;
                }
                let Some(raw) = vue
                    .lire_annexe(&cle_annexe_entree(index))
                    .map_err(erreur_lecture)?
                else {
                    return Err(erreur_format("index sans entrée correspondante"));
                };
                let e = decoder_entree(&raw)?;
                if correspond(&e, filtre) {
                    out.push(e);
                    if out.len() >= filtre.limite {
                        return Ok(out);
                    }
                }
            }
        }
        Ok(out)
    }

    /// Vérifie la chaîne depuis `depuis` (sinon depuis l'ancre ou la première entrée) jusqu'à la
    /// tête, par pages bornées.
    ///
    /// # Erreurs
    ///
    /// `Lecture`, `ChaineAlteree { index }` (première entrée compromise), `EntreeAbsente`.
    ///
    /// ```no_run
    /// # fn exemple(j: &nos_store::audit::JournalAudit) -> Result<(), nos_store::erreurs::ErreurAudit> {
    /// let preuve = j.verifier_chaine(None)?;
    /// println!("{} entrées intègres", preuve.nombre);
    /// # Ok(()) }
    /// ```
    pub fn verifier_chaine(&self, depuis: Option<u64>) -> Result<PreuveIntegrite, ErreurAudit> {
        let ancre = charger_ancre(&self._magasin)?;
        let (tete, empreinte_tete, _) = match self
            ._magasin
            .lire_annexe(CLE_ANNEXE_TETE)
            .map_err(erreur_lecture)?
        {
            Some(b) => decoder_tete(&b)?,
            None => (0, Empreinte::ZERO, 0),
        };
        let debut =
            depuis.unwrap_or_else(|| ancre.map(|a| a.index_purge.saturating_add(1)).unwrap_or(1));
        let mut precedent = if debut == 1 {
            Empreinte::ZERO
        } else if let Some(a) = ancre {
            a.empreinte_derniere_purgee
        } else {
            let raw = self
                ._magasin
                .lire_annexe(&cle_annexe_entree(debut.saturating_sub(1)))
                .map_err(erreur_lecture)?
                .ok_or(ErreurAudit::EntreeAbsente {
                    index: debut.saturating_sub(1),
                })?;
            decoder_entree(&raw)?.empreinte
        };
        let mut premier = 0;
        let mut dernier = 0;
        let mut nombre = 0;
        for idx in debut..=tete {
            let cle = cle_annexe_entree(idx);
            let raw = self
                ._magasin
                .lire_annexe(&cle)
                .map_err(erreur_lecture)?
                .ok_or_else(|| ErreurAudit::ChaineAlteree {
                    index: idx,
                    raison: "entrée absente".to_owned(),
                })?;
            let e = decoder_entree(&raw).map_err(|_| ErreurAudit::ChaineAlteree {
                index: idx,
                raison: "entrée illisible".to_owned(),
            })?;
            if e.index != idx
                || e.empreinte_precedente != precedent
                || e.empreinte_attendue(&precedent)? != e.empreinte
            {
                return Err(ErreurAudit::ChaineAlteree {
                    index: idx,
                    raison: "empreinte incohérente".to_owned(),
                });
            }
            if premier == 0 {
                premier = idx;
            }
            dernier = idx;
            nombre += 1;
            precedent = e.empreinte;
        }
        if dernier == tete && precedent != empreinte_tete {
            return Err(ErreurAudit::ChaineAlteree {
                index: tete,
                raison: "tête incohérente".to_owned(),
            });
        }
        Ok(PreuveIntegrite {
            premier_index: premier,
            dernier_index: dernier,
            nombre,
            empreinte_tete: precedent,
            ancre,
        })
    }

    /// Vérifie une entrée contre sa précédente.
    ///
    /// # Erreurs
    ///
    /// `Lecture`, `ChaineAlteree`, `EntreeAbsente`.
    ///
    /// ```no_run
    /// # fn exemple(j: &nos_store::audit::JournalAudit) -> Result<(), nos_store::erreurs::ErreurAudit> {
    /// j.verifier_entree(&3)?;
    /// # Ok(()) }
    /// ```
    pub fn verifier_entree(&self, index: &u64) -> Result<PreuveIntegrite, ErreurAudit> {
        let raw = self
            ._magasin
            .lire_annexe(&cle_annexe_entree(*index))
            .map_err(erreur_lecture)?
            .ok_or(ErreurAudit::EntreeAbsente { index: *index })?;
        let e = decoder_entree(&raw)?;
        let prev = if *index == 1 {
            Empreinte::ZERO
        } else {
            let r = self
                ._magasin
                .lire_annexe(&cle_annexe_entree(index - 1))
                .map_err(erreur_lecture)?
                .ok_or(ErreurAudit::EntreeAbsente { index: index - 1 })?;
            decoder_entree(&r)?.empreinte
        };
        if e.empreinte_precedente != prev || e.empreinte_attendue(&prev)? != e.empreinte {
            return Err(ErreurAudit::ChaineAlteree {
                index: *index,
                raison: "empreinte incohérente".to_owned(),
            });
        }
        Ok(PreuveIntegrite {
            premier_index: *index,
            dernier_index: *index,
            nombre: 1,
            empreinte_tete: e.empreinte,
            ancre: None,
        })
    }

    /// Retire les entrées plus anciennes que `instant` (préfixe continu), écrit l'ancre, puis une
    /// entrée `Purge`. Rend le nombre d'entrées retirées. Les octets restent dans le journal du
    /// magasin (en ajout seul) ; seul l'état consultable est purgé.
    ///
    /// # Erreurs
    ///
    /// `Ecriture`, `DisquePlein`, `Verrouille`, `Lecture`.
    ///
    /// ```no_run
    /// # fn exemple(j: &nos_store::audit::JournalAudit, a: nos_store::audit::IdentiteActeur) -> Result<(), nos_store::erreurs::ErreurAudit> {
    /// let n = j.purger_avant(nos_store::moteur::Horodatage(1_700_000_000_000), &a)?;
    /// println!("{n} entrées purgées");
    /// # Ok(()) }
    /// ```
    pub fn purger_avant(
        &self,
        instant: Horodatage,
        acteur: &IdentiteActeur,
    ) -> Result<u64, ErreurAudit> {
        let mut apres = None;
        let mut dernier: Option<(u64, Horodatage, Empreinte)> = None;
        let mut nombre = 0u64;
        loop {
            let mut filtre = FiltreAudit::page(self._config.page_max);
            filtre.apres_index = apres;
            let page = self.lister(&filtre)?;
            if page.is_empty() {
                break;
            }
            let mut arret = false;
            for e in &page {
                if e.evenement.horodatage >= instant {
                    arret = true;
                    break;
                }
                dernier = Some((e.index, e.evenement.horodatage, e.empreinte));
                nombre = nombre.saturating_add(1);
                apres = Some(e.index);
            }
            if arret || page.len() < self._config.page_max {
                break;
            }
        }
        let Some((index_purge, horodatage, empreinte)) = dernier else {
            return Ok(0);
        };
        let anchor = AncreIntegrite {
            index_purge,
            horodatage,
            empreinte_derniere_purgee: empreinte,
        };
        let mut b = Vec::new();
        b.extend_from_slice(&anchor.index_purge.to_le_bytes());
        b.extend_from_slice(&anchor.horodatage.0.to_le_bytes());
        b.extend_from_slice(anchor.empreinte_derniere_purgee.octets());
        let event = EvenementAudit::nouveau(instant, acteur.clone(), GenreEvenement::Purge);
        let mut prepared = preparer_evenements(std::slice::from_ref(&event), &self._config)?;
        let mut tx = self._magasin.ecriture().map_err(erreur_ecriture)?;
        let head = self
            ._magasin
            .lire_annexe(CLE_ANNEXE_TETE)
            .map_err(erreur_lecture)?;
        let (mut index, mut precedent, mut octets) = match head {
            Some(raw) => decoder_tete(&raw)?,
            None => (0, Empreinte::ZERO, 0),
        };
        tx.ajouter(crate::moteur::ChangementEquipement::Annexe {
            cle: CLE_ANNEXE_ANCRE.to_owned(),
            octets: Some(b),
        })
        .map_err(erreur_ecriture)?;
        let mut entree = prepared
            .pop()
            .ok_or_else(|| erreur_format("événement de purge absent"))?;
        index = index
            .checked_add(1)
            .ok_or_else(|| erreur_format("index épuisé"))?;
        entree.index = index;
        entree.empreinte_precedente = precedent;
        entree.empreinte = hacher(index, &entree.evenement, precedent)?;
        let raw = encoder_entree(&entree)?;
        octets = octets.saturating_add(raw.len() as u64);
        precedent = entree.empreinte;
        let index_copy = raw.clone();
        tx.ajouter(crate::moteur::ChangementEquipement::Annexe {
            cle: cle_annexe_entree(index),
            octets: Some(raw),
        })
        .map_err(erreur_ecriture)?;
        let cle_index = cle_index_utilisateur(&acteur.utilisateur, index);
        let mut indices = lire_index_utilisateur(&self._magasin, &cle_index)?;
        indices.push((index, index_copy));
        let index_raw = encoder_index(&indices)?;
        tx.ajouter(crate::moteur::ChangementEquipement::Annexe {
            cle: cle_index,
            octets: Some(index_raw),
        })
        .map_err(erreur_ecriture)?;
        tx.ajouter(crate::moteur::ChangementEquipement::Annexe {
            cle: CLE_ANNEXE_TETE.to_owned(),
            octets: Some(encoder_tete(index, precedent, octets)),
        })
        .map_err(erreur_ecriture)?;
        tx.valider(
            acteur.utilisateur.clone(),
            "audit purge".to_owned(),
            instant,
        )
        .map_err(erreur_ecriture)?;
        Ok(nombre)
    }

    /// Page d'utilisateurs distincts présents dans le journal, triés lexicalement.
    ///
    /// `apres` est un curseur exclusif. `limite` doit être dans `[1, PAGE_ABSOLU_MAX]` ;
    /// cette vérification précède la construction de la page.
    ///
    /// # Erreurs
    ///
    /// `Lecture`, `FiltreInvalide`.
    ///
    /// ```no_run
    /// # fn exemple(j: &nos_store::audit::JournalAudit) -> Result<(), nos_store::erreurs::ErreurAudit> {
    /// let _u = j.utilisateurs(None, 100)?;
    /// # Ok(()) }
    /// ```
    pub fn utilisateurs(
        &self,
        apres: Option<&str>,
        limite: usize,
    ) -> Result<Vec<String>, ErreurAudit> {
        if !(1..=PAGE_ABSOLU_MAX).contains(&limite) {
            return Err(ErreurAudit::FiltreInvalide {
                raison: "limite d'utilisateurs hors bornes".to_owned(),
            });
        }
        let keys = self
            ._magasin
            .cles_annexes("audit/entree/")
            .map_err(erreur_lecture)?;
        let mut utilisateurs = std::collections::BTreeSet::new();
        for k in keys {
            if let Some(raw) = self._magasin.lire_annexe(&k).map_err(erreur_lecture)? {
                utilisateurs.insert(decoder_entree(&raw)?.evenement.acteur.utilisateur);
            }
        }
        Ok(utilisateurs
            .into_iter()
            .filter(|utilisateur| apres.is_none_or(|curseur| utilisateur.as_str() > curseur))
            .take(limite)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codage_entree_preserve_les_champs_et_hashes() {
        let acteur = IdentiteActeur::nouvelle("robot", PorteEntree::Interne).unwrap_or_else(|_| {
            IdentiteActeur {
                utilisateur: "robot".to_owned(),
                porte: PorteEntree::Interne,
                adresse_source: None,
                session: None,
            }
        });
        let event = EvenementAudit::nouveau(Horodatage(u64::MAX), acteur, GenreEvenement::Action);
        let entree = EntreeAudit {
            index: u64::MAX,
            evenement: event,
            empreinte_precedente: Empreinte::ZERO,
            empreinte: Empreinte::depuis_octets([7; 32]),
        };
        let bytes = encoder_entree(&entree).unwrap_or_default();
        let decoded = decoder_entree(&bytes);
        assert!(
            decoded.is_ok_and(
                |e| e.index == u64::MAX && e.empreinte == Empreinte::depuis_octets([7; 32])
            )
        );
    }

    #[test]
    fn masquage_reconnait_motifs_et_noms_locaux() {
        let mut rules = ReglesMasquage::par_defaut();
        rules
            .motifs_chemins
            .push("/system/user/*/credential".to_owned());
        assert!(rules.est_sensible("/system/user/alice/credential"));
        assert!(rules.est_sensible("/sys:system/user[name='alice']/password"));
        assert!(!rules.est_sensible("/interfaces/interface[name='eth0']/mtu"));
        assert_eq!(
            masquer_texte("mtu 1500\npassword abc", &rules),
            "mtu 1500\npassword ***"
        );
    }

    #[test]
    fn index_desynchronise_est_refuse() {
        let mut index = Vec::new();
        index.extend_from_slice(&1u32.to_le_bytes());
        index.extend_from_slice(&9u64.to_le_bytes());
        index.extend_from_slice(&100u32.to_le_bytes());
        index.extend_from_slice(b"trop court");
        assert!(decoder_index(Some(index)).is_err());
    }

    #[test]
    fn utilisateurs_page_par_curseur_et_refuse_limites_invalides()
    -> Result<(), Box<dyn std::error::Error>> {
        let magasin = Arc::new(Magasin::en_memoire()?);
        let journal = JournalAudit::ouvrir(magasin, ConfigAudit::default())?;
        for utilisateur in ["alice", "zoe", "alice"] {
            let acteur = IdentiteActeur::nouvelle(utilisateur, PorteEntree::Cli)?;
            let evenement =
                EvenementAudit::nouveau(Horodatage(1), acteur, GenreEvenement::Connexion);
            journal.enregistrer(&evenement)?;
        }

        let premiere = journal.utilisateurs(None, 1);
        assert!(premiere.is_ok(), "première page valide");
        assert_eq!(premiere.unwrap_or_default(), vec!["alice"]);
        let suite = journal.utilisateurs(Some("alice"), PAGE_ABSOLU_MAX);
        assert!(suite.is_ok(), "suite valide");
        assert_eq!(suite.unwrap_or_default(), vec!["zoe"]);
        assert!(matches!(
            journal.utilisateurs(None, 0),
            Err(ErreurAudit::FiltreInvalide { .. })
        ));
        assert!(matches!(
            journal.utilisateurs(None, PAGE_ABSOLU_MAX + 1),
            Err(ErreurAudit::FiltreInvalide { .. })
        ));
        let configuration = ConfigAudit {
            page_max: PAGE_ABSOLU_MAX + 1,
            ..ConfigAudit::default()
        };
        let magasin_invalide = Arc::new(Magasin::en_memoire()?);
        assert!(matches!(
            JournalAudit::ouvrir(magasin_invalide, configuration),
            Err(ErreurAudit::FiltreInvalide { .. })
        ));
        Ok(())
    }

    #[test]
    fn mesure_release_page_audit_sur_100000_entrees() -> Result<(), Box<dyn std::error::Error>> {
        let magasin = Arc::new(Magasin::en_memoire()?);
        let journal = JournalAudit::ouvrir(magasin, ConfigAudit::default())?;
        for lot in 0..10 {
            let evenements = (0..10_000)
                .map(|i| {
                    Ok(EvenementAudit::nouveau(
                        Horodatage(lot * 10_000 + i),
                        IdentiteActeur::nouvelle("robot", PorteEntree::Interne)?,
                        GenreEvenement::Action,
                    ))
                })
                .collect::<Result<Vec<_>, ErreurAudit>>()?;
            journal.enregistrer_lot(&evenements)?;
        }

        let mut filtre = FiltreAudit::page(100);
        filtre.utilisateur = Some("robot".to_owned());
        let debut = std::time::Instant::now();
        let page = journal.lister(&filtre)?;
        let duree = debut.elapsed();
        println!("PERF audit page utilisateur=robot entrées=100000 page=100 durée={duree:?}");
        assert_eq!(page.len(), 100);
        assert!(duree < std::time::Duration::from_millis(200));
        Ok(())
    }
}
