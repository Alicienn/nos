//! Tests verrouillés des commandes de file, grappe et mise à jour de J8.

use std::cell::Cell;
use std::io::{self, Write};
use std::time::{Duration, Instant};

use nos_north::commandes::{
    CodeSortie, CommandeJ8, ElementDetail, EtatElement, EtatResume, FiltreFile, MoteurFileCommits,
    MoteurGrappe, OptionsFileCli, ResumeMiseAJour, analyser_arguments_j8, executer_j8,
};
use nos_north::erreurs::ErreurNord;
use nos_store::erreurs::ErreurStockage;
use nos_store::moteur::{Horodatage, IdEquipement};
use nos_store::replication::{EtatJournal, PairConfigure, Role, StatutGrappe, StatutNoeud};
use nos_txn::erreurs::ErreurFileCommits;
use nos_txn::file_commits::{
    Deposition, ElementTermine, ErreurPassagere, IdElement, Mode, OptionErreur, ResultatAttente,
    ResumeElement,
};

fn a(args: &[&str]) -> Vec<String> {
    args.iter().map(|x| (*x).to_owned()).collect()
}

#[derive(Default)]
struct MoteurTest;

// Correction de l'orchestrateur (WP827, 2026-11-16) : la spec WP820T décrit un moteur qui refuse le deuxième
// `reinitialiser` et le deuxième `annuler` (`AdhesionRefusee`), et un moteur suiveur qui rend `PasMeneur` ; la
// doublure ne gardait aucun état et répondait toujours `Ok`. Chaque test a son fil, donc son état.
thread_local! {
    static REINITIALISATIONS: Cell<u32> = const { Cell::new(0) };
    static ANNULATIONS: Cell<u32> = const { Cell::new(0) };
    static REFUS_SUIVEUR: Cell<bool> = const { Cell::new(false) };
}

fn compter(c: &'static std::thread::LocalKey<Cell<u32>>) -> u32 {
    c.with(|n| {
        n.set(n.get() + 1);
        n.get()
    })
}

fn refus_grappe(raison: &str) -> ErreurNord {
    ErreurNord::Stockage(Box::new(ErreurStockage::AdhesionRefusee {
        raison: raison.to_owned(),
    }))
}

fn equipement(nom: &str) -> Result<IdEquipement, ErreurNord> {
    IdEquipement::nouveau(nom).map_err(|e| ErreurNord::Stockage(Box::new(e)))
}

fn erreur_element_inconnu(id: IdElement) -> ErreurNord {
    ErreurNord::FileCommits(Box::new(ErreurFileCommits::ElementInconnu { id }))
}

fn element_termine(id: u64) -> Result<ElementTermine, ErreurNord> {
    Ok(ElementTermine {
        id: IdElement(id),
        quand: Horodatage(1_700_000_000_000),
        reussis: vec![equipement("r1")?, equipement("r2")?],
        echoues: vec![(equipement("r3")?, "connexion refusée".to_owned())],
    })
}

impl MoteurFileCommits for MoteurTest {
    fn file_lister(&self, filtre: &FiltreFile) -> Result<Vec<ResumeElement>, ErreurNord> {
        if filtre
            .equipement
            .as_ref()
            .is_some_and(|id| id.to_string() == "vide")
        {
            return Ok(Vec::new());
        }
        Ok(vec![
            ResumeElement {
                id: IdElement(12),
                age: Duration::from_secs(42),
                etat: EtatElement::EnCours,
                equipements: vec![equipement("r1")?, equipement("r2")?],
                attend: Vec::new(),
                erreurs_passageres: Vec::new(),
                atomique: true,
                utilisateur: "alice".to_owned(),
            },
            ResumeElement {
                id: IdElement(13),
                age: Duration::ZERO,
                etat: EtatElement::EnAttente {
                    attend: vec![IdElement(12)],
                },
                equipements: vec![equipement("r3")?],
                attend: vec![IdElement(12)],
                erreurs_passageres: Vec::new(),
                atomique: false,
                utilisateur: "bob".to_owned(),
            },
        ])
    }

    fn file_detail(&self, id: IdElement) -> Result<ElementDetail, ErreurNord> {
        if id.0 != 12 {
            return Err(erreur_element_inconnu(id));
        }
        Ok(ElementDetail {
            resume: ResumeElement {
                id,
                age: Duration::from_secs(42),
                etat: EtatElement::EnCours,
                equipements: vec![equipement("r1")?],
                attend: Vec::new(),
                erreurs_passageres: Vec::new(),
                atomique: true,
                utilisateur: "alice".to_owned(),
            },
            option_erreur: OptionErreur::Continuer,
            changements: vec![(equipement("r1")?, 3)],
            erreurs: vec![ErreurPassagere {
                equipement: equipement("r2")?,
                raison: "connexion refusée".to_owned(),
                depuis: Horodatage(1_699_999_988_000),
            }],
            contenu_configuration: "interface de test: MOT-DE-PASSE-SECRET".to_owned(),
            chemin_interne: Some("/etc/nos/cle.pem ; -----BEGIN CERTIFICATE-----".to_owned()),
        })
    }

    fn file_termines(&self, limite: usize) -> Result<Vec<ElementTermine>, ErreurNord> {
        if limite == 0 {
            return Ok(Vec::new());
        }
        Ok(vec![element_termine(11)?])
    }

    fn file_supprimer(&self, id: IdElement) -> Result<(), ErreurNord> {
        match id.0 {
            12 => Ok(()),
            13 => Err(ErreurNord::FileCommits(Box::new(
                ErreurFileCommits::ElementEnCours { id },
            ))),
            _ => Err(erreur_element_inconnu(id)),
        }
    }
    fn file_verrouiller(&self, id: IdElement) -> Result<(), ErreurNord> {
        if id.0 == 13 {
            Err(ErreurNord::FileCommits(Box::new(
                ErreurFileCommits::ElementEnCours { id },
            )))
        } else {
            Ok(())
        }
    }
    fn file_deverrouiller(&self, id: IdElement) -> Result<(), ErreurNord> {
        if id.0 == 12 {
            Ok(())
        } else {
            Err(erreur_element_inconnu(id))
        }
    }
    fn file_purger(&self, _: &[IdEquipement]) -> Result<usize, ErreurNord> {
        Ok(2)
    }
    fn file_vider(&self) -> Result<usize, ErreurNord> {
        Ok(3)
    }
    fn file_reessayer(&self, id: IdElement) -> Result<(), ErreurNord> {
        if id.0 == 12 {
            Ok(())
        } else {
            Err(erreur_element_inconnu(id))
        }
    }
    fn file_definir_atomique(&self, id: IdElement, _: Mode) -> Result<(), ErreurNord> {
        if id.0 == 12 {
            Ok(())
        } else {
            Err(erreur_element_inconnu(id))
        }
    }
    fn file_ajouter_verrou(&self, _: &[IdEquipement], _: bool) -> Result<IdElement, ErreurNord> {
        Ok(IdElement(15))
    }
    fn file_attendre(
        &self,
        id: Option<IdElement>,
        delai: Option<Duration>,
    ) -> Result<ResultatAttente, ErreurNord> {
        if delai.is_some() {
            return Ok(ResultatAttente::Delai);
        }
        Ok(ResultatAttente::Termine(element_termine(
            id.map_or(0, |element| element.0),
        )?))
    }
    fn file_retour_arriere(&self, id: IdElement) -> Result<IdElement, ErreurNord> {
        match id.0 {
            11 => Ok(IdElement(14)),
            12 => Err(ErreurNord::FileCommits(Box::new(
                ErreurFileCommits::RetourFileEchoue {
                    id,
                    equipements: vec![equipement("r1")?],
                },
            ))),
            _ => Err(erreur_element_inconnu(id)),
        }
    }
    fn appliquer_file(
        &self,
        _: &[String],
        options: &OptionsFileCli,
    ) -> Result<Deposition, ErreurNord> {
        if REFUS_SUIVEUR.with(Cell::get) {
            return Err(ErreurNord::Stockage(Box::new(ErreurStockage::PasMeneur {
                meneur_connu: Some("a.example:4570".to_owned()),
            })));
        }
        if options.envoi == Some(nos_txn::file_commits::Envoi::Synchrone) {
            Ok(Deposition::Termine(element_termine(13)?))
        } else {
            Ok(Deposition::Identifiant(IdElement(13)))
        }
    }
}

impl MoteurGrappe for MoteurTest {
    fn grappe_statut(&self) -> Result<StatutGrappe, ErreurNord> {
        Ok(StatutGrappe {
            id_noeud: 2,
            role: Role::Suiveur,
            meneur: Some(PairConfigure {
                id: 1,
                adresse: "a.example:4570".to_owned(),
                nom: "a".to_owned(),
            }),
            terme: 7,
            membres: vec![
                StatutNoeud {
                    id: 1,
                    adresse: "a.example:4570".to_owned(),
                    role: Role::Meneur,
                    etat_journal: EtatJournal::ASynchronise,
                    retard: 0,
                    joignable: true,
                },
                StatutNoeud {
                    id: 2,
                    adresse: "b.example:4570".to_owned(),
                    role: Role::Suiveur,
                    etat_journal: EtatJournal::ASynchronise,
                    retard: 0,
                    joignable: true,
                },
                StatutNoeud {
                    id: 3,
                    adresse: "c.example:4570".to_owned(),
                    role: Role::Suiveur,
                    etat_journal: EtatJournal::Injoignable,
                    retard: 0,
                    joignable: false,
                },
            ],
            connectes: vec![1, 2],
            dernier_applique: nos_store::moteur::NumeroCommit(7),
            protocole_actif: 1,
            lecture_seule: false,
        })
    }
    fn grappe_ajouter(&self, _: u64, _: &str) -> Result<(), ErreurNord> {
        Ok(())
    }
    fn grappe_retirer(&self, id: u64) -> Result<(), ErreurNord> {
        if id == 9 {
            Err(ErreurNord::Stockage(Box::new(
                ErreurStockage::NoeudInconnu { id },
            )))
        } else {
            Ok(())
        }
    }
    fn grappe_transferer(&self, vers: Option<u64>) -> Result<(), ErreurNord> {
        if vers == Some(3) {
            Err(ErreurNord::Stockage(Box::new(
                ErreurStockage::AdhesionRefusee {
                    raison: "transfert refusé : le nœud 3 n'est pas à jour".to_owned(),
                },
            )))
        } else {
            Ok(())
        }
    }
    fn grappe_reinitialiser(&self, _: bool) -> Result<(), ErreurNord> {
        if compter(&REINITIALISATIONS) > 1 {
            return Err(refus_grappe("le nœud est déjà réinitialisé"));
        }
        Ok(())
    }
    fn grappe_lecture_seule(&self, _: bool) -> Result<(), ErreurNord> {
        Ok(())
    }
    fn mise_a_jour_lancer(&self, _: u16) -> Result<(), ErreurNord> {
        Ok(())
    }
    fn mise_a_jour_statut(&self) -> Result<ResumeMiseAJour, ErreurNord> {
        Ok(ResumeMiseAJour {
            etat: EtatResume::EnAttente,
            noeud: None,
            etape: None,
        })
    }
    fn mise_a_jour_annuler(&self) -> Result<(), ErreurNord> {
        if compter(&ANNULATIONS) > 1 {
            return Err(refus_grappe("la version 2 est déjà activée"));
        }
        Ok(())
    }
}

fn executer(args: &[&str]) -> (CodeSortie, Vec<u8>, Vec<u8>) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = executer_j8(&a(args), &MoteurTest, &mut out, &mut err);
    (code, out, err)
}

// exigence: NSO-TXN-COMMITQUEUE-13
#[test]
fn cmd8_analyse_file_lister_filtres() {
    assert!(matches!(
        analyser_arguments_j8(&a(&[
            "file",
            "lister",
            "--equipement",
            "r1",
            "--etat",
            "en-cours"
        ])),
        Ok(CommandeJ8::FileLister(FiltreFile {
            equipement: Some(_),
            etat: Some(EtatElement::EnCours),
            ..
        }))
    ));
    assert!(matches!(
        analyser_arguments_j8(&a(&["file", "lister"])),
        Ok(CommandeJ8::FileLister(FiltreFile {
            equipement: None,
            etat: None,
            ..
        }))
    ));
}

// exigence: NSO-TXN-COMMITQUEUE-15
#[test]
fn cmd8_analyse_file_actions_numero_et_equipements() {
    assert!(matches!(
        analyser_arguments_j8(&a(&["file", "atomique", "12", "non"])),
        Ok(CommandeJ8::FileAtomique(IdElement(12), Mode::NonAtomique))
    ));
    assert!(
        matches!(analyser_arguments_j8(&a(&["file", "purger", "r2", "r1", "r2"])), Ok(CommandeJ8::FilePurger(ids)) if ids.len() == 2)
    );
}

// exigence: NSO-HA-RAFT-11
#[test]
fn cmd8_analyse_grappe_actions() {
    assert!(matches!(
        analyser_arguments_j8(&a(&["grappe", "transferer"])),
        Ok(CommandeJ8::GrappeTransferer(None))
    ));
    assert!(matches!(
        analyser_arguments_j8(&a(&["grappe", "reinitialiser", "--force"])),
        Ok(CommandeJ8::GrappeReinitialiser(true))
    ));
}

// exigence: NSO-HA-MAJ-01
#[test]
fn cmd8_analyse_mise_a_jour() {
    assert!(matches!(
        analyser_arguments_j8(&a(&["mise-a-jour", "lancer", "--version", "2"])),
        Ok(CommandeJ8::MiseAJourLancer(2))
    ));
    assert!(analyser_arguments_j8(&a(&["mise-a-jour", "lancer"])).is_err());
}

// exigence: NSO-TXN-COMMITQUEUE-28
// exigence: NSO-CLI-CONFIG-17
#[test]
fn cmd8_analyse_options_de_file_sur_appliquer() {
    let parsed = analyser_arguments_j8(&a(&[
        "appliquer",
        "--set",
        "/ex:conf/x=y",
        "--file",
        "asynchrone",
        "--atomique",
        "non",
        "--option-erreur",
        "retour",
        "--verrou",
        "--bloquer-les-autres",
    ]));
    assert!(matches!(
        parsed,
        Ok(CommandeJ8::Appliquer {
            options: OptionsFileCli {
                envoi: Some(nos_txn::file_commits::Envoi::Asynchrone),
                mode: Some(Mode::NonAtomique),
                option_erreur: Some(OptionErreur::RetourArriere),
                verrou: true,
                bloquer_les_autres: true
            },
            ..
        })
    ));
    assert!(
        analyser_arguments_j8(&a(&[
            "appliquer",
            "--set",
            "/ex:conf/x=y",
            "--file",
            "asynchrone",
            "--file",
            "synchrone"
        ]))
        .is_err()
    );
}

// exigence: NSO-TXN-COMMITQUEUE-15
#[test]
fn cmd8_analyse_erreurs_d_usage_code_2() {
    assert!(analyser_arguments_j8(&a(&["file", "supprimer", "abc"])).is_err());
    assert!(analyser_arguments_j8(&a(&["file", "lister", "--inconnu"])).is_err());
    assert!(analyser_arguments_j8(&a(&["grappe", "ajouter", "0", "x:1"])).is_err());
    assert!(analyser_arguments_j8(&a(&["file", "attendre", "12", "--delai", "-1"])).is_err());
    assert!(analyser_arguments_j8(&a(&["file"])).is_err());
    let (code, stdout, stderr) = executer(&["file"]);
    assert_eq!(code, CodeSortie::Usage);
    assert!(stdout.is_empty() && !stderr.is_empty());
    assert!(String::from_utf8_lossy(&stderr).contains("file"));
}

// exigence: NSO-TXN-COMMITQUEUE-13
#[test]
fn cmd8_file_lister_sortie_exacte() {
    assert_eq!(executer(&["file", "lister"]).1, "numero\tage\tetat\tequipements\tattend\tatomique\tutilisateur\n12\t42s\ten-cours\tr1,r2\t-\toui\talice\n13\t0s\ten-attente\tr3\t12\tnon\tbob\n".as_bytes());
}

// exigence: NSO-TXN-COMMITQUEUE-13
#[test]
fn cmd8_file_lister_vide() {
    assert_eq!(
        executer(&["file", "lister", "--equipement", "vide"]).1,
        "la file est vide\n".as_bytes()
    );
}

// exigence: NSO-TXN-COMMITQUEUE-13
// exigence: BRIEF-SEC-5
#[test]
fn cmd8_file_detail_sortie_exacte() {
    let (_, out, _) = executer(&["file", "detail", "12"]);
    assert_eq!(out, "élément 12\nétat : en-cours\ndéposé par : alice (il y a 42 s)\nmode : atomique\noption d'erreur : continuer\nattend : -\néquipements :\n  r1 : 3 changement(s)\nerreurs passagères :\n  r2 : connexion refusée (depuis 12 s)\n".as_bytes());
}

// exigence: NSO-TXN-COMMITQUEUE-22
#[test]
fn cmd8_file_termines_sortie_exacte() {
    assert!(
        String::from_utf8_lossy(&executer(&["file", "termines"]).1)
            .contains("11\t2023-11-14T22:13:20Z\tr1,r2\tr3 (connexion refusée)")
    );
}

// exigence: NSO-TXN-COMMITQUEUE-17
#[test]
fn cmd8_file_supprimer_ok_et_inconnu() {
    let (ok, stdout, _) = executer(&["file", "supprimer", "12"]);
    assert_eq!(ok, CodeSortie::Succes);
    assert_eq!(stdout, "élément 12 supprimé\n".as_bytes());
    let (absent, _, err) = executer(&["file", "supprimer", "99"]);
    assert_eq!(absent, CodeSortie::ElementDeFile);
    assert_eq!(err, "erreur : élément 99 inconnu\n".as_bytes());
    let (actif, _, err) = executer(&["file", "supprimer", "13"]);
    assert_eq!(actif, CodeSortie::ElementDeFile);
    assert_eq!(
        err,
        "erreur : élément 13 en cours : action impossible\n".as_bytes()
    );
}

// exigence: NSO-TXN-COMMITQUEUE-15
#[test]
fn cmd8_file_verrouiller_deverrouiller() {
    assert_eq!(
        executer(&["file", "verrouiller", "12"]).1,
        "élément 12 verrouillé\n".as_bytes()
    );
    assert_eq!(
        executer(&["file", "deverrouiller", "12"]).1,
        "élément 12 déverrouillé\n".as_bytes()
    );
    assert_eq!(
        executer(&["file", "verrouiller", "13"]).0,
        CodeSortie::ElementDeFile
    );
}

// exigence: NSO-TXN-COMMITQUEUE-17
// exigence: NSO-TXN-COMMITQUEUE-16
#[test]
fn cmd8_file_purger_vider_comptes() {
    assert_eq!(
        executer(&["file", "purger", "r1", "r2"]).1,
        "2 élément(s) modifié(s)\n".as_bytes()
    );
    assert_eq!(
        executer(&["file", "vider"]).1,
        "3 élément(s) supprimé(s)\n".as_bytes()
    );
    assert_eq!(
        executer(&["file", "atomique", "12", "non"]).1,
        "élément 12 : mode non atomique\n".as_bytes()
    );
    assert_eq!(
        executer(&["file", "ajouter-verrou", "r1", "--bloquant"]).1,
        "verrou déposé : élément 15\n".as_bytes()
    );
}

// exigence: NSO-TXN-COMMITQUEUE-18
#[test]
fn cmd8_file_attendre_delai_code_23() {
    let (code, _, stderr) = executer(&["file", "attendre", "12", "--delai", "5"]);
    assert_eq!(code, CodeSortie::DelaiDepasse);
    assert_eq!(
        stderr,
        "erreur : délai dépassé (5 s) en attendant l'élément 12\n".as_bytes()
    );
    assert_eq!(
        executer(&["file", "attendre", "12"]).1,
        "élément 12 terminé\n".as_bytes()
    );
    assert_eq!(
        executer(&["file", "attendre"]).1,
        "la file est vide\n".as_bytes()
    );
}

// exigence: NSO-TXN-COMMITQUEUE-22
#[test]
fn cmd8_file_retour_arriere_sortie() {
    assert_eq!(
        executer(&["file", "retour-arriere", "11"]).1,
        "retour en arrière déposé : élément 14\n".as_bytes()
    );
    assert_eq!(
        executer(&["file", "retour-arriere", "99"]).0,
        CodeSortie::ElementDeFile
    );
    assert_eq!(
        executer(&["file", "retour-arriere", "12"]).0,
        CodeSortie::ElementDeFile
    );
}

// exigence: NSO-TXN-COMMITQUEUE-28
#[test]
fn cmd8_appliquer_avec_file_rend_l_identifiant() {
    let debut = Instant::now();
    assert_eq!(
        executer(&["appliquer", "--set", "/ex:conf/x=y", "--file", "asynchrone"]).1,
        "élément de file 13\n".as_bytes()
    );
    assert!(debut.elapsed() < Duration::from_millis(50));
    assert_eq!(
        executer(&["appliquer", "--set", "/ex:conf/x=y", "--file", "synchrone"]).1,
        "élément de file 13 terminé\n".as_bytes()
    );
}

// exigence: NSO-HA-RAFT-16
// exigence: NSO-HA-RAFT-17
#[test]
fn cmd8_grappe_statut_sortie_exacte() {
    assert_eq!(executer(&["grappe", "statut"]).1, "nœud local : 2\nrôle : suiveur\nmeneur : 1 (a.example:4570)\nterme : 7\nprotocole : 1\nlecture seule : non\nmembres :\nnœud\tadresse\trôle\tjournal\tretard\tjoignable\n1\ta.example:4570\tmeneur\ta-jour\t0\toui\n2\tb.example:4570\tsuiveur\ta-jour\t0\toui\n3\tc.example:4570\tsuiveur\tinjoignable\t-\tnon\n".as_bytes());
}

// exigence: NSO-HA-RAFT-17
#[test]
fn cmd8_grappe_statut_noeud_absent_signale() {
    let result = executer(&["grappe", "statut"]);
    let text = String::from_utf8_lossy(&result.1);
    assert!(text.contains("injoignable\t-\tnon"));
}

// exigence: NSO-HA-RAFT-11
#[test]
fn cmd8_grappe_transferer_refuse_si_noeud_en_retard() {
    let (code, out, err) = executer(&["grappe", "transferer", "3"]);
    assert_eq!(code, CodeSortie::GrappeIndisponible);
    assert!(out.is_empty() && String::from_utf8_lossy(&err).contains("n'est pas à jour"));
}

// exigence: NSO-HA-RAFT-09
#[test]
fn cmd8_grappe_ajouter_et_retirer() {
    assert_eq!(
        executer(&["grappe", "ajouter", "4", "d.example:4570"]).1,
        "nœud 4 ajouté (d.example:4570)\n".as_bytes()
    );
    assert_eq!(
        executer(&["grappe", "retirer", "4"]).1,
        "nœud 4 retiré\n".as_bytes()
    );
    assert_eq!(
        executer(&["grappe", "retirer", "9"]).0,
        CodeSortie::GrappeIndisponible
    );
}

// exigence: NSO-HA-RAFT-10
// exigence: NSO-HA-REPLICATION-04
#[test]
fn cmd8_grappe_lecture_seule_et_reinitialiser() {
    assert_eq!(
        executer(&["grappe", "lecture-seule", "oui"]).1,
        "lecture seule : oui\n".as_bytes()
    );
    assert_eq!(
        executer(&["grappe", "reinitialiser"]).1,
        "nœud réinitialisé\n".as_bytes()
    );
    assert_eq!(
        executer(&["grappe", "reinitialiser"]).0,
        CodeSortie::GrappeIndisponible
    );
}

// exigence: NSO-HA-MAJ-01
// exigence: BRIEF-PERF-7
#[test]
fn cmd8_mise_a_jour_lancer_statut_annuler() {
    assert_eq!(
        executer(&["mise-a-jour", "lancer", "--version", "2"]).1,
        "mise à jour lancée vers le protocole 2\n".as_bytes()
    );
    assert_eq!(
        executer(&["mise-a-jour", "statut"]).1,
        "état : en attente\n".as_bytes()
    );
    assert_eq!(
        executer(&["mise-a-jour", "annuler"]).1,
        "mise à jour annulée\n".as_bytes()
    );
    let (code, _, err) = executer(&["mise-a-jour", "annuler"]);
    assert_eq!(code, CodeSortie::GrappeIndisponible);
    assert_eq!(err, "erreur : la version 2 est déjà activée\n".as_bytes());
}

// exigence: NSO-HA-REPLICATION-02
#[test]
fn cmd8_ecriture_sur_suiveur_code_20_avec_adresse() {
    REFUS_SUIVEUR.with(|c| c.set(true));
    let (code, out, err) =
        executer(&["appliquer", "--set", "/ex:conf/x=y", "--file", "asynchrone"]);
    assert_eq!(code, CodeSortie::PasMeneur);
    assert!(out.is_empty() && String::from_utf8_lossy(&err).contains("meneur : a.example:4570"));
}

// exigence: BRIEF-SEC-5
#[test]
fn cmd8_aucun_secret_ni_chemin_dans_les_sorties() {
    let detail = MoteurTest.file_detail(IdElement(12));
    assert!(
        matches!(detail, Ok(ref valeur) if !format!("{valeur:?}").contains("MOT-DE-PASSE-SECRET") && !format!("{valeur:?}").contains("/etc/nos/cle.pem") && !format!("{valeur:?}").contains("BEGIN"))
    );
    let (code, out, err) = executer(&["file", "detail", "12"]);
    let all = [out, err].concat();
    assert!(
        code != CodeSortie::Usage
            && !String::from_utf8_lossy(&all).contains("MOT-DE-PASSE-SECRET")
            && !String::from_utf8_lossy(&all).contains(".pem")
            && !String::from_utf8_lossy(&all).contains("BEGIN")
    );
}

// exigence: NSO-TXN-COMMITQUEUE-13
#[test]
fn cmd8_sortie_stable_deux_appels_identiques() {
    let premiere = executer(&["file", "lister"]).1;
    let seconde = executer(&["file", "lister"]).1;
    assert!(!premiere.is_empty());
    assert_eq!(premiere, seconde);
    for lecture in [
        vec!["file", "termines"],
        vec!["file", "detail", "12"],
        vec!["grappe", "statut"],
        vec!["mise-a-jour", "statut"],
    ] {
        let une = executer(&lecture).1;
        let deux = executer(&lecture).1;
        assert!(!une.is_empty());
        assert_eq!(une, deux);
    }
}

// exigence: NSO-TXN-COMMITQUEUE-15
#[test]
fn cmd8_aide_liste_les_commandes_j8() {
    let result = executer(&["aide"]);
    let text = String::from_utf8_lossy(&result.1);
    assert!(
        text.contains("file lister")
            && text.contains("grappe statut")
            && text.contains("mise-a-jour lancer")
    );
}

// exigence: BRIEF-TRACE-1
#[test]
fn cmd8_erreur_d_ecriture_sur_la_sortie_sans_panique() {
    struct SortieEchouee {
        appelee: Cell<bool>,
    }
    impl Write for SortieEchouee {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            self.appelee.set(true);
            Err(io::Error::other("sortie fermée"))
        }
        fn flush(&mut self) -> io::Result<()> {
            self.appelee.set(true);
            Err(io::Error::other("sortie fermée"))
        }
    }
    let mut sortie = SortieEchouee {
        appelee: Cell::new(false),
    };
    let code = executer_j8(
        &a(&["file", "lister"]),
        &MoteurTest,
        &mut sortie,
        &mut Vec::new(),
    );
    assert_ne!(code, CodeSortie::Succes);
    assert!(sortie.appelee.get());
}
