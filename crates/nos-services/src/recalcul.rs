//! Recalcul partiel : l'index préfixé repère les services pouvant lire une donnée modifiée.

use std::collections::{BTreeMap, BTreeSet};

use nos_data::chemin::{CheminDonnees, Etape};
use nos_data::diff::Difference;

use crate::cycle::{CycleServices, EntreeCycle, OperationService, PlanService};
use crate::erreurs::ErreurService;
use crate::memoire::{IdInstance, MemoireService};

/// Index des dépendances déclarées par les templates et les rappels.
///
/// ```
/// use nos_services::recalcul::MoteurRecalcul;
/// let _moteur = MoteurRecalcul::nouveau();
/// ```
#[derive(Debug, Clone, Default)]
pub struct MoteurRecalcul {
    dependances: BTreeMap<IdInstance, BTreeSet<CheminDonnees>>,
    chemins_dependances: BTreeMap<CheminDonnees, BTreeSet<IdInstance>>,
    chemins_instances: BTreeMap<CheminDonnees, BTreeSet<IdInstance>>,
    dependance_totale: BTreeSet<IdInstance>,
}

impl MoteurRecalcul {
    /// Crée un moteur vide.
    pub fn nouveau() -> MoteurRecalcul {
        MoteurRecalcul::default()
    }

    /// Enregistre ou remplace les dépendances d'une instance.
    ///
    /// Une dépendance absolue est indexée par son parent, car une expression peut traverser la clé
    /// d'une entrée de liste.
    ///
    /// ```no_run
    /// # fn exemple(m: &mut nos_services::recalcul::MoteurRecalcul, i: &nos_services::memoire::IdInstance) {
    /// m.indexer(i, &["/politiques/qos".to_owned()]);
    /// # }
    /// ```
    pub fn indexer(&mut self, instance: &IdInstance, dependances: &[String]) {
        self.retirer(instance);
        let Ok(chemin_instance) = instance.chemin() else {
            self.dependance_totale.insert(instance.clone());
            return;
        };
        self.chemins_instances
            .entry(chemin_instance.clone())
            .or_default()
            .insert(instance.clone());

        let mut chemins = BTreeSet::new();
        let mut totale = dependances.is_empty();
        for texte in dependances {
            if !expression_autorisee(texte) {
                totale = true;
            }
            let (extraits, chemin_absolu_mal_forme) = extraire_chemins_absolus(texte);
            totale |= chemin_absolu_mal_forme;
            if extraits.is_empty() {
                continue;
            }
            for chemin in extraits {
                let Some(parent) = chemin.parent() else {
                    totale = true;
                    chemins.insert(chemin);
                    continue;
                };
                if parent.est_racine() {
                    totale = true;
                    chemins.insert(chemin);
                    continue;
                }
                chemins.insert(parent.clone());
            }
        }
        if totale {
            self.dependance_totale.insert(instance.clone());
        }
        for chemin in &chemins {
            self.chemins_dependances
                .entry(chemin.clone())
                .or_default()
                .insert(instance.clone());
        }
        self.dependances.insert(instance.clone(), chemins);
    }

    /// Retire une instance de l'index. Une instance inconnue ne produit aucun effet.
    ///
    /// ```no_run
    /// # fn exemple(m: &mut nos_services::recalcul::MoteurRecalcul, i: &nos_services::memoire::IdInstance) {
    /// m.retirer(i);
    /// # }
    /// ```
    pub fn retirer(&mut self, instance: &IdInstance) {
        self.dependance_totale.remove(instance);
        if let Ok(chemin) = instance.chemin()
            && let Some(ids) = self.chemins_instances.get_mut(&chemin)
        {
            ids.remove(instance);
            if ids.is_empty() {
                self.chemins_instances.remove(&chemin);
            }
        }
        if let Some(chemins) = self.dependances.remove(instance) {
            for chemin in chemins {
                if let Some(ids) = self.chemins_dependances.get_mut(&chemin) {
                    ids.remove(instance);
                    if ids.is_empty() {
                        self.chemins_dependances.remove(&chemin);
                    }
                }
            }
        }
    }

    /// Rend les instances de la mémoire à réévaluer pour les chemins modifiés.
    ///
    /// L'index cherche les chemins préfixes et descendants dans des tables ordonnées ; il ne parcourt
    /// pas toutes les instances mémorisées. Les résultats sont naturellement triés.
    ///
    /// ```no_run
    /// # fn exemple(m: &nos_services::recalcul::MoteurRecalcul, d: &nos_data::diff::Difference, mem: &nos_services::memoire::MemoireService) {
    /// let _ = m.instances_touchees(d, mem);
    /// # }
    /// ```
    pub fn instances_touchees(
        &self,
        difference: &Difference,
        memoire: &MemoireService,
    ) -> BTreeSet<IdInstance> {
        let mut candidates = self.dependance_totale.clone();
        for chemin in difference.chemins_touches() {
            ajouter_correspondances(&self.chemins_instances, &chemin, &mut candidates);
            let local = chemin_local(&chemin);
            ajouter_correspondances(&self.chemins_dependances, &local, &mut candidates);
        }
        candidates.retain(|instance| memoire.contient(instance));
        candidates
    }

    /// Ajoute les opérations de recalcul nécessaires puis délègue un calcul unique au cycle.
    ///
    /// Les suppressions sont choisies lorsque l'instance n'existe plus dans les données. Le cycle
    /// garde les mémoires des autres instances et ne rend que les différences nettes non vides.
    ///
    /// # Erreurs
    ///
    /// Rend les erreurs de `CycleServices::calculer`, notamment `PointServiceInconnu` si le schéma de
    /// l'instance ne fournit pas de point de service.
    ///
    /// ```no_run
    /// # fn exemple(m: &nos_services::recalcul::MoteurRecalcul, c: &nos_services::cycle::CycleServices, e: &nos_services::cycle::EntreeCycle<'_>, d: &nos_data::diff::Difference) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let _plan = m.recalculer(c, e, d)?;
    /// # Ok(()) }
    /// ```
    pub fn recalculer(
        &self,
        cycle: &CycleServices,
        entree: &EntreeCycle<'_>,
        difference: &Difference,
    ) -> Result<PlanService, ErreurService> {
        let touchees = self.instances_touchees(difference, entree.memoire);
        let deja_nommees: BTreeSet<IdInstance> = entree
            .operations
            .iter()
            .map(|operation| operation.instance().clone())
            .collect();
        let mut operations = entree.operations.to_vec();
        for instance in touchees.difference(&deja_nommees) {
            let chemin = instance.chemin()?;
            if entree.donnees.obtenir(&chemin).is_none() {
                operations.push(OperationService::Supprimer {
                    instance: instance.clone(),
                });
                continue;
            }
            let mut chemin_schema = String::new();
            let mut point = None;
            for etape in chemin.etapes() {
                chemin_schema.push('/');
                if let Some(module) = &etape.module {
                    chemin_schema.push_str(module);
                    chemin_schema.push(':');
                }
                chemin_schema.push_str(&etape.nom);
                point = entree
                    .donnees
                    .schema()
                    .noeud(&chemin_schema)
                    .ok()
                    .and_then(|noeud| noeud.point_de_service())
                    .filter(|point| !point.is_empty());
                if point.is_some() {
                    break;
                }
            }
            let point = point.ok_or_else(|| ErreurService::PointServiceInconnu {
                point: instance.texte().to_owned(),
            })?;
            operations.push(OperationService::Modifier {
                instance: instance.clone(),
                point,
            });
        }
        cycle.calculer(&EntreeCycle {
            donnees: entree.donnees,
            configs: entree.configs,
            memoire: entree.memoire,
            operations: &operations,
        })
    }
}

fn ajouter_correspondances(
    index: &BTreeMap<CheminDonnees, BTreeSet<IdInstance>>,
    modifie: &CheminDonnees,
    resultat: &mut BTreeSet<IdInstance>,
) {
    for profondeur in 1..=modifie.profondeur() {
        let prefixe = CheminDonnees::depuis_etapes(modifie.etapes()[..profondeur].to_vec());
        if let Some(ids) = index.get(&prefixe) {
            resultat.extend(ids.iter().cloned());
        }
    }
    for (chemin, ids) in index.range(modifie.clone()..) {
        if !modifie.est_prefixe_de(chemin) {
            break;
        }
        resultat.extend(ids.iter().cloned());
    }
}

fn chemin_local(chemin: &CheminDonnees) -> CheminDonnees {
    CheminDonnees::depuis_etapes(
        chemin
            .etapes()
            .iter()
            .map(|etape| Etape::simple(None, &etape.nom))
            .collect(),
    )
}

/// Extrait les chemins absolus simples d'une expression, en retirant préfixes et prédicats.
fn extraire_chemins_absolus(expression: &str) -> (Vec<CheminDonnees>, bool) {
    let octets = expression.as_bytes();
    let mut resultats = BTreeSet::new();
    let mut absolu_non_lu = relatif_remonte(expression);
    let mut position = 0;
    while position < octets.len() {
        if octets[position] != b'/' {
            position += 1;
            continue;
        }
        if position + 1 < octets.len() && octets[position + 1] == b'/' {
            absolu_non_lu = true;
            position += 2;
            continue;
        }
        let precede = position == 0 || est_delimiteur(octets[position - 1]);
        if !precede {
            position += 1;
            continue;
        }
        let debut = position;
        position += 1;
        let mut etapes = Vec::new();
        let mut valide = true;
        loop {
            while position < octets.len() && octets[position].is_ascii_whitespace() {
                position += 1;
            }
            let debut_nom = position;
            while position < octets.len()
                && (octets[position].is_ascii_alphanumeric()
                    || matches!(octets[position], b'_' | b'-' | b'.' | b':'))
            {
                position += 1;
            }
            if debut_nom == position {
                valide = false;
                break;
            }
            let nom = &expression[debut_nom..position];
            if nom == "." || nom == ".." || nom.contains("::") {
                valide = false;
                break;
            }
            let local = nom.rsplit(':').next().unwrap_or(nom);
            etapes.push(Etape::simple(None, local));
            while position < octets.len() && octets[position] == b'[' {
                position += 1;
                let mut profondeur = 1usize;
                let mut quote = None;
                while position < octets.len() && profondeur > 0 {
                    let caractere = octets[position];
                    if let Some(delimiteur) = quote {
                        if caractere == delimiteur {
                            quote = None;
                        }
                    } else if caractere == b'\'' || caractere == b'"' {
                        quote = Some(caractere);
                    } else if caractere == b'[' {
                        profondeur += 1;
                    } else if caractere == b']' {
                        profondeur -= 1;
                    }
                    position += 1;
                }
                if profondeur != 0 {
                    valide = false;
                    break;
                }
            }
            if !valide || position >= octets.len() || octets[position] != b'/' {
                break;
            }
            if position + 1 >= octets.len()
                || !octets[position + 1].is_ascii_alphanumeric()
                    && !matches!(octets[position + 1], b'_' | b'-' | b'.' | b':')
            {
                break;
            }
            position += 1;
        }
        if valide && !etapes.is_empty() {
            resultats.insert(CheminDonnees::depuis_etapes(etapes));
        } else {
            absolu_non_lu = true;
            if !etapes.is_empty() {
                resultats.insert(CheminDonnees::depuis_etapes(etapes));
            }
            if position <= debut + 1 {
                position = debut + 1;
            }
        }
    }
    (resultats.into_iter().collect(), absolu_non_lu)
}

/// La granularité n'est accordée qu'au sous-ensemble XPath dont les accès sont compris.
/// Toute syntaxe inconnue reste indexée en plus comme dépendance totale.
fn expression_autorisee(expression: &str) -> bool {
    let octets = expression.as_bytes();
    let mut position = 0;
    let mut quote = None;
    let mut chemin_absolu = false;
    let mut predicat = false;
    while position < octets.len() {
        let octet = octets[position];
        if let Some(delimiteur) = quote {
            if octet == delimiteur {
                quote = None;
            }
            position += 1;
            continue;
        }
        if octet == b'\'' || octet == b'"' {
            quote = Some(octet);
            position += 1;
            continue;
        }
        if octet == b'.' && octets.get(position + 1) == Some(&b'.') {
            return false;
        }
        if octet == b':' && octets.get(position + 1) == Some(&b':') {
            return false;
        }
        if octet == b'/' {
            if octets.get(position + 1) == Some(&b'/') {
                return false;
            }
            chemin_absolu = true;
            let precedent = position.checked_sub(1).map(|index| octets[index]);
            let prefixe = &expression[..position];
            let suit_booleen = ["and", "or"].iter().any(|mot| {
                let prefixe = prefixe.trim_end();
                if !prefixe.ends_with(mot) {
                    return false;
                }
                let debut = prefixe.len().saturating_sub(mot.len());
                prefixe.as_bytes()[..debut]
                    .last()
                    .is_none_or(|avant| !avant.is_ascii_alphanumeric() && *avant != b'_')
            });
            let emplacement_valide = precedent.is_none_or(|avant| {
                avant.is_ascii_whitespace()
                    || matches!(
                        avant,
                        b'(' | b'[' | b',' | b'|' | b'=' | b'<' | b'>' | b'+' | b'*' | b'/'
                    )
            }) || precedent.is_some_and(|avant| {
                (avant.is_ascii_alphanumeric() || matches!(avant, b'_' | b'-' | b']' | b')'))
                    && !suit_booleen
            });
            if !emplacement_valide || position + 1 == octets.len() {
                return false;
            }
        }
        if matches!(octet, b'[' | b']') {
            predicat = true;
        }
        if octet.is_ascii_alphabetic() || octet == b'_' {
            let debut = position;
            while position < octets.len()
                && (octets[position].is_ascii_alphanumeric()
                    || matches!(octets[position], b'_' | b'-' | b':'))
            {
                position += 1;
            }
            let nom = &expression[debut..position];
            if nom.contains("::") {
                return false;
            }
            let mut apres = position;
            while apres < octets.len() && octets[apres].is_ascii_whitespace() {
                apres += 1;
            }
            if apres < octets.len() && octets[apres] == b'(' && !fonction_sans_navigation(nom) {
                return false;
            }
            continue;
        }
        if !(octet.is_ascii_digit()
            || octet.is_ascii_whitespace()
            || matches!(
                octet,
                b'/' | b'.'
                    | b'['
                    | b']'
                    | b'('
                    | b')'
                    | b'='
                    | b'<'
                    | b'>'
                    | b'+'
                    | b'*'
                    | b'|'
                    | b','
                    | b'-'
                    | b':'
            ))
        {
            return false;
        }
        position += 1;
    }
    // Les chemins relatifs ne sont fins que sous forme de noms simples ; les prédicats,
    // remontées et axes relatifs peuvent lire ailleurs dans l'arbre. Les expressions scalaires
    // (littéraux, nombres, comparaisons, booléens et fonctions connues) n'ont pas de slash.
    quote.is_none() && (chemin_absolu || (!predicat && !expression.trim().is_empty()))
}

fn fonction_sans_navigation(nom: &str) -> bool {
    matches!(
        nom,
        "boolean"
            | "ceiling"
            | "concat"
            | "contains"
            | "count"
            | "false"
            | "floor"
            | "lang"
            | "last"
            | "local-name"
            | "name"
            | "namespace-uri"
            | "normalize-space"
            | "not"
            | "number"
            | "position"
            | "starts-with"
            | "string"
            | "string-length"
            | "substring"
            | "substring-after"
            | "substring-before"
            | "sum"
            | "translate"
            | "true"
    )
}

fn relatif_remonte(expression: &str) -> bool {
    let octets = expression.as_bytes();
    let mut quote = None;
    let mut position = 0;
    while position + 1 < octets.len() {
        let octet = octets[position];
        if let Some(delimiteur) = quote {
            if octet == delimiteur {
                quote = None;
            }
        } else if octet == b'\'' || octet == b'"' {
            quote = Some(octet);
        } else if octet == b'.' && octets[position + 1] == b'.' {
            let precedent = position.checked_sub(1).map(|index| octets[index]);
            let suivant = octets.get(position + 2).copied();
            let debut_segment = precedent.is_none_or(|caractere| {
                matches!(caractere, b'/' | b'(') || caractere.is_ascii_whitespace()
            });
            let fin_segment = suivant
                .is_none_or(|caractere| matches!(caractere, b'/' | b')' | b']' | b',' | b' '));
            if debut_segment && fin_segment {
                return true;
            }
        }
        position += 1;
    }
    false
}

fn est_delimiteur(octet: u8) -> bool {
    matches!(
        octet,
        b'(' | b'[' | b',' | b'|' | b'=' | b'<' | b'>' | b'+' | b'-' | b'*'
    ) || octet.is_ascii_whitespace()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(texte: &str) -> IdInstance {
        let chemin = CheminDonnees::analyser(texte).unwrap_or_else(|erreur| panic!("{erreur}"));
        IdInstance::depuis_chemin(&chemin)
    }

    fn chemin(texte: &str) -> CheminDonnees {
        CheminDonnees::analyser(texte).unwrap_or_else(|erreur| panic!("{erreur}"))
    }

    #[test]
    fn indexer_remplace_les_metadonnees_sans_effet_sur_les_autres_instances() {
        let a = id("/m:vpn[name='a']");
        let b = id("/m:vpn[name='b']");
        let mut moteur = MoteurRecalcul::nouveau();
        moteur.indexer(&a, &["/m:global/as".to_owned()]);
        moteur.indexer(&b, &["/m:ailleurs/autre".to_owned()]);
        moteur.indexer(&a, &["/m:autre/second".to_owned()]);
        assert_eq!(moteur.dependances.len(), 2);
        let mut touchees = BTreeSet::new();
        ajouter_correspondances(
            &moteur.chemins_dependances,
            &chemin_local(&chemin("/m:global/as/x")),
            &mut touchees,
        );
        assert!(touchees.is_empty());
        ajouter_correspondances(
            &moteur.chemins_dependances,
            &chemin_local(&chemin("/m:autre/second/x")),
            &mut touchees,
        );
        assert_eq!(touchees, BTreeSet::from([a]));
    }

    #[test]
    fn dependances_vides_declenchent_un_recalcul_global() {
        let instance = id("/m:vpn[name='a']");
        let mut moteur = MoteurRecalcul::nouveau();
        moteur.indexer(&instance, &[]);
        assert!(moteur.dependance_totale.contains(&instance));
        moteur.retirer(&instance);
        assert!(moteur.dependance_totale.is_empty());
    }

    #[test]
    fn instance_sans_chemin_xpath_reste_indexee_sur_son_noeud() {
        let instance = id("/m:vpn[name='a']");
        let mut moteur = MoteurRecalcul::nouveau();
        moteur.indexer(&instance, &["debit".to_owned()]);
        assert!(
            moteur
                .chemins_instances
                .values()
                .any(|instances| instances.contains(&instance))
        );
        assert!(moteur.chemins_dependances.is_empty());
        assert!(!moteur.dependance_totale.contains(&instance));
    }

    #[test]
    // exigence: BRIEF-TEST-1
    fn chemins_relatifs_simples_et_expressions_scalaires_restent_fins() {
        for expression in [
            "lien",
            "config/interface",
            "count(lien) > 0 and true()",
            "'a/b' = 'a/b'",
            "12 >= 2",
        ] {
            assert!(expression_autorisee(expression), "{expression:?}");
        }
        for expression in ["item[cle]", "item//enfant", "item/../autre"] {
            assert!(!expression_autorisee(expression), "{expression:?}");
            let instance = id("/m:vpn[name='a']");
            let mut moteur = MoteurRecalcul::nouveau();
            moteur.indexer(&instance, &[expression.to_owned()]);
            assert!(
                moteur.dependance_totale.contains(&instance),
                "{expression:?}"
            );
        }
    }

    #[test]
    fn extraction_xpath_ignore_prefixes_et_predicats() {
        let (chemins, totale) = extraire_chemins_absolus("count(/m:policy/list[name='x/y']/rate)");
        assert!(!totale);
        assert_eq!(chemins[0].to_string(), "/policy/list/rate");
    }

    #[test]
    // exigence: BRIEF-TEST-1
    fn chemin_mal_forme_force_le_recalcul_total_meme_avec_un_chemin_lisible() {
        let instance = id("/m:vpn[name='a']");
        let mut moteur = MoteurRecalcul::nouveau();
        moteur.indexer(&instance, &["count(/*) > 0 and /m:a/b = 1".to_owned()]);
        assert!(moteur.dependance_totale.contains(&instance));
        assert!(!moteur.dependances[&instance].is_empty());
    }

    #[test]
    // exigence: BRIEF-TEST-1
    fn etape_ou_axe_invalide_garde_le_prefixe_et_force_le_recalcul_total() {
        let instance = id("/m:vpn[name='a']");
        let mut moteur = MoteurRecalcul::nouveau();
        moteur.indexer(&instance, &["/m:vpn/../global/as".to_owned()]);
        assert!(moteur.dependance_totale.contains(&instance));
        assert!(
            moteur.dependances[&instance]
                .iter()
                .any(|chemin| chemin.to_string() == "/vpn")
        );

        moteur.indexer(&instance, &["/m:a/b/ancestor::c".to_owned()]);
        assert!(moteur.dependance_totale.contains(&instance));
        assert!(
            moteur.dependances[&instance]
                .iter()
                .any(|chemin| chemin.to_string() == "/a")
        );
    }

    #[test]
    // exigence: BRIEF-TEST-1
    fn chemin_absolu_dans_un_predicat_reste_indexable() {
        let instance = id("/m:vpn[name='a']");
        let mut moteur = MoteurRecalcul::nouveau();
        moteur.indexer(
            &instance,
            &["/m:devices/device[name=/svc/cible]/config".to_owned()],
        );
        assert!(!moteur.dependance_totale.contains(&instance));
        assert!(!moteur.dependances[&instance].is_empty());
    }

    #[test]
    // exigence: BRIEF-TEST-1
    fn chemin_relatif_qui_remonte_force_le_recalcul_total() {
        let instance = id("/m:vpn[name='a']");
        let mut moteur = MoteurRecalcul::nouveau();
        moteur.indexer(&instance, &["../x".to_owned()]);
        assert!(moteur.dependance_totale.contains(&instance));
        moteur.indexer(&instance, &["current()/../x".to_owned()]);
        assert!(moteur.dependance_totale.contains(&instance));
    }

    #[test]
    // exigence: BRIEF-TEST-1
    fn tout_pas_parent_hors_litteral_force_le_recalcul_total() {
        for expression in [
            "item[../x]",
            "name=../y",
            "concat(a,../b)",
            "..=1",
            "..|x",
            "item[\t../x]",
            "item[\n../x]",
        ] {
            assert!(!expression_autorisee(expression), "{expression:?}");
            let instance = id("/m:vpn[name='a']");
            let mut moteur = MoteurRecalcul::nouveau();
            moteur.indexer(&instance, &[expression.to_owned()]);
            assert!(
                moteur.dependance_totale.contains(&instance),
                "{expression:?}"
            );
        }
    }

    #[test]
    // exigence: BRIEF-TEST-1
    fn tous_les_axes_xpath_hors_litteral_forcent_le_recalcul_total() {
        for axe in [
            "parent::node()",
            "ancestor::x",
            "preceding-sibling::x",
            "following-sibling::x",
            "preceding::x",
            "following::x",
            "namespace::x",
        ] {
            assert!(!expression_autorisee(axe), "{axe}");
            let instance = id("/m:vpn[name='a']");
            let mut moteur = MoteurRecalcul::nouveau();
            moteur.indexer(&instance, &[axe.to_owned()]);
            assert!(moteur.dependance_totale.contains(&instance), "{axe}");
        }
    }

    #[test]
    // exigence: BRIEF-TEST-1
    fn fonctions_de_navigation_restees_apres_espaces_sont_totales() {
        for expression in ["deref   (/m:a)", "current\t( )/m:a"] {
            assert!(!expression_autorisee(expression), "{expression:?}");
            let instance = id("/m:vpn[name='a']");
            let mut moteur = MoteurRecalcul::nouveau();
            moteur.indexer(&instance, &[expression.to_owned()]);
            assert!(
                moteur.dependance_totale.contains(&instance),
                "{expression:?}"
            );
        }
    }

    #[test]
    // exigence: BRIEF-TEST-1
    fn slash_apres_un_caractere_ou_mot_inattendu_est_total() {
        for expression in ["{/a/b}", "!/a", ";/a", "and/a"] {
            assert!(!expression_autorisee(expression), "{expression:?}");
            let instance = id("/m:vpn[name='a']");
            let mut moteur = MoteurRecalcul::nouveau();
            moteur.indexer(&instance, &[expression.to_owned()]);
            assert!(
                moteur.dependance_totale.contains(&instance),
                "{expression:?}"
            );
        }
    }
}
