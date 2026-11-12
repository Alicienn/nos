//! Lecture des templates XML au format NSO (contrat de WP302, corps de WP313).
//!
//! Règles : proposition §3.1 (entrée, positions, erreurs XML), §3.2 (syntaxe de chaque instruction et
//! attribut), §3.3 (macros).

use super::Template;
use crate::erreurs::ErreurTemplate;

impl Template {
    /// Lit le XML d'un fichier de template. `nom` sert de nom de fichier dans les positions et de nom
    /// du template. Mode **strict** des espaces de noms : l'analyse ne les vérifie pas (elle n'a pas de
    /// schéma), `appliquer` le fait. Les macros sont développées ici.
    ///
    /// # Erreurs
    ///
    /// Dans l'ordre de lecture du document, la **première** rencontrée : `LimiteDepassee` (taille),
    /// `XmlInvalide`, `RacineInvalide`, puis, élément après élément, `AttributInvalide`,
    /// `InstructionInconnue`, `InstructionInattendue`, `InstructionNonFermee`, `ExpressionMalFormee`,
    /// `MacroImbriquee`, `MacroDejaDefinie`, `MacroInconnue`, `MacroParametreManquant`, `DansMacro`.
    ///
    /// ```no_run
    /// use nos_services::template::Template;
    ///
    /// # fn exemple(source: &str) -> Result<(), nos_services::erreurs::ErreurTemplate> {
    /// let t = Template::analyser("l3vpn/vpn", source)?;
    /// println!("{:?}", t.servicepoint());
    /// # Ok(()) }
    /// ```
    pub fn analyser(_nom: &str, _source: &str) -> Result<Template, ErreurTemplate> {
        unimplemented!("WP313")
    }

    /// Comme [`Template::analyser`], avec en plus les macros des templates `bibliotheque` (même paquet,
    /// `NSO-TEMPLATE-MACRO-06`). Une macro locale de même nom masque celle de la bibliothèque.
    /// Extension non couverte par WP313T (voir proposition §14).
    ///
    /// ```no_run
    /// use nos_services::template::Template;
    ///
    /// # fn exemple(source: &str, autres: &[Template]) -> Result<(), nos_services::erreurs::ErreurTemplate> {
    /// let _t = Template::analyser_avec_macros("vpn", source, autres)?;
    /// # Ok(()) }
    /// ```
    pub fn analyser_avec_macros(
        _nom: &str,
        _source: &str,
        _bibliotheque: &[Template],
    ) -> Result<Template, ErreurTemplate> {
        unimplemented!("WP313")
    }
}
