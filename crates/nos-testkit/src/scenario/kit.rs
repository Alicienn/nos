//! Appel du kit de conformité depuis un scénario.
use crate::conformite::{
    self, AccesEquipement, CheminProfil, CibleVerification, ControleKit, OptionsAudit,
    PiloteRestconf, SondeGnmi, TransportCible, Verdict,
};
use crate::sim_gnmi::{PoigneeSimulateurGnmi, VerificationTlsControle};
use std::path::Path;

/// Exécute les contrôles demandés, sans inscrire de résultat dans le registre.
pub(super) async fn executer(
    profil: &Path,
    controles: &[String],
    sim: std::sync::Arc<PoigneeSimulateurGnmi>,
) -> Result<(Vec<(String, String)>, String), String> {
    let mut acces =
        AccesEquipement::nouveau("scenario", TransportCible::Gnmi, &sim.adresse().to_string());
    acces.nom_tls = Some("localhost".into());
    acces.verification_tls = Some(VerificationTlsControle::Empreinte(
        sim.empreinte_certificat(),
    ));
    let sonde = SondeGnmi::simulateur(acces.clone(), sim);
    let cible = CibleVerification::SimulateurTestkit(acces);
    let pilote = PiloteRestconf::nouveau("https://127.0.0.1/", "", "NOS_SCENARIO_JETON");
    let mut options = OptionsAudit::par_defaut();
    let mut selection = Vec::new();
    for code in controles {
        selection.push(
            ControleKit::depuis_code(code).ok_or_else(|| format!("contrôle inconnu : {code}"))?,
        );
    }
    options.controles = Some(selection);
    let rapport = conformite::auditer(
        &CheminProfil::nouveau(profil),
        &cible,
        &sonde,
        &pilote,
        &options,
    )
    .await
    .map_err(|e| e.to_string())?;
    let verdicts = rapport
        .controles()
        .iter()
        .map(|r| {
            (
                r.controle.code(),
                match r.verdict {
                    Verdict::Reussi => "reussi",
                    Verdict::Echoue => "echoue",
                    Verdict::NonApplicable => "non-applicable",
                }
                .to_string(),
            )
        })
        .collect();
    Ok((verdicts, rapport.niveau_atteint().texte().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    // exigence: BRIEF-PROD-4
    #[test]
    fn codes_kit_connus() {
        assert!(ControleKit::depuis_code("KIT-01").is_some());
        assert!(ControleKit::depuis_code("KIT-99").is_none());
    }
}
