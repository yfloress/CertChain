use std::path::{Path, PathBuf};
use std::process::ExitCode;

use certchain::certificate::Certificate;
use certchain::proof::InclusionProof;
use certchain::storage::Storage;
use certchain::types::Digest;
use certchain::verify::{Outcome, verify_certificate};
use certchain::{Error, Result};
use serde::de::DeserializeOwned;

use super::validar_cadena::render;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[arg(long)]
    pub cert: PathBuf,
    #[arg(long = "prueba")]
    pub proof: Option<PathBuf>,
    /// Hash de génesis esperado, en hexadecimal
    #[arg(long)]
    pub genesis: Option<String>,
}

pub fn run(args: Args, storage: &Storage) -> Result<ExitCode> {
    let chain = storage.load_chain()?;
    let actual = chain.genesis.hash();
    match &args.genesis {
        Some(expected) if parse_genesis(expected)? != actual => {
            println!("Génesis distinto: se esperaba {expected} y la cadena tiene {actual}.");
            println!("Esta no es la cadena correcta; no se verificó el certificado.");
            return Ok(ExitCode::from(1));
        }
        Some(_) => {}
        None => eprintln!(
            "Advertencia: no se comprobó el génesis (usa --genesis {actual} si confías en este hash)."
        ),
    }
    let chain = match chain.validate() {
        Ok(chain) => chain,
        Err(report) => {
            print!("{}", render(&report));
            println!("{}", describe(&Outcome::InvalidChain));
            return Ok(ExitCode::from(1));
        }
    };
    // Not validated on purpose: an altered certificate must be reported as not found.
    let cert: Certificate = read_json(&args.cert)?;
    let proof: Option<InclusionProof> = args.proof.as_deref().map(read_json).transpose()?;
    let outcome = verify_certificate(&chain, &cert, proof.as_ref());
    println!("{}", describe(&outcome));
    Ok(exit_code(&outcome))
}

fn parse_genesis(text: &str) -> Result<Digest> {
    Digest::try_from(text.trim().to_lowercase()).map_err(|_| {
        Error::Invalid("--genesis debe ser un hash de 64 caracteres hexadecimales".into())
    })
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(serde_json::from_slice(&std::fs::read(path)?)?)
}

fn exit_code(outcome: &Outcome) -> ExitCode {
    match outcome {
        Outcome::Authentic { .. } => ExitCode::SUCCESS,
        _ => ExitCode::from(1),
    }
}

fn describe(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Authentic { issuer, timestamp } => {
            format!("Auténtico: emitido por {issuer} el {}", date(*timestamp))
        }
        Outcome::Revoked { reason, timestamp } => {
            format!("Revocado el {}. Motivo: {reason}", date(*timestamp))
        }
        Outcome::NotFound => "No encontrado: ninguna emisión coincide con este certificado".into(),
        Outcome::InvalidProof => {
            "Prueba inválida: no corresponde a este certificado o a la cadena".into()
        }
        Outcome::InvalidChain => "Cadena inválida: no se puede verificar el certificado".into(),
    }
}

/// Unix seconds as a UTC date; falls back to the raw number.
fn date(timestamp: u64) -> String {
    i64::try_from(timestamp)
        .ok()
        .and_then(|secs| chrono::DateTime::from_timestamp(secs, 0))
        .map_or_else(
            || timestamp.to_string(),
            |date| date.format("%Y-%m-%d %H:%M UTC").to_string(),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::exportar_prueba::tests::{certificate, export, setup, write_cert};
    use tempfile::TempDir;

    fn verify(
        storage: &Storage,
        cert: PathBuf,
        proof: Option<PathBuf>,
        genesis: Option<String>,
    ) -> ExitCode {
        run(
            Args {
                cert,
                proof,
                genesis,
            },
            storage,
        )
        .unwrap()
    }

    fn genesis(storage: &Storage) -> Option<String> {
        Some(storage.load_chain().unwrap().genesis.hash().to_string())
    }

    #[test]
    fn authentic_with_proof_and_genesis() {
        let dir = TempDir::new().unwrap();
        let storage = setup(&dir);
        let cert = write_cert(dir.path(), &certificate("Ana"));
        let proof = dir.path().join("prueba.json");
        assert_eq!(
            export(&storage, cert.clone(), proof.clone()),
            ExitCode::SUCCESS
        );
        let code = verify(&storage, cert, Some(proof), genesis(&storage));
        assert_eq!(code, ExitCode::SUCCESS);
    }

    #[test]
    fn authentic_without_genesis_only_warns() {
        let dir = TempDir::new().unwrap();
        let storage = setup(&dir);
        let cert = write_cert(dir.path(), &certificate("Ana"));
        assert_eq!(verify(&storage, cert, None, None), ExitCode::SUCCESS);
    }

    #[test]
    fn revoked() {
        let dir = TempDir::new().unwrap();
        let storage = setup(&dir);
        let cert = write_cert(dir.path(), &certificate("Beto"));
        assert_eq!(
            verify(&storage, cert, None, genesis(&storage)),
            ExitCode::from(1)
        );
    }

    #[test]
    fn altered_grade_is_not_found_even_out_of_range() {
        let dir = TempDir::new().unwrap();
        let storage = setup(&dir);
        let mut ana = certificate("Ana");
        ana.courses[0].grade = 75;
        let cert = write_cert(dir.path(), &ana);
        assert_eq!(
            verify(&storage, cert, None, genesis(&storage)),
            ExitCode::from(1)
        );
    }

    #[test]
    fn proof_of_another_certificate() {
        let dir = TempDir::new().unwrap();
        let storage = setup(&dir);
        let beto = write_cert(dir.path(), &certificate("Beto"));
        let proof = dir.path().join("prueba.json");
        assert_eq!(export(&storage, beto, proof.clone()), ExitCode::SUCCESS);
        let ana = write_cert(dir.path(), &certificate("Ana"));
        let code = verify(&storage, ana, Some(proof), genesis(&storage));
        assert_eq!(code, ExitCode::from(1));
    }

    #[test]
    fn stops_on_wrong_genesis() {
        let dir = TempDir::new().unwrap();
        let storage = setup(&dir);
        let cert = write_cert(dir.path(), &certificate("Ana"));
        let other = Some("00".repeat(32));
        assert_eq!(verify(&storage, cert, None, other), ExitCode::from(1));
    }

    #[test]
    fn malformed_genesis_is_an_error() {
        let dir = TempDir::new().unwrap();
        let storage = setup(&dir);
        let cert = write_cert(dir.path(), &certificate("Ana"));
        let args = Args {
            cert,
            proof: None,
            genesis: Some("xyz".into()),
        };
        assert!(run(args, &storage).is_err());
    }

    #[test]
    fn reports_invalid_chain_before_verifying() {
        let dir = TempDir::new().unwrap();
        let storage = setup(&dir);
        let mut chain = storage.load_chain().unwrap();
        chain.blocks[0].header.timestamp += 1;
        storage.save_chain(&chain).unwrap();
        // The certificate file does not exist: the chain must be rejected first.
        let missing = dir.path().join("no-existe.json");
        assert_eq!(verify(&storage, missing, None, None), ExitCode::from(1));
    }

    #[test]
    fn messages() {
        let authentic = Outcome::Authentic {
            issuer: "Universidad".into(),
            timestamp: 1_764_347_400,
        };
        assert_eq!(
            describe(&authentic),
            "Auténtico: emitido por Universidad el 2025-11-28 16:30 UTC"
        );
        assert_eq!(exit_code(&authentic), ExitCode::SUCCESS);
        for outcome in [
            Outcome::NotFound,
            Outcome::InvalidProof,
            Outcome::InvalidChain,
        ] {
            assert_eq!(exit_code(&outcome), ExitCode::from(1));
        }
    }
}
