use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use certchain::certificate::{Certificate, generate_salt};
use certchain::storage::{Storage, load_key};
use certchain::transaction::Transaction;
use certchain::{Error, Result};

#[derive(Debug, clap::Args)]
pub struct Args {
    #[arg(long)]
    pub cert: PathBuf,
    #[arg(long = "clave")]
    pub key: PathBuf,
    /// Dónde guardar el certificado final (por defecto, el mismo archivo --cert)
    #[arg(long = "salida")]
    pub output: Option<PathBuf>,
}

pub fn run(args: Args, storage: &Storage) -> Result<ExitCode> {
    let (cert, salt_added) = load_draft(&args.cert)?;
    let key = load_key(&args.key)?;
    // Saved before submitting: a pending emission must never lose its salt.
    if salt_added || args.output.is_some() {
        let path = args.output.as_deref().unwrap_or(&args.cert);
        write_certificate(path, &cert)?;
        if salt_added {
            println!(
                "Salt aleatorio agregado; certificado final en {}",
                path.display()
            );
            println!("Entrega ese archivo al estudiante: sin el salt no se puede verificar.");
        }
    }
    let tx = Transaction::emission(&key, cert.hash(), now());
    submit(storage, tx, "Emisión")
}

/// Like `load_certificate`, but adds a random salt if the draft has none.
fn load_draft(path: &Path) -> Result<(Certificate, bool)> {
    let mut value: serde_json::Value = serde_json::from_slice(&std::fs::read(path)?)?;
    let mut salt_added = false;
    if let Some(fields) = value.as_object_mut()
        && !fields.contains_key("salt")
    {
        fields.insert("salt".into(), serde_json::to_value(generate_salt()?)?);
        salt_added = true;
    }
    let cert: Certificate = serde_json::from_value(value)?;
    cert.validate()?;
    Ok((cert, salt_added))
}

/// Writes to a temporary file and renames it, so the certificate is never left half written.
fn write_certificate(path: &Path, cert: &Certificate) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(cert)?;
    bytes.push(b'\n');
    let mut temp = path.as_os_str().to_owned();
    temp.push(".tmp");
    std::fs::write(&temp, bytes)?;
    std::fs::rename(&temp, path)?;
    Ok(())
}

pub fn load_certificate(path: &Path) -> Result<Certificate> {
    let cert: Certificate = serde_json::from_slice(&std::fs::read(path)?)?;
    cert.validate()?;
    Ok(cert)
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Checks `tx` against the validated chain and leaves it pending.
/// Exit 1 when the chain or the transaction is rejected.
pub fn submit(storage: &Storage, tx: Transaction, label: &str) -> Result<ExitCode> {
    if !storage.chain_path().exists() {
        return Err(Error::Invalid(format!(
            "no existe {}; crea la cadena con init",
            storage.chain_path().display()
        )));
    }
    let chain = match storage.load_chain()?.validate() {
        Ok(chain) => chain,
        Err(report) => {
            eprintln!("Cadena inválida:");
            for block in report.blocks.iter().filter(|b| !b.errors.is_empty()) {
                eprintln!("  bloque {}: {:?}", block.height, block.errors);
            }
            return Ok(ExitCode::from(1));
        }
    };
    let mut pending = storage.load_pending()?;
    if let Err(error) = chain.check_transaction(&pending, &tx) {
        let reason = match error {
            Error::Unauthorized => "la clave no está autorizada para esta operación".into(),
            Error::Duplicate => "ya existe una transacción igual para este certificado".into(),
            Error::InvalidSignature => "firma inválida".into(),
            // ponytail: matches chain.rs messages; replace with typed errors if more appear.
            Error::Invalid(reason) => match reason.as_str() {
                "revocation without emission" => "el certificado no ha sido emitido".into(),
                "revoker is not the original issuer" => {
                    "solo el emisor original puede revocar".into()
                }
                _ => reason,
            },
            other => return Err(other),
        };
        eprintln!("Rechazado: {reason}");
        return Ok(ExitCode::from(1));
    }
    let cert_hash = *tx.cert_hash();
    pending.push(tx);
    storage.save_pending(&pending)?;
    println!("{label} pendiente del certificado {cert_hash}");
    println!("Para incluirla en la cadena, ejecuta sellar-bloque.");
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const DRAFT: &str = r#"{
  "id": "CERT-001",
  "estudiante": "Ana",
  "carrera": "Telemática",
  "fecha": 1700000000,
  "detalle": [{ "ramo": "Criptografía", "nota": 65 }]
}"#;

    fn write(dir: &TempDir, text: &str) -> PathBuf {
        let path = dir.path().join("cert.json");
        std::fs::write(&path, text).unwrap();
        path
    }

    #[test]
    fn adds_a_random_salt_to_drafts() {
        let dir = TempDir::new().unwrap();
        let path = write(&dir, DRAFT);
        let (first, added) = load_draft(&path).unwrap();
        assert!(added);
        let (second, _) = load_draft(&path).unwrap();
        assert_ne!(first.salt, second.salt);
        assert_ne!(first.hash(), second.hash());
    }

    #[test]
    fn keeps_an_existing_salt() {
        let dir = TempDir::new().unwrap();
        let (cert, _) = load_draft(&write(&dir, DRAFT)).unwrap();
        let path = write(&dir, &serde_json::to_string(&cert).unwrap());
        assert_eq!(load_draft(&path).unwrap(), (cert, false));
    }

    #[test]
    fn rejects_invalid_drafts() {
        let dir = TempDir::new().unwrap();
        let extra = DRAFT.replace("\"id\"", "\"honores\": true, \"id\"");
        let bad_grade = DRAFT.replace("65", "80");
        for text in [extra.as_str(), bad_grade.as_str(), "[]"] {
            assert!(load_draft(&write(&dir, text)).is_err(), "{text}");
        }
    }

    #[test]
    fn written_certificate_round_trips() {
        let dir = TempDir::new().unwrap();
        let (cert, _) = load_draft(&write(&dir, DRAFT)).unwrap();
        let path = dir.path().join("final.json");
        write_certificate(&path, &cert).unwrap();
        assert_eq!(load_certificate(&path).unwrap(), cert);
        assert!(!dir.path().join("final.json.tmp").exists());
    }
}
