use std::path::PathBuf;
use std::process::ExitCode;

use certchain::Result;
use certchain::proof::InclusionProof;
use certchain::storage::Storage;

use super::emitir::load_certificate;
use super::validar_cadena::render;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[arg(long)]
    pub cert: PathBuf,
    #[arg(long = "salida", default_value = "prueba.json")]
    pub output: PathBuf,
}

pub fn run(args: Args, storage: &Storage) -> Result<ExitCode> {
    let chain = match storage.load_chain()?.validate() {
        Ok(chain) => chain,
        Err(report) => {
            eprint!(
                "No se puede exportar desde una cadena inválida:\n{}",
                render(&report)
            );
            return Ok(ExitCode::from(1));
        }
    };
    let cert = load_certificate(&args.cert)?;
    let Ok(proof) = InclusionProof::build(&chain, &cert.hash()) else {
        eprintln!("El certificado no está en la cadena.");
        eprintln!("Si lo acabas de emitir, primero ejecuta sellar-bloque.");
        return Ok(ExitCode::from(1));
    };
    // The proof can be rebuilt from the chain at any time, so overwriting is safe.
    std::fs::write(&args.output, serde_json::to_vec_pretty(&proof)?)?;
    println!(
        "Prueba guardada en {} (bloque {}, posición {})",
        args.output.display(),
        proof.block_height,
        proof.leaf_index + 1
    );
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use certchain::certificate::{Certificate, Course};
    use certchain::chain::{Authority, Chain, Genesis};
    use certchain::crypto::KeyPair;
    use certchain::transaction::Transaction;
    use certchain::types::Salt;
    use std::path::Path;
    use tempfile::TempDir;

    pub fn key() -> KeyPair {
        KeyPair::from_secret_bytes(&[7; 32])
    }

    pub fn certificate(student: &str) -> Certificate {
        Certificate {
            id: format!("CERT-{student}"),
            student: student.into(),
            program: "Ingeniería Civil Telemática".into(),
            date: 1_700_000_000,
            courses: vec![Course {
                name: "Criptografía".into(),
                grade: 65,
            }],
            salt: Salt([1; 32]),
        }
    }

    pub fn write_cert(dir: &Path, cert: &Certificate) -> PathBuf {
        let path = dir.join(format!("{}.json", cert.student));
        std::fs::write(&path, serde_json::to_vec_pretty(cert).unwrap()).unwrap();
        path
    }

    /// Ana and Beto are issued in block 1; Beto is revoked in block 2.
    pub fn setup(dir: &TempDir) -> Storage {
        let key = key();
        let authority = Authority {
            name: "Universidad".into(),
            public_key: key.public_key(),
        };
        let genesis = Genesis {
            timestamp: 0,
            issuers: vec![authority.clone()],
            validators: vec![authority],
        };
        let ana = certificate("Ana").hash();
        let beto = certificate("Beto").hash();
        let mut chain = Chain::new(genesis).validate().unwrap();
        let issued = vec![
            Transaction::emission(&key, ana, 10),
            Transaction::emission(&key, beto, 10),
        ];
        chain.seal_block(&key, 10, issued).unwrap();
        let revoked = vec![Transaction::revocation(
            &key,
            beto,
            20,
            "error en notas".into(),
        )];
        chain.seal_block(&key, 20, revoked).unwrap();
        let storage = Storage::new(dir.path().join("datos"));
        storage.save_chain(chain.as_chain()).unwrap();
        storage
    }

    pub fn export(storage: &Storage, cert: PathBuf, output: PathBuf) -> ExitCode {
        run(Args { cert, output }, storage).unwrap()
    }

    #[test]
    fn exports_a_valid_proof() {
        let dir = TempDir::new().unwrap();
        let storage = setup(&dir);
        let ana = certificate("Ana");
        let output = dir.path().join("prueba.json");
        let code = export(&storage, write_cert(dir.path(), &ana), output.clone());
        assert_eq!(code, ExitCode::SUCCESS);
        let proof: InclusionProof =
            serde_json::from_slice(&std::fs::read(&output).unwrap()).unwrap();
        let chain = storage.load_chain().unwrap();
        assert!(proof.proves_emission_of(&ana.hash()));
        assert!(proof.verify(&chain.blocks[0].header));
    }

    #[test]
    fn overwrites_an_old_proof() {
        let dir = TempDir::new().unwrap();
        let storage = setup(&dir);
        let output = dir.path().join("prueba.json");
        std::fs::write(&output, "vieja").unwrap();
        let cert = write_cert(dir.path(), &certificate("Ana"));
        assert_eq!(export(&storage, cert, output.clone()), ExitCode::SUCCESS);
        assert_ne!(std::fs::read_to_string(&output).unwrap(), "vieja");
    }

    #[test]
    fn unknown_certificate() {
        let dir = TempDir::new().unwrap();
        let storage = setup(&dir);
        let output = dir.path().join("prueba.json");
        let cert = write_cert(dir.path(), &certificate("Carla"));
        assert_eq!(export(&storage, cert, output.clone()), ExitCode::from(1));
        assert!(!output.exists());
    }

    #[test]
    fn refuses_invalid_chain() {
        let dir = TempDir::new().unwrap();
        let storage = setup(&dir);
        let mut chain = storage.load_chain().unwrap();
        chain.blocks[0].header.timestamp += 1;
        storage.save_chain(&chain).unwrap();
        let output = dir.path().join("prueba.json");
        let cert = write_cert(dir.path(), &certificate("Ana"));
        assert_eq!(export(&storage, cert, output.clone()), ExitCode::from(1));
        assert!(!output.exists());
    }
}
