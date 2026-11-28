use std::path::PathBuf;
use std::process::ExitCode;

use certchain::storage::{Storage, load_key};
use certchain::transaction::Transaction;
use certchain::{Error, Result};

use super::emitir::now;
use super::validar_cadena::render;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[arg(long = "clave")]
    pub key: PathBuf,
}

pub fn run(args: Args, storage: &Storage) -> Result<ExitCode> {
    let key = load_key(&args.key)?;
    let chain = storage.load_chain()?;
    let mut chain = match chain.validate() {
        Ok(chain) => chain,
        Err(report) => {
            eprint!(
                "No se puede sellar sobre una cadena inválida:\n{}",
                render(&report)
            );
            return Ok(ExitCode::from(1));
        }
    };
    let genesis = &chain.as_chain().genesis;
    if !genesis
        .validators
        .iter()
        .any(|v| v.public_key == key.public_key())
    {
        eprintln!("Rechazado: la clave no es de un validador autorizado");
        return Ok(ExitCode::from(1));
    }
    // A crash between saving the chain and the pending file can leave both copies.
    let sealed: Vec<&Transaction> = chain
        .as_chain()
        .blocks
        .iter()
        .flat_map(|b| &b.transactions)
        .collect();
    let pending: Vec<Transaction> = storage
        .load_pending()?
        .into_iter()
        .filter(|tx| !sealed.contains(&tx))
        .collect();
    if pending.is_empty() {
        eprintln!("No hay transacciones pendientes");
        return Ok(ExitCode::from(1));
    }
    let count = pending.len();
    // Never go back in time, even if the clock is behind.
    let previous = chain
        .as_chain()
        .blocks
        .last()
        .map_or(genesis.timestamp, |b| b.header.timestamp);
    let timestamp = now().max(previous);
    if let Err(error) = chain.seal_block(&key, timestamp, pending) {
        let Error::Invalid(reason) = error else {
            return Err(error);
        };
        eprintln!("Rechazado: {reason}");
        return Ok(ExitCode::from(1));
    }
    let chain = chain.as_chain();
    storage.save_chain(chain)?;
    storage.save_pending(&[])?;
    let block = chain.blocks.last().expect("a block was just sealed");
    let noun = if count == 1 {
        "transacción"
    } else {
        "transacciones"
    };
    println!("Bloque {} sellado con {count} {noun}", block.header.height);
    println!("Hash del bloque: {}", block.header.hash());
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use certchain::chain::{Authority, Chain, Genesis};
    use certchain::crypto::KeyPair;
    use certchain::storage::save_key;
    use certchain::types::Digest;
    use tempfile::TempDir;

    fn key(seed: u8) -> KeyPair {
        KeyPair::from_secret_bytes(&[seed; 32])
    }

    fn emit(seed: u8) -> Transaction {
        Transaction::emission(&key(1), Digest([seed; 32]), 5)
    }

    /// Chain with issuer key(1) and validator key(2), saved as v.key.
    fn setup(dir: &TempDir) -> (Storage, Args) {
        let storage = Storage::new(dir.path().join("datos"));
        let authority = |name: &str, seed| Authority {
            name: name.into(),
            public_key: key(seed).public_key(),
        };
        let genesis = Genesis {
            timestamp: 1,
            issuers: vec![authority("U", 1)],
            validators: vec![authority("V", 2)],
        };
        storage.save_chain(&Chain::new(genesis)).unwrap();
        let path = dir.path().join("v.key");
        save_key(&path, &key(2)).unwrap();
        (storage, Args { key: path })
    }

    fn seal(storage: &Storage, key: &std::path::Path) -> ExitCode {
        let args = Args {
            key: key.to_path_buf(),
        };
        run(args, storage).unwrap()
    }

    #[test]
    fn seals_pending_and_clears_them() {
        let dir = TempDir::new().unwrap();
        let (storage, args) = setup(&dir);
        storage.save_pending(&[emit(1), emit(2)]).unwrap();
        assert_eq!(seal(&storage, &args.key), ExitCode::SUCCESS);
        storage.save_pending(&[emit(3)]).unwrap();
        assert_eq!(seal(&storage, &args.key), ExitCode::SUCCESS);
        let chain = storage.load_chain().unwrap().validate().unwrap();
        let sizes: Vec<_> = chain
            .as_chain()
            .blocks
            .iter()
            .map(|b| b.header.num_tx)
            .collect();
        assert_eq!(sizes, [2, 1]);
        assert_eq!(storage.load_pending().unwrap(), []);
    }

    #[test]
    fn nothing_to_seal() {
        let dir = TempDir::new().unwrap();
        let (storage, args) = setup(&dir);
        assert_eq!(seal(&storage, &args.key), ExitCode::from(1));
        assert!(storage.load_chain().unwrap().blocks.is_empty());
    }

    #[test]
    fn rejects_unauthorized_validator() {
        let dir = TempDir::new().unwrap();
        let (storage, _) = setup(&dir);
        let intruder = dir.path().join("i.key");
        save_key(&intruder, &key(3)).unwrap();
        storage.save_pending(&[emit(1)]).unwrap();
        assert_eq!(seal(&storage, &intruder), ExitCode::from(1));
        assert!(storage.load_chain().unwrap().blocks.is_empty());
        assert_eq!(storage.load_pending().unwrap(), [emit(1)]);
    }

    #[test]
    fn skips_pending_already_sealed() {
        let dir = TempDir::new().unwrap();
        let (storage, args) = setup(&dir);
        storage.save_pending(&[emit(1)]).unwrap();
        assert_eq!(seal(&storage, &args.key), ExitCode::SUCCESS);
        // Simulates a crash before the pending file was cleared.
        storage.save_pending(&[emit(1), emit(2)]).unwrap();
        assert_eq!(seal(&storage, &args.key), ExitCode::SUCCESS);
        let chain = storage.load_chain().unwrap().validate().unwrap();
        assert_eq!(chain.as_chain().blocks[1].transactions, [emit(2)]);
    }

    #[test]
    fn rejects_invalid_pending() {
        let dir = TempDir::new().unwrap();
        let (storage, args) = setup(&dir);
        storage.save_pending(&[emit(1), emit(1)]).unwrap();
        assert_eq!(seal(&storage, &args.key), ExitCode::from(1));
        assert!(storage.load_chain().unwrap().blocks.is_empty());
    }

    #[test]
    fn refuses_invalid_chain() {
        let dir = TempDir::new().unwrap();
        let (storage, args) = setup(&dir);
        storage.save_pending(&[emit(1)]).unwrap();
        assert_eq!(seal(&storage, &args.key), ExitCode::SUCCESS);
        let mut chain = storage.load_chain().unwrap();
        chain.blocks[0].header.timestamp += 1;
        storage.save_chain(&chain).unwrap();
        storage.save_pending(&[emit(2)]).unwrap();
        assert_eq!(seal(&storage, &args.key), ExitCode::from(1));
    }
}
