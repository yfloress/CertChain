use serde::{Deserialize, Serialize};

use crate::block::BlockHeader;
use crate::chain::ValidatedChain;
use crate::merkle;
use crate::transaction::Transaction;
use crate::types::Digest;
use crate::{Error, Result};

/// Contents of `prueba.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InclusionProof {
    pub block_height: u64,
    pub leaf_index: u64,
    pub path: Vec<Digest>,
    pub transaction: Transaction,
}

fn leaf(tx: &Transaction) -> Digest {
    merkle::leaf_hash(&tx.canonical_bytes())
}

fn is_emission_of(tx: &Transaction, cert_hash: &Digest) -> bool {
    matches!(tx, Transaction::Emission(e) if e.cert_hash == *cert_hash)
}

impl InclusionProof {
    pub fn build(chain: &ValidatedChain, cert_hash: &Digest) -> Result<Self> {
        let not_found = || Error::Invalid("certificate not found in chain".into());
        let (block, _) = chain.find_emission(cert_hash).ok_or_else(not_found)?;
        let index = block
            .transactions
            .iter()
            .position(|tx| is_emission_of(tx, cert_hash))
            .ok_or_else(not_found)?;
        let leaves: Vec<Digest> = block.transactions.iter().map(leaf).collect();
        let path = merkle::inclusion_path(&leaves, index as u64).ok_or_else(not_found)?;
        Ok(Self {
            block_height: block.header.height,
            leaf_index: index as u64,
            path,
            transaction: block.transactions[index].clone(),
        })
    }

    /// True if the proof's transaction is the emission of `cert_hash`.
    pub fn proves_emission_of(&self, cert_hash: &Digest) -> bool {
        is_emission_of(&self.transaction, cert_hash)
    }

    /// Tree size and root come from a trusted header, never from the proof.
    pub fn verify(&self, header: &BlockHeader) -> bool {
        todo!()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::{Authority, Chain, Genesis};
    use crate::crypto::KeyPair;

    fn key() -> KeyPair {
        KeyPair::from_secret_bytes(&[7; 32])
    }

    fn cert(n: u8) -> Digest {
        Digest([n; 32])
    }

    /// Block 1 has certificates 1..=3; block 2 has 4..=8.
    fn chain() -> ValidatedChain {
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
        let mut chain = Chain::new(genesis).validate().unwrap();
        for (range, time) in [(1..=3, 10), (4..=8, 20)] {
            let txs = range
                .map(|n| Transaction::emission(&key, cert(n), time))
                .collect();
            chain.seal_block(&key, time, txs).unwrap();
        }
        chain
    }

    #[test]
    fn unknown_certificate_has_no_proof() {
        assert!(InclusionProof::build(&chain(), &cert(99)).is_err());
    }

    #[test]
    fn proof_is_for_the_presented_certificate() {
        let proof = InclusionProof::build(&chain(), &cert(5)).unwrap();
        assert!(proof.proves_emission_of(&cert(5)));
        assert!(!proof.proves_emission_of(&cert(6)));
    }

    #[test]
    fn json_round_trip() {
        let proof = InclusionProof::build(&chain(), &cert(3)).unwrap();
        let json = serde_json::to_string_pretty(&proof).unwrap();
        assert_eq!(
            serde_json::from_str::<InclusionProof>(&json).unwrap(),
            proof
        );
    }
}
