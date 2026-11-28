use crate::certificate::Certificate;
use crate::chain::ValidatedChain;
use crate::proof::InclusionProof;
use crate::types::PublicKey;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Authentic {
        issuer: String,
        timestamp: u64,
    },
    Revoked {
        reason: String,
        timestamp: u64,
    },
    NotFound,
    InvalidProof,
    /// The chain failed validation; reported by `verificar`, never by
    /// `verify_certificate`, which only accepts a `ValidatedChain`.
    InvalidChain,
}

pub fn verify_certificate(
    chain: &ValidatedChain,
    certificate: &Certificate,
    proof: Option<&InclusionProof>,
) -> Outcome {
    let cert_hash = certificate.hash();
    let Some((_, emission)) = chain.find_emission(&cert_hash) else {
        return Outcome::NotFound;
    };
    if let Some(proof) = proof
        && !proof_is_valid(chain, proof, certificate)
    {
        return Outcome::InvalidProof;
    }
    if let Some((_, revocation)) = chain.find_revocation(&cert_hash) {
        return Outcome::Revoked {
            reason: revocation.reason.clone(),
            timestamp: revocation.timestamp,
        };
    }
    Outcome::Authentic {
        issuer: issuer_name(chain, &emission.issuer),
        timestamp: emission.timestamp,
    }
}

/// The proof must be about this certificate and match a header of the chain.
fn proof_is_valid(
    chain: &ValidatedChain,
    proof: &InclusionProof,
    certificate: &Certificate,
) -> bool {
    proof.proves_emission_of(&certificate.hash())
        && chain
            .as_chain()
            .blocks
            .iter()
            .find(|block| block.header.height == proof.block_height)
            .is_some_and(|block| proof.verify(&block.header))
}

fn issuer_name(chain: &ValidatedChain, key: &PublicKey) -> String {
    chain
        .as_chain()
        .genesis
        .issuers
        .iter()
        .find(|authority| authority.public_key == *key)
        .map_or_else(|| key.to_string(), |authority| authority.name.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificate::Course;
    use crate::chain::{Authority, Chain, Genesis};
    use crate::crypto::KeyPair;
    use crate::transaction::Transaction;
    use crate::types::Salt;

    fn key() -> KeyPair {
        KeyPair::from_secret_bytes(&[7; 32])
    }

    fn certificate(student: &str) -> Certificate {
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

    /// Block 1 issues Ana and Beto; block 2 revokes Beto.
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
        chain
    }

    #[test]
    fn authentic() {
        let chain = chain();
        let ana = certificate("Ana");
        let expected = Outcome::Authentic {
            issuer: "Universidad".into(),
            timestamp: 10,
        };
        assert_eq!(verify_certificate(&chain, &ana, None), expected);
        let proof = InclusionProof::build(&chain, &ana.hash()).unwrap();
        assert_eq!(verify_certificate(&chain, &ana, Some(&proof)), expected);
    }

    #[test]
    fn revoked() {
        let chain = chain();
        let beto = certificate("Beto");
        assert_eq!(
            verify_certificate(&chain, &beto, None),
            Outcome::Revoked {
                reason: "error en notas".into(),
                timestamp: 20,
            }
        );
    }

    #[test]
    fn not_found_when_a_grade_changes() {
        let chain = chain();
        let mut ana = certificate("Ana");
        ana.courses[0].grade = 70;
        assert_eq!(verify_certificate(&chain, &ana, None), Outcome::NotFound);
    }

    #[test]
    fn invalid_proof_for_another_certificate() {
        let chain = chain();
        let beto_proof = InclusionProof::build(&chain, &certificate("Beto").hash()).unwrap();
        assert_eq!(
            verify_certificate(&chain, &certificate("Ana"), Some(&beto_proof)),
            Outcome::InvalidProof
        );
    }

    #[test]
    fn invalid_proof_when_altered() {
        let chain = chain();
        let ana = certificate("Ana");
        let good = InclusionProof::build(&chain, &ana.hash()).unwrap();

        let mut proof = good.clone();
        proof.path[0].0[0] ^= 1;
        assert_eq!(
            verify_certificate(&chain, &ana, Some(&proof)),
            Outcome::InvalidProof
        );

        let mut proof = good;
        proof.block_height = 99;
        assert_eq!(
            verify_certificate(&chain, &ana, Some(&proof)),
            Outcome::InvalidProof
        );
    }
}
