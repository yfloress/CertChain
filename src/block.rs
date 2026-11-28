use serde::{Deserialize, Serialize};

use crate::crypto::{self, KeyPair};
use crate::encoding::{Encoder, TAG_BLOCK_HASH, TAG_BLOCK_SIGNATURE};
use crate::merkle;
use crate::transaction::Transaction;
use crate::types::{Digest, PublicKey, Signature};
use crate::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockHeader {
    pub height: u64,
    pub prev_hash: Digest,
    pub merkle_root: Digest,
    pub num_tx: u64,
    pub timestamp: u64,
    pub validator: PublicKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Block {
    pub header: BlockHeader,
    pub signature: Signature,
    pub transactions: Vec<Transaction>,
}

impl BlockHeader {
    pub fn hash(&self) -> Digest {
        crypto::sha256(&self.encode(TAG_BLOCK_HASH))
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        self.encode(TAG_BLOCK_SIGNATURE)
    }

    fn encode(&self, tag: &str) -> Vec<u8> {
        Encoder::new(tag)
            .u64(self.height)
            .fixed(&self.prev_hash.0)
            .fixed(&self.merkle_root.0)
            .u64(self.num_tx)
            .u64(self.timestamp)
            .fixed(&self.validator.0)
            .finish()
    }
}

impl Block {
    /// Builds and signs a block; rejects an empty transaction list.
    pub fn seal(
        key: &KeyPair,
        height: u64,
        prev_hash: Digest,
        timestamp: u64,
        transactions: Vec<Transaction>,
    ) -> Result<Self> {
        if transactions.is_empty() {
            return Err(Error::Invalid("empty block".into()));
        }
        let header = BlockHeader {
            height,
            prev_hash,
            merkle_root: merkle_root(&transactions),
            num_tx: transactions.len() as u64,
            timestamp,
            validator: key.public_key(),
        };
        Ok(Self {
            signature: key.sign(&header.signing_bytes()),
            header,
            transactions,
        })
    }

    pub fn compute_merkle_root(&self) -> Digest {
        merkle_root(&self.transactions)
    }
}

fn merkle_root(transactions: &[Transaction]) -> Digest {
    let leaves: Vec<_> = transactions
        .iter()
        .map(|tx| merkle::leaf_hash(&tx.canonical_bytes()))
        .collect();
    merkle::root(&leaves)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> BlockHeader {
        BlockHeader {
            height: 1,
            prev_hash: Digest([0x11; 32]),
            merkle_root: Digest([0x22; 32]),
            num_tx: 2,
            timestamp: 1000,
            validator: PublicKey([0x33; 32]),
        }
    }

    // Expected values were computed outside this crate.
    #[test]
    fn hash_vector() {
        assert_eq!(
            header().hash().to_string(),
            "a6ecb87440afaef915867ff913335327e978b1c45165fdbcb2ae2392d9b7857b"
        );
    }

    #[test]
    fn signing_bytes_vector() {
        let expected = concat!(
            "00000019",
            "43657274436861696e2f76312f4649524d415f424c4f515545",
            "0000000000000001",
            "1111111111111111111111111111111111111111111111111111111111111111",
            "2222222222222222222222222222222222222222222222222222222222222222",
            "0000000000000002",
            "00000000000003e8",
            "3333333333333333333333333333333333333333333333333333333333333333",
        );
        assert_eq!(hex::encode(header().signing_bytes()), expected);
    }

    #[test]
    fn seal_builds_a_signed_block() {
        let key = KeyPair::from_secret_bytes(&[5; 32]);
        let txs = vec![
            Transaction::emission(&key, Digest([1; 32]), 10),
            Transaction::emission(&key, Digest([2; 32]), 11),
        ];
        let block = Block::seal(&key, 3, Digest([9; 32]), 20, txs.clone()).unwrap();
        let leaves: Vec<_> = txs
            .iter()
            .map(|tx| merkle::leaf_hash(&tx.canonical_bytes()))
            .collect();
        let expected = BlockHeader {
            height: 3,
            prev_hash: Digest([9; 32]),
            merkle_root: merkle::root(&leaves),
            num_tx: 2,
            timestamp: 20,
            validator: key.public_key(),
        };
        assert_eq!(block.header, expected);
        assert_eq!(block.transactions, txs);
        assert_eq!(block.compute_merkle_root(), block.header.merkle_root);
        let signing_bytes = block.header.signing_bytes();
        assert!(crypto::verify(&key.public_key(), &signing_bytes, &block.signature).is_ok());
    }

    #[test]
    fn seal_rejects_empty_block() {
        let key = KeyPair::from_secret_bytes(&[5; 32]);
        assert!(Block::seal(&key, 1, Digest([0; 32]), 0, vec![]).is_err());
    }

    #[test]
    fn merkle_root_depends_on_order_and_content() {
        let key = KeyPair::from_secret_bytes(&[5; 32]);
        let a = Transaction::emission(&key, Digest([1; 32]), 10);
        let b = Transaction::emission(&key, Digest([2; 32]), 10);
        let root = |txs: Vec<Transaction>| {
            Block::seal(&key, 1, Digest([0; 32]), 0, txs)
                .unwrap()
                .header
                .merkle_root
        };
        assert_ne!(
            root(vec![a.clone(), b.clone()]),
            root(vec![b.clone(), a.clone()])
        );
        assert_ne!(root(vec![a.clone()]), root(vec![b]));
    }

    #[test]
    fn every_field_changes_the_hash() {
        let edits: [fn(&mut BlockHeader); 6] = [
            |h| h.height += 1,
            |h| h.prev_hash.0[0] ^= 1,
            |h| h.merkle_root.0[0] ^= 1,
            |h| h.num_tx += 1,
            |h| h.timestamp += 1,
            |h| h.validator.0[0] ^= 1,
        ];
        for edit in edits {
            let mut changed = header();
            edit(&mut changed);
            assert_ne!(changed.hash(), header().hash());
            assert_ne!(changed.signing_bytes(), header().signing_bytes());
        }
    }
}
