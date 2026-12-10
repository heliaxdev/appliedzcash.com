//! The signature hash of a transparent input of a version 5 transaction (ZIP 244, section S.2),
//! and the bytes of a version 5 transaction with transparent parts only (ZIP 225).
//!
//! A signer of a transparent input signs this hash. The hash contains the value and the script
//! of each coin that the transaction spends. Thus, a signer that has different data for one
//! coin or one output makes a signature for a different hash.
//!
//! The functions use plain data, so the app side and the simulated device share them. The tests
//! check the hash against the ZIP 244 test vectors in `txid_vectors.rs`.

#![allow(dead_code)]

use crate::txid::{branch_personal, hash, hasher};

/// The header of each version 5 transaction: version 5 with the overwintered bit.
const V5_HEADER: u32 = 0x8000_0005;

/// The sighash type of a signature for all inputs and all outputs.
pub(crate) const SIGHASH_ALL: u8 = 0x01;

/// The sequence number of an input that gives no sequence number.
pub(crate) const DEFAULT_SEQUENCE: u32 = 0xFFFF_FFFF;

/// One transparent input and the coin that it spends. `txid` is in the byte order of the
/// transaction, which is the reverse of the display order.
pub(crate) struct Input {
    pub(crate) txid: [u8; 32],
    pub(crate) index: u32,
    pub(crate) sequence: u32,
    pub(crate) value: u64,
    pub(crate) script_pubkey: Vec<u8>,
}

/// One transparent output.
pub(crate) struct Output {
    pub(crate) value: u64,
    pub(crate) script: Vec<u8>,
}

/// The effecting data of a version 5 transaction with transparent parts only.
pub(crate) struct Tx {
    pub(crate) version_group_id: u32,
    pub(crate) branch_id: u32,
    pub(crate) lock_time: u32,
    pub(crate) expiry: u32,
    pub(crate) inputs: Vec<Input>,
    pub(crate) outputs: Vec<Output>,
}

/// The Sapling digest of a transaction with no Sapling bundle (ZIP 244, T.3).
pub(crate) fn empty_sapling_digest() -> [u8; 32] {
    hash(b"ZTxIdSaplingHash", &[])
}

/// The Orchard digest of a transaction with no Orchard bundle (ZIP 244, T.4).
pub(crate) fn empty_orchard_digest() -> [u8; 32] {
    hash(b"ZTxIdOrchardHash", &[])
}

/// Adds a CompactSize number to `out`, as in the transaction format of Bitcoin.
fn push_compact_size(out: &mut Vec<u8>, n: usize) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&(n as u64).to_le_bytes());
        }
    }
}

/// Adds `bytes` to `out`, after their length as a CompactSize number.
fn push_with_length(out: &mut Vec<u8>, bytes: &[u8]) {
    push_compact_size(out, bytes.len());
    out.extend_from_slice(bytes);
}

impl Input {
    /// The outpoint: the txid and the index of the coin.
    fn outpoint(&self) -> [u8; 36] {
        let mut out = [0; 36];
        out[..32].copy_from_slice(&self.txid);
        out[32..].copy_from_slice(&self.index.to_le_bytes());
        out
    }
}

impl Output {
    /// The output in the field encoding of the transaction: the value, then the script.
    fn encoding(&self) -> Vec<u8> {
        let mut out = self.value.to_le_bytes().to_vec();
        push_with_length(&mut out, &self.script);
        out
    }
}

impl Tx {
    /// The first 20 bytes of the transaction: header, version group ID, consensus branch ID,
    /// lock time and expiry height.
    fn header(&self) -> [u8; 20] {
        let mut out = [0; 20];
        for (i, field) in [V5_HEADER, self.version_group_id, self.branch_id, self.lock_time, self.expiry].iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&field.to_le_bytes());
        }
        out
    }

    /// The signature hash for the input at `index`, with the sighash type SIGHASH_ALL.
    /// `sapling` and `orchard` are the Sapling digest and the Orchard digest of the transaction.
    pub(crate) fn sighash_all(&self, index: usize, sapling: &[u8; 32], orchard: &[u8; 32]) -> Result<[u8; 32], String> {
        let signed = self.inputs.get(index).ok_or_else(|| format!("The transaction has no input {index}."))?;
        let header = hash(b"ZTxIdHeadersHash", &[&self.header()]);

        // S.2b to S.2f: one digest for each field of all inputs, and one for all outputs.
        let mut prevouts = hasher(b"ZTxIdPrevoutHash");
        let mut amounts = hasher(b"ZTxTrAmountsHash");
        let mut scripts = hasher(b"ZTxTrScriptsHash");
        let mut sequences = hasher(b"ZTxIdSequencHash");
        for input in &self.inputs {
            prevouts.update(&input.outpoint());
            amounts.update(&input.value.to_le_bytes());
            let mut script = Vec::new();
            push_with_length(&mut script, &input.script_pubkey);
            scripts.update(&script);
            sequences.update(&input.sequence.to_le_bytes());
        }
        let mut outputs = hasher(b"ZTxIdOutputsHash");
        for output in &self.outputs {
            outputs.update(&output.encoding());
        }

        // S.2g: the input that the signature is for.
        let mut txin = signed.outpoint().to_vec();
        txin.extend_from_slice(&signed.value.to_le_bytes());
        push_with_length(&mut txin, &signed.script_pubkey);
        txin.extend_from_slice(&signed.sequence.to_le_bytes());
        let txin = hash(b"Zcash___TxInHash", &[&txin]);

        let transparent = hash(
            b"ZTxIdTranspaHash",
            &[
                &[SIGHASH_ALL],
                prevouts.finalize().as_bytes(),
                amounts.finalize().as_bytes(),
                scripts.finalize().as_bytes(),
                sequences.finalize().as_bytes(),
                outputs.finalize().as_bytes(),
                &txin,
            ],
        );
        let personal = branch_personal(b"ZcashTxHash_", &self.branch_id.to_le_bytes());
        Ok(hash(&personal, &[&header, &transparent, sapling, orchard]))
    }

    /// The bytes of the transaction. `script_sigs` has the signature script of each input.
    /// The transaction has no Sapling bundle and no Orchard bundle.
    pub(crate) fn bytes(&self, script_sigs: &[Vec<u8>]) -> Result<Vec<u8>, String> {
        if script_sigs.len() != self.inputs.len() {
            return Err(format!("There are {} signature scripts for {} inputs.", script_sigs.len(), self.inputs.len()));
        }
        let mut out = self.header().to_vec();
        push_compact_size(&mut out, self.inputs.len());
        for (input, script_sig) in self.inputs.iter().zip(script_sigs) {
            out.extend_from_slice(&input.outpoint());
            push_with_length(&mut out, script_sig);
            out.extend_from_slice(&input.sequence.to_le_bytes());
        }
        push_compact_size(&mut out, self.outputs.len());
        for output in &self.outputs {
            out.extend_from_slice(&output.encoding());
        }
        // No Sapling spends, no Sapling outputs and no Orchard actions.
        out.extend_from_slice(&[0, 0, 0]);
        Ok(out)
    }
}

/// The signature script of a P2PKH input: the DER signature with the sighash type, then the
/// public key. Each part is one push of 75 bytes or fewer.
pub(crate) fn p2pkh_script_sig(der_signature: &[u8], public_key: &[u8; 33]) -> Result<Vec<u8>, String> {
    if der_signature.is_empty() || der_signature.len() > 72 {
        return Err(format!("A DER signature has 1 to 72 bytes. This signature has {} bytes.", der_signature.len()));
    }
    let mut out = vec![der_signature.len() as u8 + 1];
    out.extend_from_slice(der_signature);
    out.push(SIGHASH_ALL);
    out.push(33);
    out.extend_from_slice(public_key);
    Ok(out)
}

/// The P2PKH script of a key hash: OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG.
pub(crate) fn p2pkh_script(hash: &[u8; 20]) -> Vec<u8> {
    [&[0x76, 0xa9, 0x14][..], hash, &[0x88, 0xac]].concat()
}

/// The P2SH script of a script hash: OP_HASH160 <20 bytes> OP_EQUAL.
pub(crate) fn p2sh_script(hash: &[u8; 20]) -> Vec<u8> {
    [&[0xa9, 0x14][..], hash, &[0x87]].concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::txid::tests::v5_parts;
    use crate::txid_vectors::{SIGHASH_VECTORS, VECTORS};

    /// The transaction of a test vector as a `Tx`, with the digests of its shielded bundles.
    fn vector_tx(vector: usize, amounts: &[u64], scripts: &[&str]) -> (Tx, [u8; 32], [u8; 32]) {
        let bytes = hex::decode(VECTORS[vector].0).unwrap();
        let parts = v5_parts(&bytes);
        assert_eq!(parts.inputs.len(), amounts.len());
        assert_eq!(parts.inputs.len(), scripts.len());
        let field = |i: usize| u32::from_le_bytes(parts.header[4 * i..4 * i + 4].try_into().unwrap());
        assert_eq!(field(0), V5_HEADER);
        let inputs = parts
            .inputs
            .iter()
            .zip(amounts.iter().zip(scripts))
            .map(|((txid, index, sequence), (value, script))| Input {
                txid: *txid,
                index: *index,
                sequence: *sequence,
                value: *value,
                script_pubkey: hex::decode(script).unwrap(),
            })
            .collect();
        let outputs = parts.outputs.iter().map(|(value, script)| Output { value: *value, script: script.clone() }).collect();
        let tx = Tx { version_group_id: field(1), branch_id: field(2), lock_time: field(3), expiry: field(4), inputs, outputs };
        (tx, parts.sapling, parts.orchard)
    }

    #[test]
    fn test_vectors() {
        assert_eq!(SIGHASH_VECTORS.map(|v| v.0), [0, 3, 4, 5, 6, 7]);
        for (vector, amounts, scripts, index, sighash) in SIGHASH_VECTORS {
            let (tx, sapling, orchard) = vector_tx(vector, amounts, scripts);
            assert_eq!(hex::encode(tx.sighash_all(index, &sapling, &orchard).unwrap()), sighash, "vector {vector}");
        }
        // Two vectors sign an input that is not the first input.
        assert_eq!(SIGHASH_VECTORS.iter().filter(|v| v.3 > 0).count(), 2);
    }

    #[test]
    fn each_field_changes_the_hash() {
        // A vector with two inputs or more and one output or more.
        let (vector, amounts, scripts, index, _) = SIGHASH_VECTORS
            .into_iter()
            .find(|v| v.1.len() > 1 && !vector_tx(v.0, v.1, v.2).0.outputs.is_empty())
            .expect("a vector with two inputs and one output");
        let make = || vector_tx(vector, amounts, scripts);
        let (tx, sapling, orchard) = make();
        let base = tx.sighash_all(index, &sapling, &orchard).unwrap();
        let changes: [fn(&mut Tx); 10] = [
            |tx| tx.inputs[0].value += 1,
            |tx| tx.inputs[0].script_pubkey.push(0),
            |tx| tx.inputs[0].sequence ^= 1,
            |tx| tx.inputs[0].txid[0] ^= 1,
            |tx| tx.inputs[1].index ^= 1,
            |tx| tx.outputs[0].value += 1,
            |tx| tx.outputs[0].script.push(0),
            |tx| tx.lock_time ^= 1,
            |tx| tx.expiry ^= 1,
            |tx| tx.branch_id ^= 1,
        ];
        for (i, change) in changes.iter().enumerate() {
            let (mut tx, sapling, orchard) = make();
            change(&mut tx);
            assert_ne!(tx.sighash_all(index, &sapling, &orchard).unwrap(), base, "change {i}");
        }
        let other = if index == 0 { 1 } else { 0 };
        assert_ne!(tx.sighash_all(other, &sapling, &orchard).unwrap(), base);
        assert_ne!(tx.sighash_all(index, &orchard, &sapling).unwrap(), base);
    }

    #[test]
    fn an_input_that_is_absent_has_no_hash() {
        let (vector, amounts, scripts, _, _) = SIGHASH_VECTORS[0];
        let (tx, sapling, orchard) = vector_tx(vector, amounts, scripts);
        assert_eq!(tx.sighash_all(1, &sapling, &orchard).err().unwrap(), "The transaction has no input 1.");
    }

    #[test]
    fn the_empty_digests_are_the_digests_of_a_transaction_with_no_bundle() {
        let parts: Vec<_> = VECTORS.iter().map(|v| v5_parts(&hex::decode(v.0).unwrap())).collect();
        assert!(parts.iter().any(|p| p.sapling == empty_sapling_digest()));
        assert!(parts.iter().any(|p| p.orchard == empty_orchard_digest()));
        assert!(parts.iter().any(|p| p.sapling != empty_sapling_digest()));
        assert_ne!(empty_sapling_digest(), empty_orchard_digest());
    }

    #[test]
    fn compact_sizes() {
        let encode = |n: usize| {
            let mut out = Vec::new();
            push_compact_size(&mut out, n);
            hex::encode(out)
        };
        assert_eq!(encode(0), "00");
        assert_eq!(encode(252), "fc");
        assert_eq!(encode(253), "fdfd00");
        assert_eq!(encode(0xffff), "fdffff");
        assert_eq!(encode(0x1_0000), "fe00000100");
    }

    #[test]
    fn scripts() {
        assert_eq!(hex::encode(p2pkh_script(&[7; 20])), format!("76a914{}88ac", "07".repeat(20)));
        assert_eq!(hex::encode(p2sh_script(&[7; 20])), format!("a914{}87", "07".repeat(20)));
        let script_sig = p2pkh_script_sig(&[0x30; 70], &[2; 33]).unwrap();
        assert_eq!(script_sig.len(), 1 + 71 + 1 + 33);
        assert_eq!((script_sig[0], script_sig[71], script_sig[72]), (71, SIGHASH_ALL, 33));
        assert_eq!(p2pkh_script_sig(&[], &[2; 33]).err().unwrap(), "A DER signature has 1 to 72 bytes. This signature has 0 bytes.");
    }
}
