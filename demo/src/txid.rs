//! Transaction IDs: the digest trees of ZIP 244 for a version 5 transaction.
//!
//! The reader also reads version 6 transactions (ZIP 229), with their Ironwood bundle. The demo
//! does not calculate the txid of a version 6 transaction: the digest of ZIP 229 has no test
//! vector yet.
//!
//! The txid of a v5 transaction is the root of a tree of BLAKE2b-256 digests of its effecting
//! data. A second tree, the authorizing data digest, covers the scripts, the proofs and the
//! signatures. The demo reads a v5 transaction (ZIP 225) and calculates the main nodes of both
//! trees. It also gives the position of one byte in some fields. Thus, the page can change that
//! byte and show which digests change.
//!
//! The tests check the result against the ZIP 244 test vectors in `txid_vectors.rs`.

use blake2b_simd::{Params, State};
use wasm_bindgen::prelude::*;

use crate::txid_vectors::VECTORS;

/// The digests of one transaction, and the fields that the page can change.
/// `names` and `values` are parallel lists, one row per digest, in the order of the trees.
/// `fields` and `offsets` are parallel lists: the name of a field, and the position of one of its
/// bytes in the transaction.
#[wasm_bindgen(getter_with_clone)]
pub struct TxDigests {
    pub parts: String,
    pub names: Vec<String>,
    pub values: Vec<String>,
    pub explorer_txid: String,
    pub fields: Vec<String>,
    pub offsets: Vec<u32>,
}

/// A v5 transaction from the ZIP 244 test vectors, as hex.
#[wasm_bindgen]
pub fn txid_sample() -> String {
    SAMPLE.to_string()
}

/// Calculates the ZIP 244 digests of the v5 transaction in `tx_hex`.
#[wasm_bindgen]
pub fn tx_digests(tx_hex: &str) -> Result<TxDigests, JsError> {
    digests(tx_hex).map_err(|error| JsError::new(&error))
}

/// The fourth test vector (index 3): one transparent input, two transparent outputs, one Sapling spend and one
/// Orchard action.
pub(crate) const SAMPLE: &str = VECTORS[3].0;

const V5_HEADER: u32 = 0x8000_0005;
const V5_VERSION_GROUP_ID: u32 = 0x26A7_270A;
const OUTPOINT: usize = 36;
const SAPLING_SPEND: usize = 96; // cv, nullifier, rk
const SAPLING_OUTPUT: usize = 756; // cv, cmu, ephemeral key, 580 + 80 bytes of ciphertext
const ORCHARD_ACTION: usize = 820; // cv, nullifier, rk, cmx, ephemeral key, 580 + 80 bytes of ciphertext
const V6_HEADER: u32 = 0x8000_0006;
const V6_VERSION_GROUP_ID: u32 = 0xD884_B698;
const SAPLING_PROOF: usize = 192;
const SIGNATURE: usize = 64;
const MEMO_START: usize = 52; // the memo starts at byte 52 of the note ciphertext
const MEMO_END: usize = 564;

const ENDS_EARLY: &str = "The transaction is too short: a field is not complete.";

pub(crate) fn hasher(personal: &[u8; 16]) -> State {
    Params::new().hash_length(32).personal(personal).to_state()
}

pub(crate) fn hash(personal: &[u8; 16], parts: &[&[u8]]) -> [u8; 32] {
    let mut state = hasher(personal);
    for part in parts {
        state.update(part);
    }
    let mut out = [0; 32];
    out.copy_from_slice(state.finalize().as_bytes());
    out
}

/// A personalization of 12 bytes, followed by the consensus branch ID (4 bytes, little-endian).
pub(crate) fn branch_personal(prefix: &[u8; 12], branch_id: &[u8]) -> [u8; 16] {
    let mut personal = [0; 16];
    personal[..12].copy_from_slice(prefix);
    personal[12..].copy_from_slice(branch_id);
    personal
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn left(&self) -> usize {
        self.bytes.len() - self.at
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if n > self.left() {
            return Err(ENDS_EARLY.into());
        }
        let out = &self.bytes[self.at..self.at + n];
        self.at += n;
        Ok(out)
    }

    fn u32_le(&mut self) -> Result<u32, String> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes(bytes.try_into().expect("4 bytes")))
    }

    /// A CompactSize number, as in the transaction format of Bitcoin. Only the shortest encoding
    /// of a number is valid.
    fn compact_size(&mut self) -> Result<u64, String> {
        let first = self.take(1)?[0];
        let (value, min) = match first {
            0xfd => (u64::from(u16::from_le_bytes(self.take(2)?.try_into().expect("2 bytes"))), 0xfd),
            0xfe => (u64::from(u32::from_le_bytes(self.take(4)?.try_into().expect("4 bytes"))), 0x1_0000),
            0xff => (u64::from_le_bytes(self.take(8)?.try_into().expect("8 bytes")), 0x1_0000_0000),
            n => (u64::from(n), 0),
        };
        if value < min {
            return Err("A count in the transaction is not in its shortest encoding.".into());
        }
        Ok(value)
    }

    /// A number of items. Each item has `min_size` bytes or more, so the count cannot be larger
    /// than the bytes that are left divided by `min_size`.
    fn count(&mut self, min_size: usize) -> Result<usize, String> {
        let n = self.compact_size()?;
        match usize::try_from(n) {
            Ok(n) if n.checked_mul(min_size).is_some_and(|len| len <= self.left()) => Ok(n),
            _ => Err(ENDS_EARLY.into()),
        }
    }
}

/// One Orchard-protocol bundle: the Orchard bundle of a v5 or v6 transaction, or the Ironwood
/// bundle of a v6 transaction. The encoding is the same for both pools. Each slice is in the field
/// encoding of ZIP 225. The offsets are the positions of some fields in the transaction.
#[derive(Default)]
struct Bundle<'a> {
    actions: Vec<&'a [u8]>,
    flags: &'a [u8],
    balance: &'a [u8],
    anchor: &'a [u8],
    proofs: &'a [u8],
    sigs: &'a [u8],
    binding_sig: &'a [u8],
    actions_at: usize,
    anchor_at: usize,
    proof_at: usize,
    sigs_at: usize,
    binding_at: usize,
}

/// One action of an Orchard-protocol bundle, with each field in its own slice.
/// A later step can use it to decrypt the note of the action.
#[derive(Debug, PartialEq)]
pub(crate) struct Action<'a> {
    pub cv: &'a [u8; 32],
    pub nullifier: &'a [u8; 32],
    pub rk: &'a [u8; 32],
    pub cmx: &'a [u8; 32],
    pub ephemeral_key: &'a [u8; 32],
    pub enc_ciphertext: &'a [u8; 580],
    pub out_ciphertext: &'a [u8; 80],
}

impl<'a> Action<'a> {
    fn new(bytes: &'a [u8]) -> Action<'a> {
        let field = |from: usize| bytes[from..from + 32].try_into().expect("32 bytes");
        Action {
            cv: field(0),
            nullifier: field(32),
            rk: field(64),
            cmx: field(96),
            ephemeral_key: field(128),
            enc_ciphertext: bytes[160..740].try_into().expect("580 bytes"),
            out_ciphertext: bytes[740..].try_into().expect("80 bytes"),
        }
    }
}

/// The actions of a transaction, for each pool. `ironwood` is empty for a v5 transaction.
#[derive(Debug, PartialEq)]
pub(crate) struct PoolActions<'a> {
    pub orchard: Vec<Action<'a>>,
    pub ironwood: Vec<Action<'a>>,
}

/// The parts of a v5 or v6 transaction that the digests use. Each slice is in the field encoding
/// of ZIP 225 or ZIP 229.
#[derive(Default)]
struct Parsed<'a> {
    is_v6: bool,
    header: &'a [u8],
    branch_id: &'a [u8],
    outpoints: Vec<&'a [u8]>,
    scripts: Vec<&'a [u8]>,
    sequences: Vec<&'a [u8]>,
    outputs: Vec<&'a [u8]>,
    sapling_spends: Vec<&'a [u8]>,
    sapling_outputs: Vec<&'a [u8]>,
    sapling_balance: &'a [u8],
    sapling_anchor: &'a [u8],
    sapling_spend_proofs: &'a [u8],
    sapling_spend_sigs: &'a [u8],
    sapling_output_proofs: &'a [u8],
    sapling_binding_sig: &'a [u8],
    orchard: Bundle<'a>,
    ironwood: Bundle<'a>,
    fields: Vec<(String, usize)>,
}

/// Reads one bundle: the actions, then flags, value balance, anchor, proofs and signatures. A
/// bundle with no action has no other field.
fn read_bundle<'a>(r: &mut Reader<'a>) -> Result<Bundle<'a>, String> {
    let mut b = Bundle::default();
    let actions = r.count(ORCHARD_ACTION)?;
    b.actions_at = r.at;
    for _ in 0..actions {
        b.actions.push(r.take(ORCHARD_ACTION)?);
    }
    if actions > 0 {
        b.flags = r.take(1)?;
        b.balance = r.take(8)?;
        b.anchor_at = r.at;
        b.anchor = r.take(32)?;
        let len = r.count(1)?;
        b.proof_at = r.at;
        b.proofs = r.take(len)?;
        b.sigs_at = r.at;
        b.sigs = r.take(actions * SIGNATURE)?;
        b.binding_at = r.at;
        b.binding_sig = r.take(SIGNATURE)?;
    }
    Ok(b)
}

fn parse(bytes: &[u8]) -> Result<Parsed<'_>, String> {
    let mut r = Reader { bytes, at: 0 };
    let mut p = Parsed::default();

    // Header: version, version group ID, consensus branch ID, lock time, expiry height.
    let header = r.u32_le()?;
    let group = r.u32_le()?;
    p.is_v6 = match (header, group) {
        (V5_HEADER, V5_VERSION_GROUP_ID) => false,
        (V6_HEADER, V6_VERSION_GROUP_ID) => true,
        _ => return Err("The demo reads version 5 and version 6 transactions only.".into()),
    };
    r.take(12)?;
    p.header = &bytes[..20];
    p.branch_id = &bytes[8..12];
    p.fields.push(("Lock time".into(), 12));
    p.fields.push(("Expiry height".into(), 16));

    // Transparent inputs: outpoint (36 bytes), script, sequence (4 bytes).
    let n = r.count(OUTPOINT + 1 + 4)?;
    for i in 0..n {
        let start = r.at;
        p.outpoints.push(r.take(OUTPOINT)?);
        let script_start = r.at;
        let len = r.count(1)?;
        let content = r.at;
        r.take(len)?;
        p.scripts.push(&bytes[script_start..r.at]);
        p.sequences.push(r.take(4)?);
        if i == 0 {
            p.fields.push(("Outpoint of transparent input 1".into(), start));
            if len > 0 {
                p.fields.push(("Script of transparent input 1".into(), content));
            }
        }
    }

    // Transparent outputs: value (8 bytes), script.
    let n = r.count(8 + 1)?;
    for i in 0..n {
        let start = r.at;
        r.take(8)?;
        let len = r.count(1)?;
        r.take(len)?;
        p.outputs.push(&bytes[start..r.at]);
        if i == 0 {
            p.fields.push(("Value of transparent output 1".into(), start));
        }
    }

    // Sapling: spends, outputs, then the shared fields, the proofs and the signatures.
    let spends = r.count(SAPLING_SPEND)?;
    for i in 0..spends {
        let start = r.at;
        p.sapling_spends.push(r.take(SAPLING_SPEND)?);
        if i == 0 {
            p.fields.push(("Nullifier of Sapling spend 1".into(), start + 32));
        }
    }
    let outputs = r.count(SAPLING_OUTPUT)?;
    for i in 0..outputs {
        let start = r.at;
        p.sapling_outputs.push(r.take(SAPLING_OUTPUT)?);
        if i == 0 {
            p.fields.push(("Encrypted memo of Sapling output 1".into(), start + 96 + MEMO_START));
        }
    }
    if spends + outputs > 0 {
        p.sapling_balance = r.take(8)?;
    }
    if spends > 0 {
        p.sapling_anchor = r.take(32)?;
    }
    let proofs_start = r.at;
    p.sapling_spend_proofs = r.take(spends * SAPLING_PROOF)?;
    if spends > 0 {
        p.fields.push(("Proof of Sapling spend 1".into(), proofs_start));
    }
    p.sapling_spend_sigs = r.take(spends * SIGNATURE)?;
    p.sapling_output_proofs = r.take(outputs * SAPLING_PROOF)?;
    if spends + outputs > 0 {
        p.sapling_binding_sig = r.take(SIGNATURE)?;
    }

    // Orchard, then Ironwood (version 6 only).
    p.orchard = read_bundle(&mut r)?;
    if p.is_v6 {
        p.ironwood = read_bundle(&mut r)?;
    }
    let o = &p.orchard;
    if !o.actions.is_empty() {
        let start = o.actions_at;
        p.fields.push(("Nullifier of Orchard action 1".into(), start + 32));
        p.fields.push(("Encrypted memo of Orchard action 1".into(), start + 160 + MEMO_START));
        p.fields.push(("Orchard anchor".into(), o.anchor_at));
        if !o.proofs.is_empty() {
            p.fields.push(("Orchard proof".into(), o.proof_at));
        }
        p.fields.push(("Spend signature of Orchard action 1".into(), o.sigs_at));
        p.fields.push(("Orchard binding signature".into(), o.binding_at));
    }

    if r.left() > 0 {
        return Err("The transaction has bytes after its last field.".into());
    }
    Ok(p)
}

/// The actions of the Orchard bundle and of the Ironwood bundle of a v5 or v6 transaction.
/// A read that succeeds does not make the transaction valid. The reader does not check the
/// reserved flag bits or the size of the proof.
pub(crate) fn read_actions(bytes: &[u8]) -> Result<PoolActions<'_>, String> {
    let p = parse(bytes)?;
    Ok(PoolActions {
        orchard: p.orchard.actions.iter().map(|a| Action::new(a)).collect(),
        ironwood: p.ironwood.actions.iter().map(|a| Action::new(a)).collect(),
    })
}

/// The txid tree (ZIP 244, T.1 to T.4) and the authorizing data tree (A.1 to A.3).
struct Trees {
    header: [u8; 32],
    transparent: [u8; 32],
    sapling: [u8; 32],
    orchard: [u8; 32],
    txid: [u8; 32],
    transparent_scripts: [u8; 32],
    sapling_auth: [u8; 32],
    orchard_auth: [u8; 32],
    auth: [u8; 32],
}

fn trees(p: &Parsed) -> Trees {
    let header = hash(b"ZTxIdHeadersHash", &[p.header]);

    let transparent = if p.outpoints.is_empty() && p.outputs.is_empty() {
        hash(b"ZTxIdTranspaHash", &[])
    } else {
        let prevouts = hash(b"ZTxIdPrevoutHash", &p.outpoints);
        let sequences = hash(b"ZTxIdSequencHash", &p.sequences);
        let outputs = hash(b"ZTxIdOutputsHash", &p.outputs);
        hash(b"ZTxIdTranspaHash", &[&prevouts, &sequences, &outputs])
    };

    let sapling = if p.sapling_spends.is_empty() && p.sapling_outputs.is_empty() {
        hash(b"ZTxIdSaplingHash", &[])
    } else {
        let spends = if p.sapling_spends.is_empty() {
            hash(b"ZTxIdSSpendsHash", &[])
        } else {
            let mut compact = hasher(b"ZTxIdSSpendCHash");
            let mut noncompact = hasher(b"ZTxIdSSpendNHash");
            for spend in &p.sapling_spends {
                let (cv, nullifier, rk) = (&spend[..32], &spend[32..64], &spend[64..96]);
                compact.update(nullifier);
                noncompact.update(cv);
                noncompact.update(p.sapling_anchor);
                noncompact.update(rk);
            }
            hash(b"ZTxIdSSpendsHash", &[compact.finalize().as_bytes(), noncompact.finalize().as_bytes()])
        };
        let outputs = if p.sapling_outputs.is_empty() {
            hash(b"ZTxIdSOutputHash", &[])
        } else {
            let mut compact = hasher(b"ZTxIdSOutC__Hash");
            let mut memos = hasher(b"ZTxIdSOutM__Hash");
            let mut noncompact = hasher(b"ZTxIdSOutN__Hash");
            for output in &p.sapling_outputs {
                let (cv, cmu, epk) = (&output[..32], &output[32..64], &output[64..96]);
                let (enc, out) = (&output[96..676], &output[676..]);
                compact.update(cmu);
                compact.update(epk);
                compact.update(&enc[..MEMO_START]);
                memos.update(&enc[MEMO_START..MEMO_END]);
                noncompact.update(cv);
                noncompact.update(&enc[MEMO_END..]);
                noncompact.update(out);
            }
            hash(
                b"ZTxIdSOutputHash",
                &[compact.finalize().as_bytes(), memos.finalize().as_bytes(), noncompact.finalize().as_bytes()],
            )
        };
        hash(b"ZTxIdSaplingHash", &[&spends, &outputs, p.sapling_balance])
    };

    let orchard = if p.orchard.actions.is_empty() {
        hash(b"ZTxIdOrchardHash", &[])
    } else {
        let mut compact = hasher(b"ZTxIdOrcActCHash");
        let mut memos = hasher(b"ZTxIdOrcActMHash");
        let mut noncompact = hasher(b"ZTxIdOrcActNHash");
        for action in &p.orchard.actions {
            let (cv, nullifier, rk) = (&action[..32], &action[32..64], &action[64..96]);
            let (cmx, epk) = (&action[96..128], &action[128..160]);
            let (enc, out) = (&action[160..740], &action[740..]);
            compact.update(nullifier);
            compact.update(cmx);
            compact.update(epk);
            compact.update(&enc[..MEMO_START]);
            memos.update(&enc[MEMO_START..MEMO_END]);
            noncompact.update(cv);
            noncompact.update(rk);
            noncompact.update(&enc[MEMO_END..]);
            noncompact.update(out);
        }
        hash(
            b"ZTxIdOrchardHash",
            &[
                compact.finalize().as_bytes(),
                memos.finalize().as_bytes(),
                noncompact.finalize().as_bytes(),
                p.orchard.flags,
                p.orchard.balance,
                p.orchard.anchor,
            ],
        )
    };

    let txid = hash(
        &branch_personal(b"ZcashTxHash_", p.branch_id),
        &[&header, &transparent, &sapling, &orchard],
    );

    let transparent_scripts = hash(b"ZTxAuthTransHash", &p.scripts);
    let sapling_auth = if p.sapling_spends.is_empty() && p.sapling_outputs.is_empty() {
        hash(b"ZTxAuthSapliHash", &[])
    } else {
        hash(
            b"ZTxAuthSapliHash",
            &[p.sapling_spend_proofs, p.sapling_spend_sigs, p.sapling_output_proofs, p.sapling_binding_sig],
        )
    };
    let orchard_auth = if p.orchard.actions.is_empty() {
        hash(b"ZTxAuthOrchaHash", &[])
    } else {
        hash(b"ZTxAuthOrchaHash", &[p.orchard.proofs, p.orchard.sigs, p.orchard.binding_sig])
    };
    let auth = hash(
        &branch_personal(b"ZTxAuthHash_", p.branch_id),
        &[&transparent_scripts, &sapling_auth, &orchard_auth],
    );

    Trees { header, transparent, sapling, orchard, txid, transparent_scripts, sapling_auth, orchard_auth, auth }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn digests(tx_hex: &str) -> Result<TxDigests, String> {
    let tx_hex: String = tx_hex.split_whitespace().collect();
    if tx_hex.is_empty() {
        return Err("Type or paste a transaction in hex.".into());
    }
    let bytes = hex::decode(&tx_hex).map_err(|_| "The transaction is not valid hex.".to_string())?;
    let p = parse(&bytes)?;
    if p.is_v6 {
        return Err("The demo calculates the txid of version 5 transactions only.".into());
    }
    let t = trees(&p);

    let rows: [(&str, &[u8; 32]); 9] = [
        ("header_digest", &t.header),
        ("transparent_digest", &t.transparent),
        ("sapling_digest", &t.sapling),
        ("orchard_digest", &t.orchard),
        ("txid", &t.txid),
        ("transparent_scripts_digest", &t.transparent_scripts),
        ("sapling_auth_digest", &t.sapling_auth),
        ("orchard_auth_digest", &t.orchard_auth),
        ("auth_digest", &t.auth),
    ];
    let mut reversed = t.txid;
    reversed.reverse();

    Ok(TxDigests {
        parts: format!(
            "{}, {}, {}, {} and {}.",
            plural(p.outpoints.len(), "transparent input", "transparent inputs"),
            plural(p.outputs.len(), "transparent output", "transparent outputs"),
            plural(p.sapling_spends.len(), "Sapling spend", "Sapling spends"),
            plural(p.sapling_outputs.len(), "Sapling output", "Sapling outputs"),
            plural(p.orchard.actions.len(), "Orchard action", "Orchard actions"),
        ),
        names: rows.iter().map(|(name, _)| name.to_string()).collect(),
        values: rows.iter().map(|(_, value)| hex::encode(value)).collect(),
        explorer_txid: hex::encode(reversed),
        fields: p.fields.iter().map(|(name, _)| name.clone()).collect(),
        offsets: p.fields.iter().map(|&(_, at)| at as u32).collect(),
    })
}

/// The txid of the v5 transaction in `tx_hex`, as hex, in the byte order of block explorers.
pub(crate) fn explorer_txid(tx_hex: &str) -> Result<String, String> {
    Ok(digests(tx_hex)?.explorer_txid)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The parts of a v5 transaction that the signature hash of a transparent input uses: the
    /// header, each input (txid, index, sequence), each output (value, script) and the digests
    /// of the shielded bundles.
    pub(crate) struct V5Parts {
        pub(crate) header: [u8; 20],
        pub(crate) inputs: Vec<([u8; 32], u32, u32)>,
        pub(crate) outputs: Vec<(u64, Vec<u8>)>,
        pub(crate) sapling: [u8; 32],
        pub(crate) orchard: [u8; 32],
    }

    pub(crate) fn v5_parts(bytes: &[u8]) -> V5Parts {
        let p = parse(bytes).unwrap();
        assert!(!p.is_v6);
        let t = trees(&p);
        let u32_le = |bytes: &[u8]| u32::from_le_bytes(bytes.try_into().unwrap());
        let inputs = p.outpoints.iter().zip(&p.sequences).map(|(o, s)| (o[..32].try_into().unwrap(), u32_le(&o[32..]), u32_le(s))).collect();
        let outputs = p
            .outputs
            .iter()
            .map(|output| {
                let mut r = Reader { bytes: output, at: 8 };
                let len = r.count(1).unwrap();
                (u64::from_le_bytes(output[..8].try_into().unwrap()), r.take(len).unwrap().to_vec())
            })
            .collect();
        V5Parts { header: p.header.try_into().unwrap(), inputs, outputs, sapling: t.sapling, orchard: t.orchard }
    }

    fn value(d: &TxDigests, name: &str) -> String {
        let i = d.names.iter().position(|n| n == name).expect("a digest name");
        d.values[i].clone()
    }

    /// The transaction with bit 0 of the byte at `offset` flipped.
    fn flip(tx_hex: &str, offset: u32) -> String {
        let mut bytes = hex::decode(tx_hex).unwrap();
        bytes[offset as usize] ^= 1;
        hex::encode(bytes)
    }

    fn changed_by(field: &str) -> Vec<String> {
        let before = digests(SAMPLE).unwrap();
        let i = before.fields.iter().position(|f| f == field).expect("a field of the sample");
        let after = digests(&flip(SAMPLE, before.offsets[i])).unwrap();
        before.names.iter().filter(|n| value(&before, n) != value(&after, n)).cloned().collect()
    }

    #[test]
    fn test_vectors() {
        for (tx, txid, auth) in VECTORS {
            let d = digests(tx).unwrap();
            assert_eq!(value(&d, "txid"), txid);
            assert_eq!(value(&d, "auth_digest"), auth);
        }
    }

    #[test]
    fn explorer_txid_is_reversed() {
        let d = digests(SAMPLE).unwrap();
        let mut bytes = hex::decode(value(&d, "txid")).unwrap();
        bytes.reverse();
        assert_eq!(d.explorer_txid, hex::encode(bytes));
    }

    #[test]
    fn sample_parts_and_fields() {
        let d = digests(SAMPLE).unwrap();
        assert_eq!(
            d.parts,
            "1 transparent input, 2 transparent outputs, 1 Sapling spend, 0 Sapling outputs and 1 Orchard action."
        );
        assert_eq!(d.fields.len(), 13);
        assert_eq!(d.fields.len(), d.offsets.len());
    }

    #[test]
    fn effecting_data_changes_the_txid_only() {
        let fields = [
            ("Lock time", "header_digest"),
            ("Expiry height", "header_digest"),
            ("Outpoint of transparent input 1", "transparent_digest"),
            ("Value of transparent output 1", "transparent_digest"),
            ("Nullifier of Sapling spend 1", "sapling_digest"),
            ("Nullifier of Orchard action 1", "orchard_digest"),
            ("Encrypted memo of Orchard action 1", "orchard_digest"),
            ("Orchard anchor", "orchard_digest"),
        ];
        for (field, branch) in fields {
            assert_eq!(changed_by(field), [branch, "txid"], "{field}");
        }
    }

    #[test]
    fn authorizing_data_changes_the_auth_digest_only() {
        let fields = [
            ("Script of transparent input 1", "transparent_scripts_digest"),
            ("Proof of Sapling spend 1", "sapling_auth_digest"),
            ("Orchard proof", "orchard_auth_digest"),
            ("Spend signature of Orchard action 1", "orchard_auth_digest"),
            ("Orchard binding signature", "orchard_auth_digest"),
        ];
        for (field, branch) in fields {
            assert_eq!(changed_by(field), [branch, "auth_digest"], "{field}");
        }
    }

    #[test]
    fn sapling_output_memo() {
        // Test vector 0 has one Sapling output.
        let d = digests(VECTORS[0].0).unwrap();
        let i = d.fields.iter().position(|f| f == "Encrypted memo of Sapling output 1").unwrap();
        let after = digests(&flip(VECTORS[0].0, d.offsets[i])).unwrap();
        assert_ne!(value(&d, "sapling_digest"), value(&after, "sapling_digest"));
        assert_eq!(value(&d, "auth_digest"), value(&after, "auth_digest"));
    }

    /// Real Testnet transactions, from `testdata/txs.txt`. A lightwalletd server gave them
    /// (`zcash-testnet.chainsafe.dev`, 2026-12-09, `GetBlockRange` and `GetTransaction`).
    /// Each line has five fields, separated by one space. The fields are the txid in explorer
    /// order, the version, the number of Orchard actions and the number of Ironwood actions,
    /// and the transaction bytes in hex. The compact blocks of the server gave the counts.
    pub(crate) fn real() -> Vec<(String, u32, usize, usize, Vec<u8>)> {
        include_str!("../testdata/txs.txt")
            .lines()
            .map(|line| {
                let f: Vec<&str> = line.split(' ').collect();
                (f[0].into(), f[1].parse().unwrap(), f[2].parse().unwrap(), f[3].parse().unwrap(), hex::decode(f[4]).unwrap())
            })
            .collect()
    }

    #[test]
    fn real_transactions_have_the_counted_actions() {
        let txs = real();
        assert_eq!(txs.iter().filter(|t| t.1 == 6).count(), 3);
        for (id, _, orchard, ironwood, bytes) in &txs {
            let a = read_actions(bytes).unwrap();
            assert_eq!((a.orchard.len(), a.ironwood.len()), (*orchard, *ironwood), "{id}");
        }
    }

    #[test]
    fn an_action_has_its_fields_in_order() {
        let (_, _, _, _, bytes) = real().into_iter().find(|t| t.3 == 1 && t.2 == 2).unwrap();
        let a = read_actions(&bytes).unwrap();
        let first = &a.ironwood[0];
        let joined = [&first.cv[..], first.nullifier, first.rk, first.cmx, first.ephemeral_key, first.enc_ciphertext, first.out_ciphertext].concat();
        assert_eq!(joined.len(), ORCHARD_ACTION);
        let at = bytes.windows(ORCHARD_ACTION).position(|w| w == joined).expect("the action is in the transaction");
        assert!(at > 0);
        assert_eq!(first.cmx, &bytes[at + 96..at + 128]);
    }

    #[test]
    fn a_v5_real_transaction_keeps_its_txid() {
        let (id, _, _, _, bytes) = real().into_iter().find(|t| t.1 == 5).unwrap();
        assert_eq!(digests(&hex::encode(bytes)).unwrap().explorer_txid, id);
    }

    #[test]
    fn a_v6_transaction_is_cut_or_padded() {
        let (_, _, _, _, tx) = real().into_iter().find(|t| t.1 == 6).unwrap();
        for cut in [0, 5, 100, tx.len() - 1] {
            assert!(read_actions(&tx[..cut]).is_err(), "{cut}");
        }
        let mut long = tx.clone();
        long.push(0);
        assert_eq!(read_actions(&long).err().unwrap(), "The transaction has bytes after its last field.");
    }

    #[test]
    fn the_txid_of_a_v6_transaction_is_refused() {
        let (_, _, _, _, tx) = real().into_iter().find(|t| t.1 == 6).unwrap();
        assert_eq!(
            digests(&hex::encode(tx)).err().unwrap(),
            "The demo calculates the txid of version 5 transactions only."
        );
    }

    #[test]
    fn errors() {
        let error = |tx: &str| digests(tx).err().unwrap();
        assert_eq!(error(" "), "Type or paste a transaction in hex.");
        assert_eq!(error("zz"), "The transaction is not valid hex.");
        assert_eq!(error("050000"), "The transaction is too short: a field is not complete.");
        // A version 4 header: 0x80000004 and the Sapling version group ID.
        assert_eq!(error("0400008085202f89"), "The demo reads version 5 and version 6 transactions only.");
        assert_eq!(error(&SAMPLE[..SAMPLE.len() - 2]), "The transaction is too short: a field is not complete.");
        assert_eq!(error(&format!("{SAMPLE}00")), "The transaction has bytes after its last field.");
        // The count of transparent inputs is 1, written with 3 bytes in place of 1.
        let long_count = format!("{}fd0100{}", &SAMPLE[..40], &SAMPLE[42..]);
        assert_eq!(error(&long_count), "A count in the transaction is not in its shortest encoding.");
    }
}
