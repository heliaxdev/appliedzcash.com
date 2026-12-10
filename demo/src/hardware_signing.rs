//! Hardware signing: make the request that a Trezor signs, from a transparent PCZT (ZIP 374).
//!
//! A Trezor has transparent keys only, and it reads its own transaction format: the parameters
//! of `signTransaction` in Trezor Connect. The app keeps the PCZT. It sends these parameters to
//! the device. Then, as the Signer, it puts the signatures from the device in the PCZT.
//!
//! The demo makes the parameters. It refuses each PCZT that a Trezor cannot sign, before the
//! device receives it. The function runs in the browser and keeps no copy of the PCZT bytes: it
//! has no storage and no network call.
//!
//! The device needs two fields that are private in the pczt crate: the sighash type and the
//! BIP 32 derivation of each input. The public way to them is the feature `transparent` of the
//! crate, which puts the C library libsecp256k1 in the WASM build. Thus, the demo reads the
//! transparent bundle with a copy of its serde layout (`mirror`). The demo compares the public
//! fields of the two readings. A test compares each field with the reading of the pczt crate.

use std::collections::BTreeMap;

use wasm_bindgen::prelude::*;
use zcash_address::{ToAddress, ZcashAddress};
use zcash_protocol::consensus::NetworkType;
use zcash_protocol::PoolType;

use crate::offline_signing;

/// The version group ID of each version 5 transaction.
const V5_VERSION_GROUP_ID: u32 = 0x26A7_270A;

/// The sighash type that a Trezor uses for each transparent input.
const SIGHASH_ALL: u8 = 0x01;

/// The bit of a hardened index in a BIP 32 path.
const HARDENED: u32 = 0x8000_0000;

/// A copy of the serde layout of the Global fields and the transparent bundle of pczt 0.10.0.
/// The PCZT encoding is postcard, which has no field names. Thus, each field is in the order of
/// its encoding. The bundles of the shielded pools come after the transparent bundle, so the
/// copy stops there.
mod mirror {
    use std::collections::BTreeMap;

    use serde::Deserialize;
    use serde_with::serde_as;

    #[derive(Deserialize)]
    #[cfg_attr(test, derive(serde::Serialize))]
    #[allow(dead_code)]
    pub(super) struct Global {
        tx_version: u32,
        version_group_id: u32,
        consensus_branch_id: u32,
        fallback_lock_time: Option<u32>,
        expiry_height: u32,
        coin_type: u32,
        tx_modifiable: u8,
        proprietary: BTreeMap<String, Vec<u8>>,
    }

    #[derive(Clone, Debug, PartialEq, Deserialize)]
    #[cfg_attr(test, derive(serde::Serialize))]
    pub(super) struct Derivation {
        pub(super) seed_fingerprint: [u8; 32],
        pub(super) derivation_path: Vec<u32>,
    }

    #[serde_as]
    #[derive(Deserialize)]
    #[cfg_attr(test, derive(serde::Serialize))]
    #[allow(dead_code)]
    pub(super) struct Input {
        pub(super) prevout_txid: [u8; 32],
        pub(super) prevout_index: u32,
        pub(super) sequence: Option<u32>,
        pub(super) required_time_lock_time: Option<u32>,
        pub(super) required_height_lock_time: Option<u32>,
        pub(super) script_sig: Option<Vec<u8>>,
        pub(super) value: u64,
        pub(super) script_pubkey: Vec<u8>,
        pub(super) redeem_script: Option<Vec<u8>>,
        #[serde_as(as = "BTreeMap<[_; 33], _>")]
        pub(super) partial_signatures: BTreeMap<[u8; 33], Vec<u8>>,
        pub(super) sighash_type: u8,
        #[serde_as(as = "BTreeMap<[_; 33], _>")]
        pub(super) bip32_derivation: BTreeMap<[u8; 33], Derivation>,
        pub(super) ripemd160_preimages: BTreeMap<[u8; 20], Vec<u8>>,
        pub(super) sha256_preimages: BTreeMap<[u8; 32], Vec<u8>>,
        pub(super) hash160_preimages: BTreeMap<[u8; 20], Vec<u8>>,
        pub(super) hash256_preimages: BTreeMap<[u8; 32], Vec<u8>>,
        pub(super) proprietary: BTreeMap<String, Vec<u8>>,
    }

    #[serde_as]
    #[derive(Deserialize)]
    #[cfg_attr(test, derive(serde::Serialize))]
    #[allow(dead_code)]
    pub(super) struct Output {
        pub(super) value: u64,
        pub(super) script_pubkey: Vec<u8>,
        pub(super) redeem_script: Option<Vec<u8>>,
        #[serde_as(as = "BTreeMap<[_; 33], _>")]
        pub(super) bip32_derivation: BTreeMap<[u8; 33], Derivation>,
        pub(super) user_address: Option<String>,
        pub(super) proprietary: BTreeMap<String, Vec<u8>>,
    }

    #[derive(Default, Deserialize)]
    #[cfg_attr(test, derive(serde::Serialize))]
    pub(super) struct Bundle {
        pub(super) inputs: Vec<Input>,
        pub(super) outputs: Vec<Output>,
    }
}

/// The request for one PCZT. `params` is the JSON text of the parameters of `signTransaction`
/// in Trezor Connect. The other fields are for the rows of a page. The input lists are parallel,
/// one entry for each input. The output lists are parallel, one entry for each output. An output
/// kind is `payment` or `change`. The target of a payment is its address. The target of a
/// change output is its path: the device makes the address from the path. Amounts and the fee
/// are in zatoshis.
#[wasm_bindgen(getter_with_clone)]
pub struct TrezorRequest {
    pub coin: String,
    pub params: String,
    pub fee: String,
    pub input_paths: Vec<String>,
    pub input_coins: Vec<String>,
    pub input_amounts: Vec<String>,
    pub output_kinds: Vec<String>,
    pub output_targets: Vec<String>,
    pub output_amounts: Vec<String>,
}

/// Makes the Trezor request for the PCZT bytes in `bytes`.
#[wasm_bindgen]
pub fn trezor_request(bytes: &[u8]) -> Result<TrezorRequest, JsError> {
    request(bytes).map_err(|error| JsError::new(&error))
}

fn request(bytes: &[u8]) -> Result<TrezorRequest, String> {
    let pczt = offline_signing::parse(bytes)?;
    for (pool, name) in [(PoolType::SAPLING, "Sapling"), (PoolType::ORCHARD, "Orchard"), (PoolType::IRONWOOD, "Ironwood")] {
        if pczt.has_data_in_pool(pool) {
            return Err(format!("This PCZT has {name} data. A Trezor has no shielded keys. Thus, it signs transparent transactions only."));
        }
    }
    let global = pczt.global();
    if *global.tx_version() != 5 {
        return Err(format!("This PCZT is for a version {} transaction. A Trezor signs version 5 transactions only.", global.tx_version()));
    }
    if *global.version_group_id() != V5_VERSION_GROUP_ID {
        return Err(format!("The version group ID of this PCZT is {:#010x}. The version group ID of version 5 is {V5_VERSION_GROUP_ID:#010x}.", global.version_group_id()));
    }
    let coin_type = *global.coin_type();
    let (coin, network) = match coin_type {
        133 => ("zec", NetworkType::Main),
        1 => ("taz", NetworkType::Test),
        other => return Err(format!("The coin type of this PCZT is {other}. The demo uses coin type 133 (Mainnet) or 1 (Testnet).")),
    };
    let bundle = transparent_bundle(bytes, &pczt)?;
    if bundle.inputs.is_empty() {
        return Err("This PCZT has no transparent inputs. Thus, a Trezor has nothing to sign.".into());
    }

    let mut account = None;
    let mut inputs = Vec::new();
    let mut total_in: u64 = 0;
    let mut request = TrezorRequest {
        coin: coin.into(),
        params: String::new(),
        fee: String::new(),
        input_paths: Vec::new(),
        input_coins: Vec::new(),
        input_amounts: Vec::new(),
        output_kinds: Vec::new(),
        output_targets: Vec::new(),
        output_amounts: Vec::new(),
    };
    for (i, input) in bundle.inputs.iter().enumerate() {
        let label = format!("input {i}");
        if input.sighash_type != SIGHASH_ALL {
            return Err(format!("The sighash type of {label} is {:#04x}. A Trezor signs with SIGHASH_ALL (0x01) only.", input.sighash_type));
        }
        if input.required_time_lock_time.is_some() || input.required_height_lock_time.is_some() {
            return Err(format!("There is a required lock time for {label}. The demo accepts inputs with no required lock time only."));
        }
        let path = key_path(&label, &input.bip32_derivation, &input.script_pubkey, coin_type, &mut account)?;
        // The display form of a txid has its bytes in reverse order.
        let mut txid = input.prevout_txid;
        txid.reverse();
        let txid = hex::encode(txid);
        let sequence = input.sequence.map(|sequence| format!(", \"sequence\": {sequence}")).unwrap_or_default();
        inputs.push(format!(
            "    {{ \"address_n\": \"{path}\", \"prev_hash\": \"{txid}\", \"prev_index\": {}, \"amount\": \"{}\"{sequence}, \"script_type\": \"SPENDADDRESS\" }}",
            input.prevout_index, input.value
        ));
        total_in = total_in.checked_add(input.value).ok_or("The sum of the input values is too large.")?;
        request.input_coins.push(format!("{txid}:{}", input.prevout_index));
        request.input_amounts.push(input.value.to_string());
        request.input_paths.push(path);
    }

    let mut outputs = Vec::new();
    let mut total_out: u64 = 0;
    for (i, output) in bundle.outputs.iter().enumerate() {
        let label = format!("output {i}");
        let (kind, target, field) = if output.bip32_derivation.is_empty() {
            let address = if let Some(hash) = p2pkh_hash(&output.script_pubkey) {
                ZcashAddress::from_transparent_p2pkh(network, hash)
            } else if let Some(hash) = p2sh_hash(&output.script_pubkey) {
                ZcashAddress::from_transparent_p2sh(network, hash)
            } else {
                return Err(format!("The script of {label} has no transparent address. A Trezor signs payments to P2PKH and P2SH addresses only."));
            };
            let address = address.encode();
            ("payment", address.clone(), format!("\"address\": \"{address}\""))
        } else {
            let path = key_path(&label, &output.bip32_derivation, &output.script_pubkey, coin_type, &mut account)?;
            ("change", path.clone(), format!("\"address_n\": \"{path}\""))
        };
        outputs.push(format!("    {{ {field}, \"amount\": \"{}\", \"script_type\": \"PAYTOADDRESS\" }}", output.value));
        total_out = total_out.checked_add(output.value).ok_or("The sum of the output values is too large.")?;
        request.output_kinds.push(kind.into());
        request.output_targets.push(target);
        request.output_amounts.push(output.value.to_string());
    }
    let fee = total_in
        .checked_sub(total_out)
        .ok_or("The sum of the output values is larger than the sum of the input values.")?;
    request.fee = fee.to_string();

    // The parameters give the version, the version group ID and the branch ID from the PCZT.
    // Without them, Trezor Connect uses its own values. Its branch ID is a constant of the
    // release, so it can be out of date after a network upgrade.
    request.params = format!(
        "{{\n  \"coin\": \"{coin}\",\n  \"version\": 5,\n  \"versionGroupId\": {},\n  \"branchId\": {},\n  \"locktime\": {},\n  \"expiry\": {},\n  \"inputs\": [\n{}\n  ],\n  \"outputs\": [\n{}\n  ]\n}}",
        global.version_group_id(),
        global.consensus_branch_id(),
        global.fallback_lock_time().unwrap_or(0),
        global.expiry_height(),
        inputs.join(",\n"),
        outputs.join(",\n"),
    );
    Ok(request)
}

/// Reads the transparent bundle of the PCZT bytes with the mirror. `pczt` is the reading of the
/// same bytes by the pczt crate. The function compares the public fields of the two readings.
fn transparent_bundle(bytes: &[u8], pczt: &pczt::Pczt) -> Result<mirror::Bundle, String> {
    const UNKNOWN: &str = "The transparent fields of this PCZT have an unknown layout.";
    // The parse accepted the header, so bytes 4 to 8 hold the encoding version.
    let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let body = &bytes[8..];
    // In encoding version 2, an empty transparent bundle is absent.
    let bundle = match version {
        1 => postcard::take_from_bytes::<(mirror::Global, mirror::Bundle)>(body).map(|((_, bundle), _)| bundle),
        _ => postcard::take_from_bytes::<(mirror::Global, Option<mirror::Bundle>)>(body)
            .map(|((_, bundle), _)| bundle.unwrap_or_default()),
    }
    .map_err(|_| UNKNOWN.to_string())?;
    let raw = pczt.transparent();
    let same_inputs = bundle.inputs.len() == raw.inputs().len()
        && bundle.inputs.iter().zip(raw.inputs()).all(|(input, raw)| {
            input.prevout_txid == *raw.prevout_txid()
                && input.prevout_index == *raw.prevout_index()
                && input.sequence == *raw.sequence()
                && input.value == *raw.value()
                && input.script_pubkey == *raw.script_pubkey()
                && input.proprietary == *raw.proprietary()
        });
    let same_outputs = bundle.outputs.len() == raw.outputs().len()
        && bundle.outputs.iter().zip(raw.outputs()).all(|(output, raw)| {
            output.value == *raw.value()
                && output.script_pubkey == *raw.script_pubkey()
                && output.user_address == *raw.user_address()
                && output.proprietary == *raw.proprietary()
        });
    if !(same_inputs && same_outputs) {
        return Err(UNKNOWN.into());
    }
    Ok(bundle)
}

/// The path of the one key of an input or a change output, as text. The function checks that
/// the script pays that key. It also checks that the path is a BIP 44 path with the coin type of
/// the PCZT, and with the account of the other keys of the request. The device does not check
/// the seed fingerprint of a derivation, so the function ignores it.
fn key_path(
    label: &str,
    derivations: &BTreeMap<[u8; 33], mirror::Derivation>,
    script: &[u8],
    coin_type: u32,
    account: &mut Option<u32>,
) -> Result<String, String> {
    let mut entries = derivations.iter();
    let (Some((key, derivation)), None) = (entries.next(), entries.next()) else {
        return Err(format!("There are {} BIP 32 derivations for {label}. A Trezor signs with the key at one path.", derivations.len()));
    };
    let hash = p2pkh_hash(script)
        .ok_or_else(|| format!("A Trezor signs P2PKH scripts only. The script of {label} has a different type."))?;
    if hash != hash160(key) {
        return Err(format!("The script of {label} is for a different key. The key of its BIP 32 derivation is incorrect."));
    }
    let path = &derivation.derivation_path;
    let text = path_text(path);
    let [purpose, coin, path_account, change, index] = path[..] else {
        return Err(shape_error(label, &text, coin_type));
    };
    if purpose != 44 | HARDENED || path_account & HARDENED == 0 || change > 1 || index & HARDENED != 0 {
        return Err(shape_error(label, &text, coin_type));
    }
    if coin != coin_type | HARDENED {
        return Err(format!("The path of {label} is {text}. Its coin type is different from the coin type of the PCZT, {coin_type}."));
    }
    match *account {
        Some(first) if first != path_account => Err(format!(
            "The path of {label} is {text}. The demo puts the keys of one account in each request. The first key is in account {}'.",
            first & !HARDENED
        )),
        _ => {
            *account = Some(path_account);
            Ok(text)
        }
    }
}

fn shape_error(label: &str, text: &str, coin_type: u32) -> String {
    format!("The path of {label} is {text}. A Trezor uses paths m/44'/{coin_type}'/account'/change/index, with change 0 or 1.")
}

/// A BIP 32 path as text, for example m/44'/133'/0'/0/2.
fn path_text(path: &[u32]) -> String {
    let mut text = String::from("m");
    for index in path {
        if index & HARDENED == 0 {
            text.push_str(&format!("/{index}"));
        } else {
            text.push_str(&format!("/{}'", index & !HARDENED));
        }
    }
    text
}

/// RIPEMD-160 of SHA-256 of `bytes`.
fn hash160(bytes: &[u8]) -> [u8; 20] {
    use ripemd::{Digest, Ripemd160};
    Ripemd160::digest(sha2::Sha256::digest(bytes)).into()
}

/// The key hash of a P2PKH script: OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG.
fn p2pkh_hash(script: &[u8]) -> Option<[u8; 20]> {
    match script {
        [0x76, 0xa9, 0x14, hash @ .., 0x88, 0xac] => hash.try_into().ok(),
        _ => None,
    }
}

/// The script hash of a P2SH script: OP_HASH160 <20 bytes> OP_EQUAL.
fn p2sh_hash(script: &[u8]) -> Option<[u8; 20]> {
    match script {
        [0xa9, 0x14, hash @ .., 0x87] => hash.try_into().ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pczt::roles::{creator::Creator, updater::Updater, verifier::Verifier};
    use secp256k1::{PublicKey, SecretKey};
    use zcash_primitives::transaction::{builder::PcztParts, TxVersion};
    use zcash_protocol::consensus::{BranchId, MainNetwork, Parameters, TestNetwork};
    use zcash_protocol::value::Zatoshis;
    use zcash_transparent::address::TransparentAddress;
    use zcash_transparent::builder::TransparentBuilder;
    use zcash_transparent::bundle::{OutPoint, TxOut};
    use zcash_transparent::pczt::Bip32Derivation;

    const H: u32 = HARDENED;
    const FINGERPRINT: [u8; 32] = [9; 32];

    fn public_key(n: u8) -> PublicKey {
        PublicKey::from_secret_key(&SecretKey::from_secret_bytes([n; 32]).unwrap())
    }

    fn key(n: u8) -> [u8; 33] {
        public_key(n).serialize()
    }

    fn p2pkh(n: u8) -> TransparentAddress {
        TransparentAddress::PublicKeyHash(hash160(&key(n)))
    }

    fn path(coin: u32, account: u32, change: u32, index: u32) -> Vec<u32> {
        vec![44 | H, coin | H, account | H, change, index]
    }

    /// The txid of the coin of input `n`: the bytes n, n + 1, ..., so that the reverse order of
    /// the display form is visible.
    fn txid(n: u8) -> [u8; 32] {
        std::array::from_fn(|i| n.wrapping_add(i as u8))
    }

    /// One input: the key of the coin, the path of its derivation (if any) and the value.
    struct In(u8, Option<Vec<u32>>, u64);

    enum Pay {
        /// A payment to the P2PKH address of a key.
        Key(u8),
        /// A change output to the P2PKH address of a key, with a derivation at a path.
        Change(u8, Vec<u32>),
        /// A payment to a P2SH address.
        Script([u8; 20]),
        /// An OP_RETURN output.
        Data,
    }

    /// A transparent PCZT with the inputs and outputs given, after the Updater added the
    /// derivations.
    fn build<P: Parameters>(params: P, tx: TxVersion, branch: BranchId, inputs: &[In], outputs: &[(Pay, u64)]) -> pczt::Pczt {
        let mut builder = TransparentBuilder::empty();
        for (i, In(n, _, value)) in inputs.iter().enumerate() {
            let coin = TxOut::new(Zatoshis::from_u64(*value).unwrap(), p2pkh(*n).script().into());
            builder.add_p2pkh_input(public_key(*n), OutPoint::new(txid(*n), i as u32), coin).unwrap();
        }
        for (pay, value) in outputs {
            let value = Zatoshis::from_u64(*value).unwrap();
            match pay {
                Pay::Key(n) | Pay::Change(n, _) => builder.add_output(&p2pkh(*n), value).unwrap(),
                Pay::Script(hash) => builder.add_output(&TransparentAddress::ScriptHash(*hash), value).unwrap(),
                Pay::Data => builder.add_null_data_output(b"data").unwrap(),
            }
        }
        let parts = PcztParts {
            params,
            version: tx,
            consensus_branch_id: branch,
            lock_time: 0,
            expiry_height: 3_000_000.into(),
            transparent: builder.build_for_pczt(),
            sapling: None,
            orchard: None,
            ironwood: None,
        };
        let pczt = Creator::build_from_parts(parts).unwrap();
        Updater::new(pczt)
            .update_transparent_with(|mut updater| {
                for (i, In(n, path, _)) in inputs.iter().enumerate() {
                    if let Some(path) = path {
                        let derivation = Bip32Derivation::parse(FINGERPRINT, path.clone()).unwrap();
                        updater.update_input_with(i, |mut input| {
                            input.set_bip32_derivation(key(*n), derivation);
                            Ok(())
                        })?;
                    }
                }
                for (i, (pay, _)) in outputs.iter().enumerate() {
                    if let Pay::Change(n, path) = pay {
                        let derivation = Bip32Derivation::parse(FINGERPRINT, path.clone()).unwrap();
                        updater.update_output_with(i, |mut output| {
                            output.set_bip32_derivation(key(*n), derivation);
                            Ok(())
                        })?;
                    }
                }
                Ok(())
            })
            .unwrap()
            .finish()
    }

    fn main_v5(inputs: &[In], outputs: &[(Pay, u64)]) -> Vec<u8> {
        build(MainNetwork, TxVersion::V5, BranchId::Nu6_2, inputs, outputs).serialize().unwrap()
    }

    /// One coin of 100,000 at m/44'/133'/0'/0/0: 60,000 to the key 2, 39,000 back to the
    /// account as change, and a fee of 1,000.
    fn payment_with_change() -> Vec<u8> {
        main_v5(
            &[In(1, Some(path(133, 0, 0, 0)), 100_000)],
            &[(Pay::Key(2), 60_000), (Pay::Change(3, path(133, 0, 1, 0)), 39_000)],
        )
    }

    fn error(bytes: &[u8]) -> String {
        request(bytes).err().expect("the request must fail")
    }

    #[test]
    fn a_payment_with_change() {
        let request = request(&payment_with_change()).unwrap();
        let address = ZcashAddress::from_transparent_p2pkh(NetworkType::Main, hash160(&key(2))).encode();
        assert!(address.starts_with("t1"));
        let txid: String = (0..32u8).rev().map(|i| format!("{:02x}", 1 + i)).collect();
        let branch = u32::from(BranchId::Nu6_2);
        let expected = format!(
            r#"{{
  "coin": "zec",
  "version": 5,
  "versionGroupId": 648488714,
  "branchId": {branch},
  "locktime": 0,
  "expiry": 3000000,
  "inputs": [
    {{ "address_n": "m/44'/133'/0'/0/0", "prev_hash": "{txid}", "prev_index": 0, "amount": "100000", "script_type": "SPENDADDRESS" }}
  ],
  "outputs": [
    {{ "address": "{address}", "amount": "60000", "script_type": "PAYTOADDRESS" }},
    {{ "address_n": "m/44'/133'/0'/1/0", "amount": "39000", "script_type": "PAYTOADDRESS" }}
  ]
}}"#
        );
        assert_eq!(request.params, expected);
        assert_eq!(request.coin, "zec");
        assert_eq!(request.fee, "1000");
        assert_eq!(request.input_paths, ["m/44'/133'/0'/0/0"]);
        assert_eq!(request.input_coins, [format!("{txid}:0")]);
        assert_eq!(request.input_amounts, ["100000"]);
        assert_eq!(request.output_kinds, ["payment", "change"]);
        assert_eq!(request.output_targets, [address.as_str(), "m/44'/133'/0'/1/0"]);
        assert_eq!(request.output_amounts, ["60000", "39000"]);
    }

    #[test]
    fn a_testnet_pczt_is_for_the_coin_taz() {
        let bytes = build(TestNetwork, TxVersion::V5, BranchId::Nu6_2, &[In(1, Some(path(1, 0, 0, 4)), 50_000)], &[(Pay::Key(2), 49_000)])
            .serialize()
            .unwrap();
        let request = request(&bytes).unwrap();
        assert_eq!(request.coin, "taz");
        assert_eq!(request.input_paths, ["m/44'/1'/0'/0/4"]);
        assert!(request.output_targets[0].starts_with("tm"), "{}", request.output_targets[0]);
        assert!(request.params.contains("\"coin\": \"taz\""));
    }

    #[test]
    fn a_p2sh_payment_shows_its_address() {
        let request = request(&main_v5(&[In(1, Some(path(133, 0, 0, 0)), 10_000)], &[(Pay::Script([7; 20]), 9_000)])).unwrap();
        assert!(request.output_targets[0].starts_with("t3"), "{}", request.output_targets[0]);
        assert_eq!(request.output_kinds, ["payment"]);
    }

    #[test]
    fn two_inputs_of_one_account() {
        let bytes = main_v5(
            &[In(1, Some(path(133, 2, 0, 0)), 10_000), In(4, Some(path(133, 2, 1, 7)), 20_000)],
            &[(Pay::Key(2), 29_000)],
        );
        let request = request(&bytes).unwrap();
        assert_eq!(request.input_paths, ["m/44'/133'/2'/0/0", "m/44'/133'/2'/1/7"]);
        assert_eq!(request.input_coins[1].split(':').nth(1), Some("1"));
        assert_eq!(request.fee, "1000");
    }

    /// The mirror reads the same values as the transparent Verifier of the pczt crate, in each
    /// encoding version. The PCZT has preimages, proprietary entries and a user address, so that
    /// the mirror must read each field of the bundle in its place.
    #[test]
    fn the_mirror_reads_what_the_pczt_crate_reads() {
        let pczt = Updater::new(build(
            MainNetwork,
            TxVersion::V5,
            BranchId::Nu6_2,
            &[In(1, Some(path(133, 0, 0, 0)), 100_000), In(4, Some(path(133, 0, 0, 1)), 5_000)],
            &[(Pay::Key(2), 60_000), (Pay::Change(3, path(133, 0, 1, 0)), 44_000)],
        ))
        .update_transparent_with(|mut updater| {
            updater.update_input_with(0, |mut input| {
                input.set_hash160_preimage(key(1).to_vec());
                input.set_sha256_preimage(b"sha".to_vec());
                input.set_proprietary("demo.key".into(), vec![1, 2, 3]);
                Ok(())
            })?;
            updater.update_output_with(0, |mut output| {
                output.set_user_address("an address of the user".into());
                output.set_proprietary("demo.out".into(), vec![4]);
                Ok(())
            })
        })
        .unwrap()
        .finish();

        let mut expected_inputs = Vec::new();
        let mut expected_outputs = Vec::new();
        Verifier::new(pczt.clone())
            .with_transparent::<core::convert::Infallible, _>(|bundle| {
                let derivations = |map: &BTreeMap<[u8; 33], Bip32Derivation>| -> Vec<([u8; 33], [u8; 32], Vec<u32>)> {
                    map.iter()
                        .map(|(key, d)| (*key, *d.seed_fingerprint(), d.derivation_path().iter().map(|c| c.0).collect()))
                        .collect()
                };
                for input in bundle.inputs() {
                    expected_inputs.push((input.sighash_type().encode(), derivations(input.bip32_derivation()), input.hash160_preimages().len()));
                }
                for output in bundle.outputs() {
                    expected_outputs.push(derivations(output.bip32_derivation()));
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(expected_inputs.len(), 2);

        let v1 = pczt.clone().serialize().unwrap();
        let v2 = pczt::v2::Pczt::try_from(pczt).unwrap().serialize();
        for (version, bytes) in [(1, v1), (2, v2)] {
            assert_eq!(u32::from_le_bytes(bytes[4..8].try_into().unwrap()), version);
            let parsed = pczt::Pczt::parse(&bytes).unwrap();
            let bundle = transparent_bundle(&bytes, &parsed).unwrap();
            let derivations = |map: &BTreeMap<[u8; 33], mirror::Derivation>| -> Vec<([u8; 33], [u8; 32], Vec<u32>)> {
                map.iter().map(|(key, d)| (*key, d.seed_fingerprint, d.derivation_path.clone())).collect()
            };
            let inputs: Vec<_> = bundle
                .inputs
                .iter()
                .map(|input| (input.sighash_type, derivations(&input.bip32_derivation), input.hash160_preimages.len()))
                .collect();
            let outputs: Vec<_> = bundle.outputs.iter().map(|output| derivations(&output.bip32_derivation)).collect();
            assert_eq!(inputs, expected_inputs, "encoding version {version}");
            assert_eq!(outputs, expected_outputs, "encoding version {version}");
            let request = request(&bytes).unwrap();
            assert_eq!(request.fee, "1000", "encoding version {version}");
        }
    }

    /// The PCZT bytes after `change` edits the mirror of the transparent bundle. The edits make
    /// PCZTs that the public roles of the crate do not make.
    fn rewrite(bytes: &[u8], change: impl FnOnce(&mut mirror::Bundle)) -> Vec<u8> {
        assert_eq!(&bytes[4..8], &1u32.to_le_bytes(), "the function rewrites encoding version 1");
        let ((global, mut bundle), rest) = postcard::take_from_bytes::<(mirror::Global, mirror::Bundle)>(&bytes[8..]).unwrap();
        change(&mut bundle);
        let mut out = bytes[..8].to_vec();
        out.extend(postcard::to_allocvec(&(global, bundle)).unwrap());
        out.extend_from_slice(rest);
        out
    }

    #[test]
    fn the_rewrite_without_a_change_gives_the_same_bytes() {
        let bytes = payment_with_change();
        assert_eq!(rewrite(&bytes, |_| {}), bytes);
    }

    #[test]
    fn a_shielded_pczt_is_refused() {
        use crate::offline_signing::tests::shielded_bytes;
        assert_eq!(
            error(&shielded_bytes(false)),
            "This PCZT has Orchard data. A Trezor has no shielded keys. Thus, it signs transparent transactions only."
        );
        assert_eq!(
            error(&shielded_bytes(true)),
            "This PCZT has Ironwood data. A Trezor has no shielded keys. Thus, it signs transparent transactions only."
        );
    }

    #[test]
    fn a_version_6_pczt_is_refused() {
        let bytes = build(MainNetwork, TxVersion::V6, BranchId::Nu6_3, &[In(1, Some(path(133, 0, 0, 0)), 10_000)], &[(Pay::Key(2), 9_000)])
            .serialize()
            .unwrap();
        assert_eq!(error(&bytes), "This PCZT is for a version 6 transaction. A Trezor signs version 5 transactions only.");
    }

    #[test]
    fn an_unknown_coin_type_is_refused() {
        let bytes = Creator::new(u32::from(BranchId::Nu5), 2_000_000, 5, Some([0; 32]), Some([0; 32]))
            .unwrap()
            .build()
            .unwrap()
            .serialize()
            .unwrap();
        assert_eq!(error(&bytes), "The coin type of this PCZT is 5. The demo uses coin type 133 (Mainnet) or 1 (Testnet).");
    }

    #[test]
    fn a_pczt_with_no_inputs_is_refused() {
        let bytes = Creator::new(u32::from(BranchId::Nu5), 2_000_000, 133, Some([0; 32]), Some([0; 32]))
            .unwrap()
            .build()
            .unwrap()
            .serialize()
            .unwrap();
        assert_eq!(error(&bytes), "This PCZT has no transparent inputs. Thus, a Trezor has nothing to sign.");
    }

    #[test]
    fn errors_of_the_parse_are_the_errors_of_the_reader() {
        assert_eq!(error(&[]), "The PCZT bytes are empty. Give the bytes of a PCZT.");
        assert_eq!(error(b"PCZT\x01"), "The PCZT bytes are too short.");
    }

    #[test]
    fn a_sighash_type_other_than_all_is_refused() {
        let bytes = rewrite(&payment_with_change(), |bundle| bundle.inputs[0].sighash_type = 0x81);
        assert_eq!(error(&bytes), "The sighash type of input 0 is 0x81. A Trezor signs with SIGHASH_ALL (0x01) only.");
    }

    #[test]
    fn a_required_lock_time_is_refused() {
        let bytes = rewrite(&payment_with_change(), |bundle| bundle.inputs[0].required_height_lock_time = Some(100));
        assert_eq!(error(&bytes), "There is a required lock time for input 0. The demo accepts inputs with no required lock time only.");
    }

    #[test]
    fn an_input_needs_one_derivation() {
        let bytes = main_v5(&[In(1, None, 10_000)], &[(Pay::Key(2), 9_000)]);
        assert_eq!(error(&bytes), "There are 0 BIP 32 derivations for input 0. A Trezor signs with the key at one path.");
        let bytes = rewrite(&payment_with_change(), |bundle| {
            let derivation = bundle.inputs[0].bip32_derivation.values().next().unwrap().clone();
            bundle.inputs[0].bip32_derivation.insert(key(5), derivation);
        });
        assert_eq!(error(&bytes), "There are 2 BIP 32 derivations for input 0. A Trezor signs with the key at one path.");
    }

    #[test]
    fn a_derivation_for_a_different_key_is_refused() {
        let bytes = rewrite(&payment_with_change(), |bundle| {
            let derivation = bundle.inputs[0].bip32_derivation.pop_first().unwrap().1;
            bundle.inputs[0].bip32_derivation.insert(key(5), derivation);
        });
        assert_eq!(error(&bytes), "The script of input 0 is for a different key. The key of its BIP 32 derivation is incorrect.");
    }

    #[test]
    fn a_coin_with_a_p2sh_script_is_refused() {
        let bytes = rewrite(&payment_with_change(), |bundle| {
            bundle.inputs[0].script_pubkey = [&[0xa9, 0x14][..], &[7; 20], &[0x87]].concat();
        });
        assert_eq!(error(&bytes), "A Trezor signs P2PKH scripts only. The script of input 0 has a different type.");
    }

    #[test]
    fn a_path_of_a_different_coin_type_is_refused() {
        let bytes = main_v5(&[In(1, Some(path(1, 0, 0, 0)), 10_000)], &[(Pay::Key(2), 9_000)]);
        assert_eq!(
            error(&bytes),
            "The path of input 0 is m/44'/1'/0'/0/0. Its coin type is different from the coin type of the PCZT, 133."
        );
    }

    #[test]
    fn a_path_of_a_different_shape_is_refused() {
        let shape = "A Trezor uses paths m/44'/133'/account'/change/index, with change 0 or 1.";
        let bytes = main_v5(&[In(1, Some(path(133, 0, 2, 0)), 10_000)], &[(Pay::Key(2), 9_000)]);
        assert_eq!(error(&bytes), format!("The path of input 0 is m/44'/133'/0'/2/0. {shape}"));
        let bytes = main_v5(&[In(1, Some(vec![44 | H, 133 | H, H, 0]), 10_000)], &[(Pay::Key(2), 9_000)]);
        assert_eq!(error(&bytes), format!("The path of input 0 is m/44'/133'/0'/0. {shape}"));
        let bytes = main_v5(&[In(1, Some(vec![49 | H, 133 | H, H, 0, 0]), 10_000)], &[(Pay::Key(2), 9_000)]);
        assert_eq!(error(&bytes), format!("The path of input 0 is m/49'/133'/0'/0/0. {shape}"));
    }

    #[test]
    fn keys_of_two_accounts_are_refused() {
        let bytes = main_v5(
            &[In(1, Some(path(133, 0, 0, 0)), 10_000), In(4, Some(path(133, 1, 0, 0)), 10_000)],
            &[(Pay::Key(2), 19_000)],
        );
        assert_eq!(
            error(&bytes),
            "The path of input 1 is m/44'/133'/1'/0/0. The demo puts the keys of one account in each request. The first key is in account 0'."
        );
        let bytes = main_v5(&[In(1, Some(path(133, 0, 0, 0)), 10_000)], &[(Pay::Change(3, path(133, 3, 1, 0)), 9_000)]);
        assert_eq!(
            error(&bytes),
            "The path of output 0 is m/44'/133'/3'/1/0. The demo puts the keys of one account in each request. The first key is in account 0'."
        );
    }

    #[test]
    fn an_output_with_no_address_is_refused() {
        let bytes = main_v5(&[In(1, Some(path(133, 0, 0, 0)), 10_000)], &[(Pay::Key(2), 9_000), (Pay::Data, 0)]);
        assert_eq!(
            error(&bytes),
            "The script of output 1 has no transparent address. A Trezor signs payments to P2PKH and P2SH addresses only."
        );
    }

    #[test]
    fn outputs_larger_than_the_inputs_are_refused() {
        let bytes = main_v5(&[In(1, Some(path(133, 0, 0, 0)), 10_000)], &[(Pay::Key(2), 10_001)]);
        assert_eq!(error(&bytes), "The sum of the output values is larger than the sum of the input values.");
    }
}
