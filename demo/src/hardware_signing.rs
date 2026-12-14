//! Hardware signing: a transparent PCZT (ZIP 374), a Trezor that signs it, and the app that
//! verifies the signatures.
//!
//! A Trezor has transparent keys only, and it reads its own transaction format: the parameters
//! of `signTransaction` in Trezor Connect. The app keeps the PCZT. It sends these parameters to
//! the device, and the device gives one signature for each input.
//!
//! The demo has the two steps of the app. The first step makes the parameters. It refuses each
//! PCZT that a Trezor cannot sign, before the device receives it. The second step calculates
//! the signature hash of each input from the PCZT, and it verifies each signature of the device
//! against that hash. Thus, a device that received a changed request gives signatures that the
//! app refuses. Then the step makes the bytes of the transaction. It does not put the
//! signatures in the PCZT: the Signer of the pczt crate needs the C library libsecp256k1. The
//! functions run in the browser and keep no copy of the PCZT bytes: they have no storage and no
//! network call.
//!
//! The device needs two fields that are private in the pczt crate: the sighash type and the
//! BIP 32 derivation of each input. The public way to them is the feature `transparent` of the
//! crate, which puts libsecp256k1 in the WASM build. Thus, the demo reads the transparent bundle
//! with a copy of its serde layout (`mirror`). The demo compares the public fields of the two
//! readings. A test compares each field with the reading of the pczt crate.
//!
//! The tests compare the signature hash, the signatures and the transaction with the results of
//! the Signer, the Spend Finalizer and the Transaction Extractor of the pczt crate.

use std::collections::BTreeMap;

use k256::ecdsa::signature::hazmat::PrehashVerifier;
use k256::ecdsa::{Signature, VerifyingKey};
use wasm_bindgen::prelude::*;
use zcash_address::{ToAddress, ZcashAddress};
use zcash_protocol::consensus::NetworkType;
use zcash_protocol::PoolType;

use crate::offline_signing;
use crate::sighash::{self, empty_orchard_digest, empty_sapling_digest, p2pkh_script_sig, DEFAULT_SEQUENCE, SIGHASH_ALL};
use crate::txid;

/// The version group ID of each version 5 transaction.
const V5_VERSION_GROUP_ID: u32 = 0x26A7_270A;

/// The bit of a hardened index in a BIP 32 path.
const HARDENED: u32 = 0x8000_0000;

/// A copy of the serde layout of the Global fields and the transparent bundle of pczt 0.10.0.
/// The PCZT encoding is postcard, which has no field names. Thus, each field is in the order of
/// its encoding. The bundles of the shielded pools come after the transparent bundle, so the
/// copy stops there.
mod mirror {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Serialize};
    use serde_with::serde_as;

    #[derive(Deserialize, Serialize)]
    #[allow(dead_code)]
    pub(super) struct Global {
        tx_version: u32,
        version_group_id: u32,
        pub(super) consensus_branch_id: u32,
        fallback_lock_time: Option<u32>,
        pub(super) expiry_height: u32,
        coin_type: u32,
        tx_modifiable: u8,
        proprietary: BTreeMap<String, Vec<u8>>,
    }

    #[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
    pub(super) struct Derivation {
        pub(super) seed_fingerprint: [u8; 32],
        pub(super) derivation_path: Vec<u32>,
    }

    #[serde_as]
    #[derive(Deserialize, Serialize)]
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
    #[derive(Deserialize, Serialize)]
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

    #[derive(Default, Deserialize, Serialize)]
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

/// The transaction of a PCZT after the app verified the signatures of the device. `tx` is the
/// transaction as hex. `txid` is its txid as hex, in the byte order of block explorers.
#[wasm_bindgen(getter_with_clone)]
pub struct TrezorFinish {
    pub tx: String,
    pub txid: String,
}

/// Verifies the signatures of the device for the PCZT bytes in `bytes`, and makes the
/// transaction. `signatures` has one DER signature for each input, as hex, without the byte of
/// the sighash type: the form of `signatures` in the result of Trezor Connect.
#[wasm_bindgen]
pub fn finish_with_trezor_signatures(bytes: &[u8], signatures: Vec<String>) -> Result<TrezorFinish, JsError> {
    finish(bytes, &signatures).map_err(|error| JsError::new(&error))
}

/// A sample PCZT for the demo page, as hex. It is for Testnet with the consensus branch ID of
/// NU8, and its coin is not on the chain. It spends one coin of the simulated device at m/44'/1'/0'/0/0.
#[wasm_bindgen]
pub fn trezor_sample_pczt() -> String {
    SAMPLE_PCZT.to_string()
}

/// The sample PCZT: one coin of 100,000 zatoshis, a payment of 60,000, a change output of
/// 39,000 at m/44'/1'/0'/1/0 and a fee of 1,000. The branch ID is 0x42E13092 (NU8), and the
/// expiry height is 6,000,000. A test makes the same bytes with the builder.
const SAMPLE_PCZT: &str = "50435a5401000000058ace9cb50292e18497040100809bee02010000010102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f200000000000a08d061976a914a579388225827d9f2fe9014add644487808c695d88ac00000101030e669acac1f280d1ddf441cd2ba5e97417bf2689e4bbec86df4f831bf9f7ffd0dd2e6c296e71cb0af0599d83f3d9228d3205150932fcbbd827881f5ffd387f0705ac80808008818080800880808080080000000001a579388225827d9f2fe9014add644487808c695d21030e669acac1f280d1ddf441cd2ba5e97417bf2689e4bbec86df4f831bf9f7ffd0000002e0d4031976a914833af1a25e63456bf032ba032cc2788122f44d5288ac00000000d8b0021976a9143d3cca567e00a04819742b21a696a67da796498b88ac000102f015dc890796a0af8f31bfb2dd8cc3404662d2c289ffa45ed27bc4b27512b426dd2e6c296e71cb0af0599d83f3d9228d3205150932fcbbd827881f5ffd387f0705ac80808008818080800880808080080100000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000003000000000000000000000000000000000000000000000000000000000000000000000000";

/// The sample PCZT for the keys of a different device, as hex. `public_key` and `chain_code`
/// are the hex of the public key and the chain code of the account m/44'/1'/0' of that device,
/// as the call `getPublicKey` of Trezor Connect gives them.
///
/// The function puts the keys of the device at m/44'/1'/0'/0/0 and m/44'/1'/0'/1/0 in place of
/// the keys of the simulated device. The payment address stays. The device does not give the
/// ZIP 32 fingerprint of its seed. Thus, the fingerprint of each derivation is 32 zero bytes.
#[wasm_bindgen]
pub fn trezor_sample_pczt_for_account(public_key: &str, chain_code: &str) -> Result<String, JsError> {
    sample_for_account(public_key, chain_code).map_err(|error| JsError::new(&error))
}

/// The public keys in the sample PCZT: the key of the coin and the key of the change output.
const SAMPLE_COIN_KEY: &str = "030e669acac1f280d1ddf441cd2ba5e97417bf2689e4bbec86df4f831bf9f7ffd0";
const SAMPLE_CHANGE_KEY: &str = "02f015dc890796a0af8f31bfb2dd8cc3404662d2c289ffa45ed27bc4b27512b426";

/// The ZIP 32 seed fingerprint in the sample PCZT.
const SAMPLE_FINGERPRINT: &str = "dd2e6c296e71cb0af0599d83f3d9228d3205150932fcbbd827881f5ffd387f07";

fn sample_for_account(public_key: &str, chain_code: &str) -> Result<String, String> {
    let (account, chain_code) = account_key(public_key, chain_code)?;
    let mut sample = SAMPLE_PCZT.to_string();
    // Each key and each hash has a fixed length in the PCZT encoding. Thus, new hex in the place
    // of old hex gives a valid PCZT.
    for (old, chain, index) in [(SAMPLE_COIN_KEY, 0, 0), (SAMPLE_CHANGE_KEY, 1, 0)] {
        let new = key_of_account(&account, &chain_code, chain, index)?;
        let old_bytes = hex::decode(old).expect("the constant is hex");
        sample = sample.replace(old, &hex::encode(new));
        sample = sample.replace(&hex::encode(hash160(&old_bytes)), &hex::encode(hash160(&new)));
    }
    Ok(sample.replace(SAMPLE_FINGERPRINT, &"00".repeat(32)))
}

/// The amount of the payment of a Testnet PCZT, in zatoshis.
const PAYMENT: u64 = 100_000;

/// The fee of a Testnet PCZT, in zatoshis: the conventional fee of ZIP 317 for a transparent
/// transaction with one input and two outputs.
const PAYMENT_FEE: u64 = 10_000;

/// The smallest change of a Testnet PCZT, in zatoshis.
const SMALLEST_CHANGE: u64 = 10_000;

/// The key of an account as text: the public key and the chain code.
fn account_key(public_key: &str, chain_code: &str) -> Result<(k256::PublicKey, [u8; 32]), String> {
    const KEY_ERROR: &str = "The public key of the account is not the hex of a compressed secp256k1 key.";
    let key: [u8; 33] = hex::decode(public_key).ok().and_then(|bytes| bytes.try_into().ok()).ok_or(KEY_ERROR)?;
    let chain_code: [u8; 32] = hex::decode(chain_code)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("The chain code of the account is not the hex of 32 bytes.")?;
    Ok((k256::PublicKey::from_sec1_bytes(&key).map_err(|_| KEY_ERROR)?, chain_code))
}

/// The compressed public key of an account at chain/index.
fn key_of_account(account: &k256::PublicKey, chain_code: &[u8; 32], chain: u32, index: u32) -> Result<[u8; 33], String> {
    let (chain_key, chain_chain_code) = child_public_key(account, chain_code, chain)?;
    let (key, _) = child_public_key(&chain_key, &chain_chain_code, index)?;
    Ok(k256::EncodedPoint::from(key).compress().as_bytes().try_into().expect("a compressed point has 33 bytes"))
}

/// The Testnet P2PKH address of a public key.
fn testnet_address(key: &[u8; 33]) -> String {
    ZcashAddress::from_transparent_p2pkh(NetworkType::Test, hash160(key)).encode()
}

/// The first Testnet addresses of an account: `count` addresses of chain 0 (m/44'/1'/0'/0/i),
/// then `count` addresses of chain 1 (m/44'/1'/0'/1/i). An app looks for the coins of a device
/// at these addresses. `public_key` and `chain_code` are the key of the account m/44'/1'/0'.
#[wasm_bindgen]
pub fn trezor_account_addresses(public_key: &str, chain_code: &str, count: u32) -> Result<Vec<String>, JsError> {
    account_addresses(public_key, chain_code, count).map_err(|error| JsError::new(&error))
}

fn account_addresses(public_key: &str, chain_code: &str, count: u32) -> Result<Vec<String>, String> {
    let (account, chain_code) = account_key(public_key, chain_code)?;
    let mut addresses = Vec::new();
    for chain in 0..2 {
        for index in 0..count {
            addresses.push(testnet_address(&key_of_account(&account, &chain_code, chain, index)?));
        }
    }
    Ok(addresses)
}

/// A PCZT that spends one coin of an account on Testnet, as hex. The coin is at
/// m/44'/1'/0'/`coin_chain`/`coin_index`. `coin_txid` is the txid of the coin as explorers show
/// it, `coin_output` is the index of its output, and `coin_value` is its value in zatoshis.
///
/// The PCZT pays 100,000 zatoshis to the address of the same account at m/44'/1'/0'/0/`pay_index`.
/// The fee is 10,000 zatoshis. The change goes to m/44'/1'/0'/1/0. `branch_id` and `expiry` are
/// the consensus branch ID and the expiry height, which an app reads from a Testnet server.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn trezor_payment_pczt(
    public_key: &str,
    chain_code: &str,
    coin_chain: u32,
    coin_index: u32,
    coin_txid: &str,
    coin_output: u32,
    coin_value: &str,
    pay_index: u32,
    branch_id: u32,
    expiry: u32,
) -> Result<String, JsError> {
    let coin = Coin { chain: coin_chain, index: coin_index, txid: coin_txid, output: coin_output, value: coin_value };
    payment_pczt(public_key, chain_code, &coin, pay_index, branch_id, expiry).map_err(|error| JsError::new(&error))
}

/// A coin of an account: its path, its outpoint and its value as text.
struct Coin<'a> {
    chain: u32,
    index: u32,
    txid: &'a str,
    output: u32,
    value: &'a str,
}

fn payment_pczt(public_key: &str, chain_code: &str, coin: &Coin, pay_index: u32, branch_id: u32, expiry: u32) -> Result<String, String> {
    let (account, chain_code) = account_key(public_key, chain_code)?;
    if coin.chain > 1 {
        return Err("The chain of the coin must be 0 or 1.".into());
    }
    let value = coin.value.parse::<u64>().ok().filter(|_| coin.value.bytes().all(|b| b.is_ascii_digit())).ok_or("The value of the coin is not a number of zatoshis.")?;
    let change = value
        .checked_sub(PAYMENT + PAYMENT_FEE)
        .filter(|change| *change >= SMALLEST_CHANGE)
        .ok_or_else(|| format!("The coin has {value} zatoshis. The demo needs a coin of {} zatoshis or more.", PAYMENT + PAYMENT_FEE + SMALLEST_CHANGE))?;
    // The display form of a txid has its bytes in reverse order.
    let mut txid: [u8; 32] = hex::decode(coin.txid).ok().and_then(|bytes| bytes.try_into().ok()).ok_or("The txid of the coin is not the hex of 32 bytes.")?;
    txid.reverse();

    // The sample PCZT gives the layout: one P2PKH input, a payment and a change output, and no
    // shielded data. The function puts the coin, the keys and the amounts in that layout.
    let sample = hex::decode(SAMPLE_PCZT).expect("the sample is hex");
    let ((mut global, mut bundle), rest) =
        postcard::take_from_bytes::<(mirror::Global, mirror::Bundle)>(&sample[8..]).expect("the sample has the layout of the copy");
    global.consensus_branch_id = branch_id;
    global.expiry_height = expiry;
    let derivation = |chain: u32, index: u32| mirror::Derivation {
        // The device does not give the ZIP 32 fingerprint of its seed.
        seed_fingerprint: [0; 32],
        derivation_path: vec![44 | HARDENED, 1 | HARDENED, HARDENED, chain, index],
    };

    let coin_key = key_of_account(&account, &chain_code, coin.chain, coin.index)?;
    let input = &mut bundle.inputs[0];
    input.prevout_txid = txid;
    input.prevout_index = coin.output;
    input.value = value;
    input.script_pubkey = sighash::p2pkh_script(&hash160(&coin_key));
    input.bip32_derivation = BTreeMap::from([(coin_key, derivation(coin.chain, coin.index))]);
    input.hash160_preimages = BTreeMap::from([(hash160(&coin_key), coin_key.to_vec())]);

    let pay_key = key_of_account(&account, &chain_code, 0, pay_index)?;
    bundle.outputs[0].value = PAYMENT;
    bundle.outputs[0].script_pubkey = sighash::p2pkh_script(&hash160(&pay_key));
    let change_key = key_of_account(&account, &chain_code, 1, 0)?;
    bundle.outputs[1].value = change;
    bundle.outputs[1].script_pubkey = sighash::p2pkh_script(&hash160(&change_key));
    bundle.outputs[1].bip32_derivation = BTreeMap::from([(change_key, derivation(1, 0))]);

    let mut bytes = sample[..8].to_vec();
    bytes.extend(postcard::to_allocvec(&(global, bundle)).map_err(|_| "The demo cannot make the PCZT.".to_string())?);
    bytes.extend_from_slice(rest);
    // The request step does each check of a PCZT for a Trezor.
    request(&bytes)?;
    Ok(hex::encode(bytes))
}

/// The public key and the chain code of a child that is not hardened: the function CKDpub of
/// BIP 32.
fn child_public_key(parent: &k256::PublicKey, chain_code: &[u8; 32], index: u32) -> Result<(k256::PublicKey, [u8; 32]), String> {
    use hmac::Mac;
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    use k256::elliptic_curve::PrimeField;
    const INVALID: &str = "The account has no key at this path.";
    let mut mac = hmac::Hmac::<sha2::Sha512>::new_from_slice(chain_code).expect("HMAC accepts a key of each length");
    mac.update(parent.to_encoded_point(true).as_bytes());
    mac.update(&index.to_be_bytes());
    let out = mac.finalize().into_bytes();
    let left: [u8; 32] = out[..32].try_into().expect("the left half has 32 bytes");
    let tweak: k256::Scalar = Option::from(k256::Scalar::from_repr(left.into())).ok_or(INVALID)?;
    let point = k256::ProjectivePoint::GENERATOR * tweak + parent.to_projective();
    let child = k256::PublicKey::from_affine(point.to_affine()).map_err(|_| INVALID)?;
    Ok((child, out[32..].try_into().expect("the right half has 32 bytes")))
}

/// The transaction of a PCZT, from the fields of the PCZT only, and the public key of each
/// input. The function does each check of the request step first. Thus, it gives no transaction
/// for a PCZT that the request step refuses.
fn transaction(bytes: &[u8]) -> Result<(sighash::Tx, Vec<[u8; 33]>), String> {
    request(bytes)?;
    let pczt = offline_signing::parse(bytes)?;
    let global = pczt.global();
    let bundle = transparent_bundle(bytes, &pczt)?;
    let mut keys = Vec::new();
    let mut inputs = Vec::new();
    for input in &bundle.inputs {
        // The request step accepted the input, so it has one derivation.
        keys.push(*input.bip32_derivation.keys().next().ok_or("An input has no BIP 32 derivation.")?);
        inputs.push(sighash::Input {
            txid: input.prevout_txid,
            index: input.prevout_index,
            sequence: input.sequence.unwrap_or(DEFAULT_SEQUENCE),
            value: input.value,
            script_pubkey: input.script_pubkey.clone(),
        });
    }
    let outputs = bundle.outputs.iter().map(|output| sighash::Output { value: output.value, script: output.script_pubkey.clone() }).collect();
    let tx = sighash::Tx {
        version_group_id: *global.version_group_id(),
        branch_id: *global.consensus_branch_id(),
        lock_time: global.fallback_lock_time().unwrap_or(0),
        expiry: *global.expiry_height(),
        inputs,
        outputs,
    };
    Ok((tx, keys))
}

fn finish(bytes: &[u8], signatures: &[String]) -> Result<TrezorFinish, String> {
    let (tx, keys) = transaction(bytes)?;
    if signatures.len() != keys.len() {
        return Err(format!("There are {} signatures for {} inputs. The app needs one signature for each input.", signatures.len(), keys.len()));
    }
    let (sapling, orchard) = (empty_sapling_digest(), empty_orchard_digest());
    let mut script_sigs = Vec::new();
    for (i, (signature, key)) in signatures.iter().zip(&keys).enumerate() {
        let der = hex::decode(signature.trim()).map_err(|_| format!("The signature of input {i} is not valid hex."))?;
        let signature = Signature::from_der(&der).map_err(|_| format!("The signature of input {i} is not a DER signature."))?;
        if signature.normalize_s().is_some() {
            return Err(format!("The signature of input {i} has a high S value. The app accepts a low S value only."));
        }
        // The encoding of a valid signature has one form. A different form is a different txid.
        if signature.to_der().as_bytes() != der {
            return Err(format!("The signature of input {i} is not a DER signature."));
        }
        let verifying_key = VerifyingKey::from_sec1_bytes(key).map_err(|_| format!("The key of input {i} is not a valid public key."))?;
        // The hash is from the PCZT of the app. The device made its hash from the request.
        let digest = tx.sighash_all(i, &sapling, &orchard)?;
        verifying_key
            .verify_prehash(&digest, &signature)
            .map_err(|_| format!("The signature of input {i} is incorrect. The device signed a different transaction."))?;
        script_sigs.push(p2pkh_script_sig(&der, key)?);
    }
    let tx = hex::encode(tx.bytes(&script_sigs)?);
    let txid = txid::explorer_txid(&tx)?;
    Ok(TrezorFinish { tx, txid })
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

    // The tests below are for the second step: the signatures of the device and the transaction.

    use crate::trezor_sim::tests::{public_key_at, seed, sign_request};
    use crate::trezor_sim::trezor_sim_changed_address;
    use pczt::roles::{io_finalizer::IoFinalizer, signer::Signer, spend_finalizer::SpendFinalizer, tx_extractor::TransactionExtractor};

    /// The branch ID and the expiry height of the sample PCZT. The firmware of a Trezor has no
    /// list of branch IDs: it signs with the value of the request.
    /// The consensus branch ID of NU8, which is active on Testnet from height 4,726,000.
    /// zcash_protocol 0.11.0 has no name for it.
    const SAMPLE_BRANCH: u32 = 0x42E1_3092;
    /// The newest branch that zcash_protocol 0.11.0 has a name for. The builder makes the sample
    /// with this branch, and `sample` puts the NU8 branch ID in its place.
    const BUILDER_BRANCH: BranchId = BranchId::Nu7;
    /// A height after the Testnet height of December 2026 (4,743,799).
    const SAMPLE_EXPIRY: u32 = 6_000_000;

    /// The paths of the sample PCZT: the coin, the change output, and the key of the payment
    /// address, which is in a different account.
    const SAMPLE_COIN: &str = "m/44'/1'/0'/0/0";
    const SAMPLE_CHANGE: &str = "m/44'/1'/0'/1/0";
    const SAMPLE_PAYEE: &str = "m/44'/1'/1'/0/0";

    fn device_address(path: &str) -> TransparentAddress {
        TransparentAddress::PublicKeyHash(hash160(&public_key_at(path)))
    }

    /// The sample PCZT: the PCZT of the builder, with the branch ID of NU8.
    fn sample() -> pczt::Pczt {
        let built = hex::encode(sample_of_the_builder().serialize().unwrap());
        let (old, new) = (postcard_u32(u32::from(BUILDER_BRANCH)), postcard_u32(SAMPLE_BRANCH));
        assert_eq!(built.matches(&old).count(), 1);
        pczt::Pczt::parse(&hex::decode(built.replace(&old, &new)).unwrap()).unwrap()
    }

    /// The hex of a u32 in the PCZT encoding (postcard): 7 bits in each byte, the low bits first.
    fn postcard_u32(mut n: u32) -> String {
        let mut out = Vec::new();
        while n >= 0x80 {
            out.push((n & 0x7f) as u8 | 0x80);
            n >>= 7;
        }
        out.push(n as u8);
        hex::encode(out)
    }

    /// The sample with the branch of the builder, from the builder and the Updater. Each
    /// derivation has the ZIP 32 seed fingerprint of the seed of the simulated device. The input
    /// has its hash160 preimage, so the Signer of the pczt crate can find the key of the coin.
    fn sample_of_the_builder() -> pczt::Pczt {
        let fingerprint = zip32::fingerprint::SeedFingerprint::from_seed(&seed()).unwrap().to_bytes();
        assert_eq!(hex::encode(fingerprint), "dd2e6c296e71cb0af0599d83f3d9228d3205150932fcbbd827881f5ffd387f07");
        let built = Built { fingerprint, coin: (0, 0), outpoint: (txid(1), 0), value: 100_000, payee: SAMPLE_PAYEE, payment: 60_000, change: 39_000, expiry: SAMPLE_EXPIRY };
        built.pczt()
    }

    /// The values of a PCZT with the layout of the sample: one coin at m/44'/1'/0'/chain/index,
    /// a payment to the address at the path `payee`, and a change output at m/44'/1'/0'/1/0.
    struct Built {
        fingerprint: [u8; 32],
        coin: (u32, u32),
        outpoint: ([u8; 32], u32),
        value: u64,
        payee: &'static str,
        payment: u64,
        change: u64,
        expiry: u32,
    }

    impl Built {
        /// The PCZT from the builder and the Updater, with the branch of the builder.
        fn pczt(&self) -> pczt::Pczt {
            let coin_path = format!("m/44'/1'/0'/{}/{}", self.coin.0, self.coin.1);
            let coin_key = public_key_at(&coin_path);
            let mut builder = TransparentBuilder::empty();
            let coin = TxOut::new(Zatoshis::from_u64(self.value).unwrap(), device_address(&coin_path).script().into());
            builder.add_p2pkh_input(PublicKey::from_slice(&coin_key).unwrap(), OutPoint::new(self.outpoint.0, self.outpoint.1), coin).unwrap();
            builder.add_output(&device_address(self.payee), Zatoshis::from_u64(self.payment).unwrap()).unwrap();
            builder.add_output(&device_address(SAMPLE_CHANGE), Zatoshis::from_u64(self.change).unwrap()).unwrap();
            let parts = PcztParts {
                params: TestNetwork,
                version: TxVersion::V5,
                consensus_branch_id: BUILDER_BRANCH,
                lock_time: 0,
                expiry_height: self.expiry.into(),
                transparent: builder.build_for_pczt(),
                sapling: None,
                orchard: None,
                ironwood: None,
            };
            let updated = Updater::new(Creator::build_from_parts(parts).unwrap())
                .update_transparent_with(|mut updater| {
                    updater.update_input_with(0, |mut input| {
                        input.set_bip32_derivation(coin_key, Bip32Derivation::parse(self.fingerprint, path(1, 0, self.coin.0, self.coin.1)).unwrap());
                        input.set_hash160_preimage(coin_key.to_vec());
                        Ok(())
                    })?;
                    updater.update_output_with(1, |mut output| {
                        output.set_bip32_derivation(public_key_at(SAMPLE_CHANGE), Bip32Derivation::parse(self.fingerprint, path(1, 0, 1, 0)).unwrap());
                        Ok(())
                    })
                })
                .unwrap()
                .finish();
            io_finalize(updated, 1)
        }
    }

    /// The PCZT after the IO Finalizer. The Signer and the Transaction Extractor of the pczt
    /// crate need this step. `seed` is the seed of the RNG of the step.
    fn io_finalize(pczt: pczt::Pczt, seed: u64) -> pczt::Pczt {
        use rand_core::SeedableRng;
        IoFinalizer::new(pczt).finalize_io(TestRng(rand_chacha::ChaCha20Rng::seed_from_u64(seed))).unwrap()
    }

    fn sample_bytes() -> Vec<u8> {
        hex::decode(SAMPLE_PCZT).unwrap()
    }

    /// The sample, and the sample with the branch of the builder. The roles of pczt 0.10.0
    /// refuse the branch ID of NU8, which they do not know. Thus, a test runs each step of the
    /// demo for the two PCZTs, and it compares with the roles for the second PCZT only. The two
    /// PCZTs are different in the branch ID only (see `sample`).
    fn samples() -> [(Vec<u8>, bool); 2] {
        [(sample_bytes(), false), (sample_of_the_builder().serialize().unwrap(), true)]
    }

    /// The public key and the chain code of an account of the simulated device, as hex.
    fn account_of_the_device(account: u32) -> (String, String) {
        let (key, chain_code) = crate::trezor_sim::account_public_key(account);
        (hex::encode(key), hex::encode(chain_code))
    }

    #[test]
    fn the_sample_for_the_account_of_the_simulated_device_is_the_sample() {
        let (key, chain_code) = account_of_the_device(0);
        let expected = SAMPLE_PCZT.replace(SAMPLE_FINGERPRINT, &"00".repeat(32));
        assert_eq!(sample_for_account(&key, &chain_code).unwrap(), expected);
        assert_eq!(hex::encode(public_key_at(SAMPLE_COIN)), SAMPLE_COIN_KEY);
        assert_eq!(hex::encode(public_key_at(SAMPLE_CHANGE)), SAMPLE_CHANGE_KEY);
    }

    #[test]
    fn the_sample_for_a_different_account_has_the_keys_of_that_account() {
        let (key, chain_code) = account_of_the_device(7);
        let bytes = hex::decode(sample_for_account(&key, &chain_code).unwrap()).unwrap();
        // The request step reads the PCZT and finds that each key is the key of its script.
        let request = request(&bytes).unwrap();
        assert_eq!(request.input_paths, ["m/44'/1'/0'/0/0"]);
        assert_eq!(request.output_kinds, ["payment", "change"]);
        let (tx, keys) = transaction(&bytes).unwrap();
        assert_eq!(keys, [public_key_at("m/44'/1'/7'/0/0")]);
        assert_eq!(hex::encode(&tx.outputs[1].script), format!("76a914{}88ac", hex::encode(hash160(&public_key_at("m/44'/1'/7'/1/0")))));
        assert_eq!(tx.outputs[0].script, hex::decode(SAMPLE_PCZT).map(|b| transaction(&b).unwrap().0.outputs[0].script.clone()).unwrap());
    }

    /// A coin for the tests of the Testnet PCZT: 1 TAZ at m/44'/1'/0'/0/3, output 2 of a txid.
    const COIN_TXID: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    fn test_coin(value: &str) -> Coin<'_> {
        Coin { chain: 0, index: 3, txid: COIN_TXID, output: 2, value }
    }

    /// The Testnet PCZT of the demo is the PCZT that the builder and the Updater of the pczt
    /// crate make for the same coin, keys and amounts. The Signer accepts the signature of the
    /// simulated device for it.
    #[test]
    fn the_testnet_pczt_is_the_pczt_of_the_builder() {
        let (key, chain_code) = account_of_the_device(0);
        let branch = u32::from(BUILDER_BRANCH);
        let ours = payment_pczt(&key, &chain_code, &test_coin("100000000"), 4, branch, 4_750_000).unwrap();
        let mut txid: [u8; 32] = hex::decode(COIN_TXID).unwrap().try_into().unwrap();
        txid.reverse();
        let built = Built { fingerprint: [0; 32], coin: (0, 3), outpoint: (txid, 2), value: 100_000_000, payee: "m/44'/1'/0'/0/4", payment: PAYMENT, change: 100_000_000 - PAYMENT - PAYMENT_FEE, expiry: 4_750_000 };
        assert_eq!(ours, hex::encode(built.pczt().serialize().unwrap()));

        let bytes = hex::decode(&ours).unwrap();
        let request = request(&bytes).unwrap();
        assert_eq!(request.fee, PAYMENT_FEE.to_string());
        assert_eq!(request.input_paths, ["m/44'/1'/0'/0/3"]);
        assert_eq!(request.input_coins, [format!("{COIN_TXID}:2")]);
        assert_eq!(request.output_kinds, ["payment", "change"]);
        assert_eq!(request.output_targets[0], testnet_address(&public_key_at("m/44'/1'/0'/0/4")));
        assert_eq!(request.output_amounts, ["100000", "99890000"]);
        let (signatures, device_tx) = sign_request(&request.params).unwrap();
        let finished = finish(&bytes, &signatures).unwrap();
        assert_eq!(finished.tx, device_tx);
        let mut signer = Signer::new(pczt::Pczt::parse(&bytes).unwrap()).unwrap();
        signer.append_transparent_signature(0, secp_signature(&signatures[0])).unwrap();
        assert_eq!(extract(signer.finish()), finished.tx);
    }

    /// The Testnet PCZT has the branch ID and the expiry height of the call, also for NU8.
    #[test]
    fn the_testnet_pczt_has_the_branch_and_the_expiry_of_the_call() {
        let (key, chain_code) = account_of_the_device(0);
        let mut coin = test_coin("130000");
        coin.chain = 1;
        let bytes = hex::decode(payment_pczt(&key, &chain_code, &coin, 0, SAMPLE_BRANCH, 4_750_123).unwrap()).unwrap();
        let request = request(&bytes).unwrap();
        assert!(request.params.contains(&format!("\"branchId\": {SAMPLE_BRANCH}")));
        assert!(request.params.contains("\"expiry\": 4750123"));
        assert_eq!(request.input_paths, ["m/44'/1'/0'/1/3"]);
        assert_eq!(request.output_amounts, ["100000", "20000"]);
        let (signatures, device_tx) = sign_request(&request.params).unwrap();
        assert_eq!(finish(&bytes, &signatures).unwrap().tx, device_tx);
    }

    #[test]
    fn a_coin_that_the_demo_cannot_use_is_refused() {
        let (key, chain_code) = account_of_the_device(0);
        let error = |coin: Coin| payment_pczt(&key, &chain_code, &coin, 1, SAMPLE_BRANCH, 4_750_000).unwrap_err();
        assert_eq!(error(test_coin("119999")), "The coin has 119999 zatoshis. The demo needs a coin of 120000 zatoshis or more.");
        assert!(payment_pczt(&key, &chain_code, &test_coin("120000"), 1, SAMPLE_BRANCH, 4_750_000).is_ok());
        assert_eq!(error(test_coin("1.5")), "The value of the coin is not a number of zatoshis.");
        assert_eq!(error(test_coin("+130000")), "The value of the coin is not a number of zatoshis.");
        assert_eq!(error(Coin { txid: "abcd", ..test_coin("130000") }), "The txid of the coin is not the hex of 32 bytes.");
        assert_eq!(error(Coin { chain: 2, ..test_coin("130000") }), "The chain of the coin must be 0 or 1.");
    }

    #[test]
    fn the_addresses_of_an_account() {
        let (key, chain_code) = account_of_the_device(0);
        let addresses = account_addresses(&key, &chain_code, 3).unwrap();
        let expected: Vec<String> = ["0/0", "0/1", "0/2", "1/0", "1/1", "1/2"].iter().map(|tail| testnet_address(&public_key_at(&format!("m/44'/1'/0'/{tail}")))).collect();
        assert_eq!(addresses, expected);
        // The address of the firmware test for the key at m/44'/1'/0'/0/0.
        assert_eq!(addresses[0], "tmQoJ3PTXgQLaRRZZYT6xk8XtjRbr2kCqwu");
        let account = crate::trezor_sim::trezor_sim_account();
        assert_eq!((account.public_key, account.chain_code), (key, chain_code));
    }

    #[test]
    fn an_account_key_that_is_not_valid_is_refused() {
        let (key, chain_code) = account_of_the_device(0);
        assert!(sample_for_account("02", &chain_code).unwrap_err().contains("public key of the account"));
        assert!(sample_for_account(&"00".repeat(33), &chain_code).unwrap_err().contains("public key of the account"));
        assert!(sample_for_account(&key, "abcd").unwrap_err().contains("chain code of the account"));
    }

    #[test]
    fn the_sample_is_the_pczt_of_the_builder() {
        assert_eq!(hex::encode(sample().serialize().unwrap()), SAMPLE_PCZT);
        assert_eq!(trezor_sample_pczt(), SAMPLE_PCZT);
        // The IO Finalizer uses no random bytes for a transparent PCZT.
        let built = sample_of_the_builder().serialize().unwrap();
        let again = io_finalize(pczt::Pczt::parse(&built).unwrap(), 2);
        assert_eq!(again.serialize().unwrap(), built);
    }

    #[test]
    fn the_request_of_the_sample() {
        let request = request(&sample_bytes()).unwrap();
        let payee = ZcashAddress::from_transparent_p2pkh(NetworkType::Test, hash160(&public_key_at(SAMPLE_PAYEE))).encode();
        assert_eq!(request.coin, "taz");
        assert_eq!(request.fee, "1000");
        assert_eq!(request.input_paths, [SAMPLE_COIN]);
        assert_eq!(request.input_amounts, ["100000"]);
        assert_eq!(request.output_kinds, ["payment", "change"]);
        assert_eq!(request.output_targets, [payee.as_str(), SAMPLE_CHANGE]);
        assert_eq!(request.output_amounts, ["60000", "39000"]);
        assert!(request.params.contains(&format!("\"branchId\": {}", SAMPLE_BRANCH)));
        assert!(request.params.contains(&format!("\"expiry\": {SAMPLE_EXPIRY}")));
        assert_ne!(payee, trezor_sim_changed_address());
    }

    /// The Transaction Extractor takes an RNG of rand_core 0.10, for the shielded bundles. A
    /// transparent transaction uses no random bytes, so the RNG of the test gives constant bytes.
    struct TestRng(rand_chacha::ChaCha20Rng);

    impl rand_core_010::TryRng for TestRng {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(rand_core::RngCore::next_u32(&mut self.0))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(rand_core::RngCore::next_u64(&mut self.0))
        }
        fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), Self::Error> {
            rand_core::RngCore::fill_bytes(&mut self.0, bytes);
            Ok(())
        }
    }

    impl rand_core_010::TryCryptoRng for TestRng {}

    /// The transaction bytes that the roles of the pczt crate give for a PCZT with signatures.
    fn extract(signed: pczt::Pczt) -> String {
        use rand_core::SeedableRng;
        let finalized = SpendFinalizer::new(signed).finalize_spends().unwrap();
        let tx = TransactionExtractor::new(finalized).extract(TestRng(rand_chacha::ChaCha20Rng::seed_from_u64(1))).unwrap();
        let mut bytes = Vec::new();
        tx.write(&mut bytes).unwrap();
        hex::encode(bytes)
    }

    fn secp_signature(der_hex: &str) -> secp256k1::ecdsa::Signature {
        secp256k1::ecdsa::Signature::from_der(&hex::decode(der_hex).unwrap()).unwrap()
    }

    /// The sample goes through each step: the request, the device, the check of the signatures
    /// and the transaction. The Signer, the Spend Finalizer and the Transaction Extractor of the
    /// pczt crate give the same signature hash and the same transaction.
    #[test]
    fn the_sample_from_the_request_to_the_transaction() {
        let mut hashes = Vec::new();
        for (bytes, known_branch) in samples() {
            let request = request(&bytes).unwrap();
            let (signatures, device_tx) = sign_request(&request.params).unwrap();
            assert_eq!(signatures.len(), 1);
            let finished = finish(&bytes, &signatures).unwrap();
            assert_eq!(finished.tx, device_tx);
            assert_eq!(finished.txid, crate::txid::explorer_txid(&device_tx).unwrap());
            assert_eq!(finished.txid.len(), 64);

            let (tx, keys) = transaction(&bytes).unwrap();
            assert_eq!(keys, [public_key_at(SAMPLE_COIN)]);
            let ours = tx.sighash_all(0, &empty_sapling_digest(), &empty_orchard_digest()).unwrap();
            hashes.push(ours);
            if known_branch {
                let mut signer = Signer::new(pczt::Pczt::parse(&bytes).unwrap()).unwrap();
                assert_eq!(signer.transparent_sighash(0).unwrap(), ours);
                signer.append_transparent_signature(0, secp_signature(&signatures[0])).unwrap();
                assert_eq!(extract(signer.finish()), finished.tx);
            }
        }
        // The branch ID is a part of the signature hash.
        assert_ne!(hashes[0], hashes[1]);
    }

    /// The payment address of the request changes on the way to the device. The device signs
    /// the changed payment. The app refuses the signature.
    #[test]
    fn a_changed_request_gives_a_signature_that_the_app_refuses() {
        for (bytes, known_branch) in samples() {
            let request = request(&bytes).unwrap();
            let changed = request.params.replace(&request.output_targets[0], &trezor_sim_changed_address());
            assert_ne!(changed, request.params);
            let (signatures, device_tx) = sign_request(&changed).unwrap();
            let wrong = "The signature of input 0 is incorrect. The device signed a different transaction.";
            assert_eq!(finish(&bytes, &signatures).err().unwrap(), wrong);
            // The Signer of the pczt crate refuses the same signature.
            if known_branch {
                let mut signer = Signer::new(pczt::Pczt::parse(&bytes).unwrap()).unwrap();
                assert!(signer.append_transparent_signature(0, secp_signature(&signatures[0])).is_err());
            }
            // The transaction of the device pays the changed address, so it is a different transaction.
            let good = finish(&bytes, &sign_request(&request.params).unwrap().0).unwrap();
            assert_ne!(device_tx, good.tx);

            // Each other change of the request has the same result.
            let branch = format!("\"branchId\": {}", if known_branch { u32::from(BUILDER_BRANCH) } else { SAMPLE_BRANCH });
            let other_branch = format!("\"branchId\": {}", u32::from(BranchId::Nu6_2));
            for (from, to) in [("\"60000\"", "\"60001\""), ("\"39000\"", "\"38999\""), ("\"100000\"", "\"100001\""), ("\"expiry\": 6000000", "\"expiry\": 6000001"), ("\"locktime\": 0", "\"locktime\": 1"), ("m/44'/1'/0'/1/0", "m/44'/1'/0'/1/1"), ("m/44'/1'/0'/0/0", "m/44'/1'/0'/0/2"), ("\"prev_index\": 0", "\"prev_index\": 1"), ("\"script_type\": \"SPENDADDRESS\"", "\"sequence\": 0, \"script_type\": \"SPENDADDRESS\""), (branch.as_str(), other_branch.as_str())] {
                let changed = request.params.replace(from, to);
                assert_ne!(changed, request.params, "{from}");
                let (signatures, _) = sign_request(&changed).unwrap();
                assert_eq!(finish(&bytes, &signatures).err().unwrap(), wrong, "{from}");
            }
        }
    }

    #[test]
    fn signatures_of_an_incorrect_form_are_refused() {
        let bytes = sample_bytes();
        let (signatures, _) = sign_request(&request(&bytes).unwrap().params).unwrap();
        let good = signatures[0].clone();
        let error = |signatures: &[String]| finish(&bytes, signatures).err().unwrap();
        assert_eq!(error(&[]), "There are 0 signatures for 1 inputs. The app needs one signature for each input.");
        assert_eq!(error(&[good.clone(), good.clone()]), "There are 2 signatures for 1 inputs. The app needs one signature for each input.");
        assert_eq!(error(&["zz".into()]), "The signature of input 0 is not valid hex.");
        assert_eq!(error(&[String::new()]), "The signature of input 0 is not a DER signature.");
        assert_eq!(error(&[format!("{good}00")]), "The signature of input 0 is not a DER signature.");
        // The form of a scriptSig: the signature with the byte of the sighash type.
        assert_eq!(error(&[format!("{good}01")]), "The signature of input 0 is not a DER signature.");
        let signature = Signature::from_der(&hex::decode(&good).unwrap()).unwrap();
        let high = Signature::from_scalars(signature.r(), -*signature.s()).unwrap();
        assert_eq!(error(&[hex::encode(high.to_der().as_bytes())]), "The signature of input 0 has a high S value. The app accepts a low S value only.");
        // Space at the start or the end of the hex is not an error.
        assert!(finish(&bytes, &[format!(" {good}\n")]).is_ok());
    }

    #[test]
    fn the_second_step_refuses_what_the_request_step_refuses() {
        use crate::offline_signing::tests::shielded_bytes;
        let finish_error = |bytes: &[u8]| finish(bytes, &[]).err().unwrap();
        assert_eq!(finish_error(&shielded_bytes(false)), error(&shielded_bytes(false)));
        assert_eq!(finish_error(&[]), error(&[]));
        let bytes = rewrite(&payment_with_change(), |bundle| bundle.inputs[0].sighash_type = 0x81);
        assert_eq!(finish_error(&bytes), error(&bytes));
    }

    /// A PCZT with two inputs of keys that are not keys of the device. The Signer of the pczt
    /// crate signs it. The second step accepts these signatures and makes the transaction of the
    /// Transaction Extractor.
    #[test]
    fn two_inputs_with_signatures_of_the_pczt_signer() {
        let pczt = build(
            MainNetwork,
            TxVersion::V5,
            BranchId::Nu6_2,
            &[In(1, Some(path(133, 0, 0, 0)), 100_000), In(4, Some(path(133, 0, 0, 1)), 5_000)],
            &[(Pay::Key(2), 60_000), (Pay::Change(3, path(133, 0, 1, 0)), 44_000)],
        );
        let pczt = io_finalize(pczt, 1);
        let bytes = pczt.clone().serialize().unwrap();
        let (tx, keys) = transaction(&bytes).unwrap();
        assert_eq!(keys, [key(1), key(4)]);
        let mut signer = Signer::new(pczt).unwrap();
        for (i, n) in [1u8, 4].into_iter().enumerate() {
            let ours = tx.sighash_all(i, &empty_sapling_digest(), &empty_orchard_digest()).unwrap();
            assert_eq!(signer.transparent_sighash(i).unwrap(), ours, "input {i}");
            signer.sign_transparent(i, &SecretKey::from_secret_bytes([n; 32]).unwrap()).unwrap();
        }
        let signed = signer.finish();
        let signed_bytes = signed.clone().serialize().unwrap();
        let bundle = transparent_bundle(&signed_bytes, &pczt::Pczt::parse(&signed_bytes).unwrap()).unwrap();
        let signatures: Vec<String> = bundle
            .inputs
            .iter()
            .map(|input| {
                let with_type = input.partial_signatures.values().next().expect("the Signer added one signature");
                assert_eq!(with_type.last(), Some(&SIGHASH_ALL));
                hex::encode(&with_type[..with_type.len() - 1])
            })
            .collect();
        let finished = finish(&bytes, &signatures).unwrap();
        assert_eq!(finished.tx, extract(signed));
        // The signatures in the other order are for the incorrect inputs.
        let swapped = [signatures[1].clone(), signatures[0].clone()];
        assert_eq!(finish(&bytes, &swapped).err().unwrap(), "The signature of input 0 is incorrect. The device signed a different transaction.");
    }

    /// A helper for a new sample: it shows the hex of the PCZT of the builder.
    #[test]
    #[ignore]
    fn show_the_sample() {
        println!("{}", hex::encode(sample().serialize().unwrap()));
    }
}
