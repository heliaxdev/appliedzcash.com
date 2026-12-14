//! A simulation of a Trezor that signs a transparent Zcash transaction on Testnet.
//!
//! The simulated device receives the parameters of `signTransaction` in Trezor Connect, as JSON
//! text, and nothing else. It does not receive the PCZT, and this module does not use the
//! modules that read a PCZT. The device makes each script from its own keys and from the
//! addresses in the request. Then it signs the signature hash of ZIP 244 for each input.
//!
//! The seed of the device is public: the BIP 39 phrase of 12 times the word "all", which the
//! Trezor emulator also uses. Thus, the keys are for a demo on Testnet only. They protect no
//! funds.
//!
//! The rules follow the Trezor firmware: the default sequence number, the largest index of a
//! path, the outputs that the screen does not show (change), the order and the words of the
//! screen and the form of the signatures. A test signs the request of a device test of the
//! firmware and compares each byte of the result. The check in `tools/trezor-emulator` sends
//! the same requests to the emulator of the firmware and to this module, and compares the
//! results. The simulation is simpler than a device. It refuses a request with the keys of two
//! accounts, and it has no warning for a large fee.

use hmac::{Hmac, Mac};
use k256::ecdsa::signature::hazmat::PrehashSigner;
use k256::ecdsa::{Signature, SigningKey};
use k256::elliptic_curve::PrimeField;
use k256::Scalar;
use serde::Deserialize;
use sha2::Sha512;
use wasm_bindgen::prelude::*;
use zcash_address::{ConversionError, ToAddress, TryFromAddress, ZcashAddress};
use zcash_protocol::consensus::NetworkType;

use crate::sighash::{self, empty_orchard_digest, empty_sapling_digest, p2pkh_script, p2pkh_script_sig, p2sh_script, DEFAULT_SEQUENCE};

/// The private key at the path m for the seed of the device, and its chain code (BIP 32).
/// The seed is PBKDF2 of the BIP 39 phrase of 12 times "all" with no passphrase. The phrase is
/// public, so these bytes are a demo key only. A test calculates them from the phrase.
const MASTER_KEY: [u8; 32] = hex32("a1ee72b13e74424be7875abd2702d42d0baf2bb7e52baeb8524540fecaf38b26");
const MASTER_CHAIN_CODE: [u8; 32] = hex32("5014b8f08b8b76d62ed9d5dc5840100df51699cc18bdd48800f33756045dd2d2");

/// The bit of a hardened index in a BIP 32 path.
const HARDENED: u32 = 0x8000_0000;

/// The version group ID of each version 5 transaction.
const V5_VERSION_GROUP_ID: u32 = 0x26A7_270A;

/// The largest address index of a path that the firmware accepts.
const MAX_ADDRESS_INDEX: u32 = 1_000_000;

/// A lock time below this number is a block height. A larger lock time is a Unix time.
const LOCK_TIME_THRESHOLD: u32 = 500_000_000;

/// The number of zatoshis in one TAZ.
const COIN: u64 = 100_000_000;

/// 32 bytes from 64 hex digits, for a constant.
const fn hex32(text: &str) -> [u8; 32] {
    const fn digit(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("a constant must be lowercase hex"),
        }
    }
    let text = text.as_bytes();
    assert!(text.len() == 64);
    let mut out = [0; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = digit(text[2 * i]) << 4 | digit(text[2 * i + 1]);
        i += 1;
    }
    out
}

/// The parameters of `signTransaction` that the demo makes. A field with a different name is
/// an error.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    coin: String,
    version: u32,
    #[serde(rename = "versionGroupId")]
    version_group_id: u32,
    #[serde(rename = "branchId")]
    branch_id: u32,
    locktime: u32,
    expiry: u32,
    inputs: Vec<RequestInput>,
    outputs: Vec<RequestOutput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestInput {
    address_n: String,
    prev_hash: String,
    prev_index: u32,
    amount: String,
    sequence: Option<u32>,
    script_type: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestOutput {
    address: Option<String>,
    address_n: Option<String>,
    amount: String,
    script_type: String,
}

/// The screen of the simulated device for one request: the rows that the user confirms, in the
/// order of the firmware. `labels` and `values` are parallel lists, one entry for each row.
#[wasm_bindgen(getter_with_clone)]
pub struct TrezorSimScreen {
    pub labels: Vec<String>,
    pub values: Vec<String>,
}

/// The result of the simulated device, in the form of the result of `signTransaction` in Trezor
/// Connect. `signatures` has one DER signature for each input, as hex, without the byte of the
/// sighash type. `serialized_tx` is the signed transaction as hex.
#[wasm_bindgen(getter_with_clone)]
pub struct TrezorSimSignatures {
    pub signatures: Vec<String>,
    pub serialized_tx: String,
}

/// The screen rows of the simulated device for the request in `params`.
#[wasm_bindgen]
pub fn trezor_sim_screen(params: &str) -> Result<TrezorSimScreen, JsError> {
    let checked = check(params).map_err(|error| JsError::new(&error))?;
    let (labels, values) = checked.rows.into_iter().unzip();
    Ok(TrezorSimScreen { labels, values })
}

/// Signs the request in `params` with the keys of the simulated device. An app calls this
/// function after the user confirmed the screen.
#[wasm_bindgen]
pub fn trezor_sim_sign(params: &str) -> Result<TrezorSimSignatures, JsError> {
    sign(params).map_err(|error| JsError::new(&error))
}

/// The path of the address that the demo page puts in a changed request.
const CHANGED_ADDRESS_PATH: &str = "m/44'/1'/0'/0/1";

/// A second Testnet address, for the changed request of the demo page. It is the address of the
/// simulated device at m/44'/1'/0'/0/1.
#[wasm_bindgen]
pub fn trezor_sim_changed_address() -> String {
    address_at(CHANGED_ADDRESS_PATH).expect("the path is a valid path of the device")
}

/// The key of the account m/44'/1'/0' of the simulated device, in the form of the result of
/// `getPublicKey` in Trezor Connect: the compressed public key and the chain code, as hex.
#[wasm_bindgen(getter_with_clone)]
pub struct TrezorSimAccount {
    pub public_key: String,
    pub chain_code: String,
}

/// The key of the account m/44'/1'/0' of the simulated device. An app makes the addresses of the
/// device from this key.
#[wasm_bindgen]
pub fn trezor_sim_account() -> TrezorSimAccount {
    let (key, chain_code) = account_public_key(0);
    TrezorSimAccount { public_key: hex::encode(key), chain_code: hex::encode(chain_code) }
}

/// The compressed public key and the chain code of the account m/44'/1'/account' of the device.
pub(crate) fn account_public_key(account: u32) -> ([u8; 33], [u8; 32]) {
    let mut key = scalar(&MASTER_KEY).expect("the master key is a valid scalar");
    let mut chain_code = MASTER_CHAIN_CODE;
    for index in [44 | HARDENED, 1 | HARDENED, account | HARDENED] {
        let mut mac = HmacSha512::new_from_slice(&chain_code).expect("HMAC accepts a key of each length");
        mac.update(&[0]);
        mac.update(&key.to_bytes());
        mac.update(&index.to_be_bytes());
        let out = mac.finalize().into_bytes();
        key += scalar(&out[..32]).expect("the keys of the public phrase are valid");
        chain_code.copy_from_slice(&out[32..]);
    }
    (public_key(&key), chain_code)
}

/// The address of the simulated device at a path, for example m/44'/1'/0'/0/1.
fn address_at(path: &str) -> Result<String, String> {
    let path = parse_path("the address", path)?;
    Ok(p2pkh_address(&public_key(&key_at(&path.indexes())?)))
}

/// A request after each check: the transaction, the key of each input and the screen rows.
struct Checked {
    tx: sighash::Tx,
    keys: Vec<SigningKey>,
    rows: Vec<(String, String)>,
}

/// A path of the form m/44'/1'/account'/change/index.
#[derive(Clone, Copy)]
struct Path {
    account: u32,
    change: u32,
    index: u32,
}

impl Path {
    fn indexes(&self) -> [u32; 5] {
        [44 | HARDENED, 1 | HARDENED, self.account | HARDENED, self.change, self.index]
    }
}

/// Reads a path as text. The device accepts BIP 44 paths of Testnet only (coin type 1).
fn parse_path(label: &str, text: &str) -> Result<Path, String> {
    let error = || format!("The path of {label} is {text}. The device uses paths m/44'/1'/account'/change/index, with change 0 or 1.");
    let parts: Vec<&str> = text.split('/').collect();
    let ["m", purpose, coin, account, change, index] = parts[..] else {
        return Err(error());
    };
    let number = |part: &str| -> Option<u32> {
        let digits = part.len() <= 10 && !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
        part.parse::<u32>().ok().filter(|n| digits && n & HARDENED == 0)
    };
    let hardened = |part: &str| part.strip_suffix('\'').and_then(number);
    match (hardened(purpose), hardened(coin), hardened(account), number(change), number(index)) {
        (Some(44), Some(1), Some(_), Some(0..=1), Some(index)) if index > MAX_ADDRESS_INDEX => {
            Err(format!("The path of {label} is {text}. The device refuses an index larger than {MAX_ADDRESS_INDEX}."))
        }
        (Some(44), Some(1), Some(account), Some(change @ 0..=1), Some(index)) => Ok(Path { account, change, index }),
        _ => Err(error()),
    }
}

type HmacSha512 = Hmac<Sha512>;

/// The scalar of 32 bytes, if the bytes are a number below the order of the curve.
fn scalar(bytes: &[u8]) -> Option<Scalar> {
    let bytes: [u8; 32] = bytes.try_into().ok()?;
    Option::from(Scalar::from_repr(bytes.into()))
}

/// The compressed public key of a private key.
fn public_key(key: &Scalar) -> [u8; 33] {
    let point = (k256::ProjectivePoint::GENERATOR * key).to_affine();
    let encoded = k256::EncodedPoint::from(point).compress();
    encoded.as_bytes().try_into().expect("a compressed point has 33 bytes")
}

/// The private key at a path from the master key: the function CKDpriv of BIP 32, one time for
/// each index.
fn key_at(path: &[u32]) -> Result<Scalar, String> {
    const INVALID: &str = "The device has no key at this path.";
    let mut key = scalar(&MASTER_KEY).expect("the master key is a valid scalar");
    let mut chain_code = MASTER_CHAIN_CODE;
    for &index in path {
        let mut mac = HmacSha512::new_from_slice(&chain_code).expect("HMAC accepts a key of each length");
        if index & HARDENED != 0 {
            mac.update(&[0]);
            mac.update(&key.to_bytes());
        } else {
            mac.update(&public_key(&key));
        }
        mac.update(&index.to_be_bytes());
        let out = mac.finalize().into_bytes();
        // BIP 32: the child key is invalid if the left half is not below the order of the
        // curve, or if the sum is zero. The probability is lower than 1 in 2^127.
        let tweak = scalar(&out[..32]).ok_or(INVALID)?;
        key += tweak;
        if bool::from(key.is_zero()) {
            return Err(INVALID.into());
        }
        chain_code.copy_from_slice(&out[32..]);
    }
    Ok(key)
}

/// RIPEMD-160 of SHA-256 of `bytes`.
fn hash160(bytes: &[u8]) -> [u8; 20] {
    use ripemd::{Digest, Ripemd160};
    Ripemd160::digest(sha2::Sha256::digest(bytes)).into()
}

/// The Testnet P2PKH address of a public key.
fn p2pkh_address(key: &[u8; 33]) -> String {
    ZcashAddress::from_transparent_p2pkh(NetworkType::Test, hash160(key)).encode()
}

/// The script of a transparent address.
struct AddressScript(Vec<u8>);

impl TryFromAddress for AddressScript {
    type Error = ();

    fn try_from_transparent_p2pkh(_net: NetworkType, data: [u8; 20]) -> Result<Self, ConversionError<()>> {
        Ok(AddressScript(p2pkh_script(&data)))
    }

    fn try_from_transparent_p2sh(_net: NetworkType, data: [u8; 20]) -> Result<Self, ConversionError<()>> {
        Ok(AddressScript(p2sh_script(&data)))
    }
}

/// An amount as the text of a number of zatoshis.
fn amount(label: &str, text: &str) -> Result<u64, String> {
    let digits = !text.is_empty() && text.len() <= 20 && text.bytes().all(|b| b.is_ascii_digit());
    text.parse::<u64>().ok().filter(|_| digits).ok_or_else(|| format!("The amount of {label} is not a number of zatoshis."))
}

/// An amount as the device shows it, for example "0.0006 TAZ".
fn taz(zatoshis: u64) -> String {
    let fraction = format!("{:08}", zatoshis % COIN);
    let fraction = fraction.trim_end_matches('0');
    if fraction.is_empty() {
        format!("{} TAZ", zatoshis / COIN)
    } else {
        format!("{}.{fraction} TAZ", zatoshis / COIN)
    }
}

/// Reads the request and does each check of the device.
fn check(params: &str) -> Result<Checked, String> {
    let request: Request = serde_json::from_str(params).map_err(|error| format!("The device cannot read the request. The error of the JSON parser is: {error}."))?;
    if request.coin != "taz" {
        return Err(format!("The coin of the request is {}. The simulated device signs for the coin taz (Testnet) only.", request.coin));
    }
    if request.version != 5 {
        return Err(format!("The request is for a version {} transaction. The device signs version 5 transactions only.", request.version));
    }
    if request.version_group_id != V5_VERSION_GROUP_ID {
        return Err(format!("The version group ID of the request is {:#010x}. The version group ID of version 5 is {V5_VERSION_GROUP_ID:#010x}.", request.version_group_id));
    }
    if request.inputs.is_empty() {
        return Err("The request has no inputs. Thus, the device has nothing to sign.".into());
    }

    let mut account = None;
    let mut inputs = Vec::new();
    let mut keys = Vec::new();
    let mut total_in: u64 = 0;
    for (i, input) in request.inputs.iter().enumerate() {
        let label = format!("input {i}");
        if input.script_type != "SPENDADDRESS" {
            return Err(format!("The script type of {label} is {}. The device signs SPENDADDRESS inputs only.", input.script_type));
        }
        let path = parse_path(&label, &input.address_n)?;
        match account {
            Some(first) if first != path.account => {
                return Err(format!("The path of {label} is {}. The simulated device signs for the keys of one account in each request. The first key is in account {first}'.", input.address_n));
            }
            _ => account = Some(path.account),
        }
        // The display form of a txid has its bytes in reverse order.
        let mut txid: [u8; 32] = hex::decode(&input.prev_hash)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| format!("The prev_hash of {label} is not the hex of 32 bytes."))?;
        txid.reverse();
        let value = amount(&label, &input.amount)?;
        total_in = total_in.checked_add(value).ok_or("The sum of the input amounts is too large.")?;
        let key = key_at(&path.indexes())?;
        inputs.push(sighash::Input {
            txid,
            index: input.prev_index,
            sequence: input.sequence.unwrap_or(DEFAULT_SEQUENCE),
            value,
            script_pubkey: p2pkh_script(&hash160(&public_key(&key))),
        });
        keys.push(SigningKey::from_bytes(&key.to_bytes()).map_err(|_| "The device has no key at this path.".to_string())?);
    }

    let mut outputs = Vec::new();
    let mut rows = Vec::new();
    let mut total_out: u64 = 0;
    let mut change_out: u64 = 0;
    for (i, output) in request.outputs.iter().enumerate() {
        let label = format!("output {i}");
        if output.script_type != "PAYTOADDRESS" {
            return Err(format!("The script type of {label} is {}. The device signs PAYTOADDRESS outputs only.", output.script_type));
        }
        let value = amount(&label, &output.amount)?;
        total_out = total_out.checked_add(value).ok_or("The sum of the output amounts is too large.")?;
        let (script, shown) = match (&output.address, &output.address_n) {
            (Some(address), None) => {
                let script = ZcashAddress::try_from_encoded(address)
                    .ok()
                    .and_then(|parsed| parsed.convert_if_network::<AddressScript>(NetworkType::Test).ok())
                    .ok_or_else(|| format!("The address of {label} is not a Testnet P2PKH or P2SH address."))?;
                (script.0, Some(address.clone()))
            }
            (None, Some(path_text)) => {
                let path = parse_path(&label, path_text)?;
                let key = public_key(&key_at(&path.indexes())?);
                // The rule of the firmware for change: the account of the inputs, chain 0 or
                // 1 and a small index (the path check gives the two), and an amount above zero.
                let change = Some(path.account) == account && value > 0;
                (p2pkh_script(&hash160(&key)), (!change).then(|| p2pkh_address(&key)))
            }
            _ => return Err(format!("The target of {label} must be one address or one path.")),
        };
        match shown {
            Some(address) => {
                let n = rows.len() / 2 + 1;
                rows.push((format!("Recipient #{n}"), address));
                rows.push((format!("Amount #{n}"), taz(value)));
            }
            None => change_out += value,
        }
        outputs.push(sighash::Output { value, script });
    }
    let fee = total_in
        .checked_sub(total_out)
        .ok_or("The sum of the output amounts is larger than the sum of the input amounts.")?;
    if request.locktime > 0 {
        // Nodes ignore the lock time of a transaction if each input has the largest sequence
        // number. The firmware shows a warning for such a request.
        let value = if inputs.iter().all(|input| input.sequence == u32::MAX) {
            format!("{}, with no effect", request.locktime)
        } else if request.locktime < LOCK_TIME_THRESHOLD {
            format!("block height {}", request.locktime)
        } else {
            format!("Unix time {}", request.locktime)
        };
        rows.push(("Locktime".into(), value));
    }
    rows.push(("Total amount".into(), taz(total_in - change_out)));
    rows.push(("Including fee".into(), taz(fee)));

    let tx = sighash::Tx {
        version_group_id: request.version_group_id,
        branch_id: request.branch_id,
        lock_time: request.locktime,
        expiry: request.expiry,
        inputs,
        outputs,
    };
    Ok(Checked { tx, keys, rows })
}

fn sign(params: &str) -> Result<TrezorSimSignatures, String> {
    let Checked { tx, keys, .. } = check(params)?;
    let (sapling, orchard) = (empty_sapling_digest(), empty_orchard_digest());
    let mut signatures = Vec::new();
    let mut script_sigs = Vec::new();
    for (i, key) in keys.iter().enumerate() {
        let digest = tx.sighash_all(i, &sapling, &orchard)?;
        // The digest is the message of the signature: the device does not hash it again.
        // The nonce is from RFC 6979, so the signature of one digest with one key is constant.
        let signature: Signature = key.sign_prehash(&digest).map_err(|_| format!("The device cannot sign input {i}."))?;
        let signature = signature.normalize_s().unwrap_or(signature);
        let der = signature.to_der();
        let public_key: [u8; 33] = key.verifying_key().to_encoded_point(true).as_bytes().try_into().expect("a compressed point has 33 bytes");
        script_sigs.push(p2pkh_script_sig(der.as_bytes(), &public_key)?);
        signatures.push(hex::encode(der.as_bytes()));
    }
    Ok(TrezorSimSignatures { signatures, serialized_tx: hex::encode(tx.bytes(&script_sigs)?) })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The 12 words of the phrase of the device.
    pub(crate) const PHRASE: &str = "all all all all all all all all all all all all";

    /// The BIP 39 seed of the phrase, with no passphrase.
    pub(crate) fn seed() -> [u8; 64] {
        let mut seed = [0; 64];
        pbkdf2::pbkdf2_hmac::<Sha512>(PHRASE.as_bytes(), b"mnemonic", 2048, &mut seed);
        seed
    }

    /// The compressed public key of the device at a path.
    pub(crate) fn public_key_at(path: &str) -> [u8; 33] {
        public_key(&key_at(&parse_path("a test", path).unwrap().indexes()).unwrap())
    }

    /// The result of the device for a request: the signatures and the transaction, or the error.
    pub(crate) fn sign_request(params: &str) -> Result<(Vec<String>, String), String> {
        sign(params).map(|result| (result.signatures, result.serialized_tx))
    }

    #[test]
    fn the_master_key_is_the_key_of_the_phrase() {
        let mut mac = HmacSha512::new_from_slice(b"Bitcoin seed").unwrap();
        mac.update(&seed());
        let out = mac.finalize().into_bytes();
        assert_eq!(out[..32], MASTER_KEY);
        assert_eq!(out[32..], MASTER_CHAIN_CODE);
    }

    /// The input and the output of the request of `test_spend_v5_input`, a device test of the
    /// firmware (tests/device_tests/zcash/test_sign_tx.py in trezor/trezor-firmware).
    const FIRMWARE_INPUT: &str = "tmBMyeJebzkP5naji8XUKqLyL1NDwNkgJFt";
    const FIRMWARE_OUTPUT: &str = "tmQoJ3PTXgQLaRRZZYT6xk8XtjRbr2kCqwu";

    fn firmware_request() -> String {
        format!(
            r#"{{
  "coin": "taz",
  "version": 5,
  "versionGroupId": 648488714,
  "branchId": {},
  "locktime": 0,
  "expiry": 0,
  "inputs": [
    {{ "address_n": "m/44'/1'/0'/0/9", "prev_hash": "f9231f2d6cdcd86b4892c95a5d2045bacd81f4060e8127073456fbb7b7b51568", "prev_index": 0, "amount": "4154120", "script_type": "SPENDADDRESS" }}
  ],
  "outputs": [
    {{ "address": "{FIRMWARE_OUTPUT}", "amount": "4134720", "script_type": "PAYTOADDRESS" }}
  ]
}}"#,
            0xC2D6_D0B4u32
        )
    }

    /// The transaction that the firmware makes for the request. The device test says that the
    /// network accepted it.
    const FIRMWARE_TX: &str = "050000800a27a726b4d0d6c20000000000000000016815b5b7b7fb56340727810e06f481cdba45205d5ac992486bd8dc6c2d1f23f9000000006a47304402201fc2effdaa338d4fd42a018debed2c8a170c57c7763faabf9596ea408961cc5b02200dd35764d2797723c73f2984c5ea49522d4558ca3c5143e95235f522f65c84b5012102b3397d76b093624981b3c3a279c79496d16820f821528b9e403bdfc162b34c3cffffffff0140173f00000000001976a914a579388225827d9f2fe9014add644487808c695d88ac000000";

    #[test]
    fn the_addresses_are_the_addresses_of_the_firmware() {
        assert_eq!(address_at("m/44'/1'/0'/0/9").unwrap(), FIRMWARE_INPUT);
        assert_eq!(address_at("m/44'/1'/0'/0/0").unwrap(), FIRMWARE_OUTPUT);
    }

    #[test]
    fn the_changed_address_is_a_testnet_address_of_the_device() {
        let address = trezor_sim_changed_address();
        assert!(address.starts_with("tm"), "{address}");
        assert_ne!(address, FIRMWARE_OUTPUT);
        assert_eq!(address, address_at("m/44'/1'/0'/0/1").unwrap());
    }

    #[test]
    fn the_result_is_the_result_of_the_firmware() {
        let result = sign(&firmware_request()).unwrap();
        assert_eq!(result.serialized_tx, FIRMWARE_TX);
        assert_eq!(
            result.signatures,
            ["304402201fc2effdaa338d4fd42a018debed2c8a170c57c7763faabf9596ea408961cc5b02200dd35764d2797723c73f2984c5ea49522d4558ca3c5143e95235f522f65c84b5"]
        );
        // The txid of the firmware test, in the order of block explorers.
        let txid = crate::txid::explorer_txid(&result.serialized_tx).unwrap();
        assert_eq!(txid, "c5309bd6a18f6bf374918b1c96e872af02e80d678c53d37547de03048ace79bf");
    }

    fn rows(params: &str) -> Vec<(String, String)> {
        check(params).unwrap().rows
    }

    fn error(params: &str) -> String {
        check(params).err().expect("the device must refuse the request")
    }

    fn pairs(rows: &[(&str, &str)]) -> Vec<(String, String)> {
        rows.iter().map(|(label, value)| (label.to_string(), value.to_string())).collect()
    }

    #[test]
    fn the_screen_of_the_firmware_request() {
        assert_eq!(
            rows(&firmware_request()),
            pairs(&[("Recipient #1", FIRMWARE_OUTPUT), ("Amount #1", "0.0413472 TAZ"), ("Total amount", "0.0415412 TAZ"), ("Including fee", "0.000194 TAZ")])
        );
    }

    /// A request with one coin of 100,000 zatoshis at m/44'/1'/0'/0/0 and the outputs given.
    /// `extra` goes in the input, for example a sequence number.
    fn request(extra: &str, outputs: &[&str]) -> String {
        format!(
            r#"{{ "coin": "taz", "version": 5, "versionGroupId": 648488714, "branchId": 3268858036, "locktime": 0, "expiry": 3000000,
  "inputs": [ {{ "address_n": "m/44'/1'/0'/0/0", "prev_hash": "{}", "prev_index": 1, "amount": "100000"{extra}, "script_type": "SPENDADDRESS" }} ],
  "outputs": [ {} ] }}"#,
            "ab".repeat(32),
            outputs.join(", ")
        )
    }

    fn pay(amount: u64) -> String {
        format!(r#"{{ "address": "{FIRMWARE_INPUT}", "amount": "{amount}", "script_type": "PAYTOADDRESS" }}"#)
    }

    fn to_path(path: &str, amount: u64) -> String {
        format!(r#"{{ "address_n": "{path}", "amount": "{amount}", "script_type": "PAYTOADDRESS" }}"#)
    }

    /// The outputs of the transaction that the device signs for a request, as (value, script hex).
    fn signed_outputs(params: &str) -> Vec<(u64, String)> {
        let result = sign(params).unwrap();
        let parts = crate::txid::tests::v5_parts(&hex::decode(result.serialized_tx).unwrap());
        parts.outputs.into_iter().map(|(value, script)| (value, hex::encode(script))).collect()
    }

    fn script_of(path: &str) -> String {
        let key = public_key(&key_at(&parse_path("a test", path).unwrap().indexes()).unwrap());
        hex::encode(p2pkh_script(&hash160(&key)))
    }

    #[test]
    fn a_change_output_on_chain_1_is_hidden() {
        let params = request("", &[&pay(60_000), &to_path("m/44'/1'/0'/1/0", 39_000)]);
        assert_eq!(
            rows(&params),
            pairs(&[("Recipient #1", FIRMWARE_INPUT), ("Amount #1", "0.0006 TAZ"), ("Total amount", "0.00061 TAZ"), ("Including fee", "0.00001 TAZ")])
        );
        assert_eq!(signed_outputs(&params)[1], (39_000, script_of("m/44'/1'/0'/1/0")));
    }

    #[test]
    fn a_change_output_on_chain_0_is_hidden() {
        let params = request("", &[&pay(60_000), &to_path("m/44'/1'/0'/0/7", 39_000)]);
        assert_eq!(rows(&params).len(), 4);
        assert_eq!(rows(&params)[2], ("Total amount".to_string(), "0.00061 TAZ".to_string()));
        assert_eq!(signed_outputs(&params)[1], (39_000, script_of("m/44'/1'/0'/0/7")));
    }

    #[test]
    fn an_output_with_a_path_of_another_account_is_a_payment() {
        let params = request("", &[&pay(60_000), &to_path("m/44'/1'/3'/1/0", 39_000)]);
        let address = address_at("m/44'/1'/3'/1/0").unwrap();
        assert!(address.starts_with("tm"));
        assert_eq!(
            rows(&params),
            pairs(&[
                ("Recipient #1", FIRMWARE_INPUT),
                ("Amount #1", "0.0006 TAZ"),
                ("Recipient #2", &address),
                ("Amount #2", "0.00039 TAZ"),
                ("Total amount", "0.001 TAZ"),
                ("Including fee", "0.00001 TAZ"),
            ])
        );
        assert_eq!(signed_outputs(&params)[1], (39_000, script_of("m/44'/1'/3'/1/0")));
    }

    #[test]
    fn a_change_output_with_no_amount_is_a_payment() {
        let shown = |output: &str| rows(&request("", &[output])).len() == 4;
        assert!(!shown(&to_path("m/44'/1'/0'/1/1000000", 39_000)));
        assert!(shown(&to_path("m/44'/1'/0'/1/0", 0)));
    }

    /// The firmware gives the error "Forbidden key path" for these paths.
    #[test]
    fn a_path_with_an_index_above_the_limit_is_refused() {
        let refused = |params: &str| sign_request(params).unwrap_err().contains("refuses an index larger than 1000000");
        assert!(refused(&request("", &[&to_path("m/44'/1'/0'/1/1000001", 39_000)])));
        assert!(refused(&request("", &[&pay(99_000)]).replace("m/44'/1'/0'/0/0\"", "m/44'/1'/0'/0/1000001\"")));
    }

    #[test]
    fn a_lock_time_has_a_row_before_the_total() {
        let height = request("", &[&pay(99_000)]).replace("\"locktime\": 0", "\"locktime\": 2500000");
        assert_eq!(rows(&height)[2], ("Locktime".to_string(), "2500000, with no effect".to_string()));
        assert_eq!(rows(&height).len(), 5);
        let with_sequence = |lock_time: u32| {
            let params = height.replace("2500000", &lock_time.to_string()).replace("\"script_type\": \"SPENDADDRESS\"", "\"sequence\": 4294967294, \"script_type\": \"SPENDADDRESS\"");
            rows(&params)[2].1.clone()
        };
        assert_eq!(with_sequence(2_500_000), "block height 2500000");
        assert_eq!(with_sequence(1_800_000_000), "Unix time 1800000000");
    }

    #[test]
    fn a_p2sh_payment_is_signed() {
        let address = ZcashAddress::from_transparent_p2sh(NetworkType::Test, [7; 20]).encode();
        let params = request("", &[&pay(99_000).replace(FIRMWARE_INPUT, &address)]);
        assert_eq!(rows(&params)[0].1, address);
        assert_eq!(signed_outputs(&params), [(99_000, format!("a914{}87", "07".repeat(20)))]);
    }

    #[test]
    fn the_default_sequence_and_an_explicit_sequence() {
        let sequence = |params: &str| crate::txid::tests::v5_parts(&hex::decode(sign(params).unwrap().serialized_tx).unwrap()).inputs[0].2;
        let default = request("", &[&pay(99_000)]);
        let explicit = request(", \"sequence\": 4294967294", &[&pay(99_000)]);
        assert_eq!(sequence(&default), 0xFFFF_FFFF);
        assert_eq!(sequence(&explicit), 0xFFFF_FFFE);
        assert_ne!(sign(&default).unwrap().signatures, sign(&explicit).unwrap().signatures);
        // The default sequence, when the request gives it, has the same signature.
        let same = request(", \"sequence\": 4294967295", &[&pay(99_000)]);
        assert_eq!(sign(&default).unwrap().signatures, sign(&same).unwrap().signatures);
    }

    #[test]
    fn the_input_has_the_txid_in_reverse_order() {
        let params = request("", &[&pay(99_000)]).replace(&"ab".repeat(32), &format!("{}cd", "ab".repeat(31)));
        let parts = crate::txid::tests::v5_parts(&hex::decode(sign(&params).unwrap().serialized_tx).unwrap());
        assert_eq!(parts.inputs[0].0[0], 0xcd);
        assert_eq!(parts.inputs[0].1, 1);
    }

    #[test]
    fn each_signature_is_valid_for_the_key_of_its_path() {
        use k256::ecdsa::signature::hazmat::PrehashVerifier;
        let two = request("", &[&pay(150_000)]).replace(
            "\"inputs\": [",
            &format!(r#""inputs": [ {{ "address_n": "m/44'/1'/0'/1/5", "prev_hash": "{}", "prev_index": 0, "amount": "60000", "script_type": "SPENDADDRESS" }},"#, "01".repeat(32)),
        );
        let checked = check(&two).unwrap();
        let result = sign(&two).unwrap();
        assert_eq!(result.signatures.len(), 2);
        for (i, signature) in result.signatures.iter().enumerate() {
            let signature = Signature::from_der(&hex::decode(signature).unwrap()).unwrap();
            assert!(signature.normalize_s().is_none(), "the signature has a low S");
            let digest = checked.tx.sighash_all(i, &empty_sapling_digest(), &empty_orchard_digest()).unwrap();
            checked.keys[i].verifying_key().verify_prehash(&digest, &signature).unwrap();
        }
        assert_eq!(checked.tx.inputs[0].script_pubkey, hex::decode(script_of("m/44'/1'/0'/1/5")).unwrap());
    }

    #[test]
    fn amounts_as_text() {
        assert_eq!(taz(0), "0 TAZ");
        assert_eq!(taz(1), "0.00000001 TAZ");
        assert_eq!(taz(100_000_000), "1 TAZ");
        assert_eq!(taz(2_100_000_000_000_000), "21000000 TAZ");
        assert_eq!(taz(150_000_000), "1.5 TAZ");
    }

    #[test]
    fn a_request_for_a_different_coin_or_version_is_refused() {
        let good = request("", &[&pay(99_000)]);
        assert_eq!(error(&good.replace("\"taz\"", "\"zec\"")), "The coin of the request is zec. The simulated device signs for the coin taz (Testnet) only.");
        assert_eq!(error(&good.replace("\"taz\"", "\"btc\"")), "The coin of the request is btc. The simulated device signs for the coin taz (Testnet) only.");
        assert_eq!(error(&good.replace("\"version\": 5", "\"version\": 4")), "The request is for a version 4 transaction. The device signs version 5 transactions only.");
        assert_eq!(
            error(&good.replace("648488714", "2301567109")),
            "The version group ID of the request is 0x892f2085. The version group ID of version 5 is 0x26a7270a."
        );
    }

    #[test]
    fn a_request_that_is_not_the_json_of_the_demo_is_refused() {
        let good = request("", &[&pay(99_000)]);
        let start = "The device cannot read the request. The error of the JSON parser is: ";
        for bad in [
            String::new(),
            "{".into(),
            good.replace("\"coin\": \"taz\",", ""),
            good.replace("\"expiry\"", "\"overwintered\": true, \"expiry\""),
            good.replace("\"prev_index\": 1,", "\"prev_index\": 1, \"script_sig\": \"00\","),
            good.replace("\"amount\": \"99000\",", "\"amount\": \"99000\", \"op_return_data\": \"00\","),
            good.replace("\"amount\": \"100000\"", "\"amount\": 100000"),
            good.replace("\"m/44'/1'/0'/0/0\"", "[2147483692, 2147483649, 2147483648, 0, 0]"),
            good.replace("\"prev_index\": 1", "\"prev_index\": -1"),
        ] {
            let error = error(&bad);
            assert!(error.starts_with(start) && error.ends_with('.'), "{error}");
        }
    }

    #[test]
    fn a_request_with_no_inputs_is_refused() {
        let params = r#"{ "coin": "taz", "version": 5, "versionGroupId": 648488714, "branchId": 1, "locktime": 0, "expiry": 0, "inputs": [], "outputs": [] }"#;
        assert_eq!(error(params), "The request has no inputs. Thus, the device has nothing to sign.");
    }

    #[test]
    fn a_path_of_a_different_shape_is_refused() {
        let good = request("", &[&pay(99_000)]);
        let shape = "The device uses paths m/44'/1'/account'/change/index, with change 0 or 1.";
        for path in [
            "m/44'/133'/0'/0/0",
            "m/49'/1'/0'/0/0",
            "m/44'/1'/0'/2/0",
            "m/44'/1'/0/0/0",
            "m/44'/1'/0'/0'/0",
            "m/44'/1'/0'/0",
            "m/44'/1'/0'/0/0/0",
            "44'/1'/0'/0/0",
            "m/44'/1'/0'/0/2147483648",
            "m/44'/1'/2147483648'/0/0",
            "m/44'/1'/0'/0/+1",
            "m/44h/1h/0h/0/0",
            "",
        ] {
            assert_eq!(error(&good.replace("m/44'/1'/0'/0/0", path)), format!("The path of input 0 is {path}. {shape}"));
        }
        let params = request("", &[&to_path("m/44'/1'/0'/2/0", 99_000)]);
        assert_eq!(error(&params), format!("The path of output 0 is m/44'/1'/0'/2/0. {shape}"));
    }

    #[test]
    fn inputs_of_two_accounts_are_refused() {
        let two = request("", &[&pay(150_000)]).replace(
            "\"inputs\": [",
            &format!(r#""inputs": [ {{ "address_n": "m/44'/1'/2'/0/0", "prev_hash": "{}", "prev_index": 0, "amount": "60000", "script_type": "SPENDADDRESS" }},"#, "01".repeat(32)),
        );
        assert_eq!(
            error(&two),
            "The path of input 1 is m/44'/1'/0'/0/0. The simulated device signs for the keys of one account in each request. The first key is in account 2'."
        );
    }

    #[test]
    fn a_script_type_that_the_demo_does_not_make_is_refused() {
        let good = request("", &[&pay(99_000)]);
        assert_eq!(error(&good.replace("SPENDADDRESS", "SPENDMULTISIG")), "The script type of input 0 is SPENDMULTISIG. The device signs SPENDADDRESS inputs only.");
        assert_eq!(error(&good.replace("PAYTOADDRESS", "PAYTOOPRETURN")), "The script type of output 0 is PAYTOOPRETURN. The device signs PAYTOADDRESS outputs only.");
    }

    #[test]
    fn an_input_with_incorrect_data_is_refused() {
        let good = request("", &[&pay(99_000)]);
        for bad in ["ab", "zz", &"ab".repeat(33)] {
            assert_eq!(error(&good.replace(&"ab".repeat(32), bad)), "The prev_hash of input 0 is not the hex of 32 bytes.");
        }
        for bad in ["", "-1", "+1", "1.5", "0x10", "18446744073709551616", " 1"] {
            assert_eq!(error(&good.replace("\"100000\"", &format!("\"{bad}\""))), "The amount of input 0 is not a number of zatoshis.");
            assert_eq!(error(&good.replace("\"99000\"", &format!("\"{bad}\""))), "The amount of output 0 is not a number of zatoshis.");
        }
    }

    #[test]
    fn an_address_that_is_not_a_transparent_testnet_address_is_refused() {
        let message = "The address of output 0 is not a Testnet P2PKH or P2SH address.";
        let mainnet = ZcashAddress::from_transparent_p2pkh(NetworkType::Main, [7; 20]).encode();
        let unified = crate::testnet_address(&crate::demo_shop_key().address_at(0u32, orchard::keys::Scope::External));
        for address in [mainnet.as_str(), unified.as_str(), "tm", "", "not an address"] {
            let params = request("", &[&pay(99_000).replace(FIRMWARE_INPUT, address)]);
            assert_eq!(error(&params), message, "{address}");
        }
    }

    #[test]
    fn an_output_needs_one_target() {
        let both = pay(99_000).replace("\"amount\"", "\"address_n\": \"m/44'/1'/0'/1/0\", \"amount\"");
        assert_eq!(error(&request("", &[&both])), "The target of output 0 must be one address or one path.");
        let none = r#"{ "amount": "99000", "script_type": "PAYTOADDRESS" }"#;
        assert_eq!(error(&request("", &[none])), "The target of output 0 must be one address or one path.");
    }

    #[test]
    fn sums_that_are_incorrect_are_refused() {
        assert_eq!(error(&request("", &[&pay(100_001)])), "The sum of the output amounts is larger than the sum of the input amounts.");
        let max = u64::MAX;
        assert_eq!(error(&request("", &[&pay(max), &pay(1)])), "The sum of the output amounts is too large.");
        let two = request("", &[&pay(1)]).replace(
            "\"inputs\": [",
            &format!(r#""inputs": [ {{ "address_n": "m/44'/1'/0'/0/1", "prev_hash": "{}", "prev_index": 0, "amount": "{max}", "script_type": "SPENDADDRESS" }},"#, "01".repeat(32)),
        );
        assert_eq!(error(&two), "The sum of the input amounts is too large.");
    }

    #[test]
    fn a_request_with_no_outputs_gives_all_to_the_fee() {
        assert_eq!(rows(&request("", &[])), pairs(&[("Total amount", "0.001 TAZ"), ("Including fee", "0.001 TAZ")]));
    }
}
