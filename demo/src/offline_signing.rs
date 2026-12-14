//! Offline signing: read a PCZT (ZIP 374). A PCZT is the file for a transaction that moves between
//! roles.
//!
//! The demo parses the PCZT bytes and lists each field with its state, its value, and the roles
//! that ZIP 374 names for it. The rows cover Global and the fields of the Orchard and Ironwood
//! bundles that the parsed bytes hold. A pool with no data has one row, its actions, with the state
//! absent.
//! The demo does not show the value of a secret field, such as a seed or a signing key. It shows
//! only that the field is present.
//! The function runs in the browser and keeps no copy of the PCZT bytes: it has no storage and no
//! network call.

use std::collections::BTreeMap;

use wasm_bindgen::prelude::*;

/// The example PCZTs: a name and the file bytes. The tests rebuild each file from a fixed seed.
const EXAMPLES: [(&str, &[u8]); 10] = [
    ("orchard-1-creator-constructor", include_bytes!("../testdata/pczt/orchard-1-creator-constructor.pczt")),
    ("orchard-2-io-finalizer", include_bytes!("../testdata/pczt/orchard-2-io-finalizer.pczt")),
    ("orchard-3-updater", include_bytes!("../testdata/pczt/orchard-3-updater.pczt")),
    ("orchard-4-prover", include_bytes!("../testdata/pczt/orchard-4-prover.pczt")),
    ("orchard-5-signer", include_bytes!("../testdata/pczt/orchard-5-signer.pczt")),
    ("ironwood-1-creator-constructor", include_bytes!("../testdata/pczt/ironwood-1-creator-constructor.pczt")),
    ("ironwood-2-io-finalizer", include_bytes!("../testdata/pczt/ironwood-2-io-finalizer.pczt")),
    ("ironwood-3-updater", include_bytes!("../testdata/pczt/ironwood-3-updater.pczt")),
    ("ironwood-4-prover", include_bytes!("../testdata/pczt/ironwood-4-prover.pczt")),
    ("ironwood-5-signer", include_bytes!("../testdata/pczt/ironwood-5-signer.pczt")),
];

/// The largest number of PCZT bytes that the demo reads.
pub(crate) const MAX_PCZT_BYTES: usize = 1 << 20;

/// The commit of zcash/zips whose ZIP 374 text the role table follows.
pub(crate) const ZIP_374_COMMIT: &str = "f61eb3e35802dfe8d71f73f20f6b200eb55d5596";

/// The pczt crate version whose fields the role table covers. A test compares it with Cargo.toml.
#[cfg(test)]
pub(crate) const PCZT_VERSION: &str = "=0.10.0";

const NO_ROLE: &str = "No role named in ZIP 374";

/// The value of a row whose field holds a secret.
const NOT_SHOWN: &str = "not shown";

/// The roles that ZIP 374 names for one field, in the field's own text or in the section "Roles".
/// `sets` holds the roles that write the field, `clears` the roles that remove it, and `reads` the
/// roles that need it or check it. For the four flag bits of tx_modifiable, `sets` means that the
/// role sets the bit to true, and `clears` means that the role sets the bit to false. ZIP 374 does
/// not give the direction of a Constructor update of bit 2, so that row puts the Constructor in
/// both columns. An empty `clears` or `reads` means that the ZIP names no role. The Combiner merges
/// every field; `reads` names it only where its merge rules name the field. The table leaves out
/// the Verifier. ZIP 374 says that the Verifier is not a step in the transaction lifecycle, and
/// that anyone can run it to check that the fields agree.
struct Roles {
    field: &'static str,
    sets: &'static str,
    clears: &'static str,
    reads: &'static str,
    section: &'static str,
    note: &'static str,
}

const fn r(field: &'static str, sets: &'static str, clears: &'static str, reads: &'static str, section: &'static str, note: &'static str) -> Roles {
    Roles { field, sets, clears, reads, section, note }
}

const FLAG_CLEARS: &str = "Constructor, IO Finalizer, Signer, Combiner";

/// One row for each field. A field of an action has the prefix `actions.`. The Ironwood bundle
/// uses the same fields as the Orchard bundle (ZIP 374, `IronwoodBundle`).
const ROLES: &[Roles] = &[
    r("tx_version", "Creator", "", "Constructor, Combiner, Transaction Extractor", "Global", ""),
    r("version_group_id", "Creator", "", "Combiner, Transaction Extractor", "Global", ""),
    r("consensus_branch_id", "Creator", "", "Combiner, Transaction Extractor", "Global", ""),
    r("fallback_lock_time", "Creator", "", "Combiner", "Global", "If absent, the lock time is 0."),
    r("expiry_height", "Creator", "", "Combiner", "Global", ""),
    r("coin_type", "Creator", "", "Combiner", "Global", "Roles that encode network-specific information, for example derivation paths, should check against it."),
    r("transparent_inputs_modifiable", "Creator", FLAG_CLEARS, "Constructor, Combiner", "Global", "Bit 0 of tx_modifiable. The IO Finalizer clears it if there are shielded spends or outputs. A Signer clears it unless its signature uses SIGHASH_ANYONECANPAY."),
    r("transparent_outputs_modifiable", "Creator", FLAG_CLEARS, "Constructor, Combiner", "Global", "Bit 1 of tx_modifiable. The IO Finalizer clears it if there are shielded spends or outputs. A Signer clears it unless its signature uses SIGHASH_NONE."),
    r("has_sighash_single", "Constructor, Signer, Combiner", "Creator, Constructor", "Constructor, Combiner", "Global", "Bit 2 of tx_modifiable. The Creator sets it to false. A Signer sets it to true if its signature uses SIGHASH_SINGLE. The Combiner merges it towards true."),
    r("shielded_modifiable", "Creator", FLAG_CLEARS, "Constructor, Combiner", "Global", "Bit 7 of tx_modifiable. The IO Finalizer clears it if there are shielded spends or outputs. Every Signer clears it."),
    r("proprietary", NO_ROLE, "", "Combiner", "Proprietary Use fields", "For internal processes only."),
    r("actions", "Constructor", "", "Combiner, Transaction Extractor", "OrchardBundle", "An Updater, IO Finalizer, Signer, Combiner or Spend Finalizer modifies entries."),
    r("flags", "Creator", "", "Constructor, IO Finalizer, Combiner", "OrchardBundle", ""),
    r("value_sum", "Creator, Constructor", "", "IO Finalizer, Combiner, Transaction Extractor", "OrchardBundle", ""),
    r("anchor", "Creator, Updater", "", "Updater, Combiner, Constructor, Prover, Signer, Transaction Extractor", "OrchardBundle", "Transaction version 5: the Creator sets it, it does not change, and a Signer needs it. Transaction version 6: an Updater can set or replace it before proving."),
    r("note_version", "Creator", "", "Combiner", "OrchardBundle", "V2 for Orchard, V3 for Ironwood."),
    r("zkproof", "Prover", "Updater", "Transaction Extractor", "OrchardBundle", "Transaction version 6: it MUST be cleared if the anchor is replaced."),
    r("bsk", "IO Finalizer", "", "Combiner, Transaction Extractor", "OrchardBundle", ""),
    r("actions.cv_net", "Constructor", "", "IO Finalizer, Signer, Combiner, Transaction Extractor", "OrchardAction", ""),
    r("actions.spend", "Constructor", "", "", "OrchardAction", "The rows of its fields follow."),
    r("actions.output", "Constructor", "", "", "OrchardAction", "The rows of its fields follow."),
    r("actions.rcv", "Constructor", "Redactor", "IO Finalizer, Prover, Signer", "OrchardAction", ""),
    r("actions.spend.nullifier", "Constructor", "", "Combiner", "OrchardSpend", ""),
    r("actions.spend.rk", "Constructor", "", "Combiner, Transaction Extractor", "OrchardSpend", ""),
    r("actions.spend.spend_auth_sig", "Signer, IO Finalizer", "", "Transaction Extractor", "OrchardSpend", "The IO Finalizer signs the dummy spends."),
    r("actions.spend.recipient", "Constructor", "", "Prover, IO Finalizer", "OrchardSpend", ""),
    r("actions.spend.value", NO_ROLE, "Redactor", "Updater, Prover, Signer", "OrchardSpend", ""),
    r("actions.spend.rho", "Constructor", "", "Prover", "OrchardSpend", ""),
    r("actions.spend.rseed", "Constructor", "", "Prover", "OrchardSpend", ""),
    r("actions.spend.fvk", "Updater", "", "Prover", "OrchardSpend", ""),
    r("actions.spend.witness", "Constructor, Updater", "", "Updater, Prover", "OrchardSpend", "Transaction version 6: an Updater can add it after signing."),
    r("actions.spend.alpha", "Constructor", "Redactor", "Prover, Signer", "OrchardSpend", ""),
    r("actions.spend.zip32_derivation", "Updater", "", "", "OrchardSpend", "Key paths for signing spends."),
    r("actions.spend.dummy_sk", "Constructor", "IO Finalizer", "IO Finalizer, Signer", "OrchardSpend", "Signers MUST reject a PCZT that contains it."),
    r("actions.spend.proprietary", NO_ROLE, "", "Combiner", "Proprietary Use fields", "For internal processes only."),
    r("actions.output.cmx", "Constructor", "", "Combiner", "OrchardOutput", ""),
    r("actions.output.ephemeral_key", "Constructor", "", "Combiner", "OrchardOutput", ""),
    r("actions.output.enc_ciphertext", "Constructor", "", "Signer, Combiner", "OrchardOutput", ""),
    r("actions.output.out_ciphertext", "Constructor", "", "Signer, Combiner", "OrchardOutput", ""),
    r("actions.output.recipient", "Constructor", "", "Prover, IO Finalizer, Signer", "OrchardOutput", ""),
    r("actions.output.value", NO_ROLE, "", "Prover, Signer", "OrchardOutput", "ZIP 374 says that it can be dropped for Signers who do not need it."),
    r("actions.output.rseed", "Constructor", "", "Prover", "OrchardOutput", ""),
    r("actions.output.ock", NO_ROLE, "", "Signer", "OrchardOutput", "Absent if the Constructor used no OVK."),
    r("actions.output.zip32_derivation", NO_ROLE, "", "", "OrchardOutput", ""),
    r("actions.output.user_address", "Updater", "", "Signer", "OrchardOutput", "Signers MUST check that it contains the recipient."),
    r("actions.output.proprietary", NO_ROLE, "", "Combiner", "Proprietary Use fields", "For internal processes only."),
];

/// The fields of one PCZT. The lists are parallel, one row for each field. The field
/// `tx_modifiable` has four rows, one for each flag. A state is `present` or `absent`. The
/// columns `sets`, `clears`, `reads`, `sections` and `notes` come from the role table.
/// `zip_374_commit` is the zcash/zips commit whose ZIP 374 text the role columns follow.
#[wasm_bindgen(getter_with_clone)]
pub struct PcztReading {
    pub encoding_version: u32,
    pub zip_374_commit: String,
    pub names: Vec<String>,
    pub states: Vec<String>,
    pub values: Vec<String>,
    pub sets: Vec<String>,
    pub clears: Vec<String>,
    pub reads: Vec<String>,
    pub sections: Vec<String>,
    pub notes: Vec<String>,
}

/// The example PCZTs. The file of example `i` is the next `lengths[i]` bytes of `bytes`.
#[wasm_bindgen(getter_with_clone)]
pub struct PcztExamples {
    pub names: Vec<String>,
    pub lengths: Vec<u32>,
    pub bytes: Vec<u8>,
}

/// Gives the example PCZTs. They are Testnet files, one for each stage of the lifecycle.
#[wasm_bindgen]
pub fn pczt_examples() -> PcztExamples {
    let names = EXAMPLES.iter().map(|(name, _)| name.to_string()).collect();
    let lengths = EXAMPLES.iter().map(|(_, bytes)| bytes.len() as u32).collect();
    let bytes = EXAMPLES.iter().flat_map(|(_, bytes)| bytes.iter().copied()).collect();
    PcztExamples { names, lengths, bytes }
}

/// Reads the fields of the PCZT bytes in `bytes`.
#[wasm_bindgen]
pub fn read_pczt(bytes: &[u8]) -> Result<PcztReading, JsError> {
    read(bytes).map_err(|error| JsError::new(&error))
}

fn read(bytes: &[u8]) -> Result<PcztReading, String> {
    let pczt = parse(bytes)?;
    // The parse accepted the header, so bytes 4 to 8 hold the version.
    let encoding_version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let global = pczt.global();
    let mut rows = Rows::default();
    rows.present("tx_version", global.tx_version().to_string());
    rows.present("version_group_id", format!("{:#010x}", global.version_group_id()));
    rows.present("consensus_branch_id", format!("{:#010x}", global.consensus_branch_id()));
    match global.fallback_lock_time() {
        Some(time) => rows.present("fallback_lock_time", time.to_string()),
        None => rows.absent("fallback_lock_time"),
    }
    rows.present("expiry_height", global.expiry_height().to_string());
    rows.present("coin_type", global.coin_type().to_string());
    rows.present("transparent_inputs_modifiable", global.inputs_modifiable().to_string());
    rows.present("transparent_outputs_modifiable", global.outputs_modifiable().to_string());
    rows.present("has_sighash_single", global.has_sighash_single().to_string());
    rows.present("shielded_modifiable", global.shielded_modifiable().to_string());
    rows.keys("proprietary", global.proprietary());
    rows.bundle("orchard", pczt.orchard());
    rows.bundle("ironwood", pczt.ironwood());
    let Rows { names, states, values, sets, clears, reads, sections, notes } = rows;
    let zip_374_commit = ZIP_374_COMMIT.to_string();
    Ok(PcztReading { encoding_version, zip_374_commit, names, states, values, sets, clears, reads, sections, notes })
}

/// Parses the PCZT bytes in `bytes`, with the size limit and the error text of the demo. The
/// other offline-signing demos use the same function.
pub(crate) fn parse(bytes: &[u8]) -> Result<pczt::Pczt, String> {
    if bytes.len() > MAX_PCZT_BYTES {
        return Err("The PCZT bytes are too large. The demo reads up to 1 MiB.".into());
    }
    if bytes.is_empty() {
        return Err("The PCZT bytes are empty. Give the bytes of a PCZT.".into());
    }
    pczt::parse(bytes).map_err(|error| match error {
        pczt::ParseError::TooShort => "The PCZT bytes are too short.".to_string(),
        pczt::ParseError::NotPczt => "The PCZT header is incorrect.".to_string(),
        pczt::ParseError::UnknownVersion(version) => {
            format!("This PCZT has encoding version {version}. The demo reads encoding versions 1 and 2.")
        }
        pczt::ParseError::Invalid(_) | pczt::ParseError::MissingRequiredField(_) => {
            "The PCZT bytes are incomplete or invalid.".to_string()
        }
    })
}

#[derive(Default)]
struct Rows {
    names: Vec<String>,
    states: Vec<String>,
    values: Vec<String>,
    sets: Vec<String>,
    clears: Vec<String>,
    reads: Vec<String>,
    sections: Vec<String>,
    notes: Vec<String>,
}

impl Rows {
    fn push(&mut self, name: &str, state: &str, value: String) {
        let field = role_field(name);
        let roles = ROLES.iter().find(|roles| roles.field == field);
        let column = |get: fn(&Roles) -> &'static str| roles.map_or("", get).to_string();
        self.sets.push(column(|roles| roles.sets));
        self.clears.push(column(|roles| roles.clears));
        self.reads.push(column(|roles| roles.reads));
        self.sections.push(column(|roles| roles.section));
        self.notes.push(column(|roles| roles.note));
        self.names.push(name.into());
        self.states.push(state.into());
        self.values.push(value);
    }

    fn present(&mut self, name: &str, value: String) {
        self.push(name, "present", value);
    }

    fn absent(&mut self, name: &str) {
        self.push(name, "absent", String::new());
    }

    fn add(&mut self, name: &str, value: Option<String>) {
        match value {
            Some(value) => self.present(name, value),
            None => self.absent(name),
        }
    }

    /// The demo shows the keys of the proprietary entries. The values stay private.
    fn keys(&mut self, name: &str, map: &BTreeMap<String, Vec<u8>>) {
        let keys: Vec<&str> = map.keys().map(String::as_str).collect();
        self.add(name, (!keys.is_empty()).then(|| keys.join(", ")));
    }

    /// The rows of one Orchard or Ironwood bundle. `pool` is the prefix of each row name.
    fn bundle(&mut self, pool: &str, bundle: &pczt::orchard::Bundle) {
        let actions = bundle.actions();
        if is_empty_bundle(pool, bundle) {
            self.add(&format!("{pool}.actions"), None);
            return;
        }
        self.present(&format!("{pool}.actions"), actions.len().to_string());
        self.present(&format!("{pool}.flags"), format!("{:#04x}", bundle.flags()));
        self.present(&format!("{pool}.value_sum"), signed_value(*bundle.value_sum()));
        self.add(&format!("{pool}.anchor"), bundle.anchor().map(hex::encode));
        self.add(&format!("{pool}.zkproof"), bundle.zkproof().as_ref().map(|proof| byte_count(proof.len())));
        for (i, action) in actions.iter().enumerate() {
            let name = |field: &str| format!("{pool}.actions.{i}.{field}");
            self.add(&name("cv_net"), action.cv_net().map(hex::encode));
            let spend = action.spend();
            self.present(&name("spend.nullifier"), hex::encode(spend.nullifier()));
            self.present(&name("spend.rk"), hex::encode(spend.rk()));
            self.add(&name("spend.spend_auth_sig"), spend.spend_auth_sig().map(|sig| byte_count(sig.len())));
            self.add(&name("spend.witness"), spend.witness().as_ref().map(|(position, _)| format!("position {position}")));
            self.add(&name("spend.dummy_sk"), spend.dummy_sk().as_ref().map(|_| NOT_SHOWN.to_string()));
            self.keys(&name("spend.proprietary"), spend.proprietary());
            let output = action.output();
            self.add(&name("output.cmx"), output.cmx().map(hex::encode));
            self.present(&name("output.ephemeral_key"), hex::encode(output.ephemeral_key()));
            let ciphertext = match output.enc_ciphertext() {
                pczt::orchard::EncCiphertext::Encrypted(bytes) => format!("{}, encrypted", byte_count(bytes.len())),
                pczt::orchard::EncCiphertext::MemoPlaintext(memo) => {
                    format!("memo plaintext, {}", byte_count(memo.as_stripped_bytes().len()))
                }
            };
            self.present(&name("output.enc_ciphertext"), ciphertext);
            self.present(&name("output.out_ciphertext"), byte_count(output.out_ciphertext().len()));
            self.add(&name("output.recipient"), output.recipient().map(hex::encode));
            self.add(&name("output.value"), output.value().map(|value| value.to_string()));
            self.add(&name("output.rseed"), output.rseed().map(|_| NOT_SHOWN.to_string()));
            self.add(&name("output.user_address"), output.user_address().clone());
            self.keys(&name("output.proprietary"), output.proprietary());
        }
    }
}

/// The value_sum of a bundle is a magnitude and a sign. A negative zero shows as 0.
fn signed_value((magnitude, negative): (u64, bool)) -> String {
    let sign = if negative && magnitude > 0 { "-" } else { "" };
    format!("{sign}{magnitude}")
}

/// The flags of a new bundle of the pool: spends and outputs enabled, and for Ironwood also
/// cross-address outputs (pczt 0.10.0, `orchard.rs`).
fn default_flags(pool: &str) -> u8 {
    if pool == "ironwood" { 0x07 } else { 0x03 }
}

/// Whether the bundle is the empty bundle that the pczt crate gives for a pool with no data. The v1
/// encoding cannot hold an Ironwood bundle, and the v2 encoding leaves out an empty bundle. In both
/// cases the parse gives this bundle, so the demo cannot tell the cases apart. The check uses the
/// fields that the crate gives a getter for: no actions, the default flags, a value_sum of 0, and no
/// anchor and no proof.
fn is_empty_bundle(pool: &str, bundle: &pczt::orchard::Bundle) -> bool {
    bundle.actions().is_empty()
        && *bundle.flags() == default_flags(pool)
        && *bundle.value_sum() == (0, false)
        && bundle.anchor().is_none()
        && bundle.zkproof().is_none()
}

fn byte_count(count: usize) -> String {
    format!("{count} bytes")
}

/// The field of the role table for the row `name`. A bundle row drops its pool, and an action row
/// drops its index: `orchard.actions.0.spend.rk` has the roles of `actions.spend.rk`.
fn role_field(name: &str) -> String {
    let Some((_, field)) = name.split_once('.').filter(|(pool, _)| *pool == "orchard" || *pool == "ironwood") else {
        return name.to_string();
    };
    let mut parts: Vec<&str> = field.split('.').collect();
    if parts.len() > 1 && parts[0] == "actions" {
        parts.remove(1);
    }
    parts.join(".")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use pczt::roles::{creator::Creator, updater::Updater};
    use zcash_protocol::consensus::BranchId;

    fn branch(id: BranchId) -> u32 {
        u32::from(id)
    }

    /// A v5 PCZT from the Creator: Testnet, no lock time.
    fn creator_bytes() -> Vec<u8> {
        Creator::new(branch(BranchId::Nu5), 2_000_000, 1, Some([0; 32]), Some([0; 32]))
            .unwrap()
            .build()
            .unwrap()
            .serialize()
            .unwrap()
    }

    fn row<'a>(reading: &'a PcztReading, name: &str) -> (&'a str, &'a str) {
        let i = reading.names.iter().position(|n| n == name).unwrap_or_else(|| panic!("no row {name}"));
        (&reading.states[i], &reading.values[i])
    }

    #[test]
    fn global_fields_of_a_creator_pczt() {
        let reading = read(&creator_bytes()).unwrap();
        assert_eq!(reading.encoding_version, 1);
        assert_eq!(row(&reading, "tx_version"), ("present", "5"));
        assert_eq!(row(&reading, "version_group_id"), ("present", "0x26a7270a"));
        assert_eq!(row(&reading, "consensus_branch_id"), ("present", "0xc2d6d0b4"));
        assert_eq!(row(&reading, "fallback_lock_time"), ("absent", ""));
        assert_eq!(row(&reading, "expiry_height"), ("present", "2000000"));
        assert_eq!(row(&reading, "coin_type"), ("present", "1"));
        assert_eq!(row(&reading, "transparent_inputs_modifiable"), ("present", "true"));
        assert_eq!(row(&reading, "transparent_outputs_modifiable"), ("present", "true"));
        assert_eq!(row(&reading, "has_sighash_single"), ("present", "false"));
        assert_eq!(row(&reading, "shielded_modifiable"), ("present", "true"));
        assert_eq!(row(&reading, "proprietary"), ("absent", ""));
    }

    #[test]
    fn lock_time_and_proprietary_keys_show_and_values_do_not() {
        let creator = Creator::new(branch(BranchId::Nu6_3), 7, 133, None, None)
            .unwrap()
            .with_fallback_lock_time(99)
            .build()
            .unwrap();
        let pczt = Updater::new(creator)
            .update_global_with(|mut global| {
                global.set_proprietary("b.key".into(), b"secret-value".to_vec());
                global.set_proprietary("a.key".into(), vec![1, 2, 3]);
            })
            .finish();
        let bytes = pczt.serialize().unwrap();
        let reading = read(&bytes).unwrap();
        assert_eq!(reading.encoding_version, 2);
        assert_eq!(row(&reading, "tx_version"), ("present", "6"));
        assert_eq!(row(&reading, "version_group_id"), ("present", "0xd884b698"));
        assert_eq!(row(&reading, "consensus_branch_id"), ("present", "0x37a5165b"));
        assert_eq!(row(&reading, "fallback_lock_time"), ("present", "99"));
        assert_eq!(row(&reading, "coin_type"), ("present", "133"));
        assert_eq!(row(&reading, "proprietary"), ("present", "a.key, b.key"));
        assert!(!reading.values.iter().any(|v| v.contains("secret-value")));
    }

    /// The bytes of `pczt` with `flags` as the value of tx_modifiable.
    ///
    /// No public role of the crate can clear these flags without a large feature set. The bytes
    /// use the postcard encoding: the Global fields come first, in field order, and tx_modifiable
    /// is a single byte after the six fields before it. Each of these has a varint length that the
    /// function computes from the values that the crate gives. The function checks the byte that
    /// it replaces, so a wrong offset fails the test.
    fn with_flags(bytes: &[u8], flags: u8) -> Vec<u8> {
        fn varint_len(value: u32) -> usize {
            match value {
                0..=0x7f => 1,
                0x80..=0x3fff => 2,
                0x4000..=0x1f_ffff => 3,
                0x20_0000..=0x0fff_ffff => 4,
                _ => 5,
            }
        }
        let pczt = pczt::parse(bytes).unwrap();
        let global = pczt.global();
        let lock_time = global.fallback_lock_time().map_or(1, |time| 1 + varint_len(time));
        let offset = 8
            + varint_len(*global.tx_version())
            + varint_len(*global.version_group_id())
            + varint_len(*global.consensus_branch_id())
            + lock_time
            + varint_len(*global.expiry_height())
            + varint_len(*global.coin_type());
        let old = (u8::from(global.inputs_modifiable()))
            | (u8::from(global.outputs_modifiable()) << 1)
            | (u8::from(global.has_sighash_single()) << 2)
            | (u8::from(global.shielded_modifiable()) << 7);
        assert_eq!(bytes[offset], old, "the offset of tx_modifiable is wrong");
        let mut changed = bytes.to_vec();
        changed[offset] = flags;
        changed
    }

    fn flag_rows(reading: &PcztReading) -> [&str; 4] {
        [
            row(reading, "transparent_inputs_modifiable").1,
            row(reading, "transparent_outputs_modifiable").1,
            row(reading, "has_sighash_single").1,
            row(reading, "shielded_modifiable").1,
        ]
    }

    #[test]
    fn each_flag_has_its_own_row() {
        let v6 = Updater::new(
            Creator::new(branch(BranchId::Nu6_3), 7, 1, None, None).unwrap().build().unwrap(),
        )
        .finish()
        .serialize()
        .unwrap();
        for bytes in [creator_bytes(), v6] {
            // inputs and has_sighash_single set; outputs and shielded clear
            let reading = read(&with_flags(&bytes, 0b0000_0101)).unwrap();
            assert_eq!(flag_rows(&reading), ["true", "false", "true", "false"]);
            // outputs and shielded set; inputs and has_sighash_single clear
            let reading = read(&with_flags(&bytes, 0b1000_0010)).unwrap();
            assert_eq!(flag_rows(&reading), ["false", "true", "false", "true"]);
            // all clear
            let reading = read(&with_flags(&bytes, 0)).unwrap();
            assert_eq!(flag_rows(&reading), ["false", "false", "false", "false"]);
        }
    }

    /// The orchard builder takes an RNG of rand_core 0.10. This wraps a seeded ChaCha20 RNG.
    struct TestRng(rand_chacha::ChaCha20Rng);

    impl rand_core_010::TryCryptoRng for TestRng {}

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

    /// A PCZT with one Orchard or Ironwood output to an address of a fixed key. The builder pads
    /// the bundle with a dummy spend, so the bundle has spend and output fields.
    pub(crate) fn shielded_bytes(ironwood: bool) -> Vec<u8> {
        shielded_bytes_on(ironwood, zcash_protocol::consensus::MainNetwork)
    }

    fn shielded_bytes_on(ironwood: bool, params: impl zcash_protocol::consensus::Parameters) -> Vec<u8> {
        use orchard::builder::{Builder, BundleType};
        use orchard::bundle::{BundleVersion, Flags};
        use orchard::keys::{FullViewingKey, Scope, SpendingKey};
        use orchard::{tree::Anchor, value::NoteValue};
        use rand_core::SeedableRng;
        use zcash_primitives::transaction::{builder::PcztParts, TxVersion};
        let (version, tx, id) = match ironwood {
            false => (BundleVersion::orchard_v2(), TxVersion::V5, BranchId::Nu6_2),
            true => (BundleVersion::ironwood_v3(), TxVersion::V6, BranchId::Nu6_3),
        };
        let fvk = FullViewingKey::from(&SpendingKey::from_bytes([7; 32]).unwrap());
        let mut builder = Builder::new(BundleType::DEFAULT, version, Flags::ENABLED, Anchor::empty_tree()).unwrap();
        let address = fvk.address_at(0u32, Scope::External);
        builder.add_output(Some(fvk.to_ovk(Scope::External)), address, NoteValue::from_raw(5000), [0; 512]).unwrap();
        let (bundle, _) = builder.build_for_pczt(TestRng(rand_chacha::ChaCha20Rng::seed_from_u64(1))).unwrap();
        let (orchard, ironwood) = if ironwood { (None, Some(bundle)) } else { (Some(bundle), None) };
        let parts = PcztParts {
            params,
            version: tx,
            consensus_branch_id: id,
            lock_time: 0,
            expiry_height: 3_000_000.into(),
            transparent: None,
            sapling: None,
            orchard,
            ironwood,
        };
        Creator::build_from_parts(parts).unwrap().serialize().unwrap()
    }

    #[test]
    fn each_row_has_an_entry_in_the_role_table() {
        for bytes in [creator_bytes(), with_flags(&creator_bytes(), 0x87), shielded_bytes(false), updated_shielded_bytes(true)] {
            let reading = read(&bytes).unwrap();
            for (name, sets) in reading.names.iter().zip(&reading.sets) {
                assert!(!sets.is_empty(), "{name} has no entry in the role table");
            }
        }
        let reading = read(&creator_bytes()).unwrap();
        let row = |name: &str| reading.names.iter().position(|n| n == name).unwrap();
        let i = row("tx_version");
        assert_eq!((reading.sets[i].as_str(), reading.reads[i].as_str()), ("Creator", "Constructor, Combiner, Transaction Extractor"));
        let i = row("has_sighash_single");
        assert_eq!((reading.sets[i].as_str(), reading.clears[i].as_str()), ("Constructor, Signer, Combiner", "Creator, Constructor"));
        assert_eq!(reading.sections[row("proprietary")], "Proprietary Use fields");
        for flag in ["transparent_inputs_modifiable", "transparent_outputs_modifiable", "has_sighash_single", "shielded_modifiable"] {
            assert_eq!(reading.reads[row(flag)], "Constructor, Combiner", "{flag}");
        }
        let cell = |field: &str| ROLES.iter().find(|roles| roles.field == field).unwrap().reads;
        assert_eq!(cell("anchor"), "Updater, Combiner, Constructor, Prover, Signer, Transaction Extractor");
        assert_eq!(cell("actions"), "Combiner, Transaction Extractor");
        assert_eq!(cell("value_sum"), "IO Finalizer, Combiner, Transaction Extractor");
        assert_eq!(cell("actions.cv_net"), "IO Finalizer, Signer, Combiner, Transaction Extractor");
        assert_eq!(cell("actions.spend.witness"), "Updater, Prover");
        assert_eq!(cell("actions.spend.value"), "Updater, Prover, Signer");
        assert_eq!(cell("actions.spend.proprietary"), "Combiner");
        assert_eq!(cell("actions.output.proprietary"), "Combiner");
    }

    /// The field names in the Debug text of `text`, each with the struct that holds it.
    fn debug_fields(text: &str) -> Vec<String> {
        let mut path: Vec<&str> = Vec::new();
        let mut fields = Vec::new();
        let tokens: Vec<&str> = text.split(|c: char| c.is_whitespace() || c == ',' || c == '(' || c == '[').filter(|t| !t.is_empty()).collect();
        for (i, token) in tokens.iter().enumerate() {
            if *token == "{" {
                path.push(tokens[i - 1]);
            } else if token.starts_with('}') {
                path.pop();
            } else if let Some(field) = token.strip_suffix(':') {
                let prefix = match path.last() {
                    Some(&"Action") => "actions.",
                    Some(&"Spend") => "actions.spend.",
                    Some(&"Output") => "actions.output.",
                    Some(&"Bundle") => "",
                    _ => continue,
                };
                fields.push(format!("{prefix}{field}"));
            }
        }
        fields
    }

    #[test]
    fn the_role_table_covers_each_field_of_the_pczt_crate() {
        let declarations: Vec<&str> = include_str!("../Cargo.toml").lines().filter(|line| line.starts_with("pczt =")).collect();
        assert_eq!(declarations.len(), 2, "{declarations:?}");
        for line in declarations {
            assert!(line.starts_with(&format!("pczt = {{ version = \"{PCZT_VERSION}\"")), "check the role table against the new pczt version, then change PCZT_VERSION: {line}");
        }
        let mut known = read(&creator_bytes()).unwrap().names;
        for ironwood in [false, true] {
            let pczt = pczt::parse(&shielded_bytes(ironwood)).unwrap();
            let text = if ironwood { format!("{:#?}", pczt.ironwood()) } else { format!("{:#?}", pczt.orchard()) };
            let fields = debug_fields(&text);
            assert_eq!(fields.len(), 7 + 2 * 28, "{fields:?}");
            for field in &fields {
                assert!(ROLES.iter().any(|roles| &roles.field == field), "{field} has no entry in the role table");
            }
            known.extend(fields);
        }
        for (i, roles) in ROLES.iter().enumerate() {
            assert!(known.iter().any(|field| field == roles.field), "{} is not a field of the pczt crate", roles.field);
            assert!(ROLES[..i].iter().all(|other| other.field != roles.field), "{} has two rows", roles.field);
        }
        assert_eq!(read(&creator_bytes()).unwrap().zip_374_commit, ZIP_374_COMMIT);
    }

    /// The PCZT of `shielded_bytes` after an Updater step on action 0: a witness at position 7, a
    /// user address, and a proprietary entry on the spend and on the output.
    fn updated_shielded_bytes(ironwood: bool) -> Vec<u8> {
        use orchard::tree::{MerkleHashOrchard, MerklePath};
        let pczt = pczt::parse(&shielded_bytes(ironwood)).unwrap();
        let update = |mut updater: orchard::pczt::Updater<'_>| {
            updater.update_action_with(0, |mut action| {
                let leaf = MerkleHashOrchard::from_bytes(&[0; 32]).unwrap();
                action.set_spend_witness(MerklePath::from_parts(7, [leaf; 32]));
                action.set_spend_proprietary("s.key".into(), b"spend-secret".to_vec());
                action.set_output_proprietary("o.key".into(), b"output-secret".to_vec());
                action.set_output_user_address("test-address".into());
                Ok(())
            })
        };
        let updater = Updater::new(pczt);
        let updater = if ironwood { updater.update_ironwood_with(update) } else { updater.update_orchard_with(update) };
        updater.unwrap().finish().serialize().unwrap()
    }

    #[test]
    fn a_pool_with_no_data_has_one_absent_row() {
        // A v1 PCZT cannot hold an Ironwood bundle, and a v2 PCZT leaves out an empty bundle.
        let v2 = Creator::new(branch(BranchId::Nu6_3), 2_000_000, 1, None, None).unwrap().build().unwrap().serialize().unwrap();
        for (bytes, version) in [(creator_bytes(), 1), (v2, 2)] {
            let reading = read(&bytes).unwrap();
            assert_eq!(reading.encoding_version, version);
            assert_eq!(row(&reading, "orchard.actions"), ("absent", ""), "v{version}");
            assert_eq!(row(&reading, "ironwood.actions"), ("absent", ""), "v{version}");
            let pool_rows = reading.names.iter().filter(|name| name.starts_with("orchard.") || name.starts_with("ironwood.")).count();
            assert_eq!(pool_rows, 2, "v{version}");
        }
    }

    #[test]
    fn a_pool_with_an_anchor_and_no_actions_shows_its_bundle_rows() {
        let anchor = [5; 32];
        let v1 = Creator::new(branch(BranchId::Nu5), 2_000_000, 1, None, Some(anchor)).unwrap();
        let v2 = Creator::new(branch(BranchId::Nu6_3), 2_000_000, 1, None, Some(anchor)).unwrap();
        let ironwood = Creator::new(branch(BranchId::Nu6_3), 2_000_000, 1, None, None).unwrap().with_ironwood_anchor(anchor).unwrap();
        for (creator, pool, flags) in [(v1, "orchard", "0x03"), (v2, "orchard", "0x03"), (ironwood, "ironwood", "0x07")] {
            let reading = read(&creator.build().unwrap().serialize().unwrap()).unwrap();
            let name = |field: &str| format!("{pool}.{field}");
            assert_eq!(row(&reading, &name("actions")), ("present", "0"), "{pool}");
            assert_eq!(row(&reading, &name("flags")), ("present", flags), "{pool}");
            assert_eq!(row(&reading, &name("value_sum")), ("present", "0"), "{pool}");
            assert_eq!(row(&reading, &name("anchor")), ("present", hex::encode(anchor).as_str()), "{pool}");
            assert_eq!(row(&reading, &name("zkproof")), ("absent", ""), "{pool}");
            assert!(!reading.names.iter().any(|n| n.starts_with(&name("actions."))), "{pool}");
        }
    }

    #[test]
    fn a_value_sum_shows_its_sign() {
        assert_eq!(signed_value((5000, true)), "-5000");
        assert_eq!(signed_value((5000, false)), "5000");
        assert_eq!(signed_value((0, true)), "0");
        assert_eq!(signed_value((0, false)), "0");
    }

    #[test]
    fn a_memo_in_plaintext_shows_its_length() {
        for ironwood in [false, true] {
            let pool = if ironwood { "ironwood" } else { "orchard" };
            let mut memo = [0; 512];
            memo[..5].copy_from_slice(b"hello");
            let redact = |mut redactor: pczt::roles::redactor::orchard::OrchardRedactor<'_>| {
                redactor.redact_actions(|mut action| action.replace_enc_ciphertext_with_memo_plaintext(memo));
            };
            let redactor = pczt::roles::redactor::Redactor::new(pczt::parse(&shielded_bytes(ironwood)).unwrap());
            let redactor = if ironwood { redactor.redact_ironwood_with(redact) } else { redactor.redact_orchard_with(redact) };
            let reading = read(&redactor.finish().serialize().unwrap()).unwrap();
            for i in 0..2 {
                let row = row(&reading, &format!("{pool}.actions.{i}.output.enc_ciphertext"));
                assert_eq!(row, ("present", "memo plaintext, 5 bytes"), "{pool} {i}");
            }
            assert!(!reading.values.iter().any(|v| v.contains("hello") || v.contains(&hex::encode(b"hello"))), "{pool}");
        }
    }

    #[test]
    fn bundle_rows_of_each_pool() {
        for ironwood in [false, true] {
            let (pool, other) = if ironwood { ("ironwood", "orchard") } else { ("orchard", "ironwood") };
            let bytes = shielded_bytes(ironwood);
            let reading = read(&bytes).unwrap();
            let name = |field: &str| format!("{pool}.{field}");
            assert_eq!(row(&reading, &name("actions")), ("present", "2"), "{pool}");
            // Ironwood sets bit 2 too: cross-address outputs enabled.
            let flags = if ironwood { "0x07" } else { "0x03" };
            assert_eq!(row(&reading, &name("flags")), ("present", flags), "{pool}");
            assert_eq!(row(&reading, &name("value_sum")), ("present", "-5000"), "{pool}");
            let anchor = hex::encode(orchard::tree::Anchor::empty_tree().to_bytes());
            assert_eq!(row(&reading, &name("anchor")), ("present", anchor.as_str()), "{pool}");
            assert_eq!(row(&reading, &name("zkproof")), ("absent", ""), "{pool}");
            assert_eq!(row(&reading, &format!("{other}.actions")), ("absent", ""), "{pool}");
            assert!(!reading.names.iter().any(|n| n.starts_with(&format!("{other}.actions.")) || *n == format!("{other}.flags")), "{pool}");
            for i in 0..2 {
                let action = |field: &str| format!("{pool}.actions.{i}.{field}");
                let pczt = pczt::parse(&bytes).unwrap();
                let raw = &if ironwood { pczt.ironwood() } else { pczt.orchard() }.actions()[i];
                let expected = [
                    ("cv_net", hex::encode(raw.cv_net().unwrap())),
                    ("spend.nullifier", hex::encode(raw.spend().nullifier())),
                    ("spend.rk", hex::encode(raw.spend().rk())),
                    ("output.cmx", hex::encode(raw.output().cmx().unwrap())),
                    ("output.ephemeral_key", hex::encode(raw.output().ephemeral_key())),
                ];
                for (field, value) in &expected {
                    assert_eq!(row(&reading, &action(field)), ("present", value.as_str()), "{pool} {i} {field}");
                }
                assert_eq!(expected.iter().map(|(_, v)| v).collect::<std::collections::BTreeSet<_>>().len(), 5, "{pool} {i}");
                assert_eq!(row(&reading, &action("spend.spend_auth_sig")), ("absent", ""));
                // The builder gives each dummy spend a witness at a random position.
                assert_eq!(row(&reading, &action("spend.witness")).0, "present");
                assert!(row(&reading, &action("spend.witness")).1.starts_with("position "));
                assert_eq!(row(&reading, &action("spend.dummy_sk")), ("present", NOT_SHOWN));
                assert_eq!(row(&reading, &action("spend.proprietary")), ("absent", ""));
                assert_eq!(row(&reading, &action("output.out_ciphertext")), ("present", "80 bytes"));
                assert_eq!(row(&reading, &action("output.rseed")), ("present", NOT_SHOWN));
                assert_eq!(row(&reading, &action("output.user_address")), ("absent", ""));
                assert_eq!(row(&reading, &action("output.proprietary")), ("absent", ""));
                assert_eq!(row(&reading, &action("output.enc_ciphertext")), ("present", "580 bytes, encrypted"), "{pool} {i}");
            }
            // One action pays 5000 to the address of the fixed key. The other is padding.
            let fvk = orchard::keys::FullViewingKey::from(&orchard::keys::SpendingKey::from_bytes([7; 32]).unwrap());
            let address = hex::encode(fvk.address_at(0u32, orchard::keys::Scope::External).to_raw_address_bytes());
            let paying: Vec<usize> = (0..2).filter(|i| row(&reading, &format!("{pool}.actions.{i}.output.value")).1 == "5000").collect();
            assert_eq!(paying.len(), 1, "{pool}");
            assert_eq!(row(&reading, &format!("{pool}.actions.{}.output.recipient", paying[0])), ("present", address.as_str()));
            // The values of the seeds stay private.
            let pczt = pczt::parse(&bytes).unwrap();
            let bundle = if ironwood { pczt.ironwood() } else { pczt.orchard() };
            for action in bundle.actions() {
                let seed = hex::encode(action.output().rseed().unwrap());
                assert!(!reading.values.iter().any(|value| value.contains(&seed)), "{pool}");
            }
        }
    }

    #[test]
    fn updater_fields_show_and_proprietary_values_do_not() {
        for ironwood in [false, true] {
            let pool = if ironwood { "ironwood" } else { "orchard" };
            let reading = read(&updated_shielded_bytes(ironwood)).unwrap();
            let action = |field: &str| format!("{pool}.actions.0.{field}");
            assert_eq!(row(&reading, &action("spend.witness")), ("present", "position 7"), "{pool}");
            assert_eq!(row(&reading, &action("spend.proprietary")), ("present", "s.key"), "{pool}");
            assert_eq!(row(&reading, &action("output.proprietary")), ("present", "o.key"), "{pool}");
            assert_eq!(row(&reading, &action("output.user_address")), ("present", "test-address"), "{pool}");
            assert_ne!(row(&reading, &format!("{pool}.actions.1.spend.witness")).1, "position 7", "{pool}");
            for secret in [&b"spend-secret"[..], b"output-secret"] {
                let text = std::str::from_utf8(secret).unwrap();
                assert!(!reading.values.iter().any(|v| v.contains(text) || v.contains(&hex::encode(secret))), "{pool}");
            }
        }
    }

    const EXAMPLE_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/pczt");

    /// The spending key of account 0 for a public seed of 32 bytes `seed`, on Testnet (ZIP 32).
    /// Anyone can calculate this key. Send no funds to its addresses.
    fn example_key(seed: u8) -> orchard::keys::SpendingKey {
        orchard::keys::SpendingKey::from_zip32_seed(&[seed; 32], 1, zip32::AccountId::ZERO).unwrap()
    }

    /// The note of the example: 20,000 zatoshis to address 0 of the payer key (seed 7). The note
    /// is the only leaf of its tree. The function gives the note, its witness and the anchor.
    fn example_note(ironwood: bool) -> (orchard::Note, orchard::tree::MerklePath, orchard::tree::Anchor) {
        use incrementalmerkletree::{Hashable, Level};
        use orchard::keys::{FullViewingKey, Scope};
        use orchard::note::{ExtractedNoteCommitment, NoteVersion, RandomSeed, Rho};
        use orchard::tree::{MerkleHashOrchard, MerklePath};
        let payer = FullViewingKey::from(&example_key(7)).address_at(0u32, Scope::External);
        let version = if ironwood { NoteVersion::V3 } else { NoteVersion::V2 };
        let rho = Rho::from_bytes(&[1; 32]).unwrap();
        let rseed = RandomSeed::from_bytes([2; 32], &rho).unwrap();
        let note = orchard::Note::from_parts(payer, orchard::value::NoteValue::from_raw(20_000), rho, rseed, version).unwrap();
        let cmx = ExtractedNoteCommitment::from(note.commitment());
        let siblings = core::array::from_fn(|level| MerkleHashOrchard::empty_root(Level::from(level as u8)));
        let witness = MerklePath::from_parts(0, siblings);
        let anchor = witness.root(cmx);
        (note, witness, anchor)
    }

    /// The fee of the example: 1,000 zatoshis for each action, with a minimum of 2 actions
    /// (ZIP 2009). The Ironwood example has 2 actions. The Orchard example has 4: 2 in each bundle.
    fn example_fee(ironwood: bool) -> u64 {
        if ironwood { 2000 } else { 4000 }
    }

    /// The bundles of the example transaction, before the Creator. The payer spends the note of
    /// `example_note`. It pays 5,000 zatoshis to the shop (seed 8) and the rest less the fee to
    /// its own change address.
    ///
    /// After NU6.3, each action in the Orchard pool sends its output to the address of the note
    /// that it spends (ZIP 2006). Thus, in the Orchard example, the change stays in the Orchard
    /// bundle, and the output to the shop is in an Ironwood bundle.
    fn example_bundles(ironwood: bool) -> (Option<orchard::pczt::Bundle>, Option<orchard::pczt::Bundle>) {
        use orchard::builder::{Builder, BundleType};
        use orchard::bundle::BundleVersion;
        use orchard::keys::{FullViewingKey, Scope};
        use orchard::value::NoteValue;
        use rand_core::SeedableRng;
        let payer = FullViewingKey::from(&example_key(7));
        let shop = FullViewingKey::from(&example_key(8)).address_at(0u32, Scope::External);
        let change = payer.address_at(0u32, Scope::Internal);
        let change_value = NoteValue::from_raw(20_000 - 5000 - example_fee(ironwood));
        let (note, witness, anchor) = example_note(ironwood);
        let builder = |version: BundleVersion, anchor| Builder::new(BundleType::DEFAULT, version, version.default_flags(), anchor).unwrap();
        let build = |builder: Builder, seed: u64| builder.build_for_pczt(TestRng(rand_chacha::ChaCha20Rng::seed_from_u64(seed))).unwrap().0;
        let mut paying = builder(BundleVersion::ironwood_v3(), if ironwood { anchor } else { orchard::tree::Anchor::empty_tree() });
        if ironwood {
            paying.add_spend(payer.clone(), note.clone(), witness.clone()).unwrap();
        }
        paying.add_output(Some(payer.to_ovk(Scope::External)), shop, NoteValue::from_raw(5000), [0; 512]).unwrap();
        if ironwood {
            paying.add_output(Some(payer.to_ovk(Scope::Internal)), change, change_value, [0; 512]).unwrap();
            return (None, Some(build(paying, 3)));
        }
        let mut spending = builder(BundleVersion::orchard_v3(), anchor);
        spending.add_spend(payer.clone(), note, witness).unwrap();
        spending.add_change_output(payer.clone(), Some(payer.to_ovk(Scope::Internal)), change, change_value, [0; 512]).unwrap();
        (Some(build(spending, 3)), Some(build(paying, 9)))
    }

    /// The example transaction on Testnet, after the Creator and the Constructor.
    fn example_created(ironwood: bool) -> Vec<u8> {
        use zcash_primitives::transaction::{builder::PcztParts, TxVersion};
        let (orchard, ironwood) = example_bundles(ironwood);
        let parts = PcztParts {
            params: zcash_protocol::consensus::TestNetwork,
            version: TxVersion::V6,
            consensus_branch_id: BranchId::Nu6_3,
            lock_time: 0,
            expiry_height: 3_000_000.into(),
            transparent: None,
            sapling: None,
            orchard,
            ironwood,
        };
        Creator::build_from_parts(parts).unwrap().serialize().unwrap()
    }

    /// The index of the action that `pick` selects, in the Ironwood or the Orchard bundle.
    fn action_index(bytes: &[u8], ironwood: bool, pick: impl Fn(&pczt::orchard::Action) -> bool) -> usize {
        let pczt = pczt::parse(bytes).unwrap();
        let bundle = if ironwood { pczt.ironwood() } else { pczt.orchard() };
        let found: Vec<usize> = bundle.actions().iter().enumerate().filter(|(_, action)| pick(action)).map(|(i, _)| i).collect();
        assert_eq!(found.len(), 1, "{found:?}");
        found[0]
    }

    /// The action that spends the note of the example: the action with the nullifier of the note.
    /// The other spends are dummy spends.
    fn real_spend(bytes: &[u8], ironwood: bool) -> usize {
        let payer = orchard::keys::FullViewingKey::from(&example_key(7));
        let nullifier = example_note(ironwood).0.nullifier(&payer).to_bytes();
        action_index(bytes, ironwood, |action| *action.spend().nullifier() == nullifier)
    }

    /// The action that pays the shop. It is in the Ironwood bundle in both examples.
    fn shop_output(bytes: &[u8]) -> usize {
        let shop = orchard::keys::FullViewingKey::from(&example_key(8)).address_at(0u32, orchard::keys::Scope::External);
        action_index(bytes, true, |action| *action.output().recipient() == Some(shop.to_raw_address_bytes()))
    }

    /// The action in the Orchard bundle of the Orchard example that has the change. The builder
    /// pairs the change with a spend of zero value to the same address. The payer signs this spend.
    fn change_action(bytes: &[u8]) -> usize {
        let change = orchard::keys::FullViewingKey::from(&example_key(7)).address_at(0u32, orchard::keys::Scope::Internal);
        action_index(bytes, false, |action| *action.output().recipient() == Some(change.to_raw_address_bytes()))
    }

    /// Stages 1 to 3 of one pool. The seeds are fixed and public, so the files do not change.
    /// Stage 1 is the Creator and the Constructor. Stage 2 is the IO Finalizer, which signs the
    /// dummy spends. Stage 3 is an Updater that adds a user address, the ZIP 32 derivation of the
    /// spend and a proprietary entry.
    fn example_stages(ironwood: bool) -> [Vec<u8>; 3] {
        use pczt::roles::io_finalizer::IoFinalizer;
        use zcash_address::unified::{self, Encoding, Receiver, Revision, Uitem};
        let created = example_created(ironwood);
        let rng = TestRng(rand_core::SeedableRng::seed_from_u64(2));
        let finalized = IoFinalizer::new(pczt::parse(&created).unwrap()).finalize_io(rng).unwrap();
        let finalized = finalized.serialize().unwrap();
        let shop = orchard::keys::FullViewingKey::from(&example_key(8)).address_at(0u32, orchard::keys::Scope::External);
        let user_address = unified::Address::try_from_items(Revision::R0, vec![Uitem::Data(Receiver::Orchard(shop.to_raw_address_bytes()))])
            .unwrap()
            .encode(&zcash_protocol::consensus::NetworkType::Test);
        // The payer key comes from this path: m/32'/1'/0' of the seed of example_key(7).
        let fingerprint = zip32::fingerprint::SeedFingerprint::from_seed(&[7; 32]).unwrap().to_bytes();
        let hardened = |index: u32| 0x8000_0000 | index;
        let derivation = orchard::pczt::Zip32Derivation::parse(fingerprint, vec![hardened(32), hardened(1), hardened(0)]).unwrap();
        let (spend, paying) = (real_spend(&finalized, ironwood), shop_output(&finalized));
        let update_spend = |mut updater: orchard::pczt::Updater<'_>| {
            updater.update_action_with(spend, |mut action| {
                action.set_spend_zip32_derivation(derivation);
                Ok(())
            })
        };
        let update_paying = |mut updater: orchard::pczt::Updater<'_>| {
            updater.update_action_with(paying, |mut action| {
                action.set_output_user_address(user_address);
                action.set_output_proprietary("example.label".into(), b"order 1042".to_vec());
                Ok(())
            })
        };
        let updater = Updater::new(pczt::parse(&finalized).unwrap());
        let updater = if ironwood { updater.update_ironwood_with(update_spend) } else { updater.update_orchard_with(update_spend) };
        let updater = updater.unwrap().update_ironwood_with(update_paying).unwrap();
        [created, finalized, updater.finish().serialize().unwrap()]
    }

    /// Stage 4: the Prover adds a proof for each bundle of stage 3. The proving key takes some time to build, so
    /// the function needs the `prove` feature. The tests without it check the committed file with
    /// `the_prover_stage_adds_only_the_proof`.
    #[cfg(feature = "prove")]
    fn example_proved(ironwood: bool, updated: &[u8]) -> Vec<u8> {
        use orchard::circuit::{OrchardCircuitVersion, ProvingKey};
        use pczt::roles::prover::Prover;
        let rng = TestRng(rand_core::SeedableRng::seed_from_u64(4));
        let key = ProvingKey::build(OrchardCircuitVersion::PostNu6_3);
        let mut prover = Prover::new(pczt::parse(updated).unwrap());
        if !ironwood {
            prover = prover.create_orchard_proof(TestRng(rand_core::SeedableRng::seed_from_u64(7)), &key).unwrap();
        }
        prover.create_ironwood_proof(rng, &key).unwrap().finish().serialize().unwrap()
    }

    /// Stage 5: the Signer signs the spend of stage 4 with the payer key. In the Orchard example,
    /// the Signer also signs the spend of the change action.
    fn example_signed(ironwood: bool, proved: &[u8]) -> Vec<u8> {
        let ask = orchard::keys::SpendAuthorizingKey::from(&example_key(7));
        let rng = TestRng(rand_core::SeedableRng::seed_from_u64(5));
        let mut signer = pczt::roles::signer::Signer::new(pczt::parse(proved).unwrap()).unwrap();
        let spend = real_spend(proved, ironwood);
        if ironwood {
            signer.sign_ironwood(rng, spend, &ask).unwrap();
        } else {
            signer.sign_orchard(rng, spend, &ask).unwrap();
            let rng = TestRng(rand_core::SeedableRng::seed_from_u64(8));
            signer.sign_orchard(rng, change_action(proved), &ask).unwrap();
        }
        signer.finish().serialize().unwrap()
    }

    const STAGE_NAMES: [&str; 5] = ["1-creator-constructor", "2-io-finalizer", "3-updater", "4-prover", "5-signer"];

    /// The committed file of example `name`.
    fn committed(name: &str) -> &'static [u8] {
        EXAMPLES.iter().find(|(example, _)| *example == name).unwrap_or_else(|| panic!("no example {name}")).1
    }

    /// The five stages of one pool. Without the `prove` feature, stage 4 is the committed file.
    fn example_chain(ironwood: bool) -> [Vec<u8>; 5] {
        #[cfg(not(feature = "prove"))]
        let pool = if ironwood { "ironwood" } else { "orchard" };
        let [created, finalized, updated] = example_stages(ironwood);
        #[cfg(feature = "prove")]
        let proved = example_proved(ironwood, &updated);
        #[cfg(not(feature = "prove"))]
        let proved = committed(&format!("{pool}-4-prover")).to_vec();
        let signed = example_signed(ironwood, &proved);
        [created, finalized, updated, proved, signed]
    }

    fn example_files() -> Vec<(String, Vec<u8>)> {
        let mut files = Vec::new();
        for (pool, ironwood) in [("orchard", false), ("ironwood", true)] {
            for (bytes, stage) in example_chain(ironwood).into_iter().zip(STAGE_NAMES) {
                files.push((format!("{pool}-{stage}"), bytes));
            }
        }
        files
    }

    /// Run with UPDATE_PCZT_EXAMPLES=1 to write the files again. Use the `prove` feature if
    /// stage 3 changes: the proof of stage 4 is for the data of stage 3.
    #[test]
    fn the_example_files_are_the_rebuilt_stages() {
        let files = example_files();
        if std::env::var_os("UPDATE_PCZT_EXAMPLES").is_some() {
            for (name, bytes) in &files {
                std::fs::write(format!("{EXAMPLE_DIR}/{name}.pczt"), bytes).unwrap();
            }
            return;
        }
        assert_eq!(files.len(), EXAMPLES.len());
        for ((name, bytes), (example, committed)) in files.iter().zip(EXAMPLES) {
            assert_eq!(name, example);
            assert!(bytes == committed, "{name} differs from the file: run with UPDATE_PCZT_EXAMPLES=1");
        }
    }

    /// Stage 4 is stage 3 with a proof and no other change. If the Redactor removes the proof,
    /// the bytes are the bytes of stage 3.
    #[test]
    fn the_prover_stage_adds_only_the_proof() {
        use pczt::roles::redactor::Redactor;
        // The committed stage 4 is out of date while the files are made again.
        if std::env::var_os("UPDATE_PCZT_EXAMPLES").is_some() {
            return;
        }
        for (pool, ironwood) in [("orchard", false), ("ironwood", true)] {
            let [_, _, updated] = example_stages(ironwood);
            let proved = pczt::parse(committed(&format!("{pool}-4-prover"))).unwrap();
            assert!(proved.ironwood().zkproof().is_some(), "{pool}");
            assert_eq!(proved.orchard().zkproof().is_some(), !ironwood, "{pool}");
            let redactor = Redactor::new(proved).redact_ironwood_with(|mut bundle| bundle.clear_zkproof());
            let redactor = if ironwood { redactor } else { redactor.redact_orchard_with(|mut bundle| bundle.clear_zkproof()) };
            let without = redactor.finish().serialize().unwrap();
            assert!(without == updated, "{pool}: stage 4 is not stage 3 with a proof. Make the files again with the prove feature");
        }
    }

    /// The Transaction Extractor makes a transaction from stage 5. It verifies the proof, the
    /// signatures and the binding signature.
    #[cfg(feature = "prove")]
    #[test]
    fn the_signer_stage_gives_a_valid_transaction() {
        use pczt::roles::tx_extractor::TransactionExtractor;
        for pool in ["orchard", "ironwood"] {
            let signed = pczt::parse(committed(&format!("{pool}-5-signer"))).unwrap();
            let rng = TestRng(rand_core::SeedableRng::seed_from_u64(6));
            let tx = TransactionExtractor::new(signed).extract(rng).unwrap_or_else(|error| panic!("{pool}: {error:?}"));
            let mut bytes = Vec::new();
            tx.write(&mut bytes).unwrap();
            println!("{pool}: txid {}, {} bytes", tx.txid(), bytes.len());
        }
    }

    /// The signature of stage 5 is valid for the spend key rk and the sighash of the transaction.
    #[test]
    fn the_signer_stage_has_a_valid_signature_on_the_spend() {
        use reddsa::{orchard::SpendAuth, Signature, VerificationKey};
        for (pool, ironwood) in [("orchard", false), ("ironwood", true)] {
            let proved = committed(&format!("{pool}-4-prover"));
            let signed = pczt::parse(committed(&format!("{pool}-5-signer"))).unwrap();
            let sighash = pczt::roles::signer::Signer::new(pczt::parse(proved).unwrap()).unwrap().shielded_sighash();
            let bundle = if ironwood { signed.ironwood() } else { signed.orchard() };
            let mut spends = vec![real_spend(proved, ironwood)];
            if !ironwood {
                spends.push(change_action(proved));
            }
            for spend in spends {
                let action = &bundle.actions()[spend];
                let sig = action.spend().spend_auth_sig().expect("the Signer signs the spend");
                let rk = VerificationKey::<SpendAuth>::try_from(*action.spend().rk()).unwrap();
                assert!(rk.verify(&sighash, &Signature::from(sig)).is_ok(), "{pool} {spend}");
            }
        }
    }

    #[test]
    fn the_export_gives_each_example_in_order() {
        let examples = pczt_examples();
        assert_eq!(examples.names, EXAMPLES.iter().map(|(name, _)| name.to_string()).collect::<Vec<_>>());
        let mut rest = &examples.bytes[..];
        for ((name, bytes), length) in EXAMPLES.iter().zip(&examples.lengths) {
            let (file, tail) = rest.split_at(*length as usize);
            assert!(file == *bytes, "{name}");
            rest = tail;
        }
        assert!(rest.is_empty());
    }

    /// The bundles of the example of each pool. The output to the shop is in the Ironwood bundle.
    fn bundles_of(ironwood: bool) -> &'static [&'static str] {
        if ironwood { &["ironwood"] } else { &["orchard", "ironwood"] }
    }

    #[test]
    fn each_stage_adds_the_rows_of_its_role() {
        for (pool, ironwood) in [("orchard", false), ("ironwood", true)] {
            let chain = example_chain(ironwood);
            let [created, finalized, updated, proved, signed] = chain.clone().map(|bytes| read(&bytes).unwrap());
            let bundles = bundles_of(ironwood);
            // The rows of an action start with its bundle and its index, such as "ironwood.actions.0.".
            let action = |bundle: &str, i: usize| format!("{bundle}.actions.{i}.");
            let at = |action: &str, name: &str| format!("{action}{name}");
            let spend = &action(pool, real_spend(&chain[0], ironwood));
            let paying = &action("ironwood", shop_output(&chain[0]));
            // The payer signs the real spend. In the Orchard example, the payer also signs the spend
            // that the builder pairs with the change.
            let mut payer_spends = vec![spend.clone()];
            if !ironwood {
                payer_spends.push(action("orchard", change_action(&chain[0])));
            }
            let actions: Vec<String> = bundles
                .iter()
                .flat_map(|bundle| {
                    let count: usize = row(&created, &format!("{bundle}.actions")).1.parse().unwrap();
                    (0..count).map(move |i| action(bundle, i))
                })
                .collect();
            let dummies: Vec<&String> = actions.iter().filter(|i| row(&created, &at(i, "spend.dummy_sk")).0 == "present").collect();
            assert_eq!(dummies.len(), actions.len() - payer_spends.len(), "{pool}: the spends of the payer, the others dummy spends");
            assert!(payer_spends.iter().all(|i| !dummies.contains(&i)), "{pool}");
            assert_eq!(row(&created, "coin_type"), ("present", "1"), "{pool}");
            assert_eq!(row(&created, &at(paying, "output.value")).1, "5000", "{pool}");
            // Stage 2: the IO Finalizer signs each dummy spend and clears its key.
            for &dummy in &dummies {
                assert_eq!(row(&created, &at(dummy, "spend.spend_auth_sig")).0, "absent", "{pool}");
                assert_eq!(row(&finalized, &at(dummy, "spend.spend_auth_sig")), ("present", "64 bytes"), "{pool}");
                assert_eq!(row(&finalized, &at(dummy, "spend.dummy_sk")).0, "absent", "{pool}");
            }
            assert_eq!(row(&finalized, &at(spend, "spend.spend_auth_sig")).0, "absent", "{pool}");
            // Stage 3: the Updater adds the user address of the shop and a proprietary entry.
            assert_eq!(row(&finalized, &at(paying, "output.user_address")).0, "absent", "{pool}");
            assert!(row(&updated, &at(paying, "output.user_address")).1.starts_with("utest1"), "{pool}");
            assert_eq!(row(&updated, &at(paying, "output.proprietary")), ("present", "example.label"), "{pool}");
            for i in actions.iter().filter(|i| *i != paying) {
                assert_eq!(row(&updated, &at(i, "output.user_address")).0, "absent", "{pool}");
            }
            // Stage 4: the Prover adds a proof to each bundle.
            for bundle in bundles {
                assert_eq!(row(&updated, &format!("{bundle}.zkproof")).0, "absent", "{pool}");
                assert_eq!(row(&proved, &format!("{bundle}.zkproof")).0, "present", "{pool}");
                assert_eq!(row(&proved, &format!("{bundle}.zkproof")), row(&signed, &format!("{bundle}.zkproof")), "{pool}");
            }
            // Stage 5: the Signer signs the spends of the payer.
            for spend in &payer_spends {
                assert_eq!(row(&proved, &at(spend, "spend.spend_auth_sig")).0, "absent", "{pool}");
                assert_eq!(row(&signed, &at(spend, "spend.spend_auth_sig")), ("present", "64 bytes"), "{pool}");
            }
            // No role can add a spend or an output after the IO Finalizer.
            for stage in [&finalized, &updated, &proved, &signed] {
                assert_eq!(row(stage, "shielded_modifiable").1, "false", "{pool}");
            }
            // A role changes no field that an earlier role set.
            let mut kept = vec![at(spend, "cv_net"), at(dummies[0], "spend.spend_auth_sig")];
            for bundle in bundles {
                kept.extend([format!("{bundle}.value_sum"), format!("{bundle}.anchor")]);
            }
            for name in &kept {
                for later in [&updated, &proved, &signed] {
                    assert_eq!(row(&finalized, name), row(later, name), "{pool} {name}");
                }
            }
        }
    }

    /// The fee is 1,000 zatoshis for each action, with a minimum of 2 actions (ZIP 2009).
    #[test]
    fn the_fee_of_each_example_is_the_zip_2009_fee() {
        for (pool, ironwood) in [("orchard", false), ("ironwood", true)] {
            let reading = read(&example_created(ironwood)).unwrap();
            let (mut actions, mut fee) = (0, 0);
            for bundle in bundles_of(ironwood) {
                actions += row(&reading, &format!("{bundle}.actions")).1.parse::<i64>().unwrap();
                fee += row(&reading, &format!("{bundle}.value_sum")).1.parse::<i64>().unwrap();
            }
            assert_eq!(fee, 1000 * actions.max(2), "{pool}");
            assert_eq!(fee as u64, example_fee(ironwood), "{pool}");
        }
    }

    /// After NU6.3, an Orchard bundle cannot send value to another address (ZIP 2006). Thus, the
    /// builder refuses the output to the shop in the Orchard bundle of the Orchard example.
    #[test]
    fn the_orchard_bundle_refuses_an_output_to_the_shop() {
        use orchard::builder::{Builder, BundleType, OutputError};
        use orchard::bundle::BundleVersion;
        use orchard::keys::{FullViewingKey, Scope};
        let (_, _, anchor) = example_note(false);
        let version = BundleVersion::orchard_v3();
        let mut builder = Builder::new(BundleType::DEFAULT, version, version.default_flags(), anchor).unwrap();
        let shop = FullViewingKey::from(&example_key(8)).address_at(0u32, Scope::External);
        let result = builder.add_output(None, shop, orchard::value::NoteValue::from_raw(5000), [0; 512]);
        assert!(matches!(result, Err(OutputError::CrossAddressDisabled)), "{result:?}");
    }

    /// Each action of the Orchard bundle sends its output to the address of its spend.
    #[test]
    fn the_orchard_bundle_keeps_each_output_at_the_address_of_its_spend() {
        let orchard = example_bundles(false).0.unwrap();
        assert!(!orchard.flags().cross_address_enabled());
        orchard.verify_cross_address_restriction().unwrap();
    }

    #[test]
    fn each_example_has_data_in_its_own_bundles_only() {
        for (name, bytes) in example_files() {
            let reading = read(&bytes).unwrap();
            let orchard = if name.starts_with("ironwood") { "absent" } else { "present" };
            assert_eq!(row(&reading, "ironwood.actions").0, "present", "{name}");
            assert_eq!(row(&reading, "orchard.actions").0, orchard, "{name}");
        }
    }

    #[test]
    fn bundle_rows_take_the_roles_of_their_field() {
        let reading = read(&shielded_bytes(true)).unwrap();
        let roles = |name: &str| {
            let i = reading.names.iter().position(|n| n == name).unwrap();
            (reading.sets[i].as_str(), reading.reads[i].as_str(), reading.sections[i].as_str())
        };
        assert_eq!(roles("ironwood.value_sum"), ("Creator, Constructor", "IO Finalizer, Combiner, Transaction Extractor", "OrchardBundle"));
        assert_eq!(roles("ironwood.actions.1.spend.dummy_sk"), ("Constructor", "IO Finalizer, Signer", "OrchardSpend"));
        assert_eq!(roles("ironwood.actions.0.output.user_address"), ("Updater", "Signer", "OrchardOutput"));
        assert_eq!(roles("ironwood.actions.1.cv_net"), ("Constructor", "IO Finalizer, Signer, Combiner, Transaction Extractor", "OrchardAction"));
    }

    #[test]
    fn empty_bytes_are_an_error() {
        assert_eq!(read(&[]).err().unwrap(), "The PCZT bytes are empty. Give the bytes of a PCZT.");
    }

    #[test]
    fn short_bytes_are_an_error() {
        assert_eq!(
            read(b"PCZT\x01").err().unwrap(),
            "The PCZT bytes are too short."
        );
    }

    #[test]
    fn wrong_magic_is_an_error() {
        let mut bytes = creator_bytes();
        bytes[0] = b'X';
        assert_eq!(
            read(&bytes).err().unwrap(),
            "The PCZT header is incorrect."
        );
    }

    #[test]
    fn unknown_version_is_an_error() {
        let mut bytes = creator_bytes();
        bytes[4..8].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(
            read(&bytes).err().unwrap(),
            "This PCZT has encoding version 3. The demo reads encoding versions 1 and 2."
        );
    }

    #[test]
    fn truncated_file_is_an_error() {
        let bytes = creator_bytes();
        for cut in [9, bytes.len() / 2, bytes.len() - 1] {
            assert_eq!(
                read(&bytes[..cut]).err().unwrap(),
                "The PCZT bytes are incomplete or invalid.",
                "cut at {cut}"
            );
        }
    }

    #[test]
    fn pczt_bytes_over_the_cap_are_refused() {
        let mut bytes = creator_bytes();
        bytes.resize(MAX_PCZT_BYTES + 1, 0);
        assert_eq!(read(&bytes).err().unwrap(), "The PCZT bytes are too large. The demo reads up to 1 MiB.");
        bytes.truncate(MAX_PCZT_BYTES);
        assert!(read(&bytes).is_ok(), "PCZT bytes of exactly the cap are read");
    }
}
