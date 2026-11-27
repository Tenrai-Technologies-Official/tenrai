//! Public test keys and offline signing for an isolated live localnet. Never use these keys or
//! manifests with real funds.
use serde_json::{Value, json};
use std::{error::Error, fs, path::PathBuf};
use tenrai_auth::{Mldsa65DerivationPath, WalletRoot, derive_mldsa65_keygen_seed};
use tenrai_primitives::{Address, AddressNetwork, Hash384, NativeBranch, NativeLock, SpendLock};
use tenrai_traidag::{
    GenesisAllocation, GenesisAllocationManifest, GenesisManifest, OutPoint, SPEND_CONTEXT,
    TransactionBody, TransactionType, TxOutput, WireTransaction, Witness,
};

fn hex_array<const N: usize>(text: &str) -> Result<[u8; N], Box<dyn Error>> {
    Ok(hex::decode(text)?
        .try_into()
        .map_err(|_| "wrong hex length")?)
}

fn seed(entropy: &str) -> Result<tenrai_auth::MlDsa65KeygenSeed, Box<dyn Error>> {
    Ok(derive_mldsa65_keygen_seed(
        &WalletRoot::new(&hex::decode(entropy)?, "")?,
        Mldsa65DerivationPath::new(0, 0, 0)?,
    )?)
}

fn amount(value: &Value) -> Result<u128, Box<dyn Error>> {
    Ok(match value.as_str() {
        Some(text) => text.parse()?,
        None => value
            .as_u64()
            .ok_or("amount must be a string or u64")?
            .into(),
    })
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args_os().skip(1);
    let command = args.next().ok_or("command required")?;
    let path = PathBuf::from(args.next().ok_or("path required")?);
    match command.to_str().ok_or("UTF-8 command required")? {
        "init" => initialize(path)?,
        "sign" => sign(serde_json::from_slice(&fs::read(path)?)?)?,
        "describe" => describe(serde_json::from_slice(&fs::read(path)?)?)?,
        _ => return Err("expected init, sign or describe".into()),
    }
    Ok(())
}

fn initialize(directory: PathBuf) -> Result<(), Box<dyn Error>> {
    fs::create_dir_all(&directory)?;
    let mut document: Value =
        serde_json::from_slice(include_bytes!("../../../config/development.traidag.json"))?;
    let funding = 100_000_000_000_u64;
    let mut accounts = Vec::new();
    for marker in 0..3 {
        let entropy = hex::encode([marker; 32]);
        let key = seed(&entropy)?;
        let lock = SpendLock::for_mldsa65(key.public_key().as_bytes());
        let address = Address::new(lock).to_text(AddressNetwork::Development);
        accounts.push(json!({
            "entropy_hex": entropy, "passphrase":"", "account":0,"branch":0,"index":0,
            "address":address,"lock_hex":hex::encode(lock.as_bytes()),
            "amount":funding.to_string(),
        }));
        document["allocations"]
            .as_array_mut()
            .ok_or("allocations missing")?
            .push(json!({"address":address,"amount":funding}));
    }
    let allocations = document["allocations"]
        .as_array_mut()
        .ok_or("allocations missing")?;
    let treasury = allocations
        .iter_mut()
        .max_by_key(|entry| entry["amount"].as_u64())
        .ok_or("treasury missing")?;
    treasury["amount"] = json!(treasury["amount"].as_u64().ok_or("treasury u64")? - 3 * funding);
    let manifest_path = directory.join("development-live.traidag.json");
    fs::write(&manifest_path, serde_json::to_vec_pretty(&document)?)?;
    let manifest = GenesisManifest::from_json(&serde_json::to_vec(&document)?)?;
    let (rules, genesis) = manifest.build()?;
    let allocations = GenesisAllocationManifest::new(
        rules.genesis().emission(),
        manifest
            .allocations
            .iter()
            .map(|entry| {
                let lock = Address::parse_for_network(&entry.address, AddressNetwork::Development)
                    .map_err(|error| error.to_string())?
                    .lock();
                GenesisAllocation::new(lock, entry.amount).map_err(|error| error.to_string())
            })
            .collect::<Result<Vec<_>, _>>()?,
    )?;
    for account in &mut accounts {
        let lock = SpendLock::from_bytes(hex_array(account["lock_hex"].as_str().ok_or("lock")?)?)?;
        let index = allocations
            .allocations()
            .iter()
            .position(|entry| entry.lock == lock)
            .ok_or("allocation missing")?;
        let point = allocations
            .outpoint(index)
            .ok_or("allocation outpoint missing")?;
        account["outpoint"] = json!({"transaction_id":point.transaction_id.to_hex(),"output_index":point.output_index});
    }
    let context = json!({
        "warning":"PUBLIC TEST KEYS ONLY. Never fund these accounts outside this isolated localnet.",
        "network":"development", "manifest":manifest_path,
        "chain_id":rules.chain_id().to_hex(),"genesis_id":genesis.descriptor().genesis_id().to_hex(),
        "params_hash":rules.genesis().params_hash().to_hex(),"protocol_version":2,
        "producer_api":"http://127.0.0.1:45011","follower_api":"http://127.0.0.1:45021",
        "accounts":accounts,
        "burn_address":Address::new(SpendLock::BURN).to_text(AddressNetwork::Development),
        "auto_finalize_millis":2500,
    });
    fs::write(
        directory.join("context.json"),
        serde_json::to_vec_pretty(&context)?,
    )?;
    println!("{}", serde_json::to_string_pretty(&context)?);
    Ok(())
}

fn describe(request: Value) -> Result<(), Box<dyn Error>> {
    let lock = |field: &str| -> Result<SpendLock, Box<dyn Error>> {
        Ok(SpendLock::from_bytes(hex_array(
            request[field].as_str().ok_or("lock required")?,
        )?)?)
    };
    let hash = || hex_array(request["hash_hex"].as_str().ok_or("hash required")?);
    let height = || request["height"].as_u64().ok_or("height required");
    let descriptor = match request["kind"].as_str().ok_or("kind required")? {
        "timelock" => NativeLock::Timelock {
            owner: lock("owner_lock")?,
            not_before_height: height()?,
        },
        "hashlock" => NativeLock::Hashlock {
            owner: lock("owner_lock")?,
            hash: hash()?,
        },
        "htlc" => NativeLock::Htlc {
            claim: lock("owner_lock")?,
            refund: lock("refund_lock")?,
            hash: hash()?,
            refund_height: height()?,
        },
        _ => return Err("unknown kind".into()),
    };
    descriptor.validate()?;
    println!(
        "{}",
        json!({"descriptor_hex":hex::encode(descriptor.canonical_bytes()),
        "lock_hex":hex::encode(descriptor.lock().as_bytes()),
        "address":Address::new(descriptor.lock()).to_text(AddressNetwork::Development)})
    );
    Ok(())
}

fn sign(request: Value) -> Result<(), Box<dyn Error>> {
    let manifest =
        GenesisManifest::from_json(&fs::read(request["manifest"].as_str().ok_or("manifest")?)?)?;
    let (rules, _) = manifest.build()?;
    let ledger = rules.genesis().execution_rules().ledger();
    let inputs = request["inputs"].as_array().ok_or("inputs required")?;
    let mut ordered = inputs
        .iter()
        .map(|input| {
            Ok((
                OutPoint {
                    transaction_id: Hash384(hex_array(
                        input["transaction_id"].as_str().ok_or("txid")?,
                    )?),
                    output_index: u32::try_from(input["output_index"].as_u64().ok_or("index")?)?,
                },
                input,
            ))
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    ordered.sort_by_key(|(point, _)| *point);
    let outputs = request["outputs"]
        .as_array()
        .ok_or("outputs required")?
        .iter()
        .map(|output| {
            let lock = if let Some(address) = output["address"].as_str() {
                Address::parse_for_network(address, AddressNetwork::Development)?.lock()
            } else {
                SpendLock::from_bytes(hex_array(
                    output["lock_hex"].as_str().ok_or("output lock")?,
                )?)?
            };
            Ok(TxOutput {
                amount: amount(&output["amount"])?,
                lock,
            })
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    let body = TransactionBody::new(
        2,
        rules.chain_id(),
        ledger.hash(),
        TransactionType::Payment,
        request["from"].as_u64().ok_or("from")?,
        request["until"].as_u64().ok_or("until")?,
        ordered.iter().map(|(point, _)| *point).collect(),
        outputs,
        None,
        ledger.transaction_limits(),
    )?;
    let mut witnesses = Vec::new();
    for (index, (_, input)) in ordered.iter().enumerate() {
        let key = seed(input["entropy_hex"].as_str().ok_or("entropy")?)?;
        let lock =
            SpendLock::from_bytes(hex_array(input["lock_hex"].as_str().ok_or("input lock")?)?)?;
        let message = body.spend_message(u32::try_from(index)?, amount(&input["amount"])?, lock)?;
        let signature = key.sign(message.as_bytes(), SPEND_CONTEXT, [13; 32])?;
        let witness = if let Some(encoded) = input["descriptor_hex"].as_str() {
            let descriptor = NativeLock::from_bytes(&hex::decode(encoded)?)?;
            let branch = if input["branch"].as_str() == Some("refund") {
                NativeBranch::Refund
            } else {
                NativeBranch::Claim
            };
            let preimage = hex::decode(input["preimage_hex"].as_str().unwrap_or(""))?;
            Witness::Native {
                descriptor,
                branch,
                preimage,
                public_key: Box::new(key.public_key().to_bytes()),
                signature: signature.to_bytes(),
            }
        } else {
            Witness::new(key.public_key().to_bytes(), signature.to_bytes())
        };
        witnesses.push(witness);
    }
    let raw = request["raw_witness"].as_bool().unwrap_or(false);
    let (wire, mass) = if raw {
        let mut encoder = tenrai_wire::Encoder::default();
        encoder.bytes(&body.canonical_bytes());
        encoder.u32(u32::try_from(witnesses.len())?);
        for witness in &witnesses {
            witness.encode(&mut encoder);
        }
        (encoder.finish(), None)
    } else {
        let transaction =
            WireTransaction::new(body.clone(), witnesses, ledger.transaction_limits())?;
        (
            transaction.canonical_bytes(),
            Some(ledger.mass_rules().mass(&transaction)?),
        )
    };
    println!(
        "{}",
        json!({"transaction_id":body.transaction_id().to_hex(),"wire_hex":hex::encode(wire),
        "mass":mass,"minimum_fee":mass.map(|mass| (u128::from(mass)*ledger.fee_rules().minimum_fee_per_mass).to_string())})
    );
    Ok(())
}
