use crate::{cli::PrepareGenesisValidatorSignerArgs, paths::Chain};
use anyhow::{Context, Result, bail};
use tenrai_auth::ML_DSA65_PUBLIC_KEY_BYTES;
use tenrai_node::StorageConfig;

pub(crate) fn prepare_genesis_validator_signer(
    args: &PrepareGenesisValidatorSignerArgs,
) -> Result<()> {
    if !args.confirm {
        bail!(
            "refusing to prepare a genesis validator signer journal without --confirm; stop any former validator process before continuing"
        );
    }
    let public_key = parse_public_key(&args.consensus_public_key)?;
    let chain = Chain::locate(&args.chain)?;
    let store = chain.open(StorageConfig::default())?;
    store.prepare_genesis_validator_signer_continuity(&public_key)?;
    println!(
        "prepared the local signer-safety journal for this genesis validator; do not run another copy of this validator key"
    );
    Ok(())
}

fn parse_public_key(value: &str) -> Result<[u8; ML_DSA65_PUBLIC_KEY_BYTES]> {
    let bytes = hex::decode(value).context("consensus public key must be hexadecimal")?;
    bytes.try_into().map_err(|bytes: Vec<u8>| {
        anyhow::anyhow!(
            "consensus public key must be exactly {ML_DSA65_PUBLIC_KEY_BYTES} bytes, got {}",
            bytes.len()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_key_parser_requires_the_exact_mldsa65_length() {
        assert!(parse_public_key("not-hex").is_err());
        assert!(parse_public_key("00").is_err());
        let key = [0xA5; ML_DSA65_PUBLIC_KEY_BYTES];
        assert_eq!(parse_public_key(&hex::encode(key)).unwrap(), key);
    }
}
