use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ApiError {
    #[error("request JSON exceeds the supported size")]
    RequestTooLarge,
    #[error("request JSON is invalid")]
    Json,
    #[error("the transaction manifest is invalid")]
    Manifest,
    #[error("{0} must be a canonical unsigned decimal string")]
    Decimal(&'static str),
    #[error("{0} is outside the supported range")]
    Range(&'static str),
    #[error("transaction values exceed the supported range")]
    Value,
    #[error("{0} is invalid")]
    Field(&'static str),
    #[error("network must be mainnet, testnet, testnet100, or development")]
    Network,
    #[error("transaction body is not valid under the manifest limits")]
    Body,
    #[error("the transaction is bound to a different chain, protocol, or rule set")]
    ChainBinding,
    #[error("transaction witnesses do not match the transaction's authorities")]
    Witness,
    #[error("input index does not identify an input in this transaction")]
    InputIndex,
    #[error("the transaction carries no operation of this kind")]
    Operation,
    #[error("canonical transaction bytes are invalid")]
    Wire,
    #[error("transaction mass cannot be represented or exceeds the manifest limit")]
    Mass,
    #[error("transaction authorization is invalid")]
    Authorization,
    #[error("the multisig package is invalid")]
    Multisig,
    #[error("the multisig package fee is below the manifest minimum")]
    MultisigFee,
    #[error("finalized UTXO proof could not be verified")]
    UtxoProof,
    #[error("recovery phrase must be a valid 24-word English BIP-39 phrase")]
    Mnemonic,
    #[error("wallet derivation path is invalid")]
    Derivation,
    #[error("wallet file passwords must contain at least 12 bytes")]
    Vault,
    #[error("the file is not a Tenrai wallet file")]
    WalletFile,
    #[error("the password is wrong or the wallet file was modified")]
    Unlock,
    #[error("the address proof request is invalid")]
    ProofRequest,
    #[error("the address proof request expired")]
    ProofExpired,
    #[error("the wallet key at this path does not belong to the requested address")]
    ProofKey,
    #[error("the browser offered no secure random numbers")]
    Randomness,
    #[error("response serialization failed")]
    Response,
    #[error("{0}")]
    PrivateScan(String),
    #[error(transparent)]
    Messenger(#[from] tenrai_auth::messenger::MessengerError),
}
