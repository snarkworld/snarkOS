// Copyright (c) 2019-2026 Provable Inc.
// This file is part of the snarkOS library.

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at:

// http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use super::{Developer, StoreFormat};
use crate::helpers::args::prepare_endpoint;
use snarkvm::{
    circuit::{Aleo, AleoTestnetV0, AleoV0},
    console::account::{KemBinding, ZAddress, ZSigningKey},
    ledger::block::{
        BuiltinAddress,
        BuiltinScheme,
        IntentAction,
        IntentBody,
        ProoflessCall,
        ProoflessFunction,
        ProtocolVoteMessage,
        SignedIntent,
    },
    prelude::{
        Address,
        Literal,
        MainnetV0,
        MlDsa65SigningKey,
        Network,
        P521SigningKey,
        Plaintext,
        PrivateKey,
        Process,
        TAddress,
        TestnetV0,
        Transaction,
    },
    synthesizer::program::StackTrait,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use rand::{CryptoRng, Rng, RngExt};
use std::{any::Any, fs, path::PathBuf};
use ureq::http::Uri;
use zeroize::Zeroizing;

pub(super) const DEFAULT_EXPIRY_BLOCKS: u32 = 300;

#[derive(Clone, Copy, Debug, ValueEnum)]
enum SigningScheme {
    Legacy,
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    P521,
}

#[derive(Debug, Args)]
pub(super) struct KeyFile {
    /// The file containing an Aleo private key, a hex ML-DSA-65 seed (32 bytes), or a hex P-521 scalar (66 bytes).
    #[arg(long)]
    private_key_file: PathBuf,
    #[command(flatten)]
    details: KeyDetails,
}

#[derive(Debug, Args)]
pub(super) struct KeyDetails {
    /// Public long address of the signer. Omit only for a public-only identity.
    #[arg(long)]
    receiving_address_file: Option<PathBuf>,
    /// Public-only identity tag as 64 hex-encoded bytes. Keep the tag with your backup.
    #[arg(long, conflicts_with = "receiving_address_file", value_parser = crate::helpers::args::public_tag)]
    public_tag: Option<KemBinding>,
    /// The signing scheme of the account key.
    #[arg(long, value_enum, default_value = "legacy")]
    scheme: SigningScheme,
}

/// Derives the public address for a legacy or transparent account key.
#[derive(Debug, Parser)]
pub struct DerivePublicAddress {
    #[command(flatten)]
    key: KeyFile,
}

impl DerivePublicAddress {
    pub fn parse<N: Network>(self) -> Result<String> {
        let (address, _) = self.key.details.identity(&self.key.read::<N>()?)?;
        match address {
            BuiltinAddress::Legacy(address) => Ok(address.to_string()),
            BuiltinAddress::Transparent(address) => Ok(address.to_string()),
        }
    }
}

/// Transfers public credits between legacy and t-addresses, or between t-addresses.
#[derive(Debug, Parser)]
pub struct TransferPublic {
    #[command(flatten)]
    options: IntentOptions,
    /// The legacy address or t-address receiving the transfer.
    #[arg(long)]
    recipient: String,
    /// The amount to transfer in microcredits.
    #[arg(long)]
    amount: u64,
}

/// Manages public stake for t-addresses on a development network.
#[derive(Debug, Parser)]
#[command(subcommand_precedence_over_arg = true)]
pub struct StakePublic {
    #[command(flatten)]
    options: IntentOptions,
    #[command(subcommand)]
    action: StakeAction,
}

#[derive(Debug, Args)]
pub struct BondValidatorArgs {
    /// The transparent account authorized to withdraw the bond.
    #[arg(long)]
    withdrawal: String,
    /// The bond amount in microcredits.
    #[arg(long)]
    amount: u64,
    /// The validator commission percentage.
    #[arg(long)]
    commission: u8,
}

#[derive(Debug, Args)]
pub struct BondPublicArgs {
    /// The validator receiving the stake.
    #[arg(long)]
    validator: String,
    /// The withdrawal address. Delegators can designate a legacy, P-521, or ML-DSA-65 wallet.
    #[arg(long)]
    withdrawal: String,
    /// The bond amount in microcredits.
    #[arg(long)]
    amount: u64,
}

#[derive(Debug, Args)]
pub struct UnbondPublicArgs {
    /// The legacy address or t-address that bonded the stake.
    #[arg(long)]
    staker: String,
    /// The amount to unbond in microcredits.
    #[arg(long)]
    amount: u64,
}

#[derive(Debug, Args)]
pub struct ClaimUnbondPublicArgs {
    /// The legacy address or t-address that bonded the stake.
    #[arg(long)]
    staker: String,
}

#[derive(Debug, Args)]
#[command(group(clap::ArgGroup::new("state").required(true).multiple(false)))]
pub struct SetValidatorStateArgs {
    #[arg(long,action=clap::ArgAction::Set,group="state")]
    is_open: Option<bool>,
    /// Accept delegations.
    #[arg(long, group = "state")]
    open: bool,
    /// Refuse new delegations.
    #[arg(long, group = "state")]
    closed: bool,
}

#[derive(Debug, Subcommand)]
pub(super) enum StakeAction {
    /// Registers or adds stake to a validator.
    BondValidator(BondValidatorArgs),
    /// Delegates stake from a legacy or transparent wallet to a validator.
    BondPublic(BondPublicArgs),
    /// Starts unbonding a position delegated to a validator.
    UnbondPublic(UnbondPublicArgs),
    /// Claims a matured unbonding withdrawal.
    ClaimUnbondPublic(ClaimUnbondPublicArgs),
    /// Sets whether a validator accepts delegations.
    SetValidatorState(SetValidatorStateArgs),
}

/// Direct staking commands share their arguments and call construction with `stake-public`.
#[derive(Debug, Args)]
pub struct StakeCommand<T: Args> {
    #[command(flatten)]
    options: IntentOptions,
    #[command(flatten)]
    action: T,
}

impl<T: Args> StakeCommand<T> {
    pub(super) fn parse<N: Network>(self, action: impl FnOnce(T) -> StakeAction) -> Result<String> {
        StakePublic { options: self.options, action: action(self.action) }.parse::<N>()
    }
}

#[derive(Debug, Args)]
#[command(group(clap::ArgGroup::new("mode").required(true).multiple(false)))]
pub(super) struct IntentOptions {
    #[command(flatten)]
    key: KeyFile,
    /// The priority fee in microcredits.
    #[arg(long, default_value_t = 0)]
    priority_fee: u64,
    /// The exclusive expiry block height. Defaults to the current height plus 300 blocks.
    #[arg(long)]
    pub(super) expires_at: Option<u32>,
    /// The number of blocks from the tip until expiry. Defaults to 300.
    #[arg(long,conflicts_with="expires_at",value_parser=clap::value_parser!(u32).range(2..))]
    pub(super) expires_in: Option<u32>,
    /// The REST base URL of the development network.
    #[arg(short, long)]
    pub(super) endpoint: Uri,
    /// Broadcast the transaction. An optional full URL overrides the broadcast endpoint.
    #[arg(short, long, group = "mode")]
    broadcast: Option<Option<Uri>>,
    /// Print the signed transaction as JSON.
    #[arg(short, long, group = "mode")]
    dry_run: bool,
    /// Write the signed transaction to a local file.
    #[arg(long, group = "mode")]
    store: Option<String>,
    /// The format of the stored transaction.
    #[arg(long, value_enum, default_value_t = StoreFormat::Bytes, requires = "store")]
    store_format: StoreFormat,
    /// Wait for the transaction to be confirmed.
    #[arg(long, requires = "broadcast")]
    wait: bool,
    /// The confirmation timeout in seconds.
    #[arg(long, default_value_t = 60, requires = "wait")]
    timeout: u64,
}

enum SigningKey<N: Network> {
    Legacy(PrivateKey<N>),
    MlDsa65(Box<MlDsa65SigningKey>),
    P521(Box<P521SigningKey>),
}

impl KeyFile {
    pub(super) fn sign_vote<N: Network>(&self, vote: &ProtocolVoteMessage) -> Result<String> {
        use snarkvm::console::account::IdentitySignature;
        let key = self.read::<N>()?;
        let (identity, kem) = self.details.identity(&key)?;
        let signature = match key {
            SigningKey::Legacy(key) => key.sign(&vote.to_fields::<N>()?, &mut rand::rng())?.to_string(),
            SigningKey::P521(key) => {
                IdentitySignature::sign_vote(ZSigningKey::P521(&key), kem, &vote.signing_bytes()?)?.to_string()
            }
            SigningKey::MlDsa65(key) => {
                IdentitySignature::sign_vote(ZSigningKey::MlDsa65(&key), kem, &vote.signing_bytes()?)?.to_string()
            }
        };
        let address = match identity {
            BuiltinAddress::Legacy(a) => a.to_string(),
            BuiltinAddress::Transparent(a) => a.to_string(),
        };
        Ok(format!("{address} {signature}"))
    }

    fn read<N: Network>(&self) -> Result<SigningKey<N>> {
        self.details.read(&self.private_key_file)
    }
}

impl KeyDetails {
    pub(super) fn is_legacy(&self) -> bool {
        matches!(self.scheme, SigningScheme::Legacy)
            && self.public_tag.is_none()
            && self.receiving_address_file.is_none()
    }

    fn read<N: Network>(&self, path: &std::path::Path) -> Result<SigningKey<N>> {
        let contents = Zeroizing::new(fs::read_to_string(path).context("Failed to read the signing key file")?);
        let encoded = contents.trim();

        match self.scheme {
            SigningScheme::Legacy => {
                Ok(SigningKey::Legacy(encoded.parse().map_err(|_| anyhow!("Invalid Aleo private key"))?))
            }
            SigningScheme::MlDsa65 => {
                let seed = crate::helpers::args::decode_signing_key_hex(encoded)?;
                Ok(SigningKey::MlDsa65(Box::new(MlDsa65SigningKey::from_seed(&seed))))
            }
            SigningScheme::P521 => {
                let scalar = crate::helpers::args::decode_signing_key_hex::<66>(encoded)?;
                let key = P521SigningKey::from_slice(scalar.as_slice()).map_err(|_| anyhow!("Invalid P-521 scalar"))?;
                Ok(SigningKey::P521(Box::new(key)))
            }
        }
    }

    fn identity<N: Network>(&self, key: &SigningKey<N>) -> Result<(BuiltinAddress<N>, KemBinding)> {
        let receiving = self
            .receiving_address_file
            .as_ref()
            .map(|path| -> Result<ZAddress> { fs::read_to_string(path)?.trim().parse() })
            .transpose()?;
        ensure!(
            self.public_tag.is_none() || !matches!(key, SigningKey::Legacy(_)),
            "Legacy accounts have no public tag"
        );
        let kem = receiving.as_ref().map_or(self.public_tag.unwrap_or(KemBinding::NONE), ZAddress::kem_binding);
        let address = match key {
            SigningKey::Legacy(key) => BuiltinAddress::Legacy(Address::try_from(key)?),
            SigningKey::MlDsa65(key) => {
                BuiltinAddress::Transparent(TAddress::from_signer(ZSigningKey::MlDsa65(key), kem))
            }
            SigningKey::P521(key) => BuiltinAddress::Transparent(TAddress::from_signer(ZSigningKey::P521(key), kem)),
        };
        if let Some(receiving) = receiving {
            ensure!(
                address == BuiltinAddress::Transparent(receiving.identity()),
                "Signing key does not match the receiving address"
            );
        }
        Ok((address, kem))
    }
}

impl TransferPublic {
    pub fn parse<N: Network>(self) -> Result<String> {
        self.options.submit(self.action::<N>()?, "credits.aleo public transfer")
    }

    fn action<N: Network>(&self) -> Result<IntentAction<N>> {
        let recipient = parse_public_address(&self.recipient).context("Invalid recipient address")?;
        Ok(IntentAction::transfer_public(recipient, self.amount))
    }
}

fn parse_public_address<N: Network>(text: &str) -> Result<BuiltinAddress<N>> {
    if text.len() == TAddress::TEXT_LENGTH {
        Ok(BuiltinAddress::Transparent(text.parse()?))
    } else {
        Ok(BuiltinAddress::Legacy(text.parse()?))
    }
}

impl StakePublic {
    pub fn parse<N: Network>(self) -> Result<String> {
        let action = self.action.into_intent::<N>()?;
        self.options.submit(action, "credits.aleo public staking")
    }
}

impl StakeAction {
    fn into_intent<N: Network>(self) -> Result<IntentAction<N>> {
        Ok(match self {
            Self::BondValidator(BondValidatorArgs { withdrawal, amount, commission }) => {
                IntentAction::bond_validator(parse_public_address(&withdrawal)?, amount, commission)
            }
            Self::BondPublic(BondPublicArgs { validator, withdrawal, amount }) => {
                IntentAction::bond_public(parse_public_address(&validator)?, parse_public_address(&withdrawal)?, amount)
            }
            Self::UnbondPublic(UnbondPublicArgs { staker, amount }) => {
                IntentAction::unbond_public(parse_public_address(&staker)?, amount)
            }
            Self::ClaimUnbondPublic(ClaimUnbondPublicArgs { staker }) => {
                IntentAction::claim_unbond_public(parse_public_address(&staker)?)
            }
            Self::SetValidatorState(SetValidatorStateArgs { is_open, open, .. }) => {
                IntentAction::set_validator_state(is_open.unwrap_or(open))
            }
        })
    }
}

fn ensure_call_is_valid<N: Network>(call: &ProoflessCall<N>, signer: &BuiltinAddress<N>) -> Result<()> {
    let result = match N::ID {
        MainnetV0::ID => evaluate_call::<MainnetV0, AleoV0>(call, signer),
        TestnetV0::ID => evaluate_call::<TestnetV0, AleoTestnetV0>(call, signer),
        unknown_id => bail!("Unknown network ID ({unknown_id})"),
    };
    if let Err(error) = result {
        bail!(
            "The network refuses this '{}' transaction from {signer:?}: {error}. Nothing was sent",
            call.function_name
        );
    }
    Ok(())
}

/// Evaluates the body of the function that `call`, a `ProoflessCall<N>`, names, for a call by `signer`,
/// a public account. The process holds `credits.aleo` at the edition that this version of snarkVM ships.
fn evaluate_call<N: Network, A: Aleo<Network = N>>(call: &dyn Any, signer: &dyn Any) -> Result<()> {
    let (Some(call), Some(signer)) =
        (call.downcast_ref::<ProoflessCall<N>>(), signer.downcast_ref::<BuiltinAddress<N>>())
    else {
        bail!("The call and the signer are not of network {}", N::ID);
    };
    call.function()?;
    let process = Process::<N>::load()?;
    let stack = process.get_stack(call.program_id)?;
    let edition = *stack.program_edition();
    ensure!(
        call.edition == edition,
        "The call is for edition {} of '{}', which is at edition {edition}",
        call.edition,
        call.program_id
    );
    stack
        .evaluate_function_without_request::<A>(&call.function_name, signer.plaintext(), &call.inputs)
        .map_err(|error| anyhow!("{error}"))?;
    Ok(())
}

/// Returns the microcredits that the call takes from the public balance of the signer, without the fee.
fn debit_of<N: Network>(call: &ProoflessCall<N>) -> Result<u64> {
    // The position of the amount in the inputs of each function that debits the signer.
    let amount_index = match call.function()? {
        ProoflessFunction::BondValidator | ProoflessFunction::TransferPublic => 1,
        ProoflessFunction::BondPublic => 2,
        ProoflessFunction::UnbondPublic
        | ProoflessFunction::ClaimUnbondPublic
        | ProoflessFunction::SetValidatorState => return Ok(0),
    };
    match call.inputs.get(amount_index) {
        Some(Plaintext::Literal(Literal::U64(amount), _)) => Ok(**amount),
        _ => bail!("Input {amount_index} of '{}' is not an amount in microcredits", call.function_name),
    }
}

/// Fails unless the public balance of the signer covers the fee and `debit`, the microcredits that the
/// call takes. The network debits the fee before it runs the call, so the call cannot pay the fee.
fn ensure_balance_covers(debit: u64, total_fee: u64, public_balance: u64) -> Result<()> {
    let required = debit.checked_add(total_fee).ok_or_else(|| anyhow!("The amount and the fee overflow"))?;
    ensure!(
        public_balance >= required,
        "The public balance of {public_balance} is insufficient to pay {debit} microcredits and a fee of {total_fee}"
    );
    Ok(())
}

impl IntentOptions {
    pub(super) fn from_freeze_options(options: &super::ExecuteOptions, details: KeyDetails) -> Result<Self> {
        ensure!(options.record.is_none(), "Protocol votes require a public fee");
        let path =
            options.private_key_file.as_ref().context("From V25, submit protocol votes with --private-key-file")?;
        Ok(Self {
            key: KeyFile { private_key_file: path.into(), details },
            priority_fee: options.priority_fee,
            expires_at: None,
            expires_in: None,
            endpoint: options.endpoint.parse()?,
            broadcast: options.broadcast.clone(),
            dry_run: options.dry_run,
            store: options.store.clone(),
            store_format: options.store_format,
            wait: options.wait,
            timeout: options.timeout,
        })
    }

    pub(super) fn submit<N: Network>(&self, action: IntentAction<N>, operation: &str) -> Result<String> {
        let key = self.key.read::<N>()?;
        let (signer, kem) = self.key.details.identity(&key)?;
        let debit = match &action {
            IntentAction::Call(call) => {
                ensure_call_is_valid(call, &signer)?;
                debit_of(call)?
            }
            IntentAction::ProtocolVote(_) => 0,
        };
        let activation = N::CONSENSUS_HEIGHT(snarkvm::prelude::ConsensusVersion::V25)?;
        ensure!(activation != u32::MAX, "V25 is unscheduled on this network");
        let endpoint = prepare_endpoint(self.endpoint.clone())?;
        let height = Developer::http_get_json::<N, u32>(&endpoint, "block/height/latest")?
            .context("The node did not return its latest height")?;
        let next_height = height.checked_add(1).context("The next block height exceeds u32")?;
        ensure!(next_height >= activation, "{operation} activates at block {activation}");
        let expires_at = match self.expires_at {
            Some(expires_at) => expires_at,
            None => height
                .checked_add(self.expires_in.unwrap_or(DEFAULT_EXPIRY_BLOCKS))
                .context("The default expiry exceeds u32")?,
        };
        ensure!(expires_at > next_height, "The expiry must be after candidate block {next_height}");

        let [genesis] = Developer::http_get_json::<N, [N::BlockHash; 1]>(&endpoint, "blocks/hashes?start=0&end=1")?
            .context("The node did not return the genesis hash")?;
        let state_root =
            Developer::http_get_json::<N, Option<N::StateRoot>>(&endpoint, &format!("stateRoot/{height}"))?
                .flatten()
                .context("The node did not return the state root at its latest height")?;
        let check_balance = self.store.is_none()
            || !matches!(&action, IntentAction::Call(call) if call.function()? == ProoflessFunction::TransferPublic);
        let transaction =
            self.sign_transaction(action, (genesis, state_root, expires_at), (key, signer, kem), &mut rand::rng())?;
        // Stored transfers can be prepared before funding. The VM checks the fee on admission.
        if check_balance {
            let balance = Developer::get_public_balance::<N>(&endpoint, &signer.plaintext())?.unwrap_or(0);
            ensure_balance_covers(debit, *transaction.fee_amount()?, balance)?;
        }

        Developer::handle_transaction(
            Some(&endpoint),
            &self.broadcast,
            self.dry_run,
            &self.store,
            self.store_format,
            self.wait,
            self.timeout,
            transaction,
            operation.to_owned(),
        )
    }

    #[cfg(test)]
    fn build_transaction<N: Network, R: Rng + CryptoRng>(
        &self,
        action: IntentAction<N>,
        genesis: N::BlockHash,
        state_root: N::StateRoot,
        expires_at: u32,
        rng: &mut R,
    ) -> Result<Transaction<N>> {
        let key = self.key.read::<N>()?;
        let (signer, kem) = self.key.details.identity(&key)?;
        self.sign_transaction(action, (genesis, state_root, expires_at), (key, signer, kem), rng)
    }

    fn sign_transaction<N: Network, R: Rng + CryptoRng>(
        &self,
        action: IntentAction<N>,
        (genesis, state_root, expires_at): (N::BlockHash, N::StateRoot, u32),
        (key, signer, kem): (SigningKey<N>, BuiltinAddress<N>, KemBinding),
        rng: &mut R,
    ) -> Result<Transaction<N>> {
        let mut body = IntentBody {
            network: N::ID,
            genesis,
            state_root,
            expires_at,
            base_fee: 0,
            priority_fee: self.priority_fee,
            salt: rng.random(),
            signer,
            action,
        };
        body.base_fee = body.minimum_base_fee_for(match self.key.details.scheme {
            SigningScheme::Legacy => BuiltinScheme::Legacy,
            SigningScheme::MlDsa65 => BuiltinScheme::MlDsa65,
            SigningScheme::P521 => BuiltinScheme::P521,
        })?;
        let signed = match key {
            SigningKey::Legacy(key) => SignedIntent::sign_legacy(body, &key, rng)?,
            SigningKey::MlDsa65(key) => SignedIntent::sign_identity(body, ZSigningKey::MlDsa65(&key), kem)?,
            SigningKey::P521(key) => SignedIntent::sign_identity(body, ZSigningKey::P521(&key), kem)?,
        };
        Transaction::from_intent(signed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::{CLI, Command, DeveloperCommand};
    use snarkvm::{
        console::account::p521_builtin_public_key,
        prelude::{Field, FromBytes, TestnetV0, ToBytes},
    };
    use std::io::Write;

    #[cfg(feature = "dev-network")]
    #[test]
    fn public_tags_choose_distinct_signers() -> Result<()> {
        let key = tempfile::NamedTempFile::new()?;
        fs::write(key.path(), hex::encode([23; 32]))?;
        let path = key.path().to_string_lossy();
        let args = ["derive-public-address", "--scheme", "ml-dsa-65", "--private-key-file", &path];
        let derive = |extra: &[&str]| {
            DerivePublicAddress::try_parse_from(args.into_iter().chain(extra.iter().copied()))?.parse::<TestnetV0>()
        };
        let default = derive(&[])?;
        assert_eq!(default, derive(&["--public-tag", &"00".repeat(64)])?);
        assert_ne!(default, derive(&["--public-tag", &"01".repeat(64)])?);
        assert!(derive(&["--public-tag", "01"]).is_err());
        assert!(derive(&["--public-tag", &"01".repeat(64), "--receiving-address-file", &path]).is_err());
        Ok(())
    }

    #[test]
    fn builds_all_public_transfer_directions() -> Result<()> {
        type N = TestnetV0;
        let rng = &mut rand::rng();
        let legacy_key = PrivateKey::<N>::new(rng)?;
        let legacy_address = Address::try_from(&legacy_key)?;
        let ml_dsa_seed = [42; 32];
        let ml_dsa_key = MlDsa65SigningKey::from_seed(&ml_dsa_seed);
        let ml_dsa_address = TAddress::from_ml_dsa_65_public_key(&ml_dsa_key.public_key())?;
        let mut p521_scalar = [0; 66];
        p521_scalar[65] = 1;
        let p521_key = P521SigningKey::from_slice(&p521_scalar)?;
        let p521_address = TAddress::from_p521_public_key(&p521_builtin_public_key(&p521_key))?;
        let genesis = <N as Network>::BlockHash::from(Field::<N>::from_u64(42));
        let state_root = <N as Network>::StateRoot::from(Field::<N>::from_u64(43));

        for (scheme, secret, signer, recipient, recipient_text) in [
            (
                "legacy",
                Zeroizing::new(legacy_key.to_string()),
                BuiltinAddress::Legacy(legacy_address),
                BuiltinAddress::Legacy(legacy_address),
                legacy_address.to_string(),
            ),
            (
                "legacy",
                Zeroizing::new(legacy_key.to_string()),
                BuiltinAddress::Legacy(legacy_address),
                BuiltinAddress::Transparent(ml_dsa_address),
                ml_dsa_address.to_string(),
            ),
            (
                "ml-dsa-65",
                Zeroizing::new(hex::encode(ml_dsa_seed)),
                BuiltinAddress::Transparent(ml_dsa_address),
                BuiltinAddress::Transparent(p521_address),
                p521_address.to_string(),
            ),
            (
                "p521",
                Zeroizing::new(hex::encode(p521_scalar)),
                BuiltinAddress::Transparent(p521_address),
                BuiltinAddress::Legacy(legacy_address),
                legacy_address.to_string(),
            ),
        ] {
            let mut file = tempfile::NamedTempFile::new()?;
            writeln!(file, "{}", secret.as_str())?;
            let key_file = file.path().to_str().context("Expected a UTF-8 temporary path")?;
            let derivation = CLI::try_parse_from([
                "snarkos",
                "developer",
                "derive-public-address",
                "--network",
                "1",
                "--private-key-file",
                key_file,
                "--scheme",
                scheme,
            ])?;
            let signer_text = match signer {
                BuiltinAddress::Legacy(address) => address.to_string(),
                BuiltinAddress::Transparent(address) => address.to_string(),
            };
            assert_eq!(derivation.command.parse()?, signer_text);

            let cli = CLI::try_parse_from([
                "snarkos",
                "developer",
                "transfer-public",
                "--network",
                "1",
                "--private-key-file",
                key_file,
                "--scheme",
                scheme,
                "--recipient",
                &recipient_text,
                "--amount",
                "1000000",
                "--priority-fee",
                "123",
                "--expires-at",
                "420",
                "--endpoint",
                "http://localhost:3030",
                "--broadcast",
                "--wait",
            ])?;
            let Command::Developer(developer) = cli.command else {
                anyhow::bail!("Expected a developer command");
            };
            let DeveloperCommand::TransferPublic(command) = developer.command else {
                anyhow::bail!("Expected a public transfer command");
            };
            assert_eq!(command.options.broadcast, Some(None));
            assert!(command.options.wait);
            let expires_at = command.options.expires_at.context("Expected an expiry block height")?;
            let transaction =
                command.options.build_transaction(command.action::<N>()?, genesis, state_root, expires_at, rng)?;
            assert!(transaction.is_proofless_execution());
            let signed = transaction.intent().context("Expected a proof-less transaction")?;
            signed.verify()?;
            assert_eq!(signed.body.signer, signer);
            assert_eq!(signed.body.action, IntentAction::transfer_public(recipient, 1_000_000));
            assert_eq!(signed.body.genesis, genesis);
            assert_eq!(signed.body.state_root, state_root);
            assert_eq!(signed.body.expires_at, 420);
            assert_eq!(signed.body.base_fee, signed.body.minimum_base_fee_for(signed.scheme())?);
            assert_eq!(signed.body.priority_fee, 123);
            assert_eq!(Transaction::<N>::from_bytes_le(&transaction.to_bytes_le()?)?, transaction);
            assert_eq!(serde_json::from_str::<Transaction<N>>(&transaction.to_string())?, transaction);
        }
        Ok(())
    }

    #[test]
    fn legacy_staking_routes_by_staker_and_withdrawal_type() -> Result<()> {
        type N = TestnetV0;
        let owner = Address::<N>::try_from(&PrivateKey::new(&mut rand::rng())?)?;
        let validator = TAddress::from_ml_dsa_65_public_key(&MlDsa65SigningKey::from_seed(&[18; 32]).public_key())?;
        let mut scalar = [0; 66];
        scalar[65] = 1;
        let cold = TAddress::from_p521_public_key(&p521_builtin_public_key(&P521SigningKey::from_slice(&scalar)?))?;
        for (text, withdrawal) in [
            (owner.to_string(), BuiltinAddress::Legacy(owner)),
            (validator.to_string(), BuiltinAddress::Transparent(validator)),
            (cold.to_string(), BuiltinAddress::Transparent(cold)),
        ] {
            let bond = StakeAction::BondPublic(BondPublicArgs {
                validator: validator.to_string(),
                withdrawal: text,
                amount: 10_000_000_000,
            });
            assert_eq!(
                bond.into_intent::<N>()?,
                IntentAction::bond_public(BuiltinAddress::Transparent(validator), withdrawal, 10_000_000_000)
            );
        }
        {
            assert_eq!(
                StakeAction::UnbondPublic(UnbondPublicArgs { staker: owner.to_string(), amount: 1_000_000 })
                    .into_intent::<N>()?,
                IntentAction::unbond_public(BuiltinAddress::Legacy(owner), 1_000_000)
            );
            assert_eq!(
                StakeAction::ClaimUnbondPublic(ClaimUnbondPublicArgs { staker: owner.to_string() })
                    .into_intent::<N>()?,
                IntentAction::claim_unbond_public(BuiltinAddress::Legacy(owner))
            );
        }
        let mixed = StakeAction::BondPublic(BondPublicArgs {
            validator: validator.to_string(),
            withdrawal: owner.to_string(),
            amount: 10_000_000_000,
        });
        assert!(mixed.into_intent::<N>().is_ok());
        Ok(())
    }

    #[test]
    fn direct_staking_commands_and_expiry() -> Result<()> {
        let parse = |args: &[&str]| {
            CLI::try_parse_from(["snarkos", "developer"].into_iter().chain(args.iter().copied()).chain([
                "--private-key-file",
                "key",
                "--endpoint",
                "http://localhost:3030",
                "--dry-run",
            ]))
        };
        for args in [
            vec!["bond-validator", "--withdrawal", "address", "--amount", "1000000", "--commission", "1"],
            vec!["bond-public", "--validator", "address", "--withdrawal", "address", "--amount", "1000000"],
            vec!["unbond-public", "--staker", "address", "--amount", "1"],
            vec!["claim-unbond-public", "--staker", "address", "--expires-in", "2"],
            vec!["set-validator-state", "--open"],
            vec!["set-validator-state", "--closed"],
        ] {
            parse(&args)?;
        }
        assert!(parse(&["set-validator-state", "--open", "--closed"]).is_err());
        assert!(parse(&["set-validator-state", "--closed", "--expires-in", "1"]).is_err());
        assert!(parse(&["set-validator-state", "--closed", "--expires-at", "10", "--expires-in", "3"]).is_err());
        assert!(ensure_balance_covers(1_000_000, 3000, 1_002_999).is_err());
        ensure_balance_covers(1_000_000, 3000, 1_003_000)?;
        assert!(ensure_balance_covers(u64::MAX, 1, u64::MAX).is_err());
        let signer = BuiltinAddress::<TestnetV0>::Transparent(TAddress::from_ml_dsa_65_public_key(
            &MlDsa65SigningKey::from_seed(&[17; 32]).public_key(),
        )?);
        let IntentAction::Call(call) = IntentAction::bond_public(signer, signer, 1_000_000) else {
            bail!("Expected public call")
        };
        assert_eq!(debit_of(&call)?, 1_000_000);
        assert!(ensure_call_is_valid(&call, &signer).is_err());
        let IntentAction::Call(call) = IntentAction::set_validator_state(true) else { bail!("Expected public call") };
        ensure_call_is_valid(&call, &signer)?;
        Ok(())
    }

    #[test]
    fn builds_typed_staking_subcommands() -> Result<()> {
        type N = TestnetV0;
        let seed = [42; 32];
        let validator_key = MlDsa65SigningKey::from_seed(&seed);
        let validator = TAddress::from_ml_dsa_65_public_key(&validator_key.public_key())?;
        let mut scalar = [0; 66];
        scalar[65] = 1;
        let p521_key = P521SigningKey::from_slice(&scalar)?;
        let staker = TAddress::from_p521_public_key(&p521_builtin_public_key(&p521_key))?;
        let signer_text = staker.to_string();
        let validator_text = validator.to_string();
        let mut ml_dsa_file = tempfile::NamedTempFile::new()?;
        let mut p521_file = tempfile::NamedTempFile::new()?;
        writeln!(ml_dsa_file, "{}", hex::encode(seed))?;
        writeln!(p521_file, "{}", hex::encode(scalar))?;
        let ml_dsa_path = ml_dsa_file.path().to_str().context("Expected a UTF-8 temporary path")?;
        let p521_path = p521_file.path().to_str().context("Expected a UTF-8 temporary path")?;
        let genesis = <N as Network>::BlockHash::from(Field::<N>::from_u64(42));
        let state_root = <N as Network>::StateRoot::from(Field::<N>::from_u64(43));
        let cases = [
            (
                "ml-dsa-65",
                ml_dsa_path,
                validator,
                vec!["bond-validator", "--withdrawal", &signer_text, "--amount", "100000000", "--commission", "7"],
                IntentAction::bond_validator(BuiltinAddress::Transparent(staker), 100_000_000, 7),
            ),
            (
                "p521",
                p521_path,
                staker,
                vec!["bond-validator", "--withdrawal", &validator_text, "--amount", "100000000", "--commission", "3"],
                IntentAction::bond_validator(BuiltinAddress::Transparent(validator), 100_000_000, 3),
            ),
            (
                "p521",
                p521_path,
                staker,
                vec![
                    "bond-public",
                    "--validator",
                    &validator_text,
                    "--withdrawal",
                    &signer_text,
                    "--amount",
                    "100000000",
                ],
                IntentAction::bond_public(
                    BuiltinAddress::Transparent(validator),
                    BuiltinAddress::Transparent(staker),
                    100_000_000,
                ),
            ),
            (
                "p521",
                p521_path,
                staker,
                vec!["unbond-public", "--staker", &signer_text, "--amount", "100000000"],
                IntentAction::unbond_public(BuiltinAddress::Transparent(staker), 100_000_000),
            ),
            (
                "p521",
                p521_path,
                staker,
                vec!["claim-unbond-public", "--staker", &signer_text],
                IntentAction::claim_unbond_public(BuiltinAddress::Transparent(staker)),
            ),
            (
                "p521",
                p521_path,
                staker,
                vec!["set-validator-state", "--is-open", "false"],
                IntentAction::set_validator_state(false),
            ),
        ];
        let arguments = |scheme, path| {
            [
                "snarkos",
                "developer",
                "stake-public",
                "--network",
                "1",
                "--endpoint",
                "http://localhost:3030",
                "--scheme",
                scheme,
                "--private-key-file",
                path,
                "--broadcast",
                "--wait",
                "--timeout",
                "180",
            ]
        };
        for (scheme, path, signer, args, expected_action) in cases {
            let cli = CLI::try_parse_from(arguments(scheme, path).into_iter().chain(args))?;
            let Command::Developer(developer) = cli.command else { anyhow::bail!("Expected a developer command") };
            let DeveloperCommand::StakePublic(command) = developer.command else {
                anyhow::bail!("Expected a staking command")
            };
            assert_eq!(command.options.broadcast, Some(None));
            assert!(command.options.wait);
            assert_eq!(command.options.timeout, 180);
            let tx = command.options.build_transaction::<N, _>(
                command.action.into_intent()?,
                genesis,
                state_root,
                420,
                &mut rand::rng(),
            )?;
            assert!(tx.is_proofless_execution());
            let signed = tx.intent().context("Expected a proof-less transaction")?;
            assert_eq!(signed.body.signer, BuiltinAddress::Transparent(signer));
            assert_eq!(signed.body.action, expected_action);
            assert_eq!(signed.body.base_fee, signed.body.minimum_base_fee_for(signed.scheme())?);
            signed.verify()?;
            assert_eq!(Transaction::<N>::from_bytes_le(&tx.to_bytes_le()?)?, tx);
            assert_eq!(serde_json::from_str::<Transaction<N>>(&tx.to_string())?, tx);
        }
        for args in
            [vec!["claim-unbond-public", "--staker", &signer_text, "--amount", "1"], vec!["set-validator-state"]]
        {
            assert!(CLI::try_parse_from(arguments("p521", p521_path).into_iter().chain(args)).is_err());
        }
        CLI::try_parse_from(arguments("p521", p521_path).into_iter().take_while(|arg| *arg != "--wait").chain([
            "claim-unbond-public",
            "--staker",
            &signer_text,
        ]))?;
        Ok(())
    }
}
