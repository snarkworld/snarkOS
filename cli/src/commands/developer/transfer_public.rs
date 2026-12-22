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
    console::account::{KemBinding, ZAddress, ZSigningKey},
    ledger::block::{BuiltinAction, BuiltinAddress, BuiltinBody, BuiltinScheme, ProofSwitchVote, SignedBuiltin},
    prelude::{Address, MlDsa65SigningKey, Network, P521SigningKey, PrivateKey, TAddress, Transaction},
};

use anyhow::{Context, Result, anyhow, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use rand::{CryptoRng, Rng, RngExt};
use std::{fs, path::PathBuf};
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
        let (address, _) = self.key.identity(&self.key.read::<N>()?)?;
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
    options: BuiltinOptions,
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
    options: BuiltinOptions,
    #[command(subcommand)]
    action: StakeAction,
}

#[derive(Debug, Subcommand)]
enum StakeAction {
    /// Registers or adds stake to a validator.
    BondValidator {
        /// The transparent account authorized to withdraw the bond.
        #[arg(long)]
        withdrawal: String,
        /// The bond amount in microcredits.
        #[arg(long)]
        amount: u64,
        /// The validator commission percentage.
        #[arg(long)]
        commission: u8,
    },
    /// Delegates stake from a legacy or transparent wallet to a validator.
    BondPublic {
        /// The validator receiving the stake.
        #[arg(long)]
        validator: String,
        /// The withdrawal address. Delegators can designate a legacy, P-521, or ML-DSA-65 wallet.
        #[arg(long)]
        withdrawal: String,
        /// The bond amount in microcredits.
        #[arg(long)]
        amount: u64,
    },
    /// Starts unbonding a position delegated to a validator.
    UnbondPublic {
        /// The legacy address or t-address that bonded the stake.
        #[arg(long)]
        staker: String,
        /// The amount to unbond in microcredits.
        #[arg(long)]
        amount: u64,
    },
    /// Claims a matured unbonding withdrawal.
    ClaimUnbondPublic {
        /// The legacy address or t-address that bonded the stake.
        #[arg(long)]
        staker: String,
    },
    /// Sets whether a transparent validator accepts delegations.
    SetValidatorState {
        /// Whether the validator accepts delegations.
        #[arg(long, action = clap::ArgAction::Set, required = true)]
        is_open: bool,
    },
}

#[derive(Debug, Args)]
#[command(group(clap::ArgGroup::new("mode").required(true).multiple(false)))]
pub(super) struct BuiltinOptions {
    #[command(flatten)]
    key: KeyFile,
    /// The priority fee in microcredits.
    #[arg(long, default_value_t = 0)]
    priority_fee: u64,
    /// The exclusive expiry block height. Defaults to the current height plus 300 blocks.
    #[arg(long)]
    pub(super) expires_at: Option<u32>,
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
    pub(super) fn sign_vote<N: Network>(&self, vote: &ProofSwitchVote) -> Result<String> {
        use snarkvm::console::account::IdentitySignature;
        let key = self.read::<N>()?;
        let (identity, kem) = self.identity(&key)?;
        let signature = match key {
            SigningKey::Legacy(key) => key.sign(&vote.to_fields::<N>()?, &mut rand::rng())?.to_string(),
            SigningKey::P521(key) => {
                IdentitySignature::sign_vote(ZSigningKey::P521(&key), kem, &vote.signing_bytes::<N>()?)?.to_string()
            }
            SigningKey::MlDsa65(key) => {
                IdentitySignature::sign_vote(ZSigningKey::MlDsa65(&key), kem, &vote.signing_bytes::<N>()?)?.to_string()
            }
        };
        let address = match identity {
            BuiltinAddress::Legacy(a) => a.to_string(),
            BuiltinAddress::Transparent(a) => a.to_string(),
        };
        Ok(format!("{address} {signature}"))
    }

    fn read<N: Network>(&self) -> Result<SigningKey<N>> {
        let contents =
            Zeroizing::new(fs::read_to_string(&self.private_key_file).context("Failed to read the signing key file")?);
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

    fn action<N: Network>(&self) -> Result<BuiltinAction<N>> {
        let recipient = parse_public_address(&self.recipient).context("Invalid recipient address")?;
        Ok(BuiltinAction::Transfer { recipient, amount: self.amount })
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
        let action = self.action.into_builtin::<N>()?;
        self.options.submit(action, "credits.aleo public staking")
    }
}

impl StakeAction {
    fn into_builtin<N: Network>(self) -> Result<BuiltinAction<N>> {
        Ok(match self {
            Self::BondValidator { withdrawal, amount, commission } => {
                BuiltinAction::BondValidator { withdrawal: parse_public_address(&withdrawal)?, amount, commission }
            }
            Self::BondPublic { validator, withdrawal, amount } => BuiltinAction::BondPublic {
                validator: parse_public_address(&validator)?,
                withdrawal: parse_public_address(&withdrawal)?,
                amount,
            },
            Self::UnbondPublic { staker, amount } => {
                BuiltinAction::UnbondPublic { staker: parse_public_address(&staker)?, amount }
            }
            Self::ClaimUnbondPublic { staker } => {
                BuiltinAction::ClaimUnbondPublic { staker: parse_public_address(&staker)? }
            }
            Self::SetValidatorState { is_open } => BuiltinAction::SetValidatorState { is_open },
        })
    }
}

impl BuiltinOptions {
    pub(super) fn submit<N: Network>(&self, action: BuiltinAction<N>, operation: &str) -> Result<String> {
        let activation = N::CONSENSUS_HEIGHT(snarkvm::prelude::ConsensusVersion::V25)?;
        ensure!(activation != u32::MAX, "V25 is unscheduled on this network");
        let endpoint = prepare_endpoint(self.endpoint.clone())?;
        let height = Developer::http_get_json::<N, u32>(&endpoint, "block/height/latest")?
            .context("The node did not return its latest height")?;
        let next_height = height.checked_add(1).context("The next block height exceeds u32")?;
        ensure!(next_height >= activation, "{operation} activates at block {activation}");
        let expires_at = match self.expires_at {
            Some(expires_at) => expires_at,
            None => height.checked_add(DEFAULT_EXPIRY_BLOCKS).context("The default expiry exceeds u32")?,
        };
        ensure!(expires_at > next_height, "The expiry must be after candidate block {next_height}");

        let [genesis] = Developer::http_get_json::<N, [N::BlockHash; 1]>(&endpoint, "blocks/hashes?start=0&end=1")?
            .context("The node did not return the genesis hash")?;
        let state_root =
            Developer::http_get_json::<N, Option<N::StateRoot>>(&endpoint, &format!("stateRoot/{height}"))?
                .flatten()
                .context("The node did not return the state root at its latest height")?;
        let transaction = self.build_transaction::<N, _>(action, genesis, state_root, expires_at, &mut rand::rng())?;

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

    fn build_transaction<N: Network, R: Rng + CryptoRng>(
        &self,
        action: BuiltinAction<N>,
        genesis: N::BlockHash,
        state_root: N::StateRoot,
        expires_at: u32,
        rng: &mut R,
    ) -> Result<Transaction<N>> {
        let key = self.key.read::<N>()?;
        let (signer, kem) = self.key.identity(&key)?;
        let mut body = BuiltinBody {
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
        body.base_fee = body.minimum_base_fee_for(match self.key.scheme {
            SigningScheme::Legacy => BuiltinScheme::Legacy,
            SigningScheme::MlDsa65 => BuiltinScheme::MlDsa65,
            SigningScheme::P521 => BuiltinScheme::P521,
        })?;
        let signed = match key {
            SigningKey::Legacy(key) => SignedBuiltin::sign_legacy(body, &key, rng)?,
            SigningKey::MlDsa65(key) => SignedBuiltin::sign_identity(body, ZSigningKey::MlDsa65(&key), kem)?,
            SigningKey::P521(key) => SignedBuiltin::sign_identity(body, ZSigningKey::P521(&key), kem)?,
        };
        Transaction::from_builtin(signed)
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
            let signed = transaction.builtin().context("Expected a built-in transaction")?;
            signed.verify()?;
            assert_eq!(signed.body.signer, signer);
            assert_eq!(signed.body.action, BuiltinAction::Transfer { recipient, amount: 1_000_000 });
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
            let bond =
                StakeAction::BondPublic { validator: validator.to_string(), withdrawal: text, amount: 10_000_000_000 };
            assert_eq!(bond.into_builtin::<N>()?, BuiltinAction::BondPublic {
                validator: BuiltinAddress::Transparent(validator),
                withdrawal,
                amount: 10_000_000_000
            });
        }
        {
            assert_eq!(
                StakeAction::UnbondPublic { staker: owner.to_string(), amount: 1_000_000 }.into_builtin::<N>()?,
                BuiltinAction::UnbondPublic { staker: BuiltinAddress::Legacy(owner), amount: 1_000_000 }
            );
            assert_eq!(
                StakeAction::ClaimUnbondPublic { staker: owner.to_string() }.into_builtin::<N>()?,
                BuiltinAction::ClaimUnbondPublic { staker: BuiltinAddress::Legacy(owner) }
            );
        }
        let mixed = StakeAction::BondPublic {
            validator: validator.to_string(),
            withdrawal: owner.to_string(),
            amount: 10_000_000_000,
        };
        assert!(mixed.into_builtin::<N>().is_ok());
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
                BuiltinAction::BondValidator {
                    withdrawal: BuiltinAddress::Transparent(staker),
                    amount: 100_000_000,
                    commission: 7,
                },
            ),
            (
                "p521",
                p521_path,
                staker,
                vec!["bond-validator", "--withdrawal", &validator_text, "--amount", "100000000", "--commission", "3"],
                BuiltinAction::BondValidator {
                    withdrawal: BuiltinAddress::Transparent(validator),
                    amount: 100_000_000,
                    commission: 3,
                },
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
                BuiltinAction::BondPublic {
                    validator: BuiltinAddress::Transparent(validator),
                    withdrawal: BuiltinAddress::Transparent(staker),
                    amount: 100_000_000,
                },
            ),
            (
                "p521",
                p521_path,
                staker,
                vec!["unbond-public", "--staker", &signer_text, "--amount", "100000000"],
                BuiltinAction::UnbondPublic { staker: BuiltinAddress::Transparent(staker), amount: 100_000_000 },
            ),
            (
                "p521",
                p521_path,
                staker,
                vec!["claim-unbond-public", "--staker", &signer_text],
                BuiltinAction::ClaimUnbondPublic { staker: BuiltinAddress::Transparent(staker) },
            ),
            (
                "p521",
                p521_path,
                staker,
                vec!["set-validator-state", "--is-open", "false"],
                BuiltinAction::SetValidatorState { is_open: false },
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
                command.action.into_builtin()?,
                genesis,
                state_root,
                420,
                &mut rand::rng(),
            )?;
            let signed = tx.builtin().context("Expected a built-in transaction")?;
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
