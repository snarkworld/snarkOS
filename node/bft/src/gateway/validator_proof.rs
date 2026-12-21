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

use super::{Gateway, encode_payload};
use crate::{ValidatorAccount, spawn_blocking};
use snarkos_node_bft_events::DisconnectReason;
use snarkos_node_tcp::ConnectError;
use snarkvm::{
    console::account::{Address, Signature, ValidatorIdentity, ValidatorSignature, ValidatorSigningContext},
    prelude::{FromBytes, IoResult, Network, Read, Result, ToBytes, Write, ensure, error},
};
use std::net::SocketAddr;

/// Both keys sign the same connection-specific metadata.
struct ValidatorProof<N: Network> {
    transport: Address<N>,
    transport_signature: Signature<N>,
    validator_signature: ValidatorSignature<N>,
}

impl<N: Network> ValidatorProof<N> {
    fn sign(account: &ValidatorAccount<N>, genesis: N::BlockHash, transcript: &[u8], metadata: &[u8]) -> Result<Self> {
        let transport = account.transport().address();
        let binding = validator_binding::<N>(genesis, transcript, metadata, transport)?;
        let rng = &mut rand::rng();
        let transport_signature = account.transport().sign_bytes(&binding, rng)?;
        let validator_signature =
            account.signer().sign(&ValidatorSigningContext::PeerAuth { genesis, binding: &binding }, rng)?;
        Ok(Self { transport, transport_signature, validator_signature })
    }

    fn identity(&self) -> Result<ValidatorIdentity<N>> {
        let identity = self.validator_signature.identity()?;
        ensure!(matches!(identity, ValidatorIdentity::Transparent(_)), "Expected a transparent proof");
        ensure!(identity.committee_address()? != self.transport, "Validator and transport identities must differ");
        Ok(identity)
    }

    fn verify(
        &self,
        genesis: N::BlockHash,
        transcript: &[u8],
        metadata: &[u8],
        identity: &ValidatorIdentity<N>,
    ) -> Result<()> {
        let binding = validator_binding::<N>(genesis, transcript, metadata, self.transport)?;
        ensure!(self.transport_signature.verify_bytes(&self.transport, &binding), "Invalid transport binding");
        self.validator_signature.verify_for(identity, &ValidatorSigningContext::PeerAuth { genesis, binding: &binding })
    }
}

fn validator_binding<N: Network>(
    genesis: N::BlockHash,
    transcript: &[u8],
    metadata: &[u8],
    transport: Address<N>,
) -> Result<Vec<u8>> {
    let mut binding = b"snarkos/gateway/validator-binding/v1".to_vec();
    N::ID.write_le(&mut binding)?;
    genesis.write_le(&mut binding)?;
    u16::try_from(transcript.len())?.write_le(&mut binding)?;
    binding.extend_from_slice(transcript);
    u16::try_from(metadata.len())?.write_le(&mut binding)?;
    binding.extend_from_slice(metadata);
    transport.write_le(&mut binding)?;
    Ok(binding)
}

impl<N: Network> ToBytes for ValidatorProof<N> {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        self.transport.write_le(&mut writer)?;
        self.transport_signature.write_le(&mut writer)?;
        self.validator_signature.write_le(&mut writer)
    }
}

impl<N: Network> FromBytes for ValidatorProof<N> {
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        let transport = Address::read_le(&mut reader)?;
        let transport_signature = Signature::read_le(&mut reader)?;
        let validator_signature = ValidatorSignature::read_le(&mut reader)?;
        Ok(Self { transport, transport_signature, validator_signature })
    }
}

pub(super) fn split_initiator_payload(mut bytes: &[u8]) -> IoResult<(&[u8], &[u8])> {
    let len = usize::from(u16::read_le(&mut bytes)?);
    bytes.split_at_checked(len).ok_or_else(|| error("Truncated validator handshake metadata"))
}

impl<N: Network> Gateway<N> {
    pub(super) fn sign_validator_proof(
        &self,
        genesis: [u8; 32],
        transcript: &[u8],
        metadata: &[u8],
    ) -> Result<Vec<u8>, ConnectError> {
        let genesis = N::BlockHash::from_bytes_le(&genesis).map_err(ConnectError::other)?;
        let proof = ValidatorProof::sign(&self.account, genesis, transcript, metadata).map_err(ConnectError::other)?;
        encode_payload(&proof)
    }

    pub(super) async fn verify_validator_proof(
        &self,
        listener_addr: SocketAddr,
        consensus_address: Address<N>,
        genesis: [u8; 32],
        transcript: Vec<u8>,
        metadata: Vec<u8>,
        proof: Vec<u8>,
    ) -> Result<Address<N>, DisconnectReason> {
        let reason = DisconnectReason::InvalidChallengeResponse;
        let genesis = N::BlockHash::from_bytes_le(&genesis).map_err(|_| reason)?;
        let mut bytes = proof.as_slice();
        let proof = ValidatorProof::<N>::read_le(&mut bytes).map_err(|_| reason)?;
        if !bytes.is_empty() {
            return Err(reason);
        }
        let identity = proof.identity().map_err(|_| reason)?;
        if identity.committee_address().map_err(|_| reason)? != consensus_address {
            return Err(reason);
        }
        if !self.accepts_peer_identity(listener_addr, &identity) {
            return Err(DisconnectReason::UnauthorizedValidator);
        }
        let transport = proof.transport;
        spawn_blocking!(proof.verify(genesis, &transcript, &metadata, &identity)).map_err(|_| reason)?;
        Ok(transport)
    }
}

#[cfg(all(test, feature = "dev-network"))]
mod tests {
    use super::*;
    use crate::helpers::Storage;
    use snarkos_account::Account;
    use snarkos_node_bft_ledger_service::MockLedgerService;
    use snarkos_node_bft_storage_service::BFTMemoryService;
    use snarkos_node_network::PeerPoolHandling;
    use snarkos_node_tcp::{P2P, protocols::Handshake};
    use snarkos_utilities::NodeDataDir;
    use snarkvm::{
        console::account::{MlDsa65SigningKey, P521SigningKey, ValidatorSigningKey},
        ledger::committee::{Committee, MIN_VALIDATOR_STAKE},
        prelude::{Field, TestRng, TestnetV0},
    };
    use std::{sync::Arc, time::Duration};

    #[test]
    fn transparent_proof_authenticates_the_transport_and_full_metadata() -> Result<()> {
        type N = TestnetV0;
        let rng = &mut TestRng::default();
        let mut scalar = [0; 66];
        scalar[65] = 1;
        let signers = [
            ValidatorSigningKey::P521(Box::new(P521SigningKey::from_slice(&scalar)?)),
            ValidatorSigningKey::MlDsa65(Box::new(MlDsa65SigningKey::from_seed(&[4; 32]))),
        ];
        let genesis = <N as Network>::BlockHash::from(Field::<N>::from_u64(7));
        let binding = b"initiator transcript";
        let metadata = b"claimed consensus identity, version, schedule and listener port";
        for signer in signers {
            let account = ValidatorAccount::<N>::new_transparent(Account::new(rng)?, signer)?;
            let proof = ValidatorProof::sign(&account, genesis, binding, metadata)?;
            let mut proof = ValidatorProof::from_bytes_le(&proof.to_bytes_le()?)?;
            let identity = proof.identity()?;
            assert_eq!(&identity, account.identity());
            assert_ne!(proof.transport, identity.committee_address()?);
            proof.verify(genesis, binding, metadata, &identity)?;
            assert!(proof.verify(genesis, b"responder transcript", metadata, &identity).is_err());
            assert!(proof.verify(genesis, binding, b"modified metadata", &identity).is_err());
            assert!(proof.verify(Default::default(), binding, metadata, &identity).is_err());
            assert!(proof.verify(genesis, binding, metadata, &ValidatorIdentity::Legacy(account.address())).is_err());

            // A fresh signature from another transport account cannot reuse this validator proof.
            let other = Account::new(rng)?;
            proof.transport = other.address();
            let other_binding = validator_binding::<N>(genesis, binding, metadata, proof.transport)?;
            proof.transport_signature = other.sign_bytes(&other_binding, rng)?;
            assert!(proof.verify(genesis, binding, metadata, &identity).is_err());

            proof.validator_signature = ValidatorSignature::Legacy(proof.transport_signature);
            assert!(proof.identity().is_err());
        }
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn transparent_validators_complete_the_gateway_handshake() -> Result<()> {
        type N = TestnetV0;
        let rng = &mut TestRng::default();
        let mut scalar = [0; 66];
        scalar[65] = 1;
        let transports = (0..5).map(|_| Account::new(rng)).collect::<Result<Vec<_>>>()?;
        let validator = |index: usize| -> Result<ValidatorAccount<N>> {
            let transport = transports[index].clone();
            match index {
                0 | 1 => {
                    let signer = MlDsa65SigningKey::from_seed(&[4 + index as u8; 32]);
                    ValidatorAccount::new_transparent(transport, ValidatorSigningKey::MlDsa65(Box::new(signer)))
                }
                2 => {
                    let signer = P521SigningKey::from_slice(&scalar)?;
                    ValidatorAccount::new_transparent(transport, ValidatorSigningKey::P521(Box::new(signer)))
                }
                _ => Ok(ValidatorAccount::from(transport)),
            }
        };
        let accounts = (0..transports.len()).map(validator).collect::<Result<Vec<_>>>()?;
        let members = accounts.iter().map(|account| (account.address(), (MIN_VALIDATOR_STAKE, true, 0))).collect();
        let origins = accounts
            .iter()
            .filter_map(|account| match account.identity() {
                ValidatorIdentity::Transparent(origin) => Some((account.address(), *origin)),
                ValidatorIdentity::Legacy(_) => None,
            })
            .collect();
        let committee = Committee::new_with_t_members(1, members, origins)?;
        let ledger = Arc::new(MockLedgerService::new_at_height(committee, 0));
        let data_dir = tempfile::tempdir()?;
        let gateway = |index| -> Result<Gateway<N>> {
            let storage = Storage::new(ledger.clone(), Arc::new(BFTMemoryService::new()), 10)?;
            Gateway::new(
                validator(index)?,
                storage,
                ledger.clone(),
                Some("127.0.0.1:0".parse()?),
                &[],
                false,
                NodeDataDir::new(data_dir.path().to_path_buf()),
                Some(0),
            )
        };

        // Each pair opens fresh connections with both peers taking a turn as the initiator.
        for (first, second) in [(0, 1), (0, 2), (0, 3), (2, 3), (3, 4)] {
            for (initiator, responder) in [(first, second), (second, first)] {
                let initiator = gateway(initiator)?;
                let responder = gateway(responder)?;
                initiator.enable_handshake().await;
                responder.enable_handshake().await;
                let initiator_addr = initiator.tcp().enable_listener().await?;
                let responder_addr = responder.tcp().enable_listener().await?;

                initiator.tcp().connect(responder_addr).await?;
                assert_eq!(initiator.resolve_to_aleo_addr(responder_addr), Some(responder.validator_address()));
                let authenticated = async {
                    loop {
                        if let Some(address) = responder.resolve_to_aleo_addr(initiator_addr) {
                            return address;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                };
                assert_eq!(
                    tokio::time::timeout(Duration::from_secs(5), authenticated).await?,
                    initiator.validator_address()
                );

                initiator.tcp().shut_down().await;
                responder.tcp().shut_down().await;
            }
        }
        Ok(())
    }
}
