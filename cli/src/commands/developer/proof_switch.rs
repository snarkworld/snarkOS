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

use super::{
    Developer,
    transfer_public::{IntentOptions, KeyFile},
};
use crate::helpers::args::prepare_endpoint;
use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use indexmap::IndexMap;
use snarkvm::{
    console::account::{ValidatorIdentity, ValidatorSignature},
    ledger::{
        block::{
            FreezeVote,
            IntentAction,
            MAX_PROTOCOL_VOTE_ENTRIES,
            ProofSwitchVote,
            ProofSystem,
            ProtocolVote,
            ProtocolVoteMessage,
        },
        committee::Committee,
    },
    prelude::{Literal, Network, Plaintext, TAddress, Value},
    synthesizer::process::aleo_protocol_controls::{
        FREEZE_MAPPING,
        FreezeWindow,
        NONCE_MAPPING,
        PROTOCOL_CONTROLS_PROGRAM_ID,
    },
};
use std::{fs, path::PathBuf};
use ureq::http::Uri;

#[derive(Debug, Parser)]
pub struct ProofSwitch {
    #[command(subcommand)]
    command: Action,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Change {
    Disable,
    Enable,
}

#[derive(Debug, Args)]
struct Collected {
    /// The exact vote literal distributed to validators.
    #[arg(long)]
    payload: String,
    /// File containing one address and signature per line.
    #[arg(long)]
    signatures: PathBuf,
}

#[derive(Debug, Subcommand)]
enum Action {
    /// Show the current switch, nonce and committee quorum.
    Status {
        #[arg(short, long)]
        endpoint: Uri,
    },
    /// Prepare a vote on the current nonce for distribution to validators.
    Payload {
        #[arg(short, long)]
        endpoint: Uri,
        #[arg(long, default_value = "varuna")]
        system: String,
        #[arg(long, value_enum)]
        action: Change,
        #[arg(long, default_value_t = 28_800)]
        expires_in: u32,
    },
    /// Sign a vote offline and print one address and signature.
    Sign {
        #[arg(long)]
        payload: String,
        #[command(flatten)]
        key: KeyFile,
    },
    /// Verify collected votes against the current committee without submitting.
    Tally {
        #[arg(short, long)]
        endpoint: Uri,
        #[command(flatten)]
        votes: Collected,
    },
    /// Pay for a protocol_vote transaction containing the verified quorum.
    Submit {
        #[command(flatten)]
        votes: Collected,
        #[command(flatten)]
        payer: Box<IntentOptions>,
        /// Limit the lifetime of the submission independently of the vote.
        #[arg(long, conflicts_with_all = ["expires_at","expires_in"])]
        transaction_expires_in: Option<u32>,
    },
}

fn parse_payload<N: Network>(text: &str) -> Result<ProofSwitchVote> {
    let vote = ProofSwitchVote::parse::<N>(text)?;
    vote.validate()?;
    ensure!(vote.network_id == N::ID, "Vote belongs to another network");
    ensure!(vote.expires > 0, "Vote has no valid block height");
    Ok(vote)
}

fn check_state<N: Network>(vote: &ProofSwitchVote, candidate: u32, nonce: u64, window: FreezeWindow) -> Result<()> {
    vote.validate()?;
    ensure!(vote.network_id == N::ID, "Vote belongs to another network");
    ensure!(vote.nonce == nonce, "Stale vote nonce, expected {nonce}");
    ensure!(candidate < vote.expires, "Vote expires before it can be included");
    nonce.checked_add(1).context("Control nonce overflow")?;
    window.apply_vote(vote, candidate)?;
    Ok(())
}

struct Snapshot<N: Network> {
    height: u32,
    nonce: u64,
    window: FreezeWindow,
    committee: Committee<N>,
}

impl<N: Network> Snapshot<N> {
    fn read(endpoint: Uri, control_key: u8) -> Result<Self> {
        let endpoint = prepare_endpoint(endpoint)?;
        let tip =
            || Developer::http_get_json::<N, u32>(&endpoint, "block/height/latest")?.context("Missing chain height");
        let key = format!("{control_key}u8");
        let read = |mapping| Developer::get_mapping_value::<N>(&endpoint, PROTOCOL_CONTROLS_PROGRAM_ID, mapping, &key);
        // Bracket current-state reads so a block cannot change the nonce or membership mid-tally.
        for _ in 0..5 {
            let height = tip()?;
            let nonce = match read(NONCE_MAPPING)? {
                Some(Value::Plaintext(Plaintext::Literal(Literal::U64(n), _))) => *n,
                None => 0,
                Some(_) => bail!("Unexpected protocol control nonce"),
            };
            let window = read(FREEZE_MAPPING)?.as_ref().map(FreezeWindow::from_value).transpose()?.unwrap_or_default();
            let committee = Developer::http_get_json::<N, Committee<N>>(&endpoint, "committee/latest")?
                .context("Missing committee")?;
            if tip()? == height {
                return Ok(Self { height, nonce, window, committee });
            }
        }
        bail!("Could not read the protocol control and committee at a single height")
    }

    fn check(&self, vote: &ProofSwitchVote) -> Result<()> {
        check_state::<N>(vote, self.height.checked_add(1).context("No next block")?, self.nonce, self.window)
    }
}

fn parse_entry<N: Network>(line: &str) -> Result<(ValidatorIdentity<N>, ValidatorSignature<N>)> {
    let mut parts = line.split_whitespace();
    let (Some(address), Some(sig), None) = (parts.next(), parts.next(), parts.next()) else {
        bail!("Expected <address> <signature>")
    };
    if address.len() == TAddress::TEXT_LENGTH {
        Ok((ValidatorIdentity::Transparent(address.parse()?), ValidatorSignature::Transparent(sig.parse()?)))
    } else {
        Ok((ValidatorIdentity::Legacy(address.parse()?), ValidatorSignature::Legacy(sig.parse()?)))
    }
}

pub(super) struct Tally<N: Network> {
    payload: ProtocolVote<N>,
    stake: u64,
    threshold: u64,
    problems: Vec<String>,
}

impl<N: Network> Tally<N> {
    pub(super) fn report(&self, height: u32) -> String {
        serde_json::json!({"height":height,"signers":self.payload.entries.len(),"signed_stake":self.stake,"threshold":self.threshold,"quorum":self.quorum(),"problems":self.problems}).to_string()
    }

    pub(super) fn submit(
        self,
        height: u32,
        mut payer: IntentOptions,
        transaction_expires_in: Option<u32>,
    ) -> Result<String> {
        for problem in &self.problems {
            eprintln!("{problem}");
        }
        ensure!(self.quorum(), "Insufficient signed stake ({} of {} required)", self.stake, self.threshold);
        let expiry = match payer.expires_at {
            Some(h) => h,
            None => height
                .checked_add(
                    transaction_expires_in
                        .or(payer.expires_in)
                        .unwrap_or(super::transfer_public::DEFAULT_EXPIRY_BLOCKS),
                )
                .context("Transaction expiry exceeds u32")?,
        };
        payer.expires_at = Some(expiry.min(self.payload.vote.expires()));
        payer.submit(IntentAction::ProtocolVote(Box::new(self.payload)), "protocol_vote")
    }

    fn quorum(&self) -> bool {
        self.stake >= self.threshold
    }
}

fn tally<N: Network>(committee: &Committee<N>, vote: impl Into<ProtocolVoteMessage>, lines: &str) -> Result<Tally<N>> {
    let vote = vote.into();
    let mut valid = IndexMap::new();
    let mut problems = Vec::new();
    let fields = vote.to_fields::<N>()?;
    let bytes = vote.signing_bytes()?;
    for (i, line) in lines.lines().map(str::trim).enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Ok((id, sig)) = parse_entry::<N>(line) else {
            problems.push(format!("Line {} has an invalid address or signature encoding", i + 1));
            continue;
        };
        if !committee.is_committee_member(id) {
            problems.push(format!("{id} is outside the committee"));
        } else if valid.contains_key(&id) {
            problems.push(format!("Duplicate vote from {id}"));
        } else {
            let verified = match (&id, &sig) {
                (ValidatorIdentity::Legacy(a), ValidatorSignature::Legacy(s)) => s.verify(a, &fields),
                (ValidatorIdentity::Transparent(a), ValidatorSignature::Transparent(s)) => s.verify_vote(*a, &bytes),
                _ => false,
            };
            if verified {
                valid.insert(id, sig);
            } else {
                problems.push(format!("Invalid vote signature from {id}"));
            }
        }
    }
    valid.sort_by_cached_key(|id, _| std::cmp::Reverse(committee.get_stake(*id)));
    let entries: Vec<_> = valid.into_iter().take(MAX_PROTOCOL_VOTE_ENTRIES).collect();
    let stake = entries.iter().map(|(id, _)| committee.get_stake(*id)).sum();
    let payload = ProtocolVote::new(vote, entries)?;
    Ok(Tally { payload, stake, threshold: committee.quorum_threshold(), problems })
}

pub(super) fn freeze_tally<N: Network>(endpoint: Uri, vote: FreezeVote, signatures: &str) -> Result<(u32, Tally<N>)> {
    use snarkvm::synthesizer::process::aleo_protocol_controls::{DEPLOYMENT_FREEZE_KEY, apply_freeze_vote};
    let state = Snapshot::<N>::read(endpoint, DEPLOYMENT_FREEZE_KEY)?;
    let candidate = state.height.checked_add(1).context("No next block")?;
    apply_freeze_vote::<N>(&vote, candidate, state.nonce, state.window)
        .context("Invalid, stale or expired deployment freeze vote")?;
    let lines = fs::read_to_string(signatures).context("Cannot read collected votes")?;
    Ok((state.height, tally(&state.committee, vote, &lines)?))
}

impl Collected {
    fn check<N: Network>(&self, endpoint: Uri) -> Result<(u32, Tally<N>)> {
        let vote = parse_payload::<N>(&self.payload)?;
        let state = Snapshot::<N>::read(endpoint, vote.system.control_key())?;
        state.check(&vote)?;
        let votes = tally(
            &state.committee,
            vote,
            &fs::read_to_string(&self.signatures).context("Cannot read collected votes")?,
        )?;
        Ok((state.height, votes))
    }
}

impl ProofSwitch {
    pub fn parse<N: Network>(self) -> Result<String> {
        match self.command {
            Action::Status { endpoint } => {
                let mut rows = Vec::new();
                for system in ProofSystem::ALL {
                    let s = Snapshot::<N>::read(endpoint.clone(), system.control_key())?;
                    rows.push(serde_json::json!({"system":system.name(),"height":s.height,"nonce":s.nonce,
                        "disabled":s.window.is_frozen_at(s.height),"start":s.window.start,"end":s.window.end,
                        "committee_id":s.committee.id(),"total_stake":s.committee.total_stake(),"quorum":s.committee.quorum_threshold()}));
                }
                Ok(serde_json::to_string(&rows)?)
            }
            Action::Payload { endpoint, system, action, expires_in } => {
                let system = ProofSystem::from_name(&system)?;
                let action = match action {
                    Change::Disable => ProofSwitchVote::ACTION_DISABLE,
                    Change::Enable => ProofSwitchVote::ACTION_ENABLE,
                };
                let s = Snapshot::<N>::read(endpoint, system.control_key())?;
                let vote = ProofSwitchVote {
                    network_id: N::ID,
                    system,
                    action,
                    nonce: s.nonce,
                    expires: s.height.checked_add(expires_in).context("Vote expiry exceeds u32")?,
                };
                s.check(&vote)?;
                Ok(vote.literal())
            }
            Action::Sign { payload, key } => key.sign_vote::<N>(&parse_payload::<N>(&payload)?.into()),
            Action::Tally { endpoint, votes } => {
                let (height, t) = votes.check::<N>(endpoint)?;
                Ok(t.report(height))
            }
            Action::Submit { payer, votes, transaction_expires_in } => {
                let (height, t) = votes.check::<N>(payer.endpoint.clone())?;
                t.submit(height, *payer, transaction_expires_in)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use snarkvm::prelude::{PrivateKey, TestnetV0 as N};
    use std::io::Write;

    fn sample() -> ProofSwitchVote {
        ProofSwitchVote { network_id: N::ID, system: ProofSystem::Varuna, action: 1, nonce: 3, expires: 81 }
    }

    #[test]
    fn rejects_stale_wrong_network_and_redundant_votes() -> Result<()> {
        let mut vote = sample();
        let idle = FreezeWindow::default();
        let disabled = FreezeWindow { start: 81, end: u32::MAX };
        check_state::<N>(&vote, 80, 3, idle)?;
        assert!(check_state::<N>(&vote, 81, 3, idle).is_err());
        assert!(check_state::<N>(&vote, 80, 4, idle).is_err());
        assert!(check_state::<N>(&vote, 80, 3, disabled).is_err());
        vote.action = 2;
        assert!(check_state::<N>(&vote, 80, 3, idle).is_err());
        check_state::<N>(&vote, 80, 3, disabled)?;
        vote.network_id = 0;
        assert!(parse_payload::<N>(&vote.literal()).is_err());
        vote.network_id = N::ID;
        for reserved in [3, 4, 5] {
            vote.action = reserved;
            assert!(parse_payload::<N>(&vote.literal()).is_err());
        }
        Ok(())
    }

    #[test]
    fn submit_parses_payer_and_separates_expiries() -> Result<()> {
        let literal = sample().literal();
        let args = [
            "proof-switch",
            "submit",
            "--endpoint",
            "http://127.0.0.1:3030",
            "--payload",
            &literal,
            "--signatures",
            "votes.txt",
            "--scheme",
            "p521",
            "--private-key-file",
            "payer.key",
            "--transaction-expires-in",
            "10",
            "--broadcast",
            "--wait",
        ];
        let command = ProofSwitch::try_parse_from(args)?;
        let Action::Submit { votes, payer, transaction_expires_in } = command.command else { bail!("Expected submit") };
        assert_eq!(votes.payload, literal);
        assert_eq!(transaction_expires_in, Some(10));
        assert_eq!(payer.expires_at, None);
        assert!(ProofSwitch::try_parse_from(args.into_iter().chain(["--expires-at", "81"])).is_err());
        assert!(ProofSwitch::try_parse_from(args.into_iter().chain(["--dry-run"])).is_err());
        Ok(())
    }

    #[test]
    fn mixed_signatures_count_once_and_bind_payload() -> Result<()> {
        let vote = sample();
        let legacy = PrivateKey::<N>::new(&mut rand::rng())?;
        let freeze = FreezeVote { network_id: N::ID, action: 1, duration: 80, nonce: 0, expires: 123 };
        let mut freezes = Vec::new();
        let mut rows = Vec::new();
        let mut members = indexmap::IndexMap::new();
        let unit = 10_000_000_000_000u64;
        for (scheme, key) in [
            ("legacy", legacy.to_string()),
            ("ml-dsa-65", hex::encode([42; 32])),
            ("p521", format!("{:0132x}", 7)),
            ("ml-dsa-65", hex::encode([45; 32])),
            ("ml-dsa-65", hex::encode([46; 32])),
        ] {
            let mut file = tempfile::NamedTempFile::new()?;
            writeln!(file, "{key}")?;
            let cmd = ProofSwitch::try_parse_from([
                "proof-switch",
                "sign",
                "--payload",
                &vote.literal(),
                "--scheme",
                scheme,
                "--private-key-file",
                &file.path().to_string_lossy(),
            ])?;
            let row = cmd.parse::<N>()?;
            let (identity, _) = parse_entry::<N>(&row)?;
            if rows.len() < 4 {
                members.insert(identity, (unit, true, 0));
            }
            rows.push(row);
            let freeze_cmd = super::super::deployment_freeze::DeploymentFreeze::try_parse_from([
                "deployment-freeze",
                "sign",
                "--payload",
                &freeze.literal(),
                "--scheme",
                scheme,
                "--private-key-file",
                &file.path().to_string_lossy(),
            ])?;
            freezes.push(freeze_cmd.parse::<N>()?);
        }
        let committee = Committee::<N>::new_typed(1, members)?;
        assert!(parse_entry::<N>(&format!("{} extra", rows[0])).is_err());
        let text = format!("{}\n{}\n{}\n{}", rows[0], rows[0], rows[1], rows[4]);
        let partial = tally(&committee, vote, &text)?;
        assert_eq!(partial.problems.len(), 2);
        assert_eq!(partial.stake, 2 * unit);
        assert!(!partial.quorum());
        let valid = tally(&committee, vote, &rows[..3].join("\n"))?;
        assert!(valid.quorum());
        assert!(valid.payload.verify_signatures()?);
        assert_eq!(valid.stake, 3 * unit);
        let signed = freezes[..3].join("\n");
        let frozen = tally(&committee, freeze, &signed)?;
        assert!(frozen.quorum() && frozen.payload.verify_signatures()?);
        assert_eq!(tally(&committee, vote, &signed)?.stake, 0);
        assert_eq!(tally(&committee, FreezeVote { duration: 81, ..freeze }, &signed)?.stake, 0);
        let replay = tally(&committee, ProofSwitchVote { nonce: 4, ..vote }, &rows[..3].join("\n"))?;
        assert_eq!(replay.stake, 0);
        assert_eq!(replay.problems.len(), 3);
        Ok(())
    }
}
