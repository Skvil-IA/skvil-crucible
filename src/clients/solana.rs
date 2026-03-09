use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use solana_client::nonblocking::rpc_client::RpcClient;
use solana_sdk::{
    commitment_config::CommitmentConfig,
    instruction::{AccountMeta, Instruction},
    message::Message,
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    transaction::Transaction,
};
use std::str::FromStr;

/// SPL Memo program v2 address (deployed on all Solana clusters).
const MEMO_PROGRAM_ID: &str = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";

/// Maximum memo payload size in bytes. Solana transactions have a 1232-byte limit;
/// we cap the memo well below that to leave room for headers + signature.
const MAX_MEMO_BYTES: usize = 900;

/// Timeout for the entire Solana RPC round-trip (blockhash + send + confirm).
const SOLANA_TX_TIMEOUT_SECS: u64 = 30;

pub struct SolanaClient {
    rpc: RpcClient,
    keypair: Keypair,
    memo_program: Pubkey,
    network: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnchainResult {
    pub tx_hash: String,
    pub chain: String,
    pub network: String,
    pub explorer_url: String,
}

impl SolanaClient {
    pub fn new(rpc_url: &str, keypair_path: &str, network: &str) -> Result<Self> {
        let keypair_bytes =
            std::fs::read_to_string(keypair_path).context("failed to read Solana keypair file")?;

        let secret: Vec<u8> = serde_json::from_str(&keypair_bytes)
            .context("failed to parse Solana keypair JSON (expected byte array)")?;

        let keypair = Keypair::try_from(secret.as_slice())
            .map_err(|e| anyhow::anyhow!("invalid Solana keypair: {e}"))?;

        let memo_program =
            Pubkey::from_str(MEMO_PROGRAM_ID).context("invalid SPL Memo program ID")?;

        // Use finalized commitment — prevents phantom certifications from cluster forks
        let rpc =
            RpcClient::new_with_commitment(rpc_url.to_string(), CommitmentConfig::finalized());

        tracing::info!(
            pubkey = %keypair.pubkey(),
            network,
            rpc_url,
            "Solana on-chain certification enabled"
        );

        Ok(Self {
            rpc,
            keypair,
            memo_program,
            network: network.to_string(),
        })
    }

    /// Write a certification memo to Solana. Best-effort: callers should handle errors gracefully.
    pub async fn certify_onchain(
        &self,
        composite_hash: &str,
        level: &str,
        score: i32,
    ) -> Result<OnchainResult> {
        // Validate composite_hash is well-formed hex before writing to immutable chain
        anyhow::ensure!(
            composite_hash.len() == 64 && composite_hash.chars().all(|c| c.is_ascii_hexdigit()),
            "composite_hash is not a valid 64-char hex string"
        );

        // Pre-flight balance check — avoid spending time if wallet is empty
        let balance = self.rpc.get_balance(&self.keypair.pubkey()).await;
        match balance {
            Ok(lamports) if lamports < 5000 => {
                anyhow::bail!(
                    "Solana wallet balance too low ({lamports} lamports) — fund the keypair"
                );
            }
            Err(e) => {
                tracing::warn!("failed to check Solana balance (proceeding anyway): {e}");
            }
            _ => {}
        }

        let now = chrono::Utc::now().timestamp();
        let memo_payload = serde_json::json!({
            "v": 1,
            "h": composite_hash,
            "l": level,
            "s": score,
            "t": now,
        });
        let memo_bytes = memo_payload.to_string().into_bytes();

        anyhow::ensure!(
            memo_bytes.len() <= MAX_MEMO_BYTES,
            "memo payload too large ({} bytes, max {MAX_MEMO_BYTES})",
            memo_bytes.len()
        );

        // Signed memo: include signer pubkey in accounts so the memo is attributable
        let ix = Instruction {
            program_id: self.memo_program,
            accounts: vec![AccountMeta::new_readonly(self.keypair.pubkey(), true)],
            data: memo_bytes,
        };

        // Wrap entire RPC round-trip in a timeout to prevent stalling the worker
        let result = tokio::time::timeout(
            tokio::time::Duration::from_secs(SOLANA_TX_TIMEOUT_SECS),
            self.send_memo_tx(ix),
        )
        .await
        .map_err(|_| {
            anyhow::anyhow!("Solana transaction timed out after {SOLANA_TX_TIMEOUT_SECS}s")
        })??;

        Ok(result)
    }

    /// Internal: send and confirm a memo transaction. Separated for timeout wrapping.
    async fn send_memo_tx(&self, ix: Instruction) -> Result<OnchainResult> {
        let blockhash = self
            .rpc
            .get_latest_blockhash()
            .await
            .context("failed to get latest blockhash")?;

        let msg = Message::new(&[ix], Some(&self.keypair.pubkey()));
        let tx = Transaction::new(&[&self.keypair], msg, blockhash);

        let signature = self
            .rpc
            .send_and_confirm_transaction(&tx)
            .await
            .context("failed to send Solana transaction")?;

        let tx_hash = signature.to_string();

        let explorer_url = match self.network.as_str() {
            "devnet" => format!("https://solscan.io/tx/{tx_hash}?cluster=devnet"),
            "testnet" => format!("https://solscan.io/tx/{tx_hash}?cluster=testnet"),
            _ => format!("https://solscan.io/tx/{tx_hash}"),
        };

        tracing::info!(
            tx_hash = %tx_hash,
            network = %self.network,
            "certification anchored on-chain"
        );

        Ok(OnchainResult {
            tx_hash,
            chain: "solana".into(),
            network: self.network.clone(),
            explorer_url,
        })
    }
}
