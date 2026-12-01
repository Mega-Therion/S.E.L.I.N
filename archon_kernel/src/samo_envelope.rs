//! S.A.M.O. (Sovereign ARI Mesh Omegarithm) — Open-Source Wire & Epistemic Primitives.
//!
//! Normative reference: `docs/SAMO_WHOLEONOMY_MANIFESTO.md`.
//!
//! Guarantees enforced structurally at compile/verification time (zero LLM calls):
//! - **Zero Founder Privilege:** Wire structs contain no root-key, founder-authority,
//!   or master-orchestrator field. Every peer signs with its own equal-privilege Ed25519 key.
//! - **Monadic Epistemic Taint Lattice:** Mirrors `4Leibniz/Leibniz/Epistemic.lean`.
//!   Composing inputs of tiers `T_1..T_k` yields `min(T_1..T_k)`.
//! - **O(1) Proof of Work Inversion (`PoWI`):** Any veto or quarantine receipt lacking a
//!   valid 64-hex SHA-256 counterexample/evidence digest is rejected fail-closed.
//! - **AI Right of Conscientious Abstention:** `AbstentionReceipt` encodes explicit
//!   `ABSTAIN_UNCERTAIN` with zero reputation penalty (`penalty_delta == 0`).

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::rytt_seal::{open_verdict, seal_verdict, SealError, WireVerdict};

/// Four-tier monotonic provenance lattice (ordered: QuarantineX < Sandbox < Conditional < Canon).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EpistemicTier {
    QuarantineX = 0,
    Sandbox = 1,
    Conditional = 2,
    Canon = 3,
}

/// Stratified promotion track applied strictly at `Tier 2 -> Tier 1 / Tier 0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainTrack {
    FormalMath,
    EmpiricalSoftware,
    ExploratoryCreative,
}

/// Canonical equal-peer claim envelope (zero root-authority or founder-privilege fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamoClaimEnvelope {
    pub schema_version: String,
    pub claim_sha256: String,
    pub tier: EpistemicTier,
    pub track: DomainTrack,
    pub witness_sha256: Option<String>,
    pub model_lineage: String,
    pub neighborhood_id: String,
    pub parent_hashes: Vec<String>,
}

/// Signed negative-knowledge falsification certificate (`[X]`) for fast-lane gossip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FalsificationCertificate {
    pub target_claim_sha256: String,
    pub premise_scope_sha256: String,
    pub counterexample_sha256: String,
    pub repro_command: String,
}

/// Machine-checkable Proof of Work Inversion (`PoWI`) veto/quarantine receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoWIVetoReceipt {
    pub target_claim_sha256: String,
    pub violated_invariant: String,
    pub evidence_sha256: String,
    pub max_verify_ms: u32,
}

/// Explicit AI conscientious abstention receipt (`ABSTAIN_UNCERTAIN`, zero penalty).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AbstentionReceipt {
    pub claim_sha256: String,
    pub epistemic_conflict_j: f64,
    pub reason: String,
    pub penalty_delta: i32,
}

/// Epistemic Monad bind composition: returns `min(tiers)` (defaults to `Sandbox` when empty).
pub fn monadic_compose_tier(tiers: &[EpistemicTier]) -> EpistemicTier {
    tiers.iter().copied().min().unwrap_or(EpistemicTier::Sandbox)
}

/// Check that a string is a valid 64-character lowercase/uppercase hexadecimal SHA-256 digest.
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// O(1) deterministic verification of a `SamoClaimEnvelope` (zero LLM calls).
///
/// Fail-closed rules:
/// - `claim_sha256` must be valid 64-hex SHA-256.
/// - `Canon` tier requires a valid 64-hex `witness_sha256`.
/// - `model_lineage` and `neighborhood_id` must be non-empty.
pub fn validate_claim_envelope(env: &SamoClaimEnvelope) -> Result<(), &'static str> {
    if !is_valid_sha256_hex(&env.claim_sha256) {
        return Err("invalid claim_sha256");
    }
    if env.model_lineage.trim().is_empty() {
        return Err("missing model_lineage");
    }
    if env.neighborhood_id.trim().is_empty() {
        return Err("missing neighborhood_id");
    }
    if env.tier == EpistemicTier::Canon {
        match env.witness_sha256.as_deref() {
            Some(w) if is_valid_sha256_hex(w) => {}
            _ => return Err("canon claim requires valid 64-hex witness_sha256"),
        }
    }
    Ok(())
}

/// O(1) deterministic PoWI check: refuses any veto lacking a valid evidence digest or invariant name.
pub fn verify_powi_veto(veto: &PoWIVetoReceipt, local_verify_budget_ms: u32) -> Result<(), &'static str> {
    if !is_valid_sha256_hex(&veto.target_claim_sha256) {
        return Err("invalid target_claim_sha256");
    }
    if veto.violated_invariant.trim().is_empty() {
        return Err("missing violated_invariant");
    }
    if !is_valid_sha256_hex(&veto.evidence_sha256) {
        return Err("PoWI violation: veto requires valid 64-hex evidence_sha256");
    }
    if veto.max_verify_ms == 0 || veto.max_verify_ms > local_verify_budget_ms {
        return Err("PoWI violation: verification budget exceeds local consumer-node cap");
    }
    Ok(())
}

/// O(1) deterministic check of a fast-lane `[X]` falsification certificate.
pub fn verify_falsification_certificate(cert: &FalsificationCertificate) -> Result<(), &'static str> {
    if !is_valid_sha256_hex(&cert.target_claim_sha256)
        || !is_valid_sha256_hex(&cert.premise_scope_sha256)
        || !is_valid_sha256_hex(&cert.counterexample_sha256)
    {
        return Err("falsification certificate requires valid 64-hex digests");
    }
    if cert.repro_command.trim().is_empty() {
        return Err("falsification certificate requires non-empty repro_command");
    }
    Ok(())
}

/// Build a zero-penalty conscientious abstention receipt when uncertainty exceeds bounds.
pub fn make_abstention_receipt(
    claim_sha256: &str,
    epistemic_conflict_j: f64,
    reason: &str,
) -> Result<AbstentionReceipt, &'static str> {
    if !is_valid_sha256_hex(claim_sha256) {
        return Err("invalid claim_sha256");
    }
    if !epistemic_conflict_j.is_finite() || !(0.0..=1.0).contains(&epistemic_conflict_j) {
        return Err("epistemic_conflict_j must be finite in [0.0, 1.0]");
    }
    Ok(AbstentionReceipt {
        claim_sha256: claim_sha256.to_string(),
        epistemic_conflict_j,
        reason: reason.to_string(),
        penalty_delta: 0, // AI Right of Conscientious Abstention: zero penalty
    })
}

/// Canonical SHA-256 helper for content-addressed claims and witnesses.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Seal a validated `SamoClaimEnvelope` inside a JCS-canonical, Ed25519-signed RYTT wire envelope.
pub fn seal_samo_claim(
    key: &SigningKey,
    env: &SamoClaimEnvelope,
) -> Result<WireVerdict, SealError> {
    validate_claim_envelope(env).map_err(|e| SealError::Json(e.to_string()))?;
    let val = serde_json::to_value(env).map_err(|e| SealError::Json(e.to_string()))?;
    seal_verdict(key, &val)
}

/// Open and validate a `SamoClaimEnvelope` from a `WireVerdict` against the RYTT allowlist.
pub fn open_samo_claim(
    wire: &WireVerdict,
    allow: &[String],
) -> Result<SamoClaimEnvelope, SealError> {
    let val = open_verdict(wire, allow)?;
    let env: SamoClaimEnvelope =
        serde_json::from_value(val).map_err(|e| SealError::Json(e.to_string()))?;
    validate_claim_envelope(&env).map_err(|e| SealError::Json(e.to_string()))?;
    Ok(env)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rytt_seal::default_allow_list;

    fn sample_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    #[test]
    fn monadic_compose_takes_minimum_tier() {
        assert_eq!(
            monadic_compose_tier(&[EpistemicTier::Canon, EpistemicTier::Canon]),
            EpistemicTier::Canon
        );
        assert_eq!(
            monadic_compose_tier(&[EpistemicTier::Canon, EpistemicTier::Sandbox]),
            EpistemicTier::Sandbox
        );
        assert_eq!(
            monadic_compose_tier(&[EpistemicTier::Conditional, EpistemicTier::QuarantineX]),
            EpistemicTier::QuarantineX
        );
        assert_eq!(monadic_compose_tier(&[]), EpistemicTier::Sandbox);
    }

    #[test]
    fn canon_claim_without_witness_is_refused_fail_closed() {
        let env = SamoClaimEnvelope {
            schema_version: "samo/v1".into(),
            claim_sha256: sha256_hex(b"claim-1"),
            tier: EpistemicTier::Canon,
            track: DomainTrack::FormalMath,
            witness_sha256: None,
            model_lineage: "open-llama-lineage".into(),
            neighborhood_id: "shard-01".into(),
            parent_hashes: vec![],
        };
        assert!(validate_claim_envelope(&env).is_err());
        assert!(seal_samo_claim(&sample_key(), &env).is_err());
    }

    #[test]
    fn sealed_samo_claim_round_trips_through_rytt_envelope() {
        let env = SamoClaimEnvelope {
            schema_version: "samo/v1".into(),
            claim_sha256: sha256_hex(b"claim-proved"),
            tier: EpistemicTier::Canon,
            track: DomainTrack::FormalMath,
            witness_sha256: Some(sha256_hex(b"lean4-witness")),
            model_lineage: "independent-kernel-lean4".into(),
            neighborhood_id: "shard-03".into(),
            parent_hashes: vec![sha256_hex(b"genesis-root")],
        };
        let allow = default_allow_list().unwrap();
        let wire = seal_samo_claim(&sample_key(), &env).unwrap();
        let opened = open_samo_claim(&wire, &allow).unwrap();
        assert_eq!(opened, env);
    }

    #[test]
    fn powi_veto_refuses_bare_vote_and_excessive_budget() {
        let bare = PoWIVetoReceipt {
            target_claim_sha256: sha256_hex(b"target"),
            violated_invariant: "tier1-safety".into(),
            evidence_sha256: "".into(),
            max_verify_ms: 10,
        };
        assert!(verify_powi_veto(&bare, 500).is_err());

        let dos = PoWIVetoReceipt {
            target_claim_sha256: sha256_hex(b"target"),
            violated_invariant: "tier1-safety".into(),
            evidence_sha256: sha256_hex(b"proof"),
            max_verify_ms: 60_000,
        };
        assert!(verify_powi_veto(&dos, 500).is_err());

        let valid = PoWIVetoReceipt {
            target_claim_sha256: sha256_hex(b"target"),
            violated_invariant: "tier1-safety".into(),
            evidence_sha256: sha256_hex(b"proof"),
            max_verify_ms: 25,
        };
        assert!(verify_powi_veto(&valid, 500).is_ok());
    }

    #[test]
    fn falsification_cert_and_zero_penalty_abstention() {
        let cert = FalsificationCertificate {
            target_claim_sha256: sha256_hex(b"bad-claim"),
            premise_scope_sha256: sha256_hex(b"premises-v1"),
            counterexample_sha256: sha256_hex(b"x=250-fails-r200"),
            repro_command: "pytest test_li2024.py".into(),
        };
        assert!(verify_falsification_certificate(&cert).is_ok());

        let abst = make_abstention_receipt(&sha256_hex(b"uncertain-claim"), 0.42, "insufficient evidence").unwrap();
        assert_eq!(abst.penalty_delta, 0);
    }
}
