// Copyright (c) Microsoft Corporation
//
// SPDX-License-Identifier: BSD-2-Clause-Patent

use anyhow::{Context, Result};
use clap::Parser;
use policy::{RawPolicyData, VerifiedPolicy};
use std::fs;

/// MigTD Policy Verifier Tool
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Path to signed policy file (JSON)
    #[arg(short, long)]
    policy: String,

    /// Path to issuer certificate chain (PEM)
    #[arg(short, long)]
    cert_chain: String,

    /// Path to standalone signed servTD TCB mapping (JSON)
    #[arg(long)]
    servtd_tcb_mapping: String,

    /// Require a SERVTD_INFO_HASH (hex, masked by --servtd-attr) to resolve in the
    /// mapping, optionally to the given ISV SVN. May be repeated.
    #[arg(long, value_name = "HASH[=SVN]")]
    expect_servtd_info_hash: Vec<String>,

    /// SERVTD_ATTR the expected hashes were computed with (decimal or 0x hex)
    #[arg(long, default_value = "0", value_parser = parse_servtd_attr)]
    servtd_attr: u64,
}

fn parse_servtd_attr(value: &str) -> Result<u64> {
    let value = value.trim();
    match value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => value.parse(),
    }
    .with_context(|| format!("invalid SERVTD_ATTR {value}"))
}

fn main() -> Result<()> {
    let args = Args::parse();

    let policy_bytes = fs::read(&args.policy)
        .with_context(|| format!("Failed to read policy file: {}", args.policy))?;
    let cert_chain_bytes = fs::read(&args.cert_chain)
        .with_context(|| format!("Failed to read cert chain file: {}", args.cert_chain))?;
    let mapping_bytes = fs::read(&args.servtd_tcb_mapping).with_context(|| {
        format!(
            "Failed to read servTD TCB mapping file: {}",
            args.servtd_tcb_mapping
        )
    })?;

    let verified = verify_policy(&policy_bytes, &cert_chain_bytes, &mapping_bytes)
        .map_err(|e| anyhow::anyhow!("Policy verification failed: {e:?}"))?;

    println!("Policy, standalone TCB mapping, and signer chains verified successfully.");

    for expectation in &args.expect_servtd_info_hash {
        let isvsvn = check_expectation(&verified, expectation, args.servtd_attr)?;
        println!("{expectation}: resolved to isvsvn {isvsvn}");
    }

    Ok(())
}

fn check_expectation(
    verified: &VerifiedPolicy,
    expectation: &str,
    servtd_attr: u64,
) -> Result<u16> {
    let (hash, svn) = match expectation.split_once('=') {
        Some((hash, svn)) => (hash, Some(svn.parse::<u16>().context("invalid SVN")?)),
        None => (expectation, None),
    };
    let hash = hex::decode(hash).with_context(|| format!("invalid hash {hash}"))?;
    let lookup = verified
        .servtd_lookup_by_servtd_info_hash(&hash, servtd_attr)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "{expectation}: not in the servTD TCB mapping with SERVTD_ATTR {servtd_attr:#x}"
            )
        })?;
    if let Some(svn) = svn {
        anyhow::ensure!(
            lookup.isvsvn == svn,
            "{expectation}: mapping assigns isvsvn {}",
            lookup.isvsvn
        );
    }
    Ok(lookup.isvsvn)
}

fn verify_policy<'a>(
    policy_bytes: &'a [u8],
    cert_chain_bytes: &[u8],
    mapping_bytes: &[u8],
) -> Result<VerifiedPolicy<'a>, policy::PolicyError> {
    // Match firmware rejection of legacy embedded mapping fields.
    policy::extract_canonical_policy_data_bytes(policy_bytes)?;
    let raw = RawPolicyData::deserialize_from_json(policy_bytes)?;
    let mut verified = raw.verify(cert_chain_bytes)?;
    verified.attach_verified_json_mapping(mapping_bytes, cert_chain_bytes)?;
    verified.verify_signer_chains_not_revoked(verified.servtd_crl.as_bytes())?;
    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::*;
    use policy::PolicyError;
    use serde_json::{json, Value};

    #[allow(dead_code)]
    mod fixtures {
        include!("../../../src/crypto/test/crl/fixtures.rs");
    }

    fn policy_json(crl: &[u8]) -> Value {
        let mut policy: Value = serde_json::from_slice(include_bytes!(
            "../../../src/policy/test/policy_v2/policy_v2.json"
        ))
        .unwrap();
        let collateral = &mut policy["policyData"]["servtdCollateral"];
        collateral["servtdIdentity"] = serde_json::from_slice(fixtures::SIGNED_IDENTITY).unwrap();
        collateral["servtdIdentityIssuerChain"] = core::str::from_utf8(fixtures::IDENTITY_CHAIN)
            .unwrap()
            .into();
        collateral["servtdCrl"] = core::str::from_utf8(crl).unwrap().into();
        policy
    }

    #[test]
    fn verifies_standalone_mapping() {
        let input = serde_json::to_vec(&policy_json(fixtures::EMPTY_CRL)).unwrap();
        verify_policy(&input, fixtures::POLICY_CHAIN, fixtures::SIGNED_MAPPING).unwrap();
    }

    #[test]
    fn checks_expected_servtd_info_hashes() {
        let input = serde_json::to_vec(&policy_json(fixtures::EMPTY_CRL)).unwrap();
        let verified =
            verify_policy(&input, fixtures::POLICY_CHAIN, fixtures::SIGNED_MAPPING).unwrap();
        let one = "11".repeat(48);
        assert_eq!(check_expectation(&verified, &one, 0).unwrap(), 2);
        assert_eq!(
            check_expectation(&verified, &format!("{one}=2"), 0).unwrap(),
            2
        );
        assert!(check_expectation(&verified, &format!("{one}=1"), 0).is_err());
        assert!(check_expectation(&verified, &"22".repeat(48), 0).is_err());
        assert!(check_expectation(&verified, "zz", 0).is_err());
        // The fixture maps the hash without SERVTD_ATTR, so a masked lookup misses.
        assert!(check_expectation(&verified, &one, 1 << 33).is_err());
    }

    #[test]
    fn parses_servtd_attr() {
        assert_eq!(parse_servtd_attr("0x200000000").unwrap(), 1 << 33);
        assert_eq!(parse_servtd_attr(" 8589934592 ").unwrap(), 1 << 33);
        assert_eq!(parse_servtd_attr("0").unwrap(), 0);
        assert!(parse_servtd_attr("0xzz").is_err());
    }

    #[test]
    fn global_entry_uses_one_tcb_form() {
        let date = json!({"tcbDate": {"operation": "greater-or-equal", "reference": "self"}});
        let verify = |global: Value| {
            let mut policy = policy_json(fixtures::EMPTY_CRL);
            policy["policyData"]["policy"] = json!([{ "global": global }]);
            let input = serde_json::to_vec(&policy).unwrap();
            verify_policy(&input, fixtures::POLICY_CHAIN, fixtures::SIGNED_MAPPING).map(|_| ())
        };

        verify(json!({"tcb": date})).unwrap();
        verify(json!({"platform": date, "tdxModule": date, "attestationModule": date})).unwrap();
        assert!(matches!(
            verify(json!({"tcb": date, "tdxModule": date})),
            Err(PolicyError::InvalidParameter)
        ));
    }

    #[test]
    fn rejects_missing_tampered_or_embedded_mapping() {
        let mut policy = policy_json(fixtures::EMPTY_CRL);
        let input = serde_json::to_vec(&policy).unwrap();
        let mut mapping: Value = serde_json::from_slice(fixtures::SIGNED_MAPPING).unwrap();
        mapping["signature"] = json!("00");
        let tampered = serde_json::to_vec(&mapping).unwrap();
        for mapping in [b"".as_slice(), tampered.as_slice()] {
            assert!(verify_policy(&input, fixtures::POLICY_CHAIN, mapping).is_err());
        }

        policy["policyData"]["servtdCollateral"]["servtdTcbMapping"] =
            serde_json::from_slice(fixtures::SIGNED_MAPPING).unwrap();
        let input = serde_json::to_vec(&policy).unwrap();
        assert!(matches!(
            verify_policy(&input, fixtures::POLICY_CHAIN, fixtures::SIGNED_MAPPING),
            Err(PolicyError::InvalidPolicy)
        ));
    }

    #[test]
    fn rejects_revoked_mapping_signer() {
        let input = serde_json::to_vec(&policy_json(fixtures::REVOKED_POLICY_CRL)).unwrap();
        assert!(matches!(
            verify_policy(&input, fixtures::POLICY_CHAIN, fixtures::SIGNED_MAPPING),
            Err(PolicyError::SignerRevoked)
        ));
    }

    #[test]
    fn rejects_unauthenticated_crl_without_identity() {
        let mut policy = policy_json(fixtures::TAMPERED_CRL);
        let collateral = policy["policyData"]["servtdCollateral"]
            .as_object_mut()
            .unwrap();
        collateral.remove("servtdIdentity");
        collateral.remove("servtdIdentityIssuerChain");
        let input = serde_json::to_vec(&policy).unwrap();
        assert!(matches!(
            verify_policy(&input, fixtures::POLICY_CHAIN, fixtures::SIGNED_MAPPING),
            Err(PolicyError::SignerRevoked)
        ));
    }
}
