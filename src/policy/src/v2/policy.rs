// Copyright (c) 2025 Intel Corporation
//
// SPDX-License-Identifier: BSD-2-Clause-Patent

use alloc::{collections::BTreeMap, string::String, string::ToString, vec::Vec};
use core::{
    cmp::Ordering,
    convert::{TryFrom, TryInto},
};
use serde::{Deserialize, Serialize};
use serde_json::{self, value::RawValue};

use crate::{
    v2::{
        bytes_to_hex_string, compute_signer_anchor_from_chain_pem,
        measurement::extract_canonical_policy_data_bytes, policy, resolve_signer_anchor,
        verify_event_hash,
    },
    CcEvent, Collaterals, EventName, PolicyError, RawServtdTcbMapping, Report, ServtdCollateral,
    TdIdentity, TdTcbMapping,
};
use crypto::SHA384_DIGEST_SIZE;

#[cfg(feature = "servtd_corim")]
use crate::v2::ServtdCorim;

/// MigTD TCB information resolved from authenticated collateral.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServtdLookup {
    pub isvsvn: u16,
    /// `SERVTD_ATTR` of the matched mapping entry.
    pub servtd_attr: u64,
    pub tcb_date: Option<String>,
    pub tcb_status: Option<String>,
}

#[derive(Clone, Copy, Debug)]
pub enum TcbStatus {
    UpToDate,
    SWHardeningNeeded,
    ConfigurationNeeded,
    ConfigurationAndSWHardeningNeeded,
    OutOfDate,
    OutOfDateConfigurationNeeded,
    Revoked,
}

impl TcbStatus {
    pub fn as_str(&self) -> &str {
        match self {
            TcbStatus::UpToDate => "UpToDate",
            TcbStatus::SWHardeningNeeded => "SWHardeningNeeded",
            TcbStatus::ConfigurationNeeded => "ConfigurationNeeded",
            TcbStatus::ConfigurationAndSWHardeningNeeded => "ConfigurationAndSWHardeningNeeded",
            TcbStatus::OutOfDate => "OutOfDate",
            TcbStatus::OutOfDateConfigurationNeeded => "OutOfDateConfigurationNeeded",
            TcbStatus::Revoked => "Revoked",
        }
    }

    // "UpToDate" == "SWHardeningNeeded" == "OutOfDate" >= "ConfigurationNeeded" ==
    // "ConfigurationAndSWHardeningNeeded" == "OutOfDateConfigurationNeeded” > "Revoked"
    fn rank(&self) -> u8 {
        match self {
            TcbStatus::UpToDate | TcbStatus::SWHardeningNeeded | TcbStatus::OutOfDate => 2,
            TcbStatus::ConfigurationNeeded
            | TcbStatus::ConfigurationAndSWHardeningNeeded
            | TcbStatus::OutOfDateConfigurationNeeded => 1,
            TcbStatus::Revoked => 0,
        }
    }
}

impl TryFrom<&str> for TcbStatus {
    type Error = PolicyError;
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "UpToDate" => Ok(TcbStatus::UpToDate),
            "SWHardeningNeeded" => Ok(TcbStatus::SWHardeningNeeded),
            "ConfigurationNeeded" => Ok(TcbStatus::ConfigurationNeeded),
            "ConfigurationAndSWHardeningNeeded" => Ok(TcbStatus::ConfigurationAndSWHardeningNeeded),
            "OutOfDate" => Ok(TcbStatus::OutOfDate),
            "OutOfDateConfigurationNeeded" => Ok(TcbStatus::OutOfDateConfigurationNeeded),
            "Revoked" => Ok(TcbStatus::Revoked),
            _ => Err(PolicyError::InvalidParameter),
        }
    }
}

impl PartialOrd for TcbStatus {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.rank().cmp(&other.rank()))
    }
}

impl PartialEq for TcbStatus {
    fn eq(&self, other: &Self) -> bool {
        self.rank() == other.rank()
    }
}

impl Eq for TcbStatus {}

#[derive(Clone, Copy, Debug)]
pub enum ServtdTcbStatus {
    UpToDate,
    OutOfDate,
    Revoked,
}

impl ServtdTcbStatus {
    pub fn as_str(&self) -> &str {
        match self {
            ServtdTcbStatus::UpToDate => "UpToDate",
            ServtdTcbStatus::OutOfDate => "OutOfDate",
            ServtdTcbStatus::Revoked => "Revoked",
        }
    }

    // "UpToDate" == "OutOfDate" > "Revoked"
    fn rank(&self) -> u8 {
        match self {
            ServtdTcbStatus::UpToDate | ServtdTcbStatus::OutOfDate => 2,
            ServtdTcbStatus::Revoked => 0,
        }
    }
}

impl TryFrom<&str> for ServtdTcbStatus {
    type Error = PolicyError;
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "UpToDate" => Ok(ServtdTcbStatus::UpToDate),
            "OutOfDate" => Ok(ServtdTcbStatus::OutOfDate),
            "Revoked" => Ok(ServtdTcbStatus::Revoked),
            _ => Err(PolicyError::InvalidParameter),
        }
    }
}

impl PartialOrd for ServtdTcbStatus {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.rank().cmp(&other.rank()))
    }
}

impl PartialEq for ServtdTcbStatus {
    fn eq(&self, other: &Self) -> bool {
        self.rank() == other.rank()
    }
}

impl Eq for ServtdTcbStatus {}

/// Contains all required data to be evaluated against a rebinding policy
#[derive(Debug, Clone, Default)]
pub struct PolicyEvaluationInfo {
    /// The TEE_TCB_SVN of MigTD
    pub tee_tcb_svn: Option<[u8; 16]>,

    /// The effective TCB date in ISO-8601 format, e.g. "2023-06-19T00:00:00Z":
    /// the oldest of the platform, TDX module and attestation module dates
    pub tcb_date: Option<String>,

    /// The status of the platform TCB level
    pub tcb_status: Option<String>,

    /// As `tcb_date`, evaluated on TEE_TCB_SVN2
    pub tcb_date2: Option<String>,

    /// As `tcb_status`, evaluated on TEE_TCB_SVN2
    pub tcb_status2: Option<String>,

    pub platform_tcb_date: Option<String>,
    pub platform_tcb_date2: Option<String>,

    pub tdx_module_tcb_date: Option<String>,
    pub tdx_module_tcb_status: Option<String>,
    pub tdx_module_tcb_date2: Option<String>,
    pub tdx_module_tcb_status2: Option<String>,

    pub attestation_module_tcb_date: Option<String>,
    pub attestation_module_tcb_status: Option<String>,

    /// The TCB evaluation data number used to track TCB revocations and updates
    /// (TCB Info: platform and TDX module)
    pub tcb_evaluation_number: Option<u32>,

    /// The TCB evaluation data number of the attestation module (QE Identity)
    pub attestation_module_tcb_evaluation_number: Option<u32>,

    /// The FMSPC of platform
    pub fmspc: Option<[u8; 6]>,

    /// The isvsvn of the MigTD TCB
    pub migtd_isvsvn: Option<u16>,

    pub migtd_tcb_status: Option<String>,

    /// The date of the MigTD TCB in ISO-8601 format (from the optional TD
    /// Identity), e.g. "2023-06-19T00:00:00Z"
    pub migtd_tcb_date: Option<String>,

    /// The minimal crl_num of pck_crl
    pub pck_crl_num: Option<u32>,

    /// The minimal crl_num of root_ca_crl
    pub root_ca_crl_num: Option<u32>,

    /// The CRL number of the servTD signer CRL, used for
    /// monotonic anti-rollback of the signer revocation list.
    pub servtd_crl_num: Option<u32>,
}

pub struct VerifiedPolicy<'a> {
    pub policy_data: policy::PolicyData<'a>,
    /// JSON TCB mapping; absent for CoRIM-only policies.
    pub servtd_tcb_mapping: Option<TdTcbMapping>,
    /// Standalone JSON mapping signer chain retained for CRL checks.
    pub servtd_tcb_mapping_issuer_chain: Option<String>,
    /// Optional JSON TD Identity for date and status lookup.
    pub servtd_identity: Option<TdIdentity>,
    /// JSON TD Identity signer chain retained for CRL checks.
    pub servtd_identity_issuer_chain: Option<String>,
    /// Authoritative signer CRL from top-level or legacy JSON collateral.
    pub servtd_crl: String,
    /// RTMR1 signer anchor binding root certificate DER, full leaf Subject DN
    /// DER, and dedicated EKU, used to authenticate peer mappings.
    pub signer_anchor: [u8; SHA384_DIGEST_SIZE],
    /// Authenticated CoRIM; when set, it is the sole hash-to-SVN authority.
    #[cfg(feature = "servtd_corim")]
    servtd_corim: Option<ServtdCorim>,
}

impl VerifiedPolicy<'_> {
    pub fn get_collaterals(&self) -> &Collaterals {
        &self.policy_data.collaterals
    }

    pub fn get_version(&self) -> &str {
        &self.policy_data.version
    }

    /// Whether the optional JSON TD Identity must provide status.
    pub fn requires_servtd_tcb_status(&self) -> bool {
        self.servtd_identity.is_some()
    }

    /// Set the sole hash-to-SVN authority. Peer CoRIMs must first be
    /// authenticated against that peer's signer anchor.
    #[cfg(feature = "servtd_corim")]
    pub fn set_servtd_corim(&mut self, corim: ServtdCorim) {
        self.servtd_corim = Some(corim);
    }

    /// Verify and attach a standalone signed JSON TCB mapping.
    pub fn attach_verified_json_mapping(
        &mut self,
        mapping_json: &[u8],
        mapping_issuer_chain: &[u8],
    ) -> Result<(), PolicyError> {
        let mapping_anchor = compute_signer_anchor_from_chain_pem(mapping_issuer_chain)?;
        if self.signer_anchor != mapping_anchor {
            return Err(PolicyError::SignerAnchorMismatch);
        }

        let mapping = RawServtdTcbMapping::deserialize_from_json(mapping_json)?
            .verify_signature(mapping_issuer_chain)?;
        let mapping_issuer_chain = core::str::from_utf8(mapping_issuer_chain)
            .map_err(|_| PolicyError::InvalidServtdTcbMapping)?;
        self.servtd_tcb_mapping = Some(mapping);
        self.servtd_tcb_mapping_issuer_chain = Some(mapping_issuer_chain.to_string());
        Ok(())
    }

    /// Verify and attach a peer's TCB-mapping CoRIM using its signer anchor.
    #[cfg(feature = "servtd_corim")]
    pub fn attach_verified_peer_servtd_corim(
        &mut self,
        peer_servtd_corim_cose: &[u8],
    ) -> Result<(), PolicyError> {
        let corim = ServtdCorim::decode_signed(peer_servtd_corim_cose, 0, &self.signer_anchor)?;
        self.servtd_corim = Some(corim);
        Ok(())
    }

    /// Check all signer chains against the local authoritative CRL.
    pub fn verify_signer_chains_not_revoked(
        &self,
        authoritative_crl: &[u8],
    ) -> Result<(), PolicyError> {
        if let Some(mapping_chain) = self.servtd_tcb_mapping_issuer_chain.as_deref() {
            crypto::verify_signer_crl(
                crypto::SignerChain::Pem(mapping_chain.as_bytes()),
                self.servtd_crl.as_bytes(),
            )
            .map_err(|_| PolicyError::SignerRevoked)?;
            crypto::verify_signer_chain_not_revoked(
                crypto::SignerChain::Pem(mapping_chain.as_bytes()),
                authoritative_crl,
            )
            .map_err(|_| PolicyError::SignerRevoked)?;
        }
        if let Some(identity_chain) = self.servtd_identity_issuer_chain.as_deref() {
            crypto::verify_signer_crl(
                crypto::SignerChain::Pem(identity_chain.as_bytes()),
                self.servtd_crl.as_bytes(),
            )
            .map_err(|_| PolicyError::SignerRevoked)?;
            crypto::verify_signer_chain_not_revoked(
                crypto::SignerChain::Pem(identity_chain.as_bytes()),
                authoritative_crl,
            )
            .map_err(|_| PolicyError::SignerRevoked)?;
        }
        #[cfg(feature = "servtd_corim")]
        if let Some(corim) = self.servtd_corim.as_ref() {
            corim.verify_signer_crl(self.servtd_crl.as_bytes())?;
            corim.verify_signer_chain_not_revoked(authoritative_crl)?;
        }
        Ok(())
    }

    fn servtd_svn_by_servtd_info_hash(&self, hash: &[u8], servtd_attr: u64) -> Option<u16> {
        #[cfg(feature = "servtd_corim")]
        if let Some(corim) = &self.servtd_corim {
            return corim
                .lookup_by_servtd_info_hash(hash, servtd_attr)
                .map(|lookup| lookup.isvsvn);
        }
        self.servtd_tcb_mapping
            .as_ref()?
            .get_engine_svn_by_servtd_info_hash(hash, servtd_attr)
    }

    /// Resolve a TDINFO hash computed with `SERVTD_ATTR == 0` through the active
    /// mapping, then enrich its SVN with the optional JSON TD Identity. CoRIM
    /// misses remain unendorsed.
    pub fn servtd_lookup_by_tdinfo_hash(&self, tdinfo_hash: &[u8]) -> Option<ServtdLookup> {
        self.servtd_lookup_by_servtd_info_hash(tdinfo_hash, 0)
    }

    /// Resolve a `SERVTD_INFO_HASH` computed with the `servtd_attr` mask.
    pub fn servtd_lookup_by_servtd_info_hash(
        &self,
        servtd_info_hash: &[u8],
        servtd_attr: u64,
    ) -> Option<ServtdLookup> {
        let isvsvn = self.servtd_svn_by_servtd_info_hash(servtd_info_hash, servtd_attr)?;
        self.enrich_servtd_lookup(isvsvn, servtd_attr)
    }

    fn enrich_servtd_lookup(&self, isvsvn: u16, servtd_attr: u64) -> Option<ServtdLookup> {
        let (tcb_date, tcb_status) = match &self.servtd_identity {
            Some(identity) => {
                let level = identity.get_tcb_level_by_svn(isvsvn)?;
                (Some(level.tcb_date.clone()), Some(level.tcb_status.clone()))
            }
            None => (None, None),
        };
        Some(ServtdLookup {
            isvsvn,
            servtd_attr,
            tcb_date,
            tcb_status,
        })
    }

    /// Resolve the TD described by a verified report, hashed with the
    /// authenticated `servtd_attr` of that TD.
    pub fn servtd_lookup_by_report(
        &self,
        report: &Report,
        servtd_attr: u64,
    ) -> Option<ServtdLookup> {
        let hash = crate::v2::compute_servtd_info_hash_from_report(report, servtd_attr).ok()?;
        self.servtd_lookup_by_servtd_info_hash(&hash, servtd_attr)
    }
}

pub fn check_policy_integrity(
    policy: &[u8],
    events: &BTreeMap<EventName, CcEvent>,
) -> Result<(), PolicyError> {
    let policy_data_bytes = extract_canonical_policy_data_bytes(policy)?;
    if !verify_event_hash(events, &EventName::MigTdPolicyData, &policy_data_bytes)? {
        return Err(PolicyError::PolicyHashMismatch);
    }

    Ok(())
}

pub fn check_policy_issuer_chain_integrity(
    issuer_chain: &[u8],
    events: &BTreeMap<EventName, CcEvent>,
) -> Result<(), PolicyError> {
    let signer_anchor = resolve_signer_anchor(issuer_chain)?;
    if !verify_event_hash(events, &EventName::MigTdPolicySigner, &signer_anchor)? {
        return Err(PolicyError::PolicyHashMismatch);
    }

    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawPolicyData<'a> {
    #[serde(borrow)]
    pub policy_data: &'a RawValue,
}

impl<'a> RawPolicyData<'a> {
    pub fn deserialize_from_json(slice: &'a [u8]) -> Result<Self, PolicyError> {
        serde_json::from_slice::<RawPolicyData>(slice).map_err(|_| PolicyError::InvalidPolicy)
    }

    pub fn get_collaterals(&self) -> Result<Collaterals, PolicyError> {
        let policy_data: PolicyData<'a> =
            serde_json::from_str(self.policy_data.get()).map_err(|_| PolicyError::InvalidPolicy)?;
        Ok(policy_data.collaterals)
    }

    /// Verify servtd collateral against the RTMR1 signer-anchor source:
    /// a direct 48-byte anchor or a PEM chain from which the anchor is derived.
    pub fn verify(&self, issuer_chain: &[u8]) -> Result<VerifiedPolicy<'a>, PolicyError> {
        let verified_policy = self.verify_signatures_and_anchors(issuer_chain)?;
        verified_policy.verify_signer_chains_not_revoked(verified_policy.servtd_crl.as_bytes())?;
        crypto::crl::get_crl_number(verified_policy.servtd_crl.as_bytes())
            .map_err(|_| PolicyError::InvalidCollateral)?;
        Ok(verified_policy)
    }

    /// Verify a peer policy while applying only the caller-provided,
    /// locally-authoritative servTD CRL to its signer chains. The peer's own
    /// delivered CRL remains part of its measured policy data but is not
    /// trusted for revocation decisions.
    pub fn verify_with_authoritative_servtd_crl(
        &self,
        issuer_chain: &[u8],
        authoritative_crl: &[u8],
    ) -> Result<VerifiedPolicy<'a>, PolicyError> {
        let verified_policy = self.verify_signatures_and_anchors(issuer_chain)?;
        verified_policy.verify_signer_chains_not_revoked(authoritative_crl)?;
        crypto::crl::get_crl_number(verified_policy.servtd_crl.as_bytes())
            .map_err(|_| PolicyError::InvalidCollateral)?;
        Ok(verified_policy)
    }

    fn verify_signatures_and_anchors(
        &self,
        issuer_chain: &[u8],
    ) -> Result<VerifiedPolicy<'a>, PolicyError> {
        let cfv_anchor = resolve_signer_anchor(issuer_chain)?;

        let policy_data: PolicyData<'a> =
            serde_json::from_str(self.policy_data.get()).map_err(|_| PolicyError::InvalidPolicy)?;

        let servtd_crl = match (
            policy_data.servtd_crl.as_ref(),
            policy_data
                .servtd_collateral
                .as_ref()
                .and_then(|collateral| collateral.servtd_crl.as_ref()),
        ) {
            (Some(top_level), Some(legacy)) if top_level != legacy => {
                return Err(PolicyError::InvalidCollateral);
            }
            (Some(top_level), _) => Some(top_level.clone()),
            (None, legacy) => legacy.cloned(),
        }
        .ok_or(PolicyError::InvalidPolicy)?;

        let (servtd_identity, servtd_identity_issuer_chain) = match &policy_data.servtd_collateral {
            Some(servtd_collateral) => {
                // Identity and its signer chain must be present together.
                let servtd_identity = match (
                    servtd_collateral.servtd_identity.as_ref(),
                    servtd_collateral.servtd_identity_issuer_chain.as_deref(),
                ) {
                    (Some(raw_identity), Some(identity_chain)) => {
                        Some(raw_identity.verify_signature(identity_chain.as_bytes())?)
                    }
                    (None, None) => None,
                    _ => return Err(PolicyError::InvalidServtdIdentity),
                };

                (
                    servtd_identity,
                    servtd_collateral.servtd_identity_issuer_chain.clone(),
                )
            }
            None => (None, None),
        };

        if !policy_data.validate() {
            return Err(PolicyError::InvalidParameter);
        }

        Ok(VerifiedPolicy {
            policy_data,
            servtd_tcb_mapping: None,
            servtd_tcb_mapping_issuer_chain: None,
            servtd_identity,
            servtd_identity_issuer_chain,
            servtd_crl,
            signer_anchor: cfv_anchor,
            #[cfg(feature = "servtd_corim")]
            servtd_corim: None,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyData<'a> {
    id: String,
    version: String,
    policy_svn: u32,
    policy: Option<Vec<PolicyTypes>>,
    forward_policy: Option<Vec<PolicyTypes>>,
    backward_policy: Option<Vec<PolicyTypes>>,
    pub collaterals: Collaterals,
    /// Top-level signer CRL for CoRIM-only policies; the legacy nested form is
    /// also accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub servtd_crl: Option<String>,
    /// JSON servTD collateral, absent for CoRIM-only policies.
    #[serde(borrow, default, skip_serializing_if = "Option::is_none")]
    pub servtd_collateral: Option<ServtdCollateral<'a>>,
}

impl<'a> PolicyData<'a> {
    pub fn deserialize_from_json(slice: &'a [u8]) -> Result<Self, PolicyError> {
        serde_json::from_slice::<PolicyData>(slice).map_err(|_| PolicyError::InvalidPolicy)
    }

    pub fn validate(&self) -> bool {
        !self.id.is_empty()
            && self.version == "2.0"
            && [&self.policy, &self.forward_policy, &self.backward_policy]
                .iter()
                .filter_map(|block| block.as_ref())
                .flatten()
                .all(|policy_type| match policy_type {
                    PolicyTypes::Global(global) => global.validate().is_ok(),
                    PolicyTypes::Servtd(_) => true,
                })
    }

    pub fn get_policy_svn(&self) -> u32 {
        self.policy_svn
    }

    pub fn evaluate_policy_forward(
        &self,
        value: &PolicyEvaluationInfo,
        relative_reference: &PolicyEvaluationInfo,
        skip_global: bool,
    ) -> Result<(), PolicyError> {
        Self::evaluate_policy_block(
            self.forward_policy.as_ref(),
            value,
            relative_reference,
            skip_global,
        )
    }

    pub fn evaluate_policy_backward(
        &self,
        value: &PolicyEvaluationInfo,
        relative_reference: &PolicyEvaluationInfo,
        skip_global: bool,
    ) -> Result<(), PolicyError> {
        Self::evaluate_policy_block(
            self.backward_policy.as_ref(),
            value,
            relative_reference,
            skip_global,
        )
    }

    pub fn evaluate_policy_common(
        &self,
        value: &PolicyEvaluationInfo,
        relative_reference: &PolicyEvaluationInfo,
        skip_global: bool,
    ) -> Result<(), PolicyError> {
        Self::evaluate_policy_block(self.policy.as_ref(), value, relative_reference, skip_global)
    }

    fn evaluate_policy_block(
        block: Option<&Vec<PolicyTypes>>,
        value: &PolicyEvaluationInfo,
        relative_reference: &PolicyEvaluationInfo,
        skip_global: bool,
    ) -> Result<(), PolicyError> {
        // Apply explicit policy constraints, if present.
        if let Some(block) = block {
            for policy_type in block {
                match policy_type {
                    PolicyTypes::Global(global) if !skip_global => {
                        global.evaluate(value, relative_reference)?
                    }
                    PolicyTypes::Servtd(migtd) => migtd.evaluate(value, relative_reference)?,
                    _ => {}
                }
            }
        }

        // Always enforce mandatory deny checks, even if a policy block is absent.
        Self::enforce_mandatory_deny(value, skip_global)?;

        Ok(())
    }

    /// Enforce non-optional deny checks.
    ///
    /// Reject any available `Revoked` status.
    fn enforce_mandatory_deny(
        value: &PolicyEvaluationInfo,
        skip_global: bool,
    ) -> Result<(), PolicyError> {
        if !skip_global {
            for status in [
                &value.tcb_status,
                &value.tcb_status2,
                &value.tdx_module_tcb_status,
                &value.tdx_module_tcb_status2,
                &value.attestation_module_tcb_status,
            ] {
                if let Some(status) = status.as_deref() {
                    if TcbStatus::try_from(status)? == TcbStatus::Revoked {
                        return Err(PolicyError::TcbEvaluation);
                    }
                }
            }
        }

        if let Some(status) = value.migtd_tcb_status.as_deref() {
            if ServtdTcbStatus::try_from(status)? == ServtdTcbStatus::Revoked {
                return Err(PolicyError::SvnMismatch);
            }
        }

        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
// Parsed once per policy; boxing would only add indirection.
#[allow(clippy::large_enum_variant)]
enum PolicyTypes {
    Global(GlobalPolicy),
    Servtd(ServtdPolicy),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GlobalPolicy {
    /// Common form: one set of limits for every component.
    tcb: Option<TcbPolicy>,
    /// Per-component form, together with `tdx_module` and `attestation_module`.
    platform: Option<PlatformPolicy>,
    tdx_module: Option<TdxModulePolicy>,
    attestation_module: Option<AttestationModulePolicy>,
    crl: Option<CrlPolicy>,
}

impl GlobalPolicy {
    /// An entry uses either the common or the per-component form, not both.
    fn validate(&self) -> Result<(), PolicyError> {
        let per_component = self.tdx_module.is_some()
            || self.attestation_module.is_some()
            || self
                .platform
                .as_ref()
                .is_some_and(PlatformPolicy::has_tcb_rules);
        if self.tcb.is_some() && per_component {
            return Err(PolicyError::InvalidPolicy);
        }
        Ok(())
    }

    fn evaluate(
        &self,
        value: &PolicyEvaluationInfo,
        relative_reference: &PolicyEvaluationInfo,
    ) -> Result<(), PolicyError> {
        self.validate()?;

        if let Some(tcb_policy) = &self.tcb {
            tcb_policy.evaluate(value, relative_reference)?;
        }

        if let Some(platform_policy) = &self.platform {
            platform_policy.evaluate(value, relative_reference)?;
        }

        if let Some(tdx_module_policy) = &self.tdx_module {
            tdx_module_policy.evaluate(value, relative_reference)?;
        }

        if let Some(attestation_module_policy) = &self.attestation_module {
            attestation_module_policy.evaluate(value, relative_reference)?;
        }

        if let Some(crl_policy) = &self.crl {
            crl_policy.evaluate(value, relative_reference)?;
        }

        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TcbPolicy {
    tcb_date: Option<PolicyProperty>,
    tcb_status_accepted: Option<PolicyProperty>,
    tcb_evaluation_data_number: Option<PolicyProperty>,
}

impl TcbPolicy {
    fn evaluate(
        &self,
        value: &PolicyEvaluationInfo,
        relative_reference: &PolicyEvaluationInfo,
    ) -> Result<(), PolicyError> {
        if let Some(property) = &self.tcb_evaluation_data_number {
            for (number, reference) in [
                (
                    value.tcb_evaluation_number,
                    relative_reference.tcb_evaluation_number,
                ),
                (
                    value.attestation_module_tcb_evaluation_number,
                    relative_reference.attestation_module_tcb_evaluation_number,
                ),
            ] {
                check_tcb_evaluation_number(property, number, reference)?;
            }
        }

        if let Some(tcb_status_policy) = &self.tcb_status_accepted {
            for (status, reference) in [
                (&value.tcb_status, &relative_reference.tcb_status),
                (&value.tcb_status2, &relative_reference.tcb_status2),
                (
                    &value.tdx_module_tcb_status,
                    &relative_reference.tdx_module_tcb_status,
                ),
                (
                    &value.tdx_module_tcb_status2,
                    &relative_reference.tdx_module_tcb_status2,
                ),
                (
                    &value.attestation_module_tcb_status,
                    &relative_reference.attestation_module_tcb_status,
                ),
            ] {
                check_tcb_status(tcb_status_policy, status, reference)?;
            }
        }

        // The effective dates are the oldest component dates, so an absolute
        // reference bounds every component. A TEE_TCB_SVN2 date is held to the
        // same bar as its TEE_TCB_SVN date.
        if let Some(tcb_date_policy) = &self.tcb_date {
            for (date, reference) in [
                (&value.tcb_date, &relative_reference.tcb_date),
                (&value.tcb_date2, &relative_reference.tcb_date2),
            ] {
                check_tcb_date(tcb_date_policy, date, reference)?;
            }
        }

        Ok(())
    }
}

fn check_tcb_evaluation_number(
    policy: &PolicyProperty,
    value: Option<u32>,
    relative_reference: Option<u32>,
) -> Result<(), PolicyError> {
    let value = value.ok_or(PolicyError::TcbEvaluation)?;
    if !policy.evaluate_integer(value, relative_reference)? {
        return Err(PolicyError::TcbEvaluation);
    }
    Ok(())
}

fn check_tcb_date(
    policy: &PolicyProperty,
    value: &Option<String>,
    relative_reference: &Option<String>,
) -> Result<(), PolicyError> {
    let value = value.as_deref().ok_or(PolicyError::TcbEvaluation)?;
    if !policy.evaluate_string(value, relative_reference.as_deref())? {
        return Err(PolicyError::TcbEvaluation);
    }
    Ok(())
}

fn check_tcb_status(
    policy: &PolicyProperty,
    value: &Option<String>,
    relative_reference: &Option<String>,
) -> Result<(), PolicyError> {
    let value = value
        .as_deref()
        .and_then(|s| s.try_into().ok())
        .ok_or(PolicyError::TcbEvaluation)?;
    let relative_reference = relative_reference
        .as_deref()
        .and_then(|s| s.try_into().ok());
    if !policy.evaluate_tcb_status(value, relative_reference)? {
        return Err(PolicyError::TcbEvaluation);
    }
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PlatformPolicy {
    fmspc: Option<PolicyProperty>,
    tcb_date: Option<PolicyProperty>,
    tcb_status_accepted: Option<PolicyProperty>,
    /// TCB Info, which also holds the TDX module identities.
    tcb_evaluation_data_number: Option<PolicyProperty>,
}

impl PlatformPolicy {
    fn has_tcb_rules(&self) -> bool {
        self.tcb_date.is_some()
            || self.tcb_status_accepted.is_some()
            || self.tcb_evaluation_data_number.is_some()
    }

    fn evaluate(
        &self,
        value: &PolicyEvaluationInfo,
        relative_reference: &PolicyEvaluationInfo,
    ) -> Result<(), PolicyError> {
        if let Some(property) = &self.fmspc {
            let fmspc = value.fmspc.as_ref().ok_or(PolicyError::TcbEvaluation)?;
            let relative = relative_reference
                .fmspc
                .as_ref()
                .map(|s| bytes_to_hex_string(s));
            if !property.evaluate_string(&bytes_to_hex_string(fmspc), relative.as_deref())? {
                return Err(PolicyError::TcbEvaluation);
            }
        }

        if let Some(property) = &self.tcb_evaluation_data_number {
            check_tcb_evaluation_number(
                property,
                value.tcb_evaluation_number,
                relative_reference.tcb_evaluation_number,
            )?;
        }

        if let Some(property) = &self.tcb_status_accepted {
            for (status, reference) in [
                (&value.tcb_status, &relative_reference.tcb_status),
                (&value.tcb_status2, &relative_reference.tcb_status2),
            ] {
                check_tcb_status(property, status, reference)?;
            }
        }

        if let Some(property) = &self.tcb_date {
            for (date, reference) in [
                (
                    &value.platform_tcb_date,
                    &relative_reference.platform_tcb_date,
                ),
                (
                    &value.platform_tcb_date2,
                    &relative_reference.platform_tcb_date2,
                ),
            ] {
                check_tcb_date(property, date, reference)?;
            }
        }

        Ok(())
    }
}

/// Its TCB Info evaluation data number is set through `platform`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TdxModulePolicy {
    tcb_date: Option<PolicyProperty>,
    tcb_status_accepted: Option<PolicyProperty>,
}

impl TdxModulePolicy {
    fn evaluate(
        &self,
        value: &PolicyEvaluationInfo,
        relative_reference: &PolicyEvaluationInfo,
    ) -> Result<(), PolicyError> {
        if let Some(property) = &self.tcb_status_accepted {
            for (status, reference) in [
                (
                    &value.tdx_module_tcb_status,
                    &relative_reference.tdx_module_tcb_status,
                ),
                (
                    &value.tdx_module_tcb_status2,
                    &relative_reference.tdx_module_tcb_status2,
                ),
            ] {
                check_tcb_status(property, status, reference)?;
            }
        }

        if let Some(property) = &self.tcb_date {
            for (date, reference) in [
                (
                    &value.tdx_module_tcb_date,
                    &relative_reference.tdx_module_tcb_date,
                ),
                (
                    &value.tdx_module_tcb_date2,
                    &relative_reference.tdx_module_tcb_date2,
                ),
            ] {
                check_tcb_date(property, date, reference)?;
            }
        }

        Ok(())
    }
}

/// The attestation module (Quoting Enclave) does not depend on TEE_TCB_SVN2.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AttestationModulePolicy {
    tcb_date: Option<PolicyProperty>,
    tcb_status_accepted: Option<PolicyProperty>,
    /// QE Identity
    tcb_evaluation_data_number: Option<PolicyProperty>,
}

impl AttestationModulePolicy {
    fn evaluate(
        &self,
        value: &PolicyEvaluationInfo,
        relative_reference: &PolicyEvaluationInfo,
    ) -> Result<(), PolicyError> {
        if let Some(property) = &self.tcb_evaluation_data_number {
            check_tcb_evaluation_number(
                property,
                value.attestation_module_tcb_evaluation_number,
                relative_reference.attestation_module_tcb_evaluation_number,
            )?;
        }

        if let Some(property) = &self.tcb_status_accepted {
            check_tcb_status(
                property,
                &value.attestation_module_tcb_status,
                &relative_reference.attestation_module_tcb_status,
            )?;
        }

        if let Some(property) = &self.tcb_date {
            check_tcb_date(
                property,
                &value.attestation_module_tcb_date,
                &relative_reference.attestation_module_tcb_date,
            )?;
        }

        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CrlPolicy {
    pck_crl_num: Option<PolicyProperty>,
    root_ca_crl_num: Option<PolicyProperty>,
}

impl CrlPolicy {
    fn evaluate(
        &self,
        value: &PolicyEvaluationInfo,
        relative_reference: &PolicyEvaluationInfo,
    ) -> Result<(), PolicyError> {
        if let Some(property) = &self.pck_crl_num {
            let pck_crl_num = value.pck_crl_num.ok_or(PolicyError::CrlEvaluation)?;
            if !property.evaluate_integer(pck_crl_num, relative_reference.pck_crl_num)? {
                return Err(PolicyError::CrlEvaluation);
            }
        }

        if let Some(property) = &self.root_ca_crl_num {
            let root_ca_crl_num = value.root_ca_crl_num.ok_or(PolicyError::CrlEvaluation)?;
            if !property.evaluate_integer(root_ca_crl_num, relative_reference.root_ca_crl_num)? {
                return Err(PolicyError::CrlEvaluation);
            }
        }

        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ServtdPolicy {
    migtd_identity: MigTdIdentityPolicy,
    crl: Option<ServtdCrlPolicy>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ServtdCrlPolicy {
    servtd_crl_num: Option<PolicyProperty>,
}

impl ServtdCrlPolicy {
    fn evaluate(
        &self,
        value: &PolicyEvaluationInfo,
        relative_reference: &PolicyEvaluationInfo,
    ) -> Result<(), PolicyError> {
        if let Some(property) = &self.servtd_crl_num {
            let servtd_crl_num = value.servtd_crl_num.ok_or(PolicyError::CrlEvaluation)?;
            if !property.evaluate_integer(servtd_crl_num, relative_reference.servtd_crl_num)? {
                return Err(PolicyError::CrlEvaluation);
            }
        }

        Ok(())
    }
}

impl ServtdPolicy {
    fn evaluate(
        &self,
        value: &PolicyEvaluationInfo,
        relative_reference: &PolicyEvaluationInfo,
    ) -> Result<(), PolicyError> {
        if let Some(property) = &self.migtd_identity.isvsvn {
            if !property.evaluate_integer(
                value
                    .migtd_isvsvn
                    .map(|v| v as u32)
                    .ok_or(PolicyError::UnqualifiedMigTdInfo)?,
                relative_reference.migtd_isvsvn.map(|v| v as u32),
            )? {
                return Err(PolicyError::SvnMismatch);
            }
        }

        // Date and status constraints require a TD Identity.
        if let Some(property) = &self.migtd_identity.tcb_date {
            if !property.evaluate_string(
                value
                    .migtd_tcb_date
                    .as_deref()
                    .ok_or(PolicyError::UnqualifiedMigTdInfo)?,
                relative_reference.migtd_tcb_date.as_deref(),
            )? {
                return Err(PolicyError::SvnMismatch);
            }
        }

        if let Some(property) = &self.migtd_identity.tcb_status_accepted {
            if !property.evaluate_servtd_tcb_status(
                value
                    .migtd_tcb_status
                    .as_deref()
                    .and_then(|s| s.try_into().ok())
                    .ok_or(PolicyError::UnqualifiedMigTdInfo)?,
                relative_reference
                    .migtd_tcb_status
                    .as_deref()
                    .and_then(|s| s.try_into().ok()),
            )? {
                return Err(PolicyError::SvnMismatch);
            }
        }

        if let Some(crl_policy) = &self.crl {
            crl_policy.evaluate(value, relative_reference)?;
        }

        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MigTdIdentityPolicy {
    pub isvsvn: Option<PolicyProperty>,
    pub tcb_date: Option<PolicyProperty>,
    pub tcb_status_accepted: Option<PolicyProperty>,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(untagged)]
enum Reference {
    Integer(u32),
    String(String),
    IntegerList(Vec<u32>),
    StringList(Vec<String>),
}

#[derive(Serialize, Deserialize, Debug)]
struct PolicyField {
    operation: String,
    reference: Reference,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyProperty {
    pub operation: String,
    pub reference: Reference,
}

/// Returns true only for a canonical, fixed-width ISO-8601 UTC timestamp of the
/// exact form "YYYY-MM-DDTHH:MM:SSZ" (e.g. "2025-01-01T00:00:00Z"). Lexicographic
/// ordering of date strings is only valid under this canonical form, so callers
/// that compare dates with `>=` must reject anything else.
fn is_canonical_iso8601(s: &str) -> bool {
    const FORMAT: &str = "%Y-%m-%dT%H:%M:%SZ";

    jiff::civil::DateTime::strptime(FORMAT, s)
        .map(|timestamp| timestamp.strftime(FORMAT).to_string() == s)
        .unwrap_or(false)
}

impl PolicyProperty {
    pub fn evaluate_integer(
        &self,
        value: u32,
        relative_reference: Option<u32>,
    ) -> Result<bool, PolicyError> {
        let is_in_range = |value: &u32, range: &str| -> Result<bool, PolicyError> {
            let parts = range.split("..").collect::<Vec<&str>>();
            if parts.len() != 2 {
                return Err(PolicyError::InvalidOperation);
            }
            let start = parts[0]
                .parse::<u32>()
                .map_err(|_| PolicyError::InvalidReference)?;
            let end = parts[1]
                .parse::<u32>()
                .map_err(|_| PolicyError::InvalidReference)?;

            Ok(*value >= start && *value <= end)
        };

        match &self.reference {
            Reference::Integer(reference) => match self.operation.as_str() {
                "equal" => Ok(value == *reference),
                "greater-or-equal" => Ok(value >= *reference),
                _ => Err(PolicyError::InvalidOperation),
            },
            Reference::String(reference) => {
                if reference == "self" || reference == "init" {
                    let relative_reference =
                        relative_reference.ok_or(PolicyError::InvalidReference)?;
                    match self.operation.as_str() {
                        "equal" => Ok(value == relative_reference),
                        "greater-or-equal" => Ok(value >= relative_reference),
                        _ => Err(PolicyError::InvalidOperation),
                    }
                } else {
                    match self.operation.as_str() {
                        "in-range" | "in-time-range" => is_in_range(&value, reference),
                        _ => Err(PolicyError::InvalidOperation),
                    }
                }
            }
            Reference::IntegerList(items) => match self.operation.as_str() {
                "subset" => Ok(items.contains(&value)),
                _ => Err(PolicyError::InvalidOperation),
            },
            _ => Err(PolicyError::InvalidReference),
        }
    }

    #[allow(unused)]
    pub fn evaluate_integer_list(
        &self,
        values: &[u32],
        relative_reference: Option<&[u32]>,
    ) -> Result<bool, PolicyError> {
        let integer_list_op = |values: &[u32], reference: &[u32]| {
            if values.len() != reference.len() {
                return Ok(false);
            }
            match self.operation.as_str() {
                "array-equal" => {
                    for (i, val) in values.iter().enumerate() {
                        if *val != reference[i] {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                }
                "array-greater-or-equal" => {
                    // Each value in input must be >= corresponding value in reference at same position
                    for (i, val) in values.iter().enumerate() {
                        if *val < reference[i] {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                }
                _ => Err(PolicyError::InvalidOperation),
            }
        };

        match &self.reference {
            Reference::IntegerList(reference) => integer_list_op(values, reference),
            Reference::String(reference) => {
                if reference != "self" && reference != "init" {
                    return Err(PolicyError::InvalidReference);
                }
                let relative_reference = relative_reference.ok_or(PolicyError::InvalidReference)?;
                integer_list_op(values, relative_reference)
            }
            _ => Err(PolicyError::InvalidReference),
        }
    }

    /// Evaluate a String property against a reference value
    pub fn evaluate_string(
        &self,
        value: &str,
        relative_reference: Option<&str>,
    ) -> Result<bool, PolicyError> {
        match &self.reference {
            Reference::String(reference) => {
                let reference_value = match reference.as_str() {
                    "self" | "init" => relative_reference.ok_or(PolicyError::InvalidReference)?,
                    other => other,
                };
                match self.operation.as_str() {
                    "equal" => Ok(value == reference_value),
                    "greater-or-equal" => {
                        // The lexicographical comparison below is only correct when both
                        // operands are canonical, fixed-width ISO-8601 timestamps (e.g.
                        // "2025-01-01T00:00:00Z"). A non-canonical value such as "2024-9-1"
                        // would sort incorrectly (byte '9' > '1'), so reject anything that is
                        // not in the canonical form before comparing, failing closed.
                        if !is_canonical_iso8601(value) || !is_canonical_iso8601(reference_value) {
                            return Err(PolicyError::InvalidReference);
                        }
                        Ok(value >= reference_value)
                    }
                    _ => Err(PolicyError::InvalidOperation),
                }
            }
            Reference::StringList(reference) => match self.operation.as_str() {
                "allow-list" => {
                    if reference.iter().any(|item| item == value) {
                        return Ok(true);
                    }
                    Ok(false)
                }
                "deny-list" => {
                    if reference.iter().any(|item| item == value) {
                        return Ok(false);
                    }
                    Ok(true)
                }
                _ => Err(PolicyError::InvalidOperation),
            },
            _ => Err(PolicyError::InvalidReference),
        }
    }

    /// Evaluate a TcbStatus property against a reference value
    fn evaluate_tcb_status(
        &self,
        value: TcbStatus,
        relative_reference: Option<TcbStatus>,
    ) -> Result<bool, PolicyError> {
        // "UpToDate" is always allowed.
        // "SWHardeningNeeded" is always allowed, because the information is missing when the state
        // is moved to "OutOfDate".
        // "OutOfDate" is always allowed, because time stamp is not trusted.
        const ALWAYS_ALLOW: &[TcbStatus] = &[
            TcbStatus::UpToDate,
            TcbStatus::OutOfDate,
            TcbStatus::SWHardeningNeeded,
        ];
        // "Revoked" is always denied.
        const ALWAYS_DENY: &[TcbStatus] = &[TcbStatus::Revoked];

        if ALWAYS_DENY.contains(&value) {
            return Ok(false);
        }

        if ALWAYS_ALLOW.contains(&value) {
            return Ok(true);
        }

        match &self.reference {
            Reference::String(reference) => {
                let reference_value = match reference.as_str() {
                    "self" | "init" => relative_reference.ok_or(PolicyError::InvalidReference)?,
                    other => TcbStatus::try_from(other)?,
                };
                match self.operation.as_str() {
                    "equal" => Ok(value == reference_value),
                    "greater-or-equal" => Ok(value >= reference_value),
                    _ => Err(PolicyError::InvalidOperation),
                }
            }
            Reference::StringList(reference) => {
                let mut policy_allow = Vec::new();
                match self.operation.as_str() {
                    "allow-list" => {
                        for item in reference {
                            // Check if this is a valid reference.
                            let _ = TcbStatus::try_from(item.as_str())?;
                            // Compare the raw string instead of the parsed TcbStatus because
                            // ConfigurationNeeded, ConfigurationAndSWHardeningNeeded, and
                            // OutOfDateConfigurationNeeded all rank-equal under PartialEq.
                            if item == TcbStatus::ConfigurationNeeded.as_str() {
                                policy_allow.push(TcbStatus::ConfigurationNeeded);
                                policy_allow.push(TcbStatus::ConfigurationAndSWHardeningNeeded);
                                policy_allow.push(TcbStatus::OutOfDateConfigurationNeeded);
                            }
                        }
                    }
                    "deny-list" => {
                        // Check if this is a valid reference.
                        let _ = reference
                            .iter()
                            .map(|item| TcbStatus::try_from(item.as_str()))
                            .collect::<Result<Vec<_>, _>>()?;
                        // All TCB statuses that are not in the `ALWAYS_ALLOW` list will be denied.
                    }
                    _ => return Err(PolicyError::InvalidOperation),
                }
                Ok(policy_allow.contains(&value))
            }
            _ => Err(PolicyError::InvalidReference),
        }
    }

    fn evaluate_servtd_tcb_status(
        &self,
        value: ServtdTcbStatus,
        _relative_reference: Option<ServtdTcbStatus>,
    ) -> Result<bool, PolicyError> {
        // "UpToDate" is always allowed.
        // "OutOfDate" is always allowed, because the time stamp is not trusted.
        const ALWAYS_ALLOW: &[ServtdTcbStatus] =
            &[ServtdTcbStatus::UpToDate, ServtdTcbStatus::OutOfDate];
        // "Revoked" is always denied.
        const ALWAYS_DENY: &[ServtdTcbStatus] = &[ServtdTcbStatus::Revoked];

        if ALWAYS_DENY.contains(&value) {
            return Ok(false);
        }

        if ALWAYS_ALLOW.contains(&value) {
            return Ok(true);
        }

        Ok(false)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use alloc::{string::ToString, vec};

    #[allow(dead_code)]
    mod revocation_fixtures {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test/policy_v2/revocation.rs"
        ));
    }

    #[test]
    fn test_parse_policy_data() {
        let policy = include_str!("../../test/policy_v2/policy_data.json");
        assert!(serde_json::from_str::<PolicyData>(policy).is_ok());
    }

    fn verified_test_policy_without_mapping() -> VerifiedPolicy<'static> {
        let policy_data = include_bytes!("../../test/policy_v2/policy_v2.json");
        let policy = RawPolicyData::deserialize_from_json(policy_data).unwrap();
        let issuer_chain =
            include_bytes!("../../test/policy_v2/cert_chain/policy_issuer_chain.pem");
        policy.verify(issuer_chain).unwrap()
    }

    fn verified_test_policy() -> VerifiedPolicy<'static> {
        let mut policy = verified_test_policy_without_mapping();
        policy
            .attach_verified_json_mapping(
                include_bytes!("../../test/policy_v2/tcb_mapping_signed.json"),
                include_bytes!("../../test/policy_v2/cert_chain/policy_issuer_chain.pem"),
            )
            .unwrap();
        policy
    }

    #[test]
    fn test_verify_policy() {
        assert!(verified_test_policy().requires_servtd_tcb_status());
    }

    #[cfg(feature = "servtd_corim")]
    #[test]
    fn corim_svn_is_enriched_by_optional_json_identity() {
        let mut policy = verified_test_policy();
        let svn = policy
            .servtd_identity
            .as_ref()
            .unwrap()
            .tcb_levels
            .iter()
            .map(|level| level.tcb.isvsvn)
            .max()
            .unwrap()
            .checked_add(1)
            .unwrap();
        let hash = vec![0xAA; SHA384_DIGEST_SIZE];
        let payload = crate::v2::servtd_corim::test::build_tcb_mapping(&[(hash.clone(), svn)]);
        policy.set_servtd_corim(ServtdCorim::decode(&payload, 0).unwrap());

        assert!(policy.requires_servtd_tcb_status());
        let lookup = policy.servtd_lookup_by_tdinfo_hash(&hash).unwrap();
        let level = policy
            .servtd_identity
            .as_ref()
            .unwrap()
            .get_tcb_level_by_svn(svn)
            .unwrap();
        assert_eq!(lookup.isvsvn, svn);
        assert_eq!(lookup.tcb_date.as_deref(), Some(level.tcb_date.as_str()));
        assert_eq!(
            lookup.tcb_status.as_deref(),
            Some(level.tcb_status.as_str())
        );
    }

    #[test]
    fn servtd_lookup_resolves_masked_entry_and_reports_attr() {
        use crate::v2::{Measurements, SvnMapping, SERVTD_ATTR_IGNORE_MROWNER};
        let mask = SERVTD_ATTR_IGNORE_MROWNER;
        let mut policy = verified_test_policy();
        policy.servtd_identity = None;
        policy.servtd_tcb_mapping.as_mut().unwrap().svn_mappings = vec![SvnMapping {
            td_measurements: Measurements::new_with_attr(&[0x11; SHA384_DIGEST_SIZE], mask),
            isvsvn: 9,
        }];

        assert!(policy
            .servtd_lookup_by_servtd_info_hash(&[0x22; SHA384_DIGEST_SIZE], mask)
            .is_none());

        // The entry is only reachable with its own attribute.
        assert!(policy
            .servtd_lookup_by_tdinfo_hash(&[0x11; SHA384_DIGEST_SIZE])
            .is_none());
        let by_hash = policy
            .servtd_lookup_by_servtd_info_hash(&[0x11; SHA384_DIGEST_SIZE], mask)
            .unwrap();
        assert_eq!((by_hash.isvsvn, by_hash.servtd_attr), (9, mask));
    }

    #[cfg(feature = "servtd_corim")]
    #[test]
    fn corim_mapping_resolves_masked_entries() {
        use crate::v2::SERVTD_ATTR_IGNORE_MROWNER;
        let mask = SERVTD_ATTR_IGNORE_MROWNER;
        let mut policy = verified_test_policy();
        policy.servtd_identity = None;
        let plain = vec![0xAA; SHA384_DIGEST_SIZE];
        let masked = vec![0xBB; SHA384_DIGEST_SIZE];
        let payload = crate::v2::servtd_corim::test::build_tcb_mapping_attr(&[
            (plain.clone(), 0, 7),
            (masked.clone(), mask, 9),
        ]);
        policy.set_servtd_corim(ServtdCorim::decode(&payload, 0).unwrap());

        let lookup = policy.servtd_lookup_by_servtd_info_hash(&plain, 0).unwrap();
        assert_eq!((lookup.isvsvn, lookup.servtd_attr), (7, 0));
        let lookup = policy
            .servtd_lookup_by_servtd_info_hash(&masked, mask)
            .unwrap();
        assert_eq!((lookup.isvsvn, lookup.servtd_attr), (9, mask));
        assert!(policy
            .servtd_lookup_by_servtd_info_hash(&masked, 0)
            .is_none());
        assert!(policy
            .servtd_lookup_by_servtd_info_hash(&[0xCC; SHA384_DIGEST_SIZE], mask)
            .is_none());
    }

    #[cfg(feature = "servtd_corim")]
    #[test]
    fn corim_without_json_identity_stays_svn_only() {
        let mut policy = verified_test_policy_without_mapping();
        policy.servtd_identity = None;
        policy.servtd_identity_issuer_chain = None;
        let hash = vec![0xAA; SHA384_DIGEST_SIZE];
        let payload = crate::v2::servtd_corim::test::build_tcb_mapping(&[(hash.clone(), 7)]);
        policy.set_servtd_corim(ServtdCorim::decode(&payload, 0).unwrap());

        assert!(!policy.requires_servtd_tcb_status());
        let lookup = policy.servtd_lookup_by_tdinfo_hash(&hash).unwrap();
        assert_eq!(lookup.isvsvn, 7);
        assert!(lookup.tcb_date.is_none());
        assert!(lookup.tcb_status.is_none());
    }

    #[cfg(feature = "servtd_corim")]
    #[test]
    fn corim_miss_does_not_fall_back_to_json_mapping() {
        let mut policy = verified_test_policy();
        policy.servtd_identity = None;
        let mapping = &policy.servtd_tcb_mapping.as_ref().unwrap().svn_mappings[0];
        let json_hash =
            crate::v2::hex_string_to_bytes(&mapping.td_measurements.tdinfo_hash).unwrap();
        assert!(policy.servtd_lookup_by_tdinfo_hash(&json_hash).is_some());

        let mut corim_hash = json_hash.clone();
        corim_hash[0] ^= 0xff;
        let payload = crate::v2::servtd_corim::test::build_tcb_mapping(&[(corim_hash, 7)]);
        policy.set_servtd_corim(ServtdCorim::decode(&payload, 0).unwrap());
        assert!(policy.servtd_lookup_by_tdinfo_hash(&json_hash).is_none());
    }

    #[cfg(feature = "servtd_corim")]
    #[test]
    fn corim_svn_wins_over_a_different_json_svn() {
        let mut policy = verified_test_policy();
        policy.servtd_identity = None;
        let mapping = &policy.servtd_tcb_mapping.as_ref().unwrap().svn_mappings[0];
        let hash = crate::v2::hex_string_to_bytes(&mapping.td_measurements.tdinfo_hash).unwrap();
        let json_svn = policy.servtd_lookup_by_tdinfo_hash(&hash).unwrap().isvsvn;
        let corim_svn = json_svn ^ 1;
        let payload =
            crate::v2::servtd_corim::test::build_tcb_mapping(&[(hash.clone(), corim_svn)]);
        policy.set_servtd_corim(ServtdCorim::decode(&payload, 0).unwrap());

        assert_ne!(json_svn, corim_svn);
        assert_eq!(
            policy.servtd_lookup_by_tdinfo_hash(&hash).unwrap().isvsvn,
            corim_svn
        );
    }

    #[cfg(feature = "servtd_corim")]
    #[test]
    fn corim_with_identity_but_no_tcb_level_fails_closed() {
        let mut policy = verified_test_policy_without_mapping();
        policy.servtd_identity.as_mut().unwrap().tcb_levels.clear();
        let hash = vec![0xAA; SHA384_DIGEST_SIZE];
        let payload = crate::v2::servtd_corim::test::build_tcb_mapping(&[(hash.clone(), 7)]);
        policy.set_servtd_corim(ServtdCorim::decode(&payload, 0).unwrap());

        assert!(policy.requires_servtd_tcb_status());
        assert!(policy.servtd_lookup_by_tdinfo_hash(&hash).is_none());
    }

    #[test]
    fn servtd_policy_svn_only_bars_and_fail_closed() {
        let mut value = PolicyEvaluationInfo {
            migtd_isvsvn: Some(5),
            ..Default::default()
        };
        let relative = PolicyEvaluationInfo::default();

        let svn_only: ServtdPolicy = serde_json::from_str(
            r#"{"migtdIdentity":{"isvsvn":{"operation":"greater-or-equal","reference":5}}}"#,
        )
        .unwrap();
        assert!(svn_only.evaluate(&value, &relative).is_ok());

        let status_bar: ServtdPolicy = serde_json::from_str(
            r#"{"migtdIdentity":{"isvsvn":{"operation":"greater-or-equal","reference":5},"tcbStatusAccepted":{"operation":"string-equal","reference":"UpToDate"}}}"#,
        )
        .unwrap();
        assert!(status_bar.evaluate(&value, &relative).is_err());

        let date_bar: ServtdPolicy = serde_json::from_str(
            r#"{"migtdIdentity":{"tcbDate":{"operation":"greater-or-equal","reference":"2024-01-01T00:00:00Z"}}}"#,
        )
        .unwrap();
        assert!(date_bar.evaluate(&value, &relative).is_err());

        value.migtd_tcb_status = Some("UpToDate".to_string());
        value.migtd_tcb_date = Some("2025-01-01T00:00:00Z".to_string());
        assert!(status_bar.evaluate(&value, &relative).is_ok());
        assert!(date_bar.evaluate(&value, &relative).is_ok());
    }

    #[test]
    fn servtd_policy_enforces_servtd_crl_num_floor() {
        let policy: ServtdPolicy = serde_json::from_str(
            r#"{"migtdIdentity":{},"crl":{"servtdCrlNum":{"operation":"greater-or-equal","reference":4097}}}"#,
        )
        .unwrap();
        let reference = PolicyEvaluationInfo::default();

        let mut value = PolicyEvaluationInfo::default();
        value.servtd_crl_num = Some(4097);
        assert!(policy.evaluate(&value, &reference).is_ok());
        value.servtd_crl_num = Some(5000);
        assert!(policy.evaluate(&value, &reference).is_ok());
        value.servtd_crl_num = Some(4096);
        assert!(policy.evaluate(&value, &reference).is_err());
        value.servtd_crl_num = None;
        assert!(policy.evaluate(&value, &reference).is_err());
    }

    #[test]
    fn test_policy_requires_servtd_crl() {
        let original: serde_json::Value =
            serde_json::from_str(include_str!("../../test/policy_v2/policy_v2.json")).unwrap();
        let issuer_chain =
            include_bytes!("../../test/policy_v2/cert_chain/policy_issuer_chain.pem");

        for crl in [None, Some(serde_json::Value::Null)] {
            let mut policy = original.clone();
            let collateral = policy["policyData"]["servtdCollateral"]
                .as_object_mut()
                .unwrap();
            if let Some(crl) = crl {
                collateral.insert("servtdCrl".to_string(), crl);
            } else {
                collateral.remove("servtdCrl");
            }
            let input = serde_json::to_vec(&policy).unwrap();
            let policy = RawPolicyData::deserialize_from_json(&input).unwrap();
            assert!(matches!(
                policy.verify(issuer_chain),
                Err(PolicyError::InvalidPolicy)
            ));
        }
    }

    #[test]
    fn test_policy_accepts_empty_servtd_crl() {
        use revocation_fixtures as fixtures;

        let input = serde_json::to_vec(&fixtures::policy_json(fixtures::EMPTY_CRL)).unwrap();
        let policy = RawPolicyData::deserialize_from_json(&input).unwrap();
        let verified = policy.verify(fixtures::POLICY_CHAIN).unwrap();
        assert_eq!(verified.servtd_crl.as_bytes(), fixtures::EMPTY_CRL);
    }

    #[test]
    fn test_policy_requires_servtd_crl_number() {
        use revocation_fixtures as fixtures;

        let input = serde_json::to_vec(&fixtures::policy_json(fixtures::NO_NUMBER_CRL)).unwrap();
        let policy = RawPolicyData::deserialize_from_json(&input).unwrap();
        let result = policy.verify(fixtures::POLICY_CHAIN).map(|_| ());
        assert!(
            matches!(result, Err(PolicyError::InvalidCollateral)),
            "{:?}",
            result
        );
    }

    #[test]
    fn test_policy_rejects_revoked_or_invalid_servtd_signers() {
        use revocation_fixtures as fixtures;

        for crl in [
            fixtures::REVOKED_POLICY_CRL,
            fixtures::REVOKED_IDENTITY_CRL,
            fixtures::REVOKED_ISSUER_CRL,
            fixtures::UNRELATED_CRL,
            fixtures::TAMPERED_CRL,
            fixtures::NON_CA_CRL,
            b"",
        ] {
            let input = serde_json::to_vec(&fixtures::policy_json(crl)).unwrap();
            let policy = RawPolicyData::deserialize_from_json(&input).unwrap();
            let result = policy
                .verify(fixtures::POLICY_CHAIN)
                .and_then(|mut policy| {
                    policy.attach_verified_json_mapping(
                        fixtures::SIGNED_MAPPING,
                        fixtures::POLICY_CHAIN,
                    )?;
                    policy.verify_signer_chains_not_revoked(policy.servtd_crl.as_bytes())
                });
            assert!(matches!(result, Err(PolicyError::SignerRevoked)));
        }
    }

    #[test]
    fn test_policy_requires_common_crl_issuer() {
        use revocation_fixtures as fixtures;

        for crl in [fixtures::EMPTY_CRL, fixtures::ROOT_EMPTY_CRL] {
            let mut policy = fixtures::policy_json(crl);
            let collateral = &mut policy["policyData"]["servtdCollateral"];
            collateral["servtdIdentityIssuerChain"] =
                core::str::from_utf8(fixtures::IDENTITY_OTHER_ISSUER_CHAIN)
                    .unwrap()
                    .into();
            collateral["servtdIdentity"] =
                serde_json::from_slice(fixtures::SIGNED_IDENTITY_OTHER_ISSUER).unwrap();
            let input = serde_json::to_vec(&policy).unwrap();
            let policy = RawPolicyData::deserialize_from_json(&input).unwrap();

            assert!(matches!(
                policy.verify(fixtures::POLICY_CHAIN),
                Err(PolicyError::SignerRevoked)
            ));
        }
    }

    #[test]
    fn test_peer_crl_metadata_is_authenticated_without_applying_its_revocations() {
        use revocation_fixtures as fixtures;
        let input =
            serde_json::to_vec(&fixtures::policy_json(fixtures::REVOKED_POLICY_CRL)).unwrap();
        let raw = RawPolicyData::deserialize_from_json(&input).unwrap();
        let result = raw.verify(fixtures::POLICY_CHAIN).and_then(|mut policy| {
            policy
                .attach_verified_json_mapping(fixtures::SIGNED_MAPPING, fixtures::POLICY_CHAIN)?;
            policy.verify_signer_chains_not_revoked(policy.servtd_crl.as_bytes())
        });
        assert!(matches!(result, Err(PolicyError::SignerRevoked)));
        let mut peer = raw
            .verify_with_authoritative_servtd_crl(fixtures::POLICY_CHAIN, fixtures::EMPTY_CRL)
            .unwrap();
        peer.attach_verified_json_mapping(fixtures::SIGNED_MAPPING, fixtures::POLICY_CHAIN)
            .unwrap();
        peer.verify_signer_chains_not_revoked(fixtures::EMPTY_CRL)
            .unwrap();
        assert_eq!(
            crypto::crl::get_crl_number(peer.servtd_crl.as_bytes()).unwrap(),
            8
        );
        for crl in [fixtures::TAMPERED_CRL, fixtures::ROOT_EMPTY_CRL] {
            let input = serde_json::to_vec(&fixtures::policy_json(crl)).unwrap();
            let result = RawPolicyData::deserialize_from_json(&input)
                .unwrap()
                .verify_with_authoritative_servtd_crl(fixtures::POLICY_CHAIN, fixtures::EMPTY_CRL)
                .and_then(|mut policy| {
                    policy.attach_verified_json_mapping(
                        fixtures::SIGNED_MAPPING,
                        fixtures::POLICY_CHAIN,
                    )?;
                    policy.verify_signer_chains_not_revoked(fixtures::EMPTY_CRL)
                });
            assert!(matches!(result, Err(PolicyError::SignerRevoked)));
        }
        let input = serde_json::to_vec(&fixtures::policy_json(fixtures::EMPTY_CRL)).unwrap();
        let result = RawPolicyData::deserialize_from_json(&input)
            .unwrap()
            .verify_with_authoritative_servtd_crl(
                fixtures::POLICY_CHAIN,
                fixtures::REVOKED_POLICY_CRL,
            )
            .and_then(|mut policy| {
                policy.attach_verified_json_mapping(
                    fixtures::SIGNED_MAPPING,
                    fixtures::POLICY_CHAIN,
                )?;
                policy.verify_signer_chains_not_revoked(fixtures::REVOKED_POLICY_CRL)
            });
        assert!(matches!(result, Err(PolicyError::SignerRevoked)));
    }

    #[test]
    fn test_global_policy() {
        let global = include_str!("../../test/policy_v2/global.json");
        let global_policy = serde_json::from_str::<GlobalPolicy>(global).unwrap();
        let mut value = PolicyEvaluationInfo {
            tcb_date: Some("2025-09-01T00:00:00Z".to_string()),
            tcb_status: Some("UpToDate".to_string()),
            tcb_date2: Some("2025-09-01T00:00:00Z".to_string()),
            tcb_status2: Some("UpToDate".to_string()),
            tdx_module_tcb_status: Some("UpToDate".to_string()),
            tdx_module_tcb_status2: Some("UpToDate".to_string()),
            attestation_module_tcb_status: Some("UpToDate".to_string()),
            tcb_evaluation_number: Some(15),
            attestation_module_tcb_evaluation_number: Some(15),
            fmspc: Some([0x10, 0xC0, 0x6F, 0x00, 0x00, 0x00]),
            ..Default::default()
        };
        let relative_ref = PolicyEvaluationInfo::default();
        assert!(global_policy.evaluate(&value, &relative_ref).is_ok());

        // Unqualified TCB date
        value.tcb_date = Some("2024-09-01T00:00:00Z".to_string());
        assert!(global_policy.evaluate(&value, &relative_ref).is_err());
        value.tcb_date = Some("2025-09-01T00:00:00Z".to_string());

        // Unqualified TCB status
        value.tcb_status = Some("Revoked".to_string());
        assert!(global_policy.evaluate(&value, &relative_ref).is_err());
        value.tcb_status = Some("ConfigurationNeeded".to_string());

        // Unqualified TCB evaluation data number
        value.tcb_evaluation_number = Some(10);
        assert!(global_policy.evaluate(&value, &relative_ref).is_err());
        value.tcb_evaluation_number = Some(15);

        // Unqualified FMSPC

        value.fmspc = Some([0x10, 0x00, 0x00, 0x00, 0x00, 0x00]);
        assert!(global_policy.evaluate(&value, &relative_ref).is_err());
        value.fmspc = Some([0x10, 0xC0, 0x6F, 0x00, 0x00, 0x00]);

        assert!(global_policy.evaluate(&value, &relative_ref).is_ok());
    }

    fn component_value(date: &str) -> PolicyEvaluationInfo {
        let date = || Some(date.to_string());
        let status = || Some("UpToDate".to_string());
        PolicyEvaluationInfo {
            tcb_date: date(),
            tcb_status: status(),
            tcb_date2: date(),
            tcb_status2: status(),
            platform_tcb_date: date(),
            platform_tcb_date2: date(),
            tdx_module_tcb_date: date(),
            tdx_module_tcb_status: status(),
            tdx_module_tcb_date2: date(),
            tdx_module_tcb_status2: status(),
            attestation_module_tcb_date: date(),
            attestation_module_tcb_status: status(),
            tcb_evaluation_number: Some(17),
            attestation_module_tcb_evaluation_number: Some(17),
            ..Default::default()
        }
    }

    fn date_rule(reference: &str) -> serde_json::Value {
        serde_json::json!({"tcbDate": {"operation": "greater-or-equal", "reference": reference}})
    }

    #[test]
    fn test_global_policy_rejects_common_and_per_component_forms() {
        let common = serde_json::json!({"tcb": date_rule("2025-01-01T00:00:00Z")});
        for per_component in [
            serde_json::json!({"platform": date_rule("2025-01-01T00:00:00Z")}),
            serde_json::json!({"tdxModule": date_rule("2025-01-01T00:00:00Z")}),
            serde_json::json!({"attestationModule": date_rule("2025-01-01T00:00:00Z")}),
            serde_json::json!({"platform": {"tcbEvaluationDataNumber": {
                "operation": "greater-or-equal", "reference": 17}}}),
        ] {
            let mut both = common.clone();
            both.as_object_mut()
                .unwrap()
                .extend(per_component.as_object().unwrap().clone());
            let global: GlobalPolicy = serde_json::from_value(both.clone()).unwrap();
            assert!(matches!(global.validate(), Err(PolicyError::InvalidPolicy)));
            let value = component_value("2026-01-01T00:00:00Z");
            assert!(matches!(
                global.evaluate(&value, &value),
                Err(PolicyError::InvalidPolicy)
            ));

            let mut policy = serde_json::from_str::<PolicyData>(include_str!(
                "../../test/policy_v2/policy_data.json"
            ))
            .unwrap();
            assert!(policy.validate());
            policy.backward_policy =
                Some(serde_json::from_value(serde_json::json!([{ "global": both }])).unwrap());
            assert!(!policy.validate());

            let global: GlobalPolicy = serde_json::from_value(per_component).unwrap();
            global.validate().unwrap();
        }

        // FMSPC is not a TCB rule, so it can stay next to the common form.
        let global: GlobalPolicy = serde_json::from_value(serde_json::json!({
            "tcb": date_rule("2025-01-01T00:00:00Z"),
            "platform": {"fmspc": {"operation": "equal", "reference": "00C06F000000"}}
        }))
        .unwrap();
        global.validate().unwrap();
    }

    #[test]
    fn test_global_policy_rejects_unknown_component_fields() {
        for json in [
            r#"{"tdxmodule":{}}"#,
            r#"{"tdxModule":{"tcbEvaluationDataNumber":{"operation":"equal","reference":1}}}"#,
            r#"{"attestationModule":{"tcbDate2":{"operation":"equal","reference":"self"}}}"#,
            r#"{"platform":{"tcbdate":{"operation":"equal","reference":"self"}}}"#,
        ] {
            assert!(
                serde_json::from_str::<GlobalPolicy>(json).is_err(),
                "{}",
                json
            );
        }
    }

    #[test]
    fn test_per_component_policy_lets_components_advance_independently() {
        let global: GlobalPolicy = serde_json::from_value(serde_json::json!({
            "platform": date_rule("2025-01-01T00:00:00Z"),
            "tdxModule": date_rule("2025-06-01T00:00:00Z"),
            "attestationModule": date_rule("2024-01-01T00:00:00Z"),
        }))
        .unwrap();
        let reference = PolicyEvaluationInfo::default();

        let mut value = component_value("2025-02-01T00:00:00Z");
        value.tcb_date = Some("2024-02-01T00:00:00Z".to_string());
        value.tcb_date2 = value.tcb_date.clone();
        value.tdx_module_tcb_date = Some("2025-07-01T00:00:00Z".to_string());
        value.tdx_module_tcb_date2 = value.tdx_module_tcb_date.clone();
        value.attestation_module_tcb_date = Some("2024-02-01T00:00:00Z".to_string());
        global.evaluate(&value, &reference).unwrap();

        let reject = |change: fn(&mut PolicyEvaluationInfo)| {
            let mut value = value.clone();
            change(&mut value);
            assert!(matches!(
                global.evaluate(&value, &reference),
                Err(PolicyError::TcbEvaluation)
            ));
        };
        reject(|v| v.platform_tcb_date = Some("2024-12-31T00:00:00Z".to_string()));
        reject(|v| v.platform_tcb_date2 = Some("2024-12-31T00:00:00Z".to_string()));
        reject(|v| v.tdx_module_tcb_date = Some("2025-03-01T00:00:00Z".to_string()));
        reject(|v| v.tdx_module_tcb_date2 = Some("2025-03-01T00:00:00Z".to_string()));
        reject(|v| v.attestation_module_tcb_date = Some("2023-12-31T00:00:00Z".to_string()));
    }

    #[test]
    fn test_tdx_module_policy_rejects_outdated_module() {
        // Platform and attestation module are new, the TDX module is old.
        let mut value = component_value("2026-01-01T00:00:00Z");
        value.tdx_module_tcb_date = Some("2024-01-01T00:00:00Z".to_string());
        let reference = PolicyEvaluationInfo::default();

        let global: GlobalPolicy = serde_json::from_value(serde_json::json!({
            "platform": date_rule("2025-01-01T00:00:00Z"),
            "tdxModule": date_rule("2025-01-01T00:00:00Z"),
            "attestationModule": date_rule("2025-01-01T00:00:00Z"),
        }))
        .unwrap();
        assert!(matches!(
            global.evaluate(&value, &reference),
            Err(PolicyError::TcbEvaluation)
        ));

        value.tdx_module_tcb_date = Some("2026-01-01T00:00:00Z".to_string());
        global.evaluate(&value, &reference).unwrap();
    }

    #[test]
    fn test_per_component_policy_relative_reference() {
        let global: GlobalPolicy = serde_json::from_value(serde_json::json!({
            "platform": date_rule("self"),
            "tdxModule": date_rule("self"),
            "attestationModule": date_rule("self"),
        }))
        .unwrap();
        let reference = component_value("2025-01-01T00:00:00Z");
        global
            .evaluate(&component_value("2025-01-01T00:00:00Z"), &reference)
            .unwrap();

        // Each component is compared with the same local component.
        let mut value = component_value("2026-01-01T00:00:00Z");
        value.tdx_module_tcb_date2 = Some("2024-12-31T00:00:00Z".to_string());
        assert!(matches!(
            global.evaluate(&value, &reference),
            Err(PolicyError::TcbEvaluation)
        ));
    }

    #[test]
    fn test_component_status_policies() {
        let rule = |status| {
            serde_json::json!({
                "tcbStatusAccepted": {"operation": "allow-list", "reference": [status]}
            })
        };
        let reference = PolicyEvaluationInfo::default();
        let mut value = component_value("2025-01-01T00:00:00Z");
        value.tdx_module_tcb_status2 = Some("ConfigurationNeeded".to_string());

        let common: GlobalPolicy =
            serde_json::from_value(serde_json::json!({"tcb": rule("UpToDate")})).unwrap();
        assert!(common.evaluate(&value, &reference).is_err());
        let tdx_module: GlobalPolicy =
            serde_json::from_value(serde_json::json!({"tdxModule": rule("UpToDate")})).unwrap();
        assert!(tdx_module.evaluate(&value, &reference).is_err());
        let platform: GlobalPolicy =
            serde_json::from_value(serde_json::json!({"platform": rule("UpToDate")})).unwrap();
        platform.evaluate(&value, &reference).unwrap();
        let tdx_module: GlobalPolicy =
            serde_json::from_value(serde_json::json!({"tdxModule": rule("ConfigurationNeeded")}))
                .unwrap();
        tdx_module.evaluate(&value, &reference).unwrap();
    }

    #[test]
    fn test_component_tcb_evaluation_numbers() {
        let rule = serde_json::json!({
            "tcbEvaluationDataNumber": {"operation": "greater-or-equal", "reference": 17}
        });
        let reference = PolicyEvaluationInfo::default();
        let mut value = component_value("2025-01-01T00:00:00Z");
        value.attestation_module_tcb_evaluation_number = Some(16);

        let common: GlobalPolicy =
            serde_json::from_value(serde_json::json!({ "tcb": rule })).unwrap();
        assert!(common.evaluate(&value, &reference).is_err());
        let attestation_module: GlobalPolicy =
            serde_json::from_value(serde_json::json!({ "attestationModule": rule })).unwrap();
        assert!(attestation_module.evaluate(&value, &reference).is_err());
        let platform: GlobalPolicy =
            serde_json::from_value(serde_json::json!({ "platform": rule })).unwrap();
        platform.evaluate(&value, &reference).unwrap();
    }

    #[test]
    fn test_global_crl_policy_rejects_servtd_crl_floor() {
        let error = serde_json::from_str::<GlobalPolicy>(
            r#"{"crl":{"servtdCrlNum":{"operation":"greater-or-equal","reference":5}}}"#,
        )
        .unwrap_err();
        assert!(error.to_string().contains("unknown field `servtdCrlNum`"));
    }

    #[test]
    fn test_servtd_policy_rejects_flat_servtd_crl_floor() {
        let error = serde_json::from_str::<ServtdPolicy>(
            r#"{"migtdIdentity":{},"servtdCrlNum":{"operation":"greater-or-equal","reference":5}}"#,
        )
        .unwrap_err();
        assert!(error.to_string().contains("unknown field `servtdCrlNum`"));
    }

    #[test]
    fn test_servtd_crl_policy_rejects_global_crl_floor() {
        let error = serde_json::from_str::<ServtdPolicy>(
            r#"{"migtdIdentity":{},"crl":{"pckCrlNum":{"operation":"greater-or-equal","reference":5}}}"#,
        )
        .unwrap_err();
        assert!(error.to_string().contains("unknown field `pckCrlNum`"));
    }

    #[test]
    fn test_servtd_crl_floor_with_absolute_reference() {
        let policy = serde_json::from_str::<ServtdPolicy>(
            r#"{"migtdIdentity":{},"crl":{"servtdCrlNum":{"operation":"greater-or-equal","reference":5}}}"#,
        )
        .unwrap();
        let relative = PolicyEvaluationInfo::default();

        for (servtd_crl_num, allowed) in [
            (None, false),
            (Some(4), false),
            (Some(5), true),
            (Some(6), true),
        ] {
            let value = PolicyEvaluationInfo {
                servtd_crl_num,
                ..PolicyEvaluationInfo::default()
            };
            let result = policy.evaluate(&value, &relative);
            if allowed {
                assert!(result.is_ok(), "{:?}", result);
            } else {
                assert!(matches!(result, Err(PolicyError::CrlEvaluation)));
            }
        }
    }

    #[test]
    fn test_servtd_crl_floor_self_reference_requires_local_crl() {
        let policy = serde_json::from_str::<ServtdPolicy>(
            r#"{"migtdIdentity":{},"crl":{"servtdCrlNum":{"operation":"greater-or-equal","reference":"self"}}}"#,
        )
        .unwrap();
        let value = PolicyEvaluationInfo {
            servtd_crl_num: Some(5),
            ..PolicyEvaluationInfo::default()
        };

        assert!(matches!(
            policy.evaluate(&value, &PolicyEvaluationInfo::default()),
            Err(PolicyError::InvalidReference)
        ));
    }

    #[test]
    fn test_servtd_crl_floor_is_optional() {
        let policy = serde_json::from_str::<ServtdPolicy>(r#"{"migtdIdentity":{}}"#).unwrap();
        assert!(policy
            .evaluate(
                &PolicyEvaluationInfo::default(),
                &PolicyEvaluationInfo::default(),
            )
            .is_ok());
    }

    #[test]
    fn test_servtd_crl_floor_in_all_policy_blocks() {
        let block_json = r#"[
            {"global":{"crl":{
                "pckCrlNum":{"operation":"greater-or-equal","reference":5},
                "rootCaCrlNum":{"operation":"greater-or-equal","reference":5}
            }}},
            {"servtd":{
                "migtdIdentity":{},
                "crl":{
                    "servtdCrlNum":{"operation":"greater-or-equal","reference":"self"}
                }
            }}
        ]"#;
        let mut policy = serde_json::from_str::<PolicyData>(include_str!(
            "../../test/policy_v2/policy_data.json"
        ))
        .unwrap();
        for block in [
            &mut policy.policy,
            &mut policy.forward_policy,
            &mut policy.backward_policy,
        ] {
            *block = Some(serde_json::from_str(block_json).unwrap());
        }
        let relative = PolicyEvaluationInfo {
            servtd_crl_num: Some(5),
            ..PolicyEvaluationInfo::default()
        };

        for skip_global in [false, true] {
            for (servtd_crl_num, allowed) in [
                (None, false),
                (Some(4), false),
                (Some(5), true),
                (Some(6), true),
            ] {
                let value = PolicyEvaluationInfo {
                    servtd_crl_num,
                    pck_crl_num: if skip_global { None } else { Some(5) },
                    root_ca_crl_num: if skip_global { None } else { Some(5) },
                    migtd_tcb_status: Some("UpToDate".to_string()),
                    ..PolicyEvaluationInfo::default()
                };
                for result in [
                    policy.evaluate_policy_common(&value, &relative, skip_global),
                    policy.evaluate_policy_forward(&value, &relative, skip_global),
                    policy.evaluate_policy_backward(&value, &relative, skip_global),
                ] {
                    if allowed {
                        assert!(result.is_ok(), "{:?}", result);
                    } else {
                        assert!(matches!(result, Err(PolicyError::CrlEvaluation)));
                    }
                }
            }
        }
    }

    #[test]
    fn test_policy_tcb_date() {
        // Test with a value reference
        let tcb_date_policy = PolicyProperty {
            operation: "greater-or-equal".to_string(),
            reference: Reference::String("2025-01-01T00:00:00Z".to_string()),
        };
        assert!(tcb_date_policy
            .evaluate_string("2025-06-15T12:00:00Z", Some("2025-06-15T12:00:00Z"),)
            .unwrap());
        assert!(!tcb_date_policy
            .evaluate_string("2024-01-01T00:00:00Z", Some("2025-06-15T12:00:00Z"),)
            .unwrap());

        // Test with "self" reference
        let tcb_date_policy = PolicyProperty {
            operation: "greater-or-equal".to_string(),
            reference: Reference::String("self".to_string()),
        };
        assert!(tcb_date_policy
            .evaluate_string("2025-06-15T12:01:00Z", Some("2025-06-15T12:00:00Z"),)
            .unwrap());
        assert!(!tcb_date_policy
            .evaluate_string("2025-06-15T11:00:00Z", Some("2025-06-15T12:00:00Z"),)
            .unwrap());
    }

    #[test]
    fn test_policy_tcb_date_rejects_malformed_timestamps() {
        const VALID_TIMESTAMP: &str = "2025-06-15T12:00:00Z";
        const INVALID_TIMESTAMPS: [&str; 2] = ["2025-6-15T12:00:00Z", "2025-13-40T25:61:61Z"];

        let policy = PolicyProperty {
            operation: "greater-or-equal".to_string(),
            reference: Reference::String(VALID_TIMESTAMP.to_string()),
        };
        for value in INVALID_TIMESTAMPS {
            assert!(policy.evaluate_string(value, None).is_err());
        }

        for reference in INVALID_TIMESTAMPS {
            let policy = PolicyProperty {
                operation: "greater-or-equal".to_string(),
                reference: Reference::String(reference.to_string()),
            };
            assert!(policy.evaluate_string(VALID_TIMESTAMP, None).is_err());
        }
    }

    #[test]
    fn test_servtd_tcb_status_comparison() {
        assert!(ServtdTcbStatus::UpToDate == ServtdTcbStatus::OutOfDate);
        assert!(ServtdTcbStatus::UpToDate > ServtdTcbStatus::Revoked);
        assert!(ServtdTcbStatus::OutOfDate > ServtdTcbStatus::Revoked);
    }

    #[test]
    fn test_tcb_status_comparison() {
        assert!(TcbStatus::UpToDate == TcbStatus::OutOfDate);
        assert!(TcbStatus::UpToDate == TcbStatus::SWHardeningNeeded);
        assert!(TcbStatus::UpToDate > TcbStatus::ConfigurationNeeded);
        assert!(TcbStatus::UpToDate > TcbStatus::OutOfDateConfigurationNeeded);
        assert!(TcbStatus::UpToDate > TcbStatus::ConfigurationAndSWHardeningNeeded);
        assert!(TcbStatus::UpToDate > TcbStatus::Revoked);

        assert!(TcbStatus::ConfigurationNeeded < TcbStatus::SWHardeningNeeded);
        assert!(TcbStatus::ConfigurationNeeded < TcbStatus::OutOfDate);
        assert!(TcbStatus::ConfigurationNeeded == TcbStatus::ConfigurationAndSWHardeningNeeded);
        assert!(TcbStatus::ConfigurationNeeded == TcbStatus::OutOfDateConfigurationNeeded);
        assert!(TcbStatus::ConfigurationNeeded > TcbStatus::Revoked);
    }

    #[test]
    fn test_policy_tcb_status() {
        let assert_tcb_status_allowed =
            |policy: PolicyProperty,
             relative_reference: TcbStatus,
             allow_list: &[TcbStatus],
             deny_list: &[TcbStatus]| {
                for value in allow_list {
                    assert!(policy
                        .evaluate_tcb_status(*value, Some(relative_reference))
                        .unwrap());
                }
                for value in deny_list {
                    assert!(!policy
                        .evaluate_tcb_status(*value, Some(relative_reference))
                        .unwrap());
                }
            };

        let relative_reference = TcbStatus::UpToDate;
        // Test with an "allow-list" operation and "UpToDate" reference
        let tcb_status_policy = PolicyProperty {
            operation: "allow-list".to_string(),
            reference: Reference::StringList(vec!["UpToDate".to_string()]),
        };
        assert_tcb_status_allowed(
            tcb_status_policy,
            relative_reference,
            &[
                TcbStatus::UpToDate,
                TcbStatus::SWHardeningNeeded,
                TcbStatus::OutOfDate,
            ],
            &[
                TcbStatus::Revoked,
                TcbStatus::ConfigurationNeeded,
                TcbStatus::OutOfDateConfigurationNeeded,
                TcbStatus::ConfigurationAndSWHardeningNeeded,
            ],
        );

        // Test with an "allow-list" operation and "ConfigurationNeeded" reference
        let tcb_status_policy = PolicyProperty {
            operation: "allow-list".to_string(),
            reference: Reference::StringList(vec!["ConfigurationNeeded".to_string()]),
        };
        assert_tcb_status_allowed(
            tcb_status_policy,
            relative_reference,
            &[
                TcbStatus::UpToDate,
                TcbStatus::SWHardeningNeeded,
                TcbStatus::OutOfDate,
                TcbStatus::ConfigurationNeeded,
                TcbStatus::OutOfDateConfigurationNeeded,
                TcbStatus::ConfigurationAndSWHardeningNeeded,
            ],
            &[TcbStatus::Revoked],
        );

        // Test with an empty "deny-list" reference
        let tcb_status_policy = PolicyProperty {
            operation: "deny-list".to_string(),
            reference: Reference::StringList(vec![]),
        };
        assert_tcb_status_allowed(
            tcb_status_policy,
            relative_reference,
            &[
                TcbStatus::UpToDate,
                TcbStatus::SWHardeningNeeded,
                TcbStatus::OutOfDate,
            ],
            &[
                TcbStatus::Revoked,
                TcbStatus::ConfigurationNeeded,
                TcbStatus::OutOfDateConfigurationNeeded,
                TcbStatus::ConfigurationAndSWHardeningNeeded,
            ],
        );

        // Test with a "deny-list" reference that contains "OutOfDate"
        let tcb_status_policy = PolicyProperty {
            operation: "deny-list".to_string(),
            reference: Reference::StringList(vec!["OutOfDate".to_string()]),
        };
        assert_tcb_status_allowed(
            tcb_status_policy,
            relative_reference,
            &[
                TcbStatus::UpToDate,
                TcbStatus::SWHardeningNeeded,
                TcbStatus::OutOfDate,
            ],
            &[
                TcbStatus::Revoked,
                TcbStatus::ConfigurationNeeded,
                TcbStatus::OutOfDateConfigurationNeeded,
                TcbStatus::ConfigurationAndSWHardeningNeeded,
            ],
        );

        // Test with "greater-or-equal" operation and "ConfigurationNeeded" reference
        let relative_reference = TcbStatus::ConfigurationNeeded;
        let tcb_status_policy = PolicyProperty {
            operation: "greater-or-equal".to_string(),
            reference: Reference::String("self".to_string()),
        };
        assert_tcb_status_allowed(
            tcb_status_policy,
            relative_reference,
            &[
                TcbStatus::UpToDate,
                TcbStatus::SWHardeningNeeded,
                TcbStatus::OutOfDate,
                TcbStatus::ConfigurationNeeded,
                TcbStatus::OutOfDateConfigurationNeeded,
                TcbStatus::ConfigurationAndSWHardeningNeeded,
            ],
            &[TcbStatus::Revoked],
        );

        // Test with "equal" operation and "UpToDate" reference
        let tcb_status_policy = PolicyProperty {
            operation: "equal".to_string(),
            reference: Reference::String("UpToDate".to_string()),
        };
        assert_tcb_status_allowed(
            tcb_status_policy,
            relative_reference,
            &[
                TcbStatus::UpToDate,
                TcbStatus::SWHardeningNeeded,
                TcbStatus::OutOfDate,
            ],
            &[
                TcbStatus::Revoked,
                TcbStatus::ConfigurationNeeded,
                TcbStatus::OutOfDateConfigurationNeeded,
                TcbStatus::ConfigurationAndSWHardeningNeeded,
            ],
        );

        // Test with "equal" operation and "ConfigurationNeeded" reference
        let tcb_status_policy = PolicyProperty {
            operation: "equal".to_string(),
            reference: Reference::String("ConfigurationNeeded".to_string()),
        };
        assert_tcb_status_allowed(
            tcb_status_policy,
            relative_reference,
            &[
                TcbStatus::UpToDate,
                TcbStatus::SWHardeningNeeded,
                TcbStatus::OutOfDate,
                TcbStatus::ConfigurationNeeded,
                TcbStatus::OutOfDateConfigurationNeeded,
                TcbStatus::ConfigurationAndSWHardeningNeeded,
            ],
            &[TcbStatus::Revoked],
        );
    }

    #[test]
    fn test_policy_tcb_evaluation_number() {
        // Test with a value reference
        let tcb_evaluation_number_policy = PolicyProperty {
            operation: "greater-or-equal".to_string(),
            reference: Reference::Integer(5),
        };
        let relative_reference = u32::MAX;
        assert!(
            tcb_evaluation_number_policy
                .evaluate_integer(5, Some(relative_reference))
                .unwrap()
                && tcb_evaluation_number_policy
                    .evaluate_integer(10, Some(relative_reference))
                    .unwrap()
        );
        assert!(!tcb_evaluation_number_policy
            .evaluate_integer(4, Some(relative_reference))
            .unwrap());
    }

    #[test]
    fn test_absent_block_denies_revoked_platform() {
        // No block: still deny `Revoked` platform status.
        let value = PolicyEvaluationInfo {
            tcb_status: Some("Revoked".to_string()),
            migtd_isvsvn: Some(1),
            migtd_tcb_status: Some("UpToDate".to_string()),
            ..PolicyEvaluationInfo::default()
        };
        let relative = PolicyEvaluationInfo::default();

        // `skip_global = false` evaluates platform status.
        assert!(
            PolicyData::<'static>::evaluate_policy_block(None, &value, &relative, false).is_err()
        );
    }

    #[test]
    fn test_absent_block_denies_revoked_component_status() {
        let relative = PolicyEvaluationInfo::default();
        let revoked = || Some("Revoked".to_string());
        let setters: [fn(&mut PolicyEvaluationInfo, Option<String>); 4] = [
            |v, s| v.tcb_status2 = s,
            |v, s| v.tdx_module_tcb_status = s,
            |v, s| v.tdx_module_tcb_status2 = s,
            |v, s| v.attestation_module_tcb_status = s,
        ];
        for set in setters {
            let mut value = PolicyEvaluationInfo {
                tcb_status: Some("UpToDate".to_string()),
                ..PolicyEvaluationInfo::default()
            };
            set(&mut value, revoked());
            assert!(matches!(
                PolicyData::<'static>::evaluate_policy_block(None, &value, &relative, false),
                Err(PolicyError::TcbEvaluation)
            ));
            assert!(
                PolicyData::<'static>::evaluate_policy_block(None, &value, &relative, true).is_ok()
            );
        }
    }

    #[test]
    fn test_absent_block_denies_revoked_engine() {
        // No block: still deny `Revoked` engine status.
        let value = PolicyEvaluationInfo {
            migtd_isvsvn: Some(1),
            migtd_tcb_status: Some("Revoked".to_string()),
            ..PolicyEvaluationInfo::default()
        };
        let relative = PolicyEvaluationInfo::default();

        // Engine status is checked even with `skip_global = true`.
        assert!(
            PolicyData::<'static>::evaluate_policy_block(None, &value, &relative, true).is_err()
        );
    }

    #[test]
    fn test_absent_block_allows_non_revoked() {
        // No block: non-`Revoked` status is allowed.
        let value = PolicyEvaluationInfo {
            tcb_status: Some("UpToDate".to_string()),
            migtd_isvsvn: Some(1),
            migtd_tcb_status: Some("UpToDate".to_string()),
            ..PolicyEvaluationInfo::default()
        };
        let relative = PolicyEvaluationInfo::default();

        assert!(
            PolicyData::<'static>::evaluate_policy_block(None, &value, &relative, false).is_ok()
        );
    }

    #[test]
    fn test_skip_global_ignores_platform_status() {
        // In rebinding (`skip_global`), platform status is ignored.
        let value = PolicyEvaluationInfo {
            tcb_status: Some("Revoked".to_string()),
            migtd_isvsvn: Some(1),
            migtd_tcb_status: Some("UpToDate".to_string()),
            ..PolicyEvaluationInfo::default()
        };
        let relative = PolicyEvaluationInfo::default();

        assert!(
            PolicyData::<'static>::evaluate_policy_block(None, &value, &relative, true).is_ok()
        );
    }

    #[test]
    fn test_absent_block_allows_engine_without_identity_status() {
        let value = PolicyEvaluationInfo {
            tcb_status: Some("UpToDate".to_string()),
            ..PolicyEvaluationInfo::default()
        };
        let relative = PolicyEvaluationInfo::default();

        assert!(
            PolicyData::<'static>::evaluate_policy_block(None, &value, &relative, false).is_ok()
        );
        assert!(
            PolicyData::<'static>::evaluate_policy_block(None, &value, &relative, true).is_ok()
        );
    }

    #[test]
    fn test_servtd_rule_requires_endorsed_engine() {
        let block = vec![PolicyTypes::Servtd(
            serde_json::from_str(
                r#"{"migtdIdentity":{"isvsvn":{"operation":"greater-or-equal","reference":1}}}"#,
            )
            .unwrap(),
        )];
        let value = PolicyEvaluationInfo::default();
        let relative = PolicyEvaluationInfo::default();

        assert!(PolicyData::<'static>::evaluate_policy_block(
            Some(&block),
            &value,
            &relative,
            false
        )
        .is_err());
    }
}
