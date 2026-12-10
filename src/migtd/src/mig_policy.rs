// Copyright (c) 2022 Intel Corporation
//
// SPDX-License-Identifier: BSD-2-Clause-Patent

use crypto::SHA384_DIGEST_SIZE;
pub use policy::{PolicyError, Report, REPORT_DATA_SIZE};

#[cfg(not(feature = "policy_v2"))]
pub use v1::*;

#[cfg(not(feature = "policy_v2"))]
mod v1 {
    use policy::verify_policy;

    use super::{get_rtmrs_from_suppl_data, PolicyError};
    use crate::{
        config::get_policy,
        event_log::{get_event_log, parse_events, verify_event_log},
    };

    pub fn authenticate_policy(
        is_src: bool,
        verified_report_local: &[u8],
        verified_report_peer: &[u8],
        event_log_peer: &[u8],
    ) -> Result<(), PolicyError> {
        let event_log = if let Some(event_log) = get_event_log() {
            event_log
        } else {
            return Err(PolicyError::InvalidEventLog);
        };

        let policy = if let Some(policy) = get_policy() {
            policy
        } else {
            return Err(PolicyError::InvalidParameter);
        };

        verify_event_log(
            event_log_peer,
            &get_rtmrs_from_suppl_data(verified_report_peer)?,
        )
        .map_err(|_| PolicyError::InvalidEventLog)?;
        let event_log = parse_events(event_log).ok_or(PolicyError::InvalidParameter)?;
        let event_log_peer = parse_events(event_log_peer).ok_or(PolicyError::InvalidParameter)?;

        verify_policy(
            is_src,
            policy,
            verified_report_local,
            &event_log,
            verified_report_peer,
            &event_log_peer,
        )
    }
}

#[cfg(feature = "policy_v2")]
pub use v2::*;

#[cfg(feature = "policy_v2")]
mod v2 {
    use alloc::ffi::CString;
    use alloc::{string::String, string::ToString, vec::Vec};
    use attestation::verify_quote_with_collaterals;
    use crypto::{crl::get_crl_number, hash::digest_sha384, pem_cert_to_der, SHA384_DIGEST_SIZE};
    use lazy_static::lazy_static;
    use policy::*;
    use ring::rand::{SecureRandom, SystemRandom};
    use spin::Once;
    use tdx_tdcall::tdreport::{tdcall_verify_report, TdInfo, TdxReport};

    use crate::event_log::{parse_events, verify_event_log};
    use crate::mig_policy::get_rtmrs_from_suppl_data;
    use crate::migration::pre_session_data::LogErr;
    use crate::migration::servtd_ext::ServtdExt;

    /// Compute the `SERVTD_INFO_HASH` of the TD described by a `TdInfo`
    /// returned by `TDG.MR.REPORT`, after the fields selected by `servtd_attr`
    /// are replaced by 0. This is the lookup key stored in the TCB mapping.
    fn servtd_info_hash_from_td_info(
        td: &TdInfo,
        servtd_attr: u64,
    ) -> Result<[u8; SHA384_DIGEST_SIZE], PolicyError> {
        policy::compute_servtd_info_hash_from_fields(
            &td.attributes,
            &td.xfam,
            &td.mrtd,
            &td.mrconfig_id,
            &td.mrowner,
            &td.mrownerconfig,
            &td.rtmr0,
            &td.rtmr1,
            &td.rtmr2,
            &td.rtmr3,
            servtd_attr,
        )
    }

    lazy_static! {
        pub static ref VERIFIED_POLICY: Once<VerifiedPolicy<'static>> = Once::new();
    }

    /// Initialize the global verified policy once
    pub fn init_policy(
        policy_json: &'static [u8],
        signer_anchor_source: &[u8],
        json_mapping: Option<(&[u8], &[u8])>,
    ) -> Result<String, PolicyError> {
        let raw = RawPolicyData::deserialize_from_json(policy_json)?;

        // Get the root CA from collaterals and set it for quote verification
        let mut verified_policy = raw.verify(signer_anchor_source)?;

        #[cfg(not(feature = "servtd_corim"))]
        {
            let (mapping, mapping_chain) =
                json_mapping.ok_or(PolicyError::InvalidServtdTcbMapping)?;
            verified_policy.attach_verified_json_mapping(mapping, mapping_chain)?;
            verified_policy
                .verify_signer_chains_not_revoked(verified_policy.servtd_crl.as_bytes())?;
        }
        #[cfg(feature = "servtd_corim")]
        if json_mapping.is_some() {
            return Err(PolicyError::InvalidServtdTcbMapping);
        }

        // Attach the optional CoRIM hash endorsement enrolled in the CFV. Its
        // COSE signer chain must reproduce the RTMR1 anchor enrolled directly
        // or derived from the CFV PEM. A different root DER, full Subject DN DER,
        // or signer EKU fails closed. The CoRIM is NOT measured
        // (`config::get_servtd_corim` is never read by `do_measurements`), so
        // enrolling it does not change the ServTD/`tdinfo_hash`.
        // MigTD has no trusted wall clock. `decode_signed` rejects CWT
        // `nbf`/`exp`; zero is used only for inner CoRIM validity validation.
        #[cfg(feature = "servtd_corim")]
        {
            let cose =
                crate::config::get_servtd_corim().ok_or(PolicyError::InvalidServtdTcbMapping)?;
            let anchor = resolve_signer_anchor(signer_anchor_source)?;
            let corim = ServtdCorim::decode_signed(cose, 0, &anchor)?;
            verified_policy.set_servtd_corim(corim);
            log::info!("Loaded signed ServTD CoRIM endorsement");
            verified_policy
                .verify_signer_chains_not_revoked(verified_policy.servtd_crl.as_bytes())?;
        }

        let root_ca_der = pem_cert_to_der(verified_policy.get_collaterals().root_ca.as_bytes())
            .map_err(|_| PolicyError::InvalidCollateral)?;
        attestation::root_ca::set_ca(root_ca_der.as_ref())
            .map_err(|_| PolicyError::InvalidCollateral)?;

        VERIFIED_POLICY
            .try_call_once(|| Ok(verified_policy))
            .map(|p| p.get_version().to_string())
    }

    /// Verified local evidence kept within one exchange by its callers and consumed once.
    pub(crate) struct LocalTcbEvidence {
        fmspc: [u8; 6],
        supplemental_data: Vec<u8>,
    }

    impl LocalTcbEvidence {
        fn into_evaluation_info(
            self,
            policy: &VerifiedPolicy,
        ) -> Result<PolicyEvaluationInfo, PolicyError> {
            setup_evaluation_data(
                self.fmspc,
                &self.supplemental_data,
                policy,
                policy.get_collaterals(),
                crate::migration::servtd_ext::EXPECTED_SERVTD_ATTR,
            )
        }
    }

    /// The caller must supply the TDREPORT generated locally for this quote request,
    /// never a peer-provided report.
    #[cfg(not(feature = "test_disable_ra_and_accept_all"))]
    pub(crate) fn verify_local_tcb_evidence(
        quote: &[u8],
        report: &[u8],
    ) -> Result<LocalTcbEvidence, PolicyError> {
        let policy = get_verified_policy().ok_or(PolicyError::InvalidParameter)?;
        let (fmspc, supplemental_data) = verify_quote(quote, policy.get_collaterals())?;
        crate::quote::verify_local_report(&supplemental_data, report)
            .map_err(|_| PolicyError::QuoteVerification)?;
        Ok(LocalTcbEvidence {
            fmspc,
            supplemental_data,
        })
    }

    fn local_reference_report_data() -> Result<[u8; 64], PolicyError> {
        let mut report_data = [0u8; 64];
        SystemRandom::new()
            .fill(&mut report_data)
            .map_err(|_| PolicyError::Crypto)?;
        Ok(report_data)
    }

    /// Generate a fresh local TCB evaluation info on demand by creating a
    /// quote and verifying it against the policy collaterals.
    pub fn get_local_tcb_evaluation_info() -> Result<PolicyEvaluationInfo, PolicyError> {
        let policy = get_verified_policy().ok_or(PolicyError::InvalidParameter)?;
        let report_data = local_reference_report_data()?;
        let (quote, report) =
            crate::quote::get_quote_with_retry(&report_data).map_err(|err| match err {
                crate::quote::QuoteError::ReportGenerationFailed => PolicyError::GetTdxReport,
                _ => PolicyError::QuoteGeneration,
            })?;
        let (fmspc, suppl_data) = verify_quote(&quote, policy.get_collaterals())?;
        crate::quote::verify_local_report(&suppl_data, &report)
            .map_err(|_| PolicyError::QuoteVerification)?;
        setup_evaluation_data(
            fmspc,
            &suppl_data,
            policy,
            policy.get_collaterals(),
            crate::migration::servtd_ext::EXPECTED_SERVTD_ATTR,
        )
    }

    fn local_reference(
        evidence: Option<LocalTcbEvidence>,
    ) -> Result<PolicyEvaluationInfo, PolicyError> {
        match evidence {
            Some(evidence) => {
                let policy = get_verified_policy().ok_or(PolicyError::InvalidParameter)?;
                evidence.into_evaluation_info(policy)
            }
            None => get_local_tcb_evaluation_info(),
        }
    }

    /// Get reference to the global verified policy
    /// Returns None if the policy hasn't been initialized yet
    pub fn get_verified_policy() -> Option<&'static VerifiedPolicy<'static>> {
        VERIFIED_POLICY.get()
    }

    pub fn authenticate_remote(
        is_src: bool,
        quote_peer: &[u8],
        policy_peer: &[u8],
        event_log_peer: &[u8],
        servtd_ext_peer: &[u8],
    ) -> Result<Vec<u8>, PolicyError> {
        authenticate_remote_with_evidence(
            is_src,
            quote_peer,
            policy_peer,
            event_log_peer,
            servtd_ext_peer,
            None,
        )
    }

    pub(crate) fn authenticate_remote_with_evidence(
        is_src: bool,
        quote_peer: &[u8],
        policy_peer: &[u8],
        event_log_peer: &[u8],
        servtd_ext_peer: &[u8],
        local_evidence: Option<LocalTcbEvidence>,
    ) -> Result<Vec<u8>, PolicyError> {
        let peer = crate::migration::pre_session_data::decode_peer_data(policy_peer)
            .ok_or(PolicyError::InvalidParameter)?;
        if is_src {
            authenticate_migration_dest(
                quote_peer,
                event_log_peer,
                peer.policy,
                peer.issuer_chain,
                peer.servtd_tcb_mapping,
                servtd_ext_peer,
                local_evidence,
            )
        } else {
            evaluate_migration_source(
                quote_peer,
                event_log_peer,
                peer.policy,
                peer.issuer_chain,
                peer.servtd_tcb_mapping,
                servtd_ext_peer,
                local_evidence,
            )
        }
    }

    fn authenticate_migration_dest(
        quote_dst: &[u8],
        event_log_dst: &[u8],
        mig_policy_dst: &[u8],
        policy_issuer_chain: &[u8],
        peer_servtd_corim: Option<&[u8]>,
        servtd_ext_dst: &[u8],
        local_evidence: Option<LocalTcbEvidence>,
    ) -> Result<Vec<u8>, PolicyError> {
        let servtd_attr_dst = peer_cur_servtd_attr(servtd_ext_dst)?;
        let (evaluation_data_dst, _verified_policy_dst, suppl_data) = authenticate_remote_common(
            quote_dst,
            event_log_dst,
            mig_policy_dst,
            policy_issuer_chain,
            peer_servtd_corim,
            servtd_attr_dst,
        )?;
        let relative_reference = local_reference(local_evidence)?;
        let policy = get_verified_policy().ok_or(PolicyError::InvalidParameter)?;

        policy.policy_data.evaluate_policy_common(
            &evaluation_data_dst,
            &relative_reference,
            false,
        )?;
        policy.policy_data.evaluate_policy_forward(
            &evaluation_data_dst,
            &relative_reference,
            false,
        )?;

        Ok(suppl_data)
    }

    fn evaluate_migration_source(
        quote_src: &[u8],
        event_log_src: &[u8],
        mig_policy_src: &[u8],
        policy_issuer_chain: &[u8],
        peer_servtd_corim: Option<&[u8]>,
        servtd_ext_src: &[u8],
        local_evidence: Option<LocalTcbEvidence>,
    ) -> Result<Vec<u8>, PolicyError> {
        let servtd_attr_src = peer_cur_servtd_attr(servtd_ext_src)?;
        let (evaluation_data_src, _verified_policy_src, suppl_data) = authenticate_remote_common(
            quote_src,
            event_log_src,
            mig_policy_src,
            policy_issuer_chain,
            peer_servtd_corim,
            servtd_attr_src,
        )?;
        let relative_reference = local_reference(local_evidence)?;
        let policy = get_verified_policy().ok_or(PolicyError::InvalidParameter)?;

        policy.policy_data.evaluate_policy_common(
            &evaluation_data_src,
            &relative_reference,
            false,
        )?;
        policy.policy_data.evaluate_policy_backward(
            &evaluation_data_src,
            &relative_reference,
            false,
        )?;

        Ok(suppl_data)
    }

    // Authenticate the migtd-new from migtd-old side
    pub fn authenticate_rebinding_new(
        tdreport_dst: &[u8],
        event_log_dst: &[u8],
        mig_policy_dst: &[u8],
        servtd_ext_dst: &[u8],
    ) -> Result<Vec<u8>, PolicyError> {
        let servtd_attr_dst = peer_cur_servtd_attr(servtd_ext_dst)?;
        let peer = crate::migration::pre_session_data::decode_peer_data(mig_policy_dst)
            .ok_or(PolicyError::InvalidParameter)?;
        let (evaluation_data_dst, _verified_policy_dst, tdx_report) =
            authenticate_rebinding_common(
                tdreport_dst,
                event_log_dst,
                peer.policy,
                peer.issuer_chain,
                peer.servtd_tcb_mapping,
                servtd_attr_dst,
            )?;
        let relative_reference = get_local_tcb_evaluation_info()?;
        let policy = get_verified_policy().ok_or(PolicyError::InvalidParameter)?;

        policy.policy_data.evaluate_policy_common(
            &evaluation_data_dst,
            &relative_reference,
            true,
        )?;
        policy.policy_data.evaluate_policy_forward(
            &evaluation_data_dst,
            &relative_reference,
            true,
        )?;

        Ok(tdx_report.as_bytes().to_vec())
    }

    // Authenticate the migtd-old from migtd-new side
    // The one-hash flow derives init identity from SERVTD_EXT.
    pub fn authenticate_rebinding_old(
        tdreport_src: &[u8],
        event_log_src: &[u8],
        mig_policy_src: &[u8],
        servtd_ext_src: &[u8],
    ) -> Result<Vec<u8>, PolicyError> {
        let servtd_attr_src = peer_cur_servtd_attr(servtd_ext_src)?;
        let peer = crate::migration::pre_session_data::decode_peer_data(mig_policy_src)
            .ok_or(PolicyError::InvalidParameter)?;
        // Verify quote src / event log src / policy src
        let (evaluation_data_src, verified_policy_src, tdx_report) = authenticate_rebinding_common(
            tdreport_src,
            event_log_src,
            peer.policy,
            peer.issuer_chain,
            peer.servtd_tcb_mapping,
            servtd_attr_src,
        )?;
        let policy = get_verified_policy().ok_or(PolicyError::InvalidParameter)?;

        let servtd_ext_src_obj =
            ServtdExt::read_from_bytes(servtd_ext_src).ok_or(PolicyError::InvalidParameter)?;
        verify_init_servtd_svn_order(
            &verified_policy_src,
            policy,
            &evaluation_data_src,
            &servtd_ext_src_obj,
        )?;

        let relative_reference = get_local_tcb_evaluation_info()?;
        evaluate_rebinding_old_policy(policy, &evaluation_data_src, &relative_reference)?;

        Ok(tdx_report.as_bytes().to_vec())
    }

    fn evaluate_rebinding_old_policy(
        policy: &VerifiedPolicy,
        value: &PolicyEvaluationInfo,
        relative_reference: &PolicyEvaluationInfo,
    ) -> Result<(), PolicyError> {
        policy
            .policy_data
            .evaluate_policy_common(value, relative_reference, true)?;
        policy
            .policy_data
            .evaluate_policy_backward(value, relative_reference, true)
    }

    fn authenticate_remote_common<'p>(
        quote: &[u8],
        event_log: &[u8],
        mig_policy: &'p [u8],
        policy_issuer_chain: &[u8],
        peer_servtd_corim: Option<&[u8]>,
        servtd_attr: u64,
    ) -> Result<(PolicyEvaluationInfo, VerifiedPolicy<'p>, Vec<u8>), PolicyError> {
        // Unit tests supply already-authenticated peer evidence at this boundary.
        #[cfg(test)]
        if let Some(peer) = evaluation_tests::AUTHENTICATED_PEER.with(|peer| peer.take()) {
            return Ok(peer);
        }

        let policy = get_verified_policy().ok_or(PolicyError::InvalidParameter)?;

        // 1. Verify quote & get supplemental data
        let (fmspc, suppl_data) = verify_quote(quote, policy.get_collaterals())
            .map_err(|_| PolicyError::QuoteVerification)?;

        // 2. Verify the signature of the provided policy and the integrity of the event log
        let verified_policy = verify_policy_and_event_log(
            event_log,
            mig_policy,
            policy_issuer_chain,
            peer_servtd_corim,
            &get_rtmrs_from_suppl_data(&suppl_data)?,
        )?;

        // 3. Get TCB evaluation info from the collaterals
        let evaluation_data = setup_evaluation_data(
            fmspc,
            &suppl_data,
            &verified_policy,
            policy.get_collaterals(),
            servtd_attr,
        )?;

        Ok((evaluation_data, verified_policy, suppl_data))
    }

    fn authenticate_rebinding_common<'p>(
        tdreport: &[u8],
        event_log: &[u8],
        mig_policy: &'p [u8],
        policy_issuer_chain: &[u8],
        peer_servtd_corim: Option<&[u8]>,
        servtd_attr: u64,
    ) -> Result<(PolicyEvaluationInfo, VerifiedPolicy<'p>, TdxReport), PolicyError> {
        // 1. Verify quote & get supplemental data
        let tdreport_verified = verify_tdreport(tdreport)?;

        // 2. Verify the signature of the provided policy and the integrity of the event log
        let verified_policy = verify_policy_and_event_log(
            event_log,
            mig_policy,
            policy_issuer_chain,
            peer_servtd_corim,
            &get_rtmrs_from_tdreport(&tdreport_verified)?,
        )?;

        // 3. Get TCB evaluation info from the collaterals
        let evaluation_data =
            setup_evaluation_data_with_tdreport(&tdreport_verified, &verified_policy, servtd_attr)?;

        Ok((evaluation_data, verified_policy, tdreport_verified))
    }

    fn resolve_init_servtd_svn(
        source_init_svn: Option<u16>,
        local_init_svn: Option<u16>,
    ) -> Result<u16, PolicyError> {
        match (source_init_svn, local_init_svn) {
            (Some(source), Some(local)) if source != local => Err(PolicyError::SvnMismatch),
            (Some(source), _) => Ok(source),
            (None, Some(local)) => Ok(local),
            (None, None) => Err(PolicyError::UnqualifiedMigTdInfo),
        }
    }

    /// Resolve the initial SVN from authenticated source and local mappings,
    /// while keeping the current SVN bound to authenticated source evidence.
    ///
    /// `INIT_ATTR` and `CUR_ATTR` shall be supported masks. Both initial lookups
    /// use `INIT_ATTR`. The current TDINFO was already looked up with `CUR_ATTR`
    /// when `source_evaluation` was built.
    fn verify_init_servtd_svn_order(
        source_policy: &VerifiedPolicy,
        local_policy: &VerifiedPolicy,
        source_evaluation: &PolicyEvaluationInfo,
        servtd_ext: &ServtdExt,
    ) -> Result<(), PolicyError> {
        let init_attr = u64::from_le_bytes(servtd_ext.init_attr);
        let cur_attr = u64::from_le_bytes(servtd_ext.cur_servtd_attr);
        if !policy::is_valid_servtd_attr(init_attr) || !policy::is_valid_servtd_attr(cur_attr) {
            return Err(PolicyError::UnqualifiedMigTdInfo);
        }
        let source_init_svn = source_policy
            .servtd_lookup_by_servtd_info_hash(&servtd_ext.init_servtd_info_hash, init_attr)
            .map(|lookup| lookup.isvsvn);
        let local_init_svn = local_policy
            .servtd_lookup_by_servtd_info_hash(&servtd_ext.init_servtd_info_hash, init_attr)
            .map(|lookup| lookup.isvsvn);
        let init_svn = resolve_init_servtd_svn(source_init_svn, local_init_svn)?;
        let current_svn = source_evaluation
            .migtd_isvsvn
            .ok_or(PolicyError::UnqualifiedMigTdInfo)?;

        if init_svn > current_svn {
            return Err(PolicyError::SvnMismatch);
        }
        Ok(())
    }

    /// `CUR_ATTR` of the peer from its `SERVTD_EXT`. It shall be a supported
    /// mask and selects the mapping entries the peer is looked up with.
    fn peer_cur_servtd_attr(servtd_ext: &[u8]) -> Result<u64, PolicyError> {
        let servtd_ext =
            ServtdExt::read_from_bytes(servtd_ext).ok_or(PolicyError::InvalidParameter)?;
        let cur_attr = u64::from_le_bytes(servtd_ext.cur_servtd_attr);
        if !policy::is_valid_servtd_attr(cur_attr) {
            return Err(PolicyError::UnqualifiedMigTdInfo);
        }
        Ok(cur_attr)
    }

    fn get_rtmrs_from_tdreport(
        td_report: &TdxReport,
    ) -> Result<[[u8; SHA384_DIGEST_SIZE]; 4], PolicyError> {
        let mut rtmrs = [[0u8; SHA384_DIGEST_SIZE]; 4];
        rtmrs[0].copy_from_slice(&td_report.td_info.rtmr0);
        rtmrs[1].copy_from_slice(&td_report.td_info.rtmr1);
        rtmrs[2].copy_from_slice(&td_report.td_info.rtmr2);
        rtmrs[3].copy_from_slice(&td_report.td_info.rtmr3);

        Ok(rtmrs)
    }

    /// Verify a peer's migration policy and event log, then validate peer cert chains.
    fn verify_policy_and_event_log<'p>(
        event_log: &[u8],
        mig_policy: &'p [u8],
        policy_issuer_chain: &[u8],
        peer_servtd_mapping: Option<&[u8]>,
        rtmrs: &[[u8; SHA384_DIGEST_SIZE]; 4],
    ) -> Result<VerifiedPolicy<'p>, PolicyError> {
        let unverified_policy = RawPolicyData::deserialize_from_json(mig_policy)?;

        // 1. Verify the event log integrity
        verify_event_log(event_log, rtmrs).map_err(|_| PolicyError::InvalidEventLog)?;

        let events = parse_events(event_log).ok_or(PolicyError::InvalidEventLog)?;
        check_policy_issuer_chain_integrity(policy_issuer_chain, &events)?;

        // 2. Verify the peer policy using its RTMR1-bound anchor source.
        let local_policy = get_verified_policy().ok_or(PolicyError::InvalidParameter)?;
        let local_servtd_crl = local_policy.servtd_crl.as_bytes();
        let mut verified_policy = unverified_policy
            .verify_with_authoritative_servtd_crl(policy_issuer_chain, local_servtd_crl)?;

        #[cfg(feature = "servtd_corim")]
        if let Some(peer_corim_cose) = peer_servtd_mapping {
            verified_policy
                .attach_verified_peer_servtd_corim(peer_corim_cose)
                .log_err("Peer servtd CoRIM verification")?;
        }
        #[cfg(not(feature = "servtd_corim"))]
        verified_policy
            .attach_verified_json_mapping(
                peer_servtd_mapping.ok_or(PolicyError::InvalidServtdTcbMapping)?,
                policy_issuer_chain,
            )
            .log_err("Peer JSON TCB mapping verification")?;

        // 3. Compare the peer's RTMR1 signer anchor (root certificate DER,
        //    full Subject DN DER, and dedicated EKU), not full chain PEM.
        //    CoRIM supports direct-anchor enrollment; standalone JSON mappings
        //    use the separately enrolled policy issuer PEM.
        if local_policy.signer_anchor != verified_policy.signer_anchor {
            return Err(PolicyError::PeerCertChainValidation);
        }

        // Cross-check JSON mapping chains as defense in depth; the anchor
        // already binds Subject DN and purpose. Absent on both sides
        // (CoRIM-only) is fine; one-sided fails.
        match (
            local_policy.servtd_tcb_mapping_issuer_chain.as_deref(),
            verified_policy.servtd_tcb_mapping_issuer_chain.as_deref(),
        ) {
            (Some(local_mc), Some(peer_mc)) => {
                crypto::validate_peer_cert_chain(local_mc.as_bytes(), peer_mc.as_bytes())
                    .log_err("Peer tcb mapping cert chain validation")
                    .map_err(|_| PolicyError::PeerCertChainValidation)?;
            }
            (None, None) => {}
            _ => return Err(PolicyError::PeerCertChainValidation),
        }

        // Likewise preserve Subject DN continuity for TD Identity signers
        // when both sides ship a chain. If exactly one side has it, the chains
        // do not match and it fails closed.
        match (
            local_policy.servtd_identity_issuer_chain.as_deref(),
            verified_policy.servtd_identity_issuer_chain.as_deref(),
        ) {
            (Some(local_identity_chain), Some(peer_identity_chain)) => {
                crypto::validate_peer_cert_chain(
                    local_identity_chain.as_bytes(),
                    peer_identity_chain.as_bytes(),
                )
                .log_err("Peer td identity cert chain validation")
                .map_err(|_| PolicyError::PeerCertChainValidation)?;
            }
            (None, None) => {}
            _ => return Err(PolicyError::PeerCertChainValidation),
        }

        verify_peer_signer_revocation(&verified_policy, local_policy)?;

        // 4. Check the integrity of the policy with its event log
        check_policy_integrity(mig_policy, &events)?;

        Ok(verified_policy)
    }

    fn verify_peer_signer_revocation(
        peer_policy: &VerifiedPolicy,
        local_policy: &VerifiedPolicy,
    ) -> Result<(), PolicyError> {
        peer_policy
            .verify_signer_chains_not_revoked(local_policy.servtd_crl.as_bytes())
            .log_err("Peer servtd signer revocation check")
    }

    fn verify_quote(
        quote: &[u8],
        collaterals: &Collaterals,
    ) -> Result<([u8; 6], Vec<u8>), PolicyError> {
        verify_migtd_servtd_hash(quote)?;
        let fmspc = get_fmspc_from_quote(quote)?;
        let collateral = get_collateral_with_fmspc(&fmspc, collaterals)?;
        let collateral_cstr = convert_collateral_to_cstring(&collateral)?;
        let suppl_data = verify_quote_with_collaterals(quote, collateral_cstr)
            .map_err(|_| PolicyError::QuoteVerification)?;

        Ok((fmspc, suppl_data))
    }

    fn verify_tdreport(tdreport: &[u8]) -> Result<TdxReport, PolicyError> {
        let tdx_report =
            TdxReport::read_from_bytes(tdreport).ok_or(PolicyError::InvalidTdReport)?;

        // Verify the REPORTMACSTRUCT
        tdcall_verify_report(tdx_report.report_mac.as_bytes())
            .map_err(|_| PolicyError::TdReportVerification)?;

        if tdx_report.td_info.servtd_hash != [0; SHA384_DIGEST_SIZE] {
            return Err(PolicyError::UnqualifiedMigTdInfo);
        }

        // Verify the TDINFO_STRUCT and TEE_TCB_INFO
        let tdinfo_hash = digest_sha384(tdx_report.td_info.as_bytes())
            .map_err(|_| PolicyError::HashCalculation)?;
        let tee_tcb_info_hash = digest_sha384(tdx_report.tee_tcb_info.as_bytes())
            .map_err(|_| PolicyError::HashCalculation)?;

        let mut validity = true;
        validity &= &tdx_report.report_mac.tee_tcb_info_hash == tee_tcb_info_hash.as_slice();
        validity &= tdx_report.report_mac.tee_info_hash != [0; 48];
        validity &= &tdx_report.report_mac.tee_info_hash == tdinfo_hash.as_slice();

        if !validity {
            return Err(PolicyError::InvalidTdReport);
        }
        Ok(tdx_report)
    }

    /// Extract the CRL number from the policy being evaluated. Local CRL
    /// authority is applied separately when checking signer revocation.
    fn servtd_crl_num_from_policy(policy: &VerifiedPolicy) -> Result<u32, PolicyError> {
        get_crl_number(policy.servtd_crl.as_bytes()).map_err(|_| PolicyError::InvalidCollateral)
    }

    fn setup_evaluation_data(
        fmspc: [u8; 6],
        suppl_data: &[u8],
        policy: &VerifiedPolicy,
        collaterals: &Collaterals,
        servtd_attr: u64,
    ) -> Result<PolicyEvaluationInfo, PolicyError> {
        let collateral = get_collateral_with_fmspc(&fmspc, collaterals)?;
        let tcb_evaluation_number = get_tcb_evaluation_number_from_collateral(&collateral)?;
        let attestation_module_tcb_evaluation_number =
            get_qe_identity_evaluation_number_from_collateral(&collateral)?;
        let report_value = Report::new(suppl_data)?;

        let migtd = policy
            .servtd_lookup_by_report(&report_value, servtd_attr)
            .ok_or(PolicyError::UnqualifiedMigTdInfo)?;
        if policy.requires_servtd_tcb_status() && migtd.tcb_status.is_none() {
            return Err(PolicyError::UnqualifiedMigTdInfo);
        }
        let pck_crl_num = get_crl_number(collaterals.pck_crl.as_bytes())
            .map_err(|_| PolicyError::InvalidCollateral)?;
        let root_ca_crl_num = get_crl_number(collaterals.root_ca_crl.as_bytes())
            .map_err(|_| PolicyError::InvalidCollateral)?;

        let mut info = PolicyEvaluationInfo {
            tcb_evaluation_number: Some(tcb_evaluation_number),
            attestation_module_tcb_evaluation_number: Some(
                attestation_module_tcb_evaluation_number,
            ),
            fmspc: Some(fmspc),
            migtd_isvsvn: Some(migtd.isvsvn),
            migtd_tcb_status: migtd.tcb_status,
            migtd_tcb_date: migtd.tcb_date,
            pck_crl_num: Some(pck_crl_num),
            root_ca_crl_num: Some(root_ca_crl_num),
            servtd_crl_num: Some(servtd_crl_num_from_policy(policy)?),
            ..Default::default()
        };
        set_tcb_from_suppl_data(suppl_data, &mut info)?;
        Ok(info)
    }

    fn setup_evaluation_data_with_tdreport(
        tdreport: &TdxReport,
        policy: &VerifiedPolicy,
        servtd_attr: u64,
    ) -> Result<PolicyEvaluationInfo, PolicyError> {
        // Rebinding authenticates this peer TDREPORT before reaching here.
        // Keep all evaluation fields bound to that report, including in
        // mock-quote builds, rather than substituting local test evidence.
        let servtd_info_hash = servtd_info_hash_from_td_info(&tdreport.td_info, servtd_attr)?;
        let migtd = policy
            .servtd_lookup_by_servtd_info_hash(&servtd_info_hash, servtd_attr)
            .ok_or(PolicyError::UnqualifiedMigTdInfo)?;
        if policy.requires_servtd_tcb_status() && migtd.tcb_status.is_none() {
            return Err(PolicyError::UnqualifiedMigTdInfo);
        }

        Ok(PolicyEvaluationInfo {
            tee_tcb_svn: Some(tdreport.tee_tcb_info.tee_tcb_svn),
            migtd_isvsvn: Some(migtd.isvsvn),
            migtd_tcb_status: migtd.tcb_status,
            migtd_tcb_date: migtd.tcb_date,
            servtd_crl_num: Some(servtd_crl_num_from_policy(policy)?),
            ..Default::default()
        })
    }

    fn set_tcb_from_suppl_data(
        suppl_data: &[u8],
        info: &mut PolicyEvaluationInfo,
    ) -> Result<(), PolicyError> {
        if suppl_data.len() < REPORT_DATA_SIZE {
            return Err(PolicyError::InvalidParameter);
        }

        let date = |range: core::ops::Range<usize>| {
            u64::from_le_bytes(suppl_data[range].try_into().unwrap())
        };
        let iso = |seconds| unix_to_iso8601(seconds).map(Some);
        let status = |range: core::ops::Range<usize>| {
            slice_to_string_null_terminated(&suppl_data[range]).map(Some)
        };

        let platform = date(Report::R_PLATFORM_TCB_DATE);
        let platform2 = date(Report::R_PLATFORM_TCB_DATE2);
        let tdx_module = date(Report::R_TDX_MODULE_TCB_DATE);
        let tdx_module2 = date(Report::R_TDX_MODULE_TCB_DATE2);
        let attestation_module = date(Report::R_ATTESTATION_MODULE_TCB_DATE);
        // Do not rely on the library including every component in the effective dates.
        let tcb_date = [platform, tdx_module, attestation_module]
            .into_iter()
            .fold(date(Report::R_TCB_DATE), u64::min);
        let tcb_date2 = [platform2, tdx_module2, attestation_module]
            .into_iter()
            .fold(date(Report::R_TCB_DATE2), u64::min);

        info.tcb_date = iso(tcb_date)?;
        // The platform status. Its 32-byte field cannot hold
        // ConfigurationAndSWHardeningNeeded, so the library writes
        // ERR_StatusNameTooLong instead. The combined status (R_TCB_STATUS) is
        // not evaluated: every component status is checked on its own.
        let platform_status = status(Report::R_PLATFORM_TCB_STATUS)?.map(|s| {
            if s == "ERR_StatusNameTooLong" {
                "ConfigurationAndSWHardeningNeeded".to_string()
            } else {
                s
            }
        });
        info.tcb_status = platform_status;
        info.tcb_date2 = iso(tcb_date2)?;
        info.tcb_status2 = status(Report::R_PLATFORM_TCB_STATUS2)?;
        info.platform_tcb_date = iso(platform)?;
        info.platform_tcb_date2 = iso(platform2)?;
        info.tdx_module_tcb_date = iso(tdx_module)?;
        info.tdx_module_tcb_status = status(Report::R_TDX_MODULE_TCB_STATUS)?;
        info.tdx_module_tcb_date2 = iso(tdx_module2)?;
        info.tdx_module_tcb_status2 = status(Report::R_TDX_MODULE_TCB_STATUS2)?;
        info.attestation_module_tcb_date = iso(attestation_module)?;
        info.attestation_module_tcb_status = status(Report::R_ATTESTATION_MODULE_TCB_STATUS)?;
        Ok(())
    }

    fn unix_to_iso8601(unix_timestamp: u64) -> Result<String, PolicyError> {
        jiff::Timestamp::from_second(unix_timestamp as i64)
            .map(|ts| ts.strftime("%Y-%m-%dT%H:%M:%SZ").to_string())
            .map_err(|_| PolicyError::InvalidParameter)
    }

    fn slice_to_string_null_terminated(slice: &[u8]) -> Result<String, PolicyError> {
        // Find the null terminator or use the entire slice
        let end_pos = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        let str_bytes = &slice[..end_pos];

        // Convert to String
        String::from_utf8(str_bytes.to_vec()).map_err(|_| PolicyError::InvalidParameter)
    }

    fn convert_collateral_to_cstring(
        collateral: &Collateral,
    ) -> Result<attestation::Collateral, PolicyError> {
        // Helper closure to convert &str to CString and map errors
        let cstring = |s: &str| -> Result<CString, PolicyError> {
            CString::new(s).map_err(|_| PolicyError::InvalidCollateral)
        };

        Ok(attestation::Collateral {
            major_version: collateral.major_version,
            minor_version: collateral.minor_version,
            tee_type: collateral.tee_type,
            pck_crl_issuer_chain: cstring(collateral.pck_crl_issuer_chain.as_str())?,
            root_ca_crl: cstring(collateral.root_ca_crl.as_str())?,
            pck_crl: cstring(collateral.pck_crl.as_str())?,
            tcb_info_issuer_chain: cstring(collateral.tcb_info_issuer_chain.as_str())?,
            tcb_info: cstring(collateral.tcb_info.as_str())?,
            qe_identity_issuer_chain: cstring(collateral.qe_identity_issuer_chain.as_str())?,
            qe_identity: cstring(collateral.qe_identity.as_str())?,
        })
    }

    /// Destination-side migration helper: authenticate the source MigTD and
    /// require its initial mapped SVN to be no newer than its current mapped
    /// SVN.
    ///
    /// Returns the verified supplemental data on success so the caller can
    /// reuse it for SPDM-level bindings (e.g., REPORTDATA / TH1).
    pub fn authenticate_migration_source(
        quote_src: &[u8],
        peer_data: &[u8],
        event_log_src: &[u8],
        servtd_ext_src: &[u8],
    ) -> Result<Vec<u8>, PolicyError> {
        authenticate_migration_source_with_evidence(
            quote_src,
            peer_data,
            event_log_src,
            servtd_ext_src,
            None,
        )
    }

    pub(crate) fn authenticate_migration_source_with_evidence(
        quote_src: &[u8],
        peer_data: &[u8],
        event_log_src: &[u8],
        servtd_ext_src: &[u8],
        local_evidence: Option<LocalTcbEvidence>,
    ) -> Result<Vec<u8>, PolicyError> {
        let servtd_attr_src = peer_cur_servtd_attr(servtd_ext_src)?;
        let peer = crate::migration::pre_session_data::decode_peer_data(peer_data)
            .ok_or(PolicyError::InvalidParameter)?;

        let (evaluation_data_src, verified_policy_src, suppl_data) = authenticate_remote_common(
            quote_src,
            event_log_src,
            peer.policy,
            peer.issuer_chain,
            peer.servtd_tcb_mapping,
            servtd_attr_src,
        )?;

        let relative_reference = local_reference(local_evidence)?;
        let policy = get_verified_policy().ok_or(PolicyError::InvalidParameter)?;

        // Existing migration-source policy checks (common + backward)
        policy.policy_data.evaluate_policy_common(
            &evaluation_data_src,
            &relative_reference,
            false,
        )?;
        policy.policy_data.evaluate_policy_backward(
            &evaluation_data_src,
            &relative_reference,
            false,
        )?;

        let servtd_ext =
            ServtdExt::read_from_bytes(servtd_ext_src).ok_or(PolicyError::InvalidParameter)?;
        verify_init_servtd_svn_order(
            &verified_policy_src,
            policy,
            &evaluation_data_src,
            &servtd_ext,
        )?;

        Ok(suppl_data)
    }

    #[test]
    fn test_unix_to_iso8601() {
        let timestamp = 1704067200; // Corresponds to 2024-01-01T00:00:00Z
        let iso_date = unix_to_iso8601(timestamp).unwrap();
        assert_eq!(iso_date, "2024-01-01T00:00:00Z");
    }

    #[cfg(test)]
    fn load_policy<'a>(input: &'a [u8], chain: &[u8]) -> VerifiedPolicy<'a> {
        load_policy_with_mapping(
            input,
            chain,
            include_bytes!("../../policy/test/policy_v2/tcb_mapping_signed.json"),
        )
    }

    #[cfg(test)]
    fn load_policy_with_mapping<'a>(
        input: &'a [u8],
        chain: &[u8],
        mapping: &[u8],
    ) -> VerifiedPolicy<'a> {
        let mut policy = RawPolicyData::deserialize_from_json(input)
            .unwrap()
            .verify(chain)
            .unwrap();
        policy.attach_verified_json_mapping(mapping, chain).unwrap();
        policy
            .verify_signer_chains_not_revoked(policy.servtd_crl.as_bytes())
            .unwrap();
        policy
    }

    #[cfg(test)]
    fn endorse_test_report(policy: &mut VerifiedPolicy, tdreport: &TdxReport) {
        policy.servtd_tcb_mapping.as_mut().unwrap().svn_mappings[0].td_measurements =
            Measurements::new_from_bytes(
                &servtd_info_hash_from_td_info(&tdreport.td_info, 0).unwrap(),
            );
    }

    #[cfg(test)]
    mod revocation_tests {
        use super::*;

        #[allow(dead_code)]
        mod fixtures {
            include!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../policy/test/policy_v2/revocation.rs"
            ));
        }

        #[test]
        fn peer_crl_number_is_not_replaced_by_local_crl_number() {
            let policy_input = |crl: &[u8]| {
                let mut policy = fixtures::policy_json(crl);
                let collateral = policy["policyData"]["servtdCollateral"]
                    .as_object_mut()
                    .unwrap();
                // Keep this CRL-number regression independent of optional identity lookup.
                collateral.remove("servtdIdentity");
                collateral.remove("servtdIdentityIssuerChain");
                serde_json::to_vec(&policy).unwrap()
            };
            let local_input = policy_input(fixtures::REVOKED_POLICY_CRL);
            let peer_input = policy_input(fixtures::EMPTY_CRL);
            let mut local = load_policy_with_mapping(
                &local_input,
                fixtures::ROTATED_POLICY_CHAIN,
                fixtures::SIGNED_MAPPING_ROTATED,
            );
            let mut peer = load_policy_with_mapping(
                &peer_input,
                fixtures::ROTATED_POLICY_CHAIN,
                fixtures::SIGNED_MAPPING_ROTATED,
            );
            verify_peer_signer_revocation(&peer, &local).unwrap();

            let tdreport =
                TdxReport::read_from_bytes(&[0; core::mem::size_of::<TdxReport>()]).unwrap();
            endorse_test_report(&mut peer, &tdreport);
            endorse_test_report(&mut local, &tdreport);
            let peer_data = setup_evaluation_data_with_tdreport(&tdreport, &peer, 0).unwrap();
            let local_data = setup_evaluation_data_with_tdreport(&tdreport, &local, 0).unwrap();
            assert_eq!(peer_data.servtd_crl_num, Some(7));
            assert_eq!(local_data.servtd_crl_num, Some(8));
        }

        #[test]
        fn peer_cannot_replace_local_revocations_with_its_own_crl() {
            let local_json = fixtures::policy_json(fixtures::REVOKED_POLICY_CRL);
            let local_input = serde_json::to_vec(&local_json).unwrap();
            let local = load_policy_with_mapping(
                &local_input,
                fixtures::ROTATED_POLICY_CHAIN,
                fixtures::SIGNED_MAPPING_ROTATED,
            );

            let peer_input =
                serde_json::to_vec(&fixtures::policy_json(fixtures::EMPTY_CRL)).unwrap();
            let peer = load_policy_with_mapping(
                &peer_input,
                fixtures::POLICY_CHAIN,
                fixtures::SIGNED_MAPPING,
            );
            crypto::validate_peer_cert_chain(
                local
                    .servtd_tcb_mapping_issuer_chain
                    .as_deref()
                    .unwrap()
                    .as_bytes(),
                peer.servtd_tcb_mapping_issuer_chain
                    .as_deref()
                    .unwrap()
                    .as_bytes(),
            )
            .unwrap();

            assert!(matches!(
                verify_peer_signer_revocation(&peer, &local),
                Err(PolicyError::SignerRevoked)
            ));
        }

        #[test]
        fn peer_revocation_accepts_empty_local_crl() {
            let peer_input =
                serde_json::to_vec(&fixtures::policy_json(fixtures::EMPTY_CRL)).unwrap();
            let peer = load_policy_with_mapping(
                &peer_input,
                fixtures::POLICY_CHAIN,
                fixtures::SIGNED_MAPPING,
            );

            let local_input =
                serde_json::to_vec(&fixtures::policy_json(fixtures::EMPTY_CRL)).unwrap();
            let local = load_policy_with_mapping(
                &local_input,
                fixtures::POLICY_CHAIN,
                fixtures::SIGNED_MAPPING,
            );
            verify_peer_signer_revocation(&peer, &local).unwrap();
        }

        #[test]
        fn peer_identity_must_use_the_local_crl_intermediate() {
            let local_input =
                serde_json::to_vec(&fixtures::policy_json(fixtures::EMPTY_CRL)).unwrap();
            let local = load_policy_with_mapping(
                &local_input,
                fixtures::POLICY_CHAIN,
                fixtures::SIGNED_MAPPING,
            );

            let mut peer_json = fixtures::policy_json(fixtures::ROOT_EMPTY_CRL);
            let collateral = &mut peer_json["policyData"]["servtdCollateral"];
            collateral["servtdIdentityIssuerChain"] =
                core::str::from_utf8(fixtures::IDENTITY_OTHER_ISSUER_CHAIN)
                    .unwrap()
                    .into();
            collateral["servtdIdentity"] =
                serde_json::from_slice(fixtures::SIGNED_IDENTITY_OTHER_ISSUER).unwrap();
            let peer_input = serde_json::to_vec(&peer_json).unwrap();
            crypto::validate_peer_cert_chain(
                local
                    .servtd_identity_issuer_chain
                    .as_deref()
                    .unwrap()
                    .as_bytes(),
                fixtures::IDENTITY_OTHER_ISSUER_CHAIN,
            )
            .unwrap();

            assert!(matches!(
                RawPolicyData::deserialize_from_json(&peer_input)
                    .unwrap()
                    .verify_with_authoritative_servtd_crl(
                        fixtures::POLICY_CHAIN,
                        local.servtd_crl.as_bytes(),
                    ),
                Err(PolicyError::SignerRevoked)
            ));
        }
    }

    #[cfg(test)]
    mod evaluation_tests {
        use super::*;

        #[test]
        fn independent_reference_rejects_evidence_from_another_request() {
            let first = local_reference_report_data().unwrap();
            let second = local_reference_report_data().unwrap();
            assert_ne!(first, second);

            let mut report =
                TdxReport::read_from_bytes(&[0; core::mem::size_of::<TdxReport>()]).unwrap();
            let mut supplemental_data = vec![0; attestation::TD_VERIFIED_REPORT_SIZE];
            supplemental_data[520..584].copy_from_slice(&first);
            report.report_mac.report_data = first;
            assert!(
                crate::quote::verify_local_report(&supplemental_data, report.as_bytes()).is_ok()
            );

            report.report_mac.report_data = second;
            assert!(matches!(
                crate::quote::verify_local_report(&supplemental_data, report.as_bytes()),
                Err(crate::quote::QuoteError::QuoteReportMismatch)
            ));
        }

        const ISSUER_CHAIN: &[u8] =
            include_bytes!("../../policy/test/policy_v2/cert_chain/policy_issuer_chain.pem");

        std::thread_local! {
            pub(super) static AUTHENTICATED_PEER: std::cell::RefCell<
                Option<(PolicyEvaluationInfo, VerifiedPolicy<'static>, Vec<u8>)>
            > = const { std::cell::RefCell::new(None) };
        }

        fn policy_json() -> serde_json::Value {
            let mut value: serde_json::Value = serde_json::from_slice(include_bytes!(
                "../../policy/test/policy_v2/policy_v2.json"
            ))
            .unwrap();
            let data = value["policyData"].as_object_mut().unwrap();
            data.insert(
                "policy".into(),
                serde_json::json!([{
                    "servtd": {
                        "migtdIdentity": {},
                        "crl": {
                            "servtdCrlNum": {
                                "operation": "greater-or-equal",
                                "reference": "self"
                            }
                        }
                    }
                }]),
            );
            data.remove("forwardPolicy");
            data.remove("backwardPolicy");
            let collateral = data["servtdCollateral"].as_object_mut().unwrap();
            collateral.remove("servtdIdentity");
            collateral.remove("servtdIdentityIssuerChain");
            value
        }

        fn rebinding_policy_input(
            common: serde_json::Value,
            backward: Option<serde_json::Value>,
        ) -> Vec<u8> {
            let mut value = policy_json();
            value["policyData"]["policy"] = common;
            if let Some(backward) = backward {
                value["policyData"]["backwardPolicy"] = backward;
            }
            serde_json::to_vec(&value).unwrap()
        }

        fn svn_policy(reference: serde_json::Value) -> serde_json::Value {
            serde_json::json!([{
                "servtd": {
                    "migtdIdentity": {
                        "isvsvn": {
                            "operation": "greater-or-equal",
                            "reference": reference
                        }
                    }
                }
            }])
        }

        const TCB_DATE_RANGES: [core::ops::Range<usize>; 7] = [
            Report::R_TCB_DATE,
            Report::R_PLATFORM_TCB_DATE,
            Report::R_ATTESTATION_MODULE_TCB_DATE,
            Report::R_TDX_MODULE_TCB_DATE,
            Report::R_PLATFORM_TCB_DATE2,
            Report::R_TDX_MODULE_TCB_DATE2,
            Report::R_TCB_DATE2,
        ];
        const TCB_STATUS_RANGES: [core::ops::Range<usize>; 6] = [
            Report::R_PLATFORM_TCB_STATUS,
            Report::R_ATTESTATION_MODULE_TCB_STATUS,
            Report::R_TDX_MODULE_TCB_STATUS,
            Report::R_PLATFORM_TCB_STATUS2,
            Report::R_TDX_MODULE_TCB_STATUS2,
            Report::R_TCB_STATUS,
        ];

        /// Supplemental data whose TCB dates are all `timestamp` and statuses `UpToDate`.
        pub(super) fn suppl_data_with_tcb(timestamp: u64) -> Vec<u8> {
            let mut data = vec![0; REPORT_DATA_SIZE];
            for range in TCB_DATE_RANGES {
                data[range].copy_from_slice(&timestamp.to_le_bytes());
            }
            let status = TcbStatus::UpToDate.as_str().as_bytes();
            for range in TCB_STATUS_RANGES {
                data[range.start..][..status.len()].copy_from_slice(status);
            }
            data
        }

        pub(super) fn set_date(data: &mut [u8], range: core::ops::Range<usize>, timestamp: u64) {
            data[range].copy_from_slice(&timestamp.to_le_bytes());
        }

        fn evaluation_results(
            policy: &VerifiedPolicy,
            tdreport: &TdxReport,
        ) -> [Result<PolicyEvaluationInfo, PolicyError>; 2] {
            let mut suppl_data = suppl_data_with_tcb(0);
            let td_info_range = Report::R_MIGTD_ATTR_TD.start..Report::R_MIGTD_RTMR3.end;
            let td_info_size = td_info_range.len();
            suppl_data[td_info_range].copy_from_slice(&tdreport.td_info.as_bytes()[..td_info_size]);
            assert_eq!(
                compute_tdinfo_hash_from_report(&Report::new(&suppl_data).unwrap()).unwrap(),
                servtd_info_hash_from_td_info(&tdreport.td_info, 0).unwrap()
            );

            [
                setup_evaluation_data(
                    [0x00, 0xC0, 0x6F, 0x00, 0x00, 0x00],
                    &suppl_data,
                    policy,
                    policy.get_collaterals(),
                    0,
                ),
                setup_evaluation_data_with_tdreport(tdreport, policy, 0),
            ]
        }

        #[test]
        fn migration_authentication_self_comparison_uses_local_evidence() {
            let mut value = policy_json();
            value["policyData"]["policy"] = serde_json::json!([{
                "global": {
                    "tcb": {
                        "tcbDate": {
                            "operation": "greater-or-equal",
                            "reference": "self"
                        }
                    }
                }
            }]);
            let input: &'static [u8] =
                Box::leak(serde_json::to_vec(&value).unwrap().into_boxed_slice());
            let tdreport =
                TdxReport::read_from_bytes(&[0; core::mem::size_of::<TdxReport>()]).unwrap();
            let policy = VERIFIED_POLICY.call_once(|| {
                let mut policy = load_policy(input, ISSUER_CHAIN);
                endorse_test_report(&mut policy, &tdreport);
                policy
            });
            let peer_data = crate::migration::pre_session_data::encode_peer_data(
                input,
                ISSUER_CHAIN,
                include_bytes!("../../policy/test/policy_v2/tcb_mapping_signed.json"),
            )
            .unwrap();
            let mut servtd_ext =
                ServtdExt::read_from_bytes(&[0; core::mem::size_of::<ServtdExt>()]).unwrap();
            servtd_ext.init_servtd_info_hash =
                servtd_info_hash_from_td_info(&tdreport.td_info, 0).unwrap();
            servtd_ext.cur_servtd_info_hash = servtd_ext.init_servtd_info_hash;
            let fmspc = [0, 0xC0, 0x6F, 0, 0, 0];
            let snapshot = suppl_data_with_tcb;
            let peer_snapshot = snapshot(1_735_689_600); // 2025-01-01

            for is_source in [true, false] {
                for (timestamp, accepted) in [
                    (1_704_067_200, true),  // 2024-01-01
                    (1_735_689_600, true),  // 2025-01-01
                    (1_767_225_600, false), // 2026-01-01
                ] {
                    let mut peer_policy = load_policy(input, ISSUER_CHAIN);
                    endorse_test_report(&mut peer_policy, &tdreport);
                    let peer_evaluation = setup_evaluation_data(
                        fmspc,
                        &peer_snapshot,
                        &peer_policy,
                        policy.get_collaterals(),
                        0,
                    )
                    .unwrap();
                    AUTHENTICATED_PEER.with(|peer| {
                        assert!(peer
                            .replace(Some((peer_evaluation, peer_policy, peer_snapshot.clone())))
                            .is_none());
                    });
                    let local_evidence = Some(LocalTcbEvidence {
                        fmspc,
                        supplemental_data: snapshot(timestamp),
                    });
                    let result = if is_source {
                        authenticate_remote_with_evidence(
                            true,
                            b"peer quote",
                            &peer_data,
                            &[],
                            servtd_ext.as_bytes(),
                            local_evidence,
                        )
                    } else {
                        authenticate_migration_source_with_evidence(
                            b"peer quote",
                            &peer_data,
                            &[],
                            servtd_ext.as_bytes(),
                            local_evidence,
                        )
                    };
                    assert!(AUTHENTICATED_PEER.with(|peer| peer.borrow().is_none()));
                    if accepted {
                        assert_eq!(result.unwrap(), peer_snapshot);
                    } else {
                        assert!(
                            matches!(result, Err(PolicyError::TcbEvaluation)),
                            "is_source={is_source}, timestamp={timestamp}: {result:?}"
                        );
                    }
                }
            }
        }

        const DATE_2024: u64 = 1_704_067_200; // 2024-01-01
        const DATE_2025: u64 = 1_735_689_600; // 2025-01-01
        const DATE_2026: u64 = 1_767_225_600; // 2026-01-01

        /// Evaluate a peer against the local reference under a common `global` rule.
        pub(super) fn evaluate_global_rule(
            global: serde_json::Value,
            peer: &[u8],
            local: &[u8],
        ) -> Result<(), PolicyError> {
            let mut value = policy_json();
            value["policyData"]["policy"] = serde_json::json!([{ "global": global }]);
            let input = serde_json::to_vec(&value).unwrap();
            let mut policy = load_policy(&input, ISSUER_CHAIN);
            let tdreport =
                TdxReport::read_from_bytes(&[0; core::mem::size_of::<TdxReport>()]).unwrap();
            endorse_test_report(&mut policy, &tdreport);
            let evaluate = |data: &[u8]| {
                setup_evaluation_data(
                    [0x00, 0xC0, 0x6F, 0x00, 0x00, 0x00],
                    data,
                    &policy,
                    policy.get_collaterals(),
                    0,
                )
            };
            let peer = evaluate(peer)?;
            let local = evaluate(local)?;
            policy
                .policy_data
                .evaluate_policy_common(&peer, &local, false)
        }

        fn tcb_date_rule(reference: &str) -> serde_json::Value {
            serde_json::json!({
                "tcb": {
                    "tcbDate": { "operation": "greater-or-equal", "reference": reference }
                }
            })
        }

        #[test]
        fn outdated_tdx_module_fails_tcb_date_bar() {
            let local = suppl_data_with_tcb(DATE_2026);
            let bar = serde_json::json!({
                "tcbDate": { "operation": "greater-or-equal", "reference": "2025-01-01T00:00:00Z" }
            });
            for rule in [
                tcb_date_rule("2025-01-01T00:00:00Z"),
                serde_json::json!({ "tdxModule": bar }),
            ] {
                // Platform and attestation module are newer than the bar, the TDX module is older.
                let mut peer = suppl_data_with_tcb(DATE_2026);
                set_date(&mut peer, Report::R_TDX_MODULE_TCB_DATE, DATE_2024);
                // Effective date without the TDX module, as reported by older libraries.
                assert!(matches!(
                    evaluate_global_rule(rule.clone(), &peer, &local),
                    Err(PolicyError::TcbEvaluation)
                ));
                set_date(&mut peer, Report::R_TCB_DATE, DATE_2024);
                assert!(matches!(
                    evaluate_global_rule(rule.clone(), &peer, &local),
                    Err(PolicyError::TcbEvaluation)
                ));
                set_date(&mut peer, Report::R_TDX_MODULE_TCB_DATE2, DATE_2024);
                set_date(&mut peer, Report::R_TCB_DATE2, DATE_2024);
                assert!(matches!(
                    evaluate_global_rule(rule.clone(), &peer, &local),
                    Err(PolicyError::TcbEvaluation)
                ));

                evaluate_global_rule(rule, &suppl_data_with_tcb(DATE_2026), &local).unwrap();
            }
        }

        #[test]
        fn tcb_date_bar_applies_to_svn2_absolute() {
            let local = suppl_data_with_tcb(DATE_2026);
            let rule = tcb_date_rule("2025-01-01T00:00:00Z");

            let mut peer = suppl_data_with_tcb(DATE_2026);
            set_date(&mut peer, Report::R_PLATFORM_TCB_DATE2, DATE_2024);
            assert!(matches!(
                evaluate_global_rule(rule.clone(), &peer, &local),
                Err(PolicyError::TcbEvaluation)
            ));
            set_date(&mut peer, Report::R_TCB_DATE2, DATE_2024);
            assert!(matches!(
                evaluate_global_rule(rule.clone(), &peer, &local),
                Err(PolicyError::TcbEvaluation)
            ));

            // A quote without TEE_TCB_SVN2 reports *2 equal to the base values.
            evaluate_global_rule(rule.clone(), &suppl_data_with_tcb(DATE_2025), &local).unwrap();
            assert!(matches!(
                evaluate_global_rule(rule, &suppl_data_with_tcb(DATE_2024), &local),
                Err(PolicyError::TcbEvaluation)
            ));
        }

        #[test]
        fn tcb_date_bar_applies_to_svn2_relative() {
            for reference in ["self", "init"] {
                let rule = tcb_date_rule(reference);
                let local = suppl_data_with_tcb(DATE_2025);

                let mut peer = suppl_data_with_tcb(DATE_2026);
                set_date(&mut peer, Report::R_TCB_DATE2, DATE_2024);
                set_date(&mut peer, Report::R_PLATFORM_TCB_DATE2, DATE_2024);
                assert!(matches!(
                    evaluate_global_rule(rule.clone(), &peer, &local),
                    Err(PolicyError::TcbEvaluation)
                ));

                // The peer's SVN2 date is compared with the local SVN2 date.
                let mut local2 = suppl_data_with_tcb(DATE_2025);
                set_date(
                    &mut local2,
                    Report::R_ATTESTATION_MODULE_TCB_DATE,
                    DATE_2026,
                );
                set_date(&mut local2, Report::R_TCB_DATE2, DATE_2026);
                set_date(&mut local2, Report::R_PLATFORM_TCB_DATE2, DATE_2026);
                set_date(&mut local2, Report::R_TDX_MODULE_TCB_DATE2, DATE_2026);
                let mut peer = suppl_data_with_tcb(DATE_2026);
                set_date(&mut peer, Report::R_TCB_DATE2, DATE_2025);
                assert!(matches!(
                    evaluate_global_rule(rule.clone(), &peer, &local2),
                    Err(PolicyError::TcbEvaluation)
                ));

                evaluate_global_rule(rule.clone(), &suppl_data_with_tcb(DATE_2025), &local)
                    .unwrap();
                assert!(matches!(
                    evaluate_global_rule(rule, &suppl_data_with_tcb(DATE_2024), &local),
                    Err(PolicyError::TcbEvaluation)
                ));
            }
        }

        #[test]
        fn tcb_status_policy_applies_to_svn2() {
            let rule = serde_json::json!({
                "tcb": {
                    "tcbStatusAccepted": { "operation": "allow-list", "reference": ["UpToDate"] }
                }
            });
            let local = suppl_data_with_tcb(DATE_2025);
            let mut peer = suppl_data_with_tcb(DATE_2025);
            let status = Report::R_PLATFORM_TCB_STATUS2;
            peer[status.clone()].fill(0);
            peer[status.start..][..19].copy_from_slice(b"ConfigurationNeeded");
            assert!(matches!(
                evaluate_global_rule(rule.clone(), &peer, &local),
                Err(PolicyError::TcbEvaluation)
            ));

            peer[status.clone()].fill(0);
            peer[status.start..][..9].copy_from_slice(b"OutOfDate");
            evaluate_global_rule(rule, &peer, &local).unwrap();
        }

        fn set_status(data: &mut [u8], range: core::ops::Range<usize>, status: &[u8]) {
            data[range.clone()].fill(0);
            data[range.start..][..status.len()].copy_from_slice(status);
        }

        #[test]
        fn overlong_platform_status_name_is_configuration_and_sw_hardening() {
            let rule = |accepted: &str| {
                serde_json::json!({
                    "tcb": {
                        "tcbStatusAccepted": { "operation": "allow-list", "reference": [accepted] }
                    }
                })
            };
            let local = suppl_data_with_tcb(DATE_2025);
            let mut peer = suppl_data_with_tcb(DATE_2025);
            set_status(
                &mut peer,
                Report::R_PLATFORM_TCB_STATUS,
                b"ERR_StatusNameTooLong",
            );
            // Accepted as a Configuration* status, which allow-list
            // "ConfigurationNeeded" covers.
            evaluate_global_rule(rule("ConfigurationNeeded"), &peer, &local).unwrap();
            assert!(matches!(
                evaluate_global_rule(rule("UpToDate"), &peer, &local),
                Err(PolicyError::TcbEvaluation)
            ));

            // Only the 32-byte platform status uses the token.
            let mut peer = suppl_data_with_tcb(DATE_2025);
            set_status(
                &mut peer,
                Report::R_TDX_MODULE_TCB_STATUS,
                b"ERR_StatusNameTooLong",
            );
            assert!(evaluate_global_rule(rule("ConfigurationNeeded"), &peer, &local).is_err());
        }

        #[test]
        fn combined_tcb_status_is_not_evaluated() {
            let rule = serde_json::json!({
                "tcb": {
                    "tcbStatusAccepted": { "operation": "allow-list", "reference": ["UpToDate"] }
                }
            });
            let local = suppl_data_with_tcb(DATE_2025);
            let mut peer = suppl_data_with_tcb(DATE_2025);
            set_status(
                &mut peer,
                Report::R_TCB_STATUS,
                b"TDRelaunchAdvisedConfigurationNeeded",
            );
            evaluate_global_rule(rule, &peer, &local).unwrap();
        }

        fn assert_unendorsed(policy: &VerifiedPolicy, tdreport: &TdxReport) {
            assert!(!policy.requires_servtd_tcb_status());
            let hash = servtd_info_hash_from_td_info(&tdreport.td_info, 0).unwrap();
            assert!(policy.servtd_lookup_by_tdinfo_hash(&hash).is_none());

            let crl_only = PolicyEvaluationInfo {
                servtd_crl_num: Some(servtd_crl_num_from_policy(policy).unwrap()),
                ..Default::default()
            };
            for skip_global in [false, true] {
                policy
                    .policy_data
                    .evaluate_policy_common(&crl_only, &crl_only, skip_global)
                    .unwrap();
                policy
                    .policy_data
                    .evaluate_policy_forward(&crl_only, &crl_only, skip_global)
                    .unwrap();
            }

            let results = evaluation_results(policy, tdreport);
            assert!(
                results
                    .iter()
                    .all(|result| matches!(result, Err(PolicyError::UnqualifiedMigTdInfo))),
                "{results:?}"
            );
        }

        #[test]
        fn evaluation_requires_a_mapping_without_identity() {
            let mut value = policy_json();
            let data = value["policyData"].as_object_mut().unwrap();
            let collateral = data.remove("servtdCollateral").unwrap();
            data.insert("servtdCrl".into(), collateral["servtdCrl"].clone());
            let input = serde_json::to_vec(&value).unwrap();
            let policy = load_policy(&input, ISSUER_CHAIN);
            let tdreport =
                TdxReport::read_from_bytes(&[0; core::mem::size_of::<TdxReport>()]).unwrap();
            assert_unendorsed(&policy, &tdreport);
        }

        #[test]
        fn evaluation_rejects_a_json_mapping_miss_without_identity() {
            let input = serde_json::to_vec(&policy_json()).unwrap();
            let policy = load_policy(&input, ISSUER_CHAIN);
            let tdreport =
                TdxReport::read_from_bytes(&[0; core::mem::size_of::<TdxReport>()]).unwrap();
            assert_unendorsed(&policy, &tdreport);
        }

        #[test]
        fn evaluation_accepts_an_endorsed_peer_without_identity() {
            let input = serde_json::to_vec(&policy_json()).unwrap();
            let mut policy = load_policy(&input, ISSUER_CHAIN);
            let tdreport =
                TdxReport::read_from_bytes(&[0; core::mem::size_of::<TdxReport>()]).unwrap();
            endorse_test_report(&mut policy, &tdreport);
            for result in evaluation_results(&policy, &tdreport) {
                let evaluation = result.unwrap();
                assert_eq!(evaluation.migtd_isvsvn, Some(1));
                assert!(evaluation.migtd_tcb_date.is_none());
                assert!(evaluation.migtd_tcb_status.is_none());
                policy
                    .policy_data
                    .evaluate_policy_common(&evaluation, &evaluation, false)
                    .unwrap();
            }
        }

        #[test]
        fn rebinding_old_enforces_common_svn_without_stricter_backward_policy() {
            for backward in [
                None,
                Some(serde_json::Value::Null),
                Some(serde_json::json!([])),
                Some(svn_policy(serde_json::json!(2))),
            ] {
                let input = rebinding_policy_input(svn_policy(serde_json::json!(4)), backward);
                let policy = load_policy(&input, ISSUER_CHAIN);
                let local = PolicyEvaluationInfo {
                    migtd_isvsvn: Some(5),
                    ..Default::default()
                };
                for svn in [3, 4, 5] {
                    let peer = PolicyEvaluationInfo {
                        migtd_isvsvn: Some(svn),
                        ..Default::default()
                    };
                    let result = evaluate_rebinding_old_policy(&policy, &peer, &local);
                    if svn < 4 {
                        assert!(
                            matches!(result, Err(PolicyError::SvnMismatch)),
                            "{result:?}"
                        );
                    } else {
                        result.unwrap();
                    }
                }
            }
        }

        #[test]
        fn rebinding_old_common_svn_uses_current_local_reference() {
            let input = rebinding_policy_input(svn_policy(serde_json::json!("self")), None);
            let policy = load_policy(&input, ISSUER_CHAIN);
            let local = PolicyEvaluationInfo {
                migtd_isvsvn: Some(5),
                ..Default::default()
            };
            for svn in [4, 5, 6] {
                let peer = PolicyEvaluationInfo {
                    migtd_isvsvn: Some(svn),
                    ..Default::default()
                };
                let result = evaluate_rebinding_old_policy(&policy, &peer, &local);
                if svn < 5 {
                    assert!(
                        matches!(result, Err(PolicyError::SvnMismatch)),
                        "{result:?}"
                    );
                } else {
                    result.unwrap();
                }
            }
        }

        #[test]
        fn rebinding_old_preserves_stricter_backward_svn_floor() {
            let input = rebinding_policy_input(
                svn_policy(serde_json::json!(4)),
                Some(svn_policy(serde_json::json!("self"))),
            );
            let policy = load_policy(&input, ISSUER_CHAIN);
            let local = PolicyEvaluationInfo {
                migtd_isvsvn: Some(5),
                ..Default::default()
            };
            for svn in [4, 5] {
                let peer = PolicyEvaluationInfo {
                    migtd_isvsvn: Some(svn),
                    ..Default::default()
                };
                let result = evaluate_rebinding_old_policy(&policy, &peer, &local);
                if svn < 5 {
                    assert!(
                        matches!(result, Err(PolicyError::SvnMismatch)),
                        "{result:?}"
                    );
                } else {
                    result.unwrap();
                }
            }
        }

        #[test]
        fn rebinding_old_enforces_common_crl_floor_without_backward_policy() {
            let input = rebinding_policy_input(
                serde_json::json!([{
                    "servtd": {
                        "migtdIdentity": {},
                        "crl": {
                            "servtdCrlNum": {
                                "operation": "greater-or-equal",
                                "reference": "self"
                            }
                        }
                    }
                }]),
                None,
            );
            let policy = load_policy(&input, ISSUER_CHAIN);
            let local = PolicyEvaluationInfo {
                servtd_crl_num: Some(7),
                ..Default::default()
            };
            for number in [None, Some(6), Some(7), Some(8)] {
                let peer = PolicyEvaluationInfo {
                    servtd_crl_num: number,
                    ..Default::default()
                };
                let result = evaluate_rebinding_old_policy(&policy, &peer, &local);
                if matches!(number, Some(number) if number >= 7) {
                    result.unwrap();
                } else {
                    assert!(
                        matches!(result, Err(PolicyError::CrlEvaluation)),
                        "{result:?}"
                    );
                }
            }
        }

        #[test]
        fn rebinding_old_keeps_global_checks_skipped() {
            let mut common = svn_policy(serde_json::json!(4));
            common.as_array_mut().unwrap().push(serde_json::json!({
                "global": {
                    "crl": {
                        "pckCrlNum": {
                            "operation": "greater-or-equal",
                            "reference": 1
                        }
                    }
                }
            }));
            let input = rebinding_policy_input(common, None);
            let policy = load_policy(&input, ISSUER_CHAIN);
            let peer = PolicyEvaluationInfo {
                migtd_isvsvn: Some(4),
                ..Default::default()
            };
            evaluate_rebinding_old_policy(&policy, &peer, &peer).unwrap();
        }

        #[cfg(feature = "servtd_corim")]
        mod corim {
            use super::*;

            mod quote_fixture {
                include!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../deps/td-shim-AzCVMEmu/tdx-mock-data/src/mock_quote_data.rs"
                ));
            }

            const COSE: &[u8] =
                include_bytes!("../../policy/test/policy_v2/corim/tcb_mapping.corim");
            const ANCHOR: &[u8] =
                include_bytes!("../../policy/test/policy_v2/corim/signer_anchor.bin");
            const CRL: &[u8] = include_bytes!("../../policy/test/policy_v2/corim/servtd.crl.pem");

            fn corim_policy_input() -> Vec<u8> {
                let mut value = policy_json();
                let data = value["policyData"].as_object_mut().unwrap();
                data.remove("servtdCollateral");
                data.insert(
                    "servtdCrl".into(),
                    core::str::from_utf8(CRL).unwrap().into(),
                );
                serde_json::to_vec(&value).unwrap()
            }

            fn load_corim_policy(input: &[u8]) -> VerifiedPolicy<'_> {
                let mut policy = RawPolicyData::deserialize_from_json(input)
                    .unwrap()
                    .verify(ANCHOR)
                    .unwrap();
                policy.attach_verified_peer_servtd_corim(COSE).unwrap();
                policy.verify_signer_chains_not_revoked(CRL).unwrap();
                policy
            }

            fn endorsed_tdreport() -> TdxReport {
                assert_eq!(&quote_fixture::QUOTE[..2], &[4, 0]);
                // The fixed v4 quote body shares the supplemental-data field offsets.
                let quote_body = &quote_fixture::QUOTE[48..];
                let td_info_range = Report::R_MIGTD_ATTR_TD.start..Report::R_MIGTD_RTMR3.end;
                let mut bytes = [0; core::mem::size_of::<TdxReport>()];
                let offset = core::mem::offset_of!(TdxReport, td_info);
                bytes[offset..offset + td_info_range.len()]
                    .copy_from_slice(&quote_body[td_info_range]);
                TdxReport::read_from_bytes(&bytes).unwrap()
            }

            #[test]
            fn signed_corim_miss_cannot_bypass_crl_only_policy() {
                let input = corim_policy_input();
                let policy = load_corim_policy(&input);
                let mut tdreport = endorsed_tdreport();
                let endorsed_hash = servtd_info_hash_from_td_info(&tdreport.td_info, 0).unwrap();
                assert!(policy
                    .servtd_lookup_by_tdinfo_hash(&endorsed_hash)
                    .is_some());

                tdreport.td_info.mrtd[0] ^= 1;
                assert_unendorsed(&policy, &tdreport);
            }

            #[test]
            fn signed_corim_hit_keeps_svn_without_identity() {
                let input = corim_policy_input();
                let policy = load_corim_policy(&input);
                assert!(!policy.requires_servtd_tcb_status());
                let tdreport = endorsed_tdreport();
                for result in evaluation_results(&policy, &tdreport) {
                    let evaluation = result.unwrap();
                    assert_eq!(evaluation.migtd_isvsvn, Some(1));
                    assert!(evaluation.migtd_tcb_date.is_none());
                    assert!(evaluation.migtd_tcb_status.is_none());
                    policy
                        .policy_data
                        .evaluate_policy_common(&evaluation, &evaluation, false)
                        .unwrap();
                }
            }
        }
    }

    #[cfg(test)]
    fn continuity_policy() -> VerifiedPolicy<'static> {
        continuity_policy_with_entries(&[(0x11, 0, 1), (0x22, 0, 2)])
    }

    /// Policy whose JSON mapping holds `(hash tag, servtd_attr, isvsvn)` entries.
    #[cfg(test)]
    fn continuity_policy_with_entries(entries: &[(u8, u64, u16)]) -> VerifiedPolicy<'static> {
        let input = include_bytes!("../../policy/test/policy_v2/policy_v2.json");
        let chain =
            include_bytes!("../../policy/test/policy_v2/cert_chain/policy_issuer_chain.pem");
        let mut policy = RawPolicyData::deserialize_from_json(input)
            .unwrap()
            .verify(chain)
            .unwrap();
        policy.servtd_identity = None;
        policy.servtd_identity_issuer_chain = None;
        policy.servtd_tcb_mapping = Some(TdTcbMapping {
            id: String::from("TEST"),
            version: 1,
            issue_date: String::new(),
            next_update: String::new(),
            svn_mappings: entries
                .iter()
                .map(|(tag, attr, isvsvn)| SvnMapping {
                    td_measurements: Measurements::new_with_attr(
                        &[*tag; SHA384_DIGEST_SIZE],
                        *attr,
                    ),
                    isvsvn: *isvsvn,
                })
                .collect(),
        });
        policy
    }

    #[cfg(test)]
    fn verify_continuity_order(
        policy: &VerifiedPolicy,
        init_hash: &[u8; SHA384_DIGEST_SIZE],
        init_attr: &[u8; 8],
        cur_hash: &[u8; SHA384_DIGEST_SIZE],
        cur_attr: &[u8; 8],
    ) -> Result<(), PolicyError> {
        let mut servtd_ext =
            ServtdExt::read_from_bytes(&[0; core::mem::size_of::<ServtdExt>()]).unwrap();
        servtd_ext.init_servtd_info_hash = *init_hash;
        servtd_ext.init_attr = *init_attr;
        servtd_ext.cur_servtd_info_hash = *cur_hash;
        servtd_ext.cur_servtd_attr = *cur_attr;
        let current =
            policy.servtd_lookup_by_servtd_info_hash(cur_hash, u64::from_le_bytes(*cur_attr));
        let evaluation = PolicyEvaluationInfo {
            migtd_isvsvn: current.as_ref().map(|entry| entry.isvsvn),
            ..Default::default()
        };
        verify_init_servtd_svn_order(policy, policy, &evaluation, &servtd_ext)
    }

    #[test]
    fn init_servtd_svn_must_not_exceed_current_svn() {
        let mapping = continuity_policy();
        assert!(
            verify_continuity_order(&mapping, &[0x11; 48], &[0; 8], &[0x22; 48], &[0; 8],).is_ok()
        );
        assert!(
            verify_continuity_order(&mapping, &[0x11; 48], &[0; 8], &[0x11; 48], &[0; 8],).is_ok()
        );
        assert!(matches!(
            verify_continuity_order(&mapping, &[0x22; 48], &[0; 8], &[0x11; 48], &[0; 8],),
            Err(PolicyError::SvnMismatch)
        ));
    }

    #[test]
    fn init_servtd_svn_lookup_misses_fail_closed() {
        let mapping = continuity_policy();
        assert!(matches!(
            verify_continuity_order(&mapping, &[0x33; 48], &[0; 8], &[0x22; 48], &[0; 8],),
            Err(PolicyError::UnqualifiedMigTdInfo)
        ));
        assert!(matches!(
            verify_continuity_order(&mapping, &[0x11; 48], &[0; 8], &[0x33; 48], &[0; 8],),
            Err(PolicyError::UnqualifiedMigTdInfo)
        ));
    }

    #[test]
    fn current_svn_comes_from_authenticated_report() {
        let mapping = continuity_policy();
        let mut servtd_ext =
            ServtdExt::read_from_bytes(&[0; core::mem::size_of::<ServtdExt>()]).unwrap();
        servtd_ext.init_servtd_info_hash = [0x22; SHA384_DIGEST_SIZE];
        servtd_ext.cur_servtd_info_hash = [0x22; SHA384_DIGEST_SIZE];
        let mut evaluation = PolicyEvaluationInfo {
            migtd_isvsvn: Some(1),
            ..Default::default()
        };

        assert!(matches!(
            verify_init_servtd_svn_order(&mapping, &mapping, &evaluation, &servtd_ext),
            Err(PolicyError::SvnMismatch)
        ));

        evaluation.migtd_isvsvn = Some(2);
        servtd_ext.cur_servtd_info_hash = [0x33; SHA384_DIGEST_SIZE];
        assert!(verify_init_servtd_svn_order(&mapping, &mapping, &evaluation, &servtd_ext).is_ok());
    }

    #[test]
    fn current_svn_requires_authenticated_evidence() {
        let mapping = continuity_policy();
        let mut servtd_ext =
            ServtdExt::read_from_bytes(&[0; core::mem::size_of::<ServtdExt>()]).unwrap();
        servtd_ext.init_servtd_info_hash = [0x11; SHA384_DIGEST_SIZE];
        servtd_ext.cur_servtd_info_hash = [0x22; SHA384_DIGEST_SIZE];

        assert!(matches!(
            verify_init_servtd_svn_order(
                &mapping,
                &mapping,
                &PolicyEvaluationInfo::default(),
                &servtd_ext,
            ),
            Err(PolicyError::UnqualifiedMigTdInfo)
        ));
    }

    #[test]
    fn init_svn_falls_back_to_authenticated_local_mapping() {
        let mask = policy::SERVTD_ATTR_IGNORE_MROWNER;
        let source = continuity_policy_with_entries(&[(0x22, 0, 2)]);
        let local = continuity_policy_with_entries(&[(0x11, mask, 1)]);
        let mut servtd_ext =
            ServtdExt::read_from_bytes(&[0; core::mem::size_of::<ServtdExt>()]).unwrap();
        servtd_ext.init_servtd_info_hash = [0x11; SHA384_DIGEST_SIZE];
        servtd_ext.init_attr = mask.to_le_bytes();
        let mut evaluation = PolicyEvaluationInfo {
            migtd_isvsvn: Some(2),
            ..Default::default()
        };
        assert!(verify_init_servtd_svn_order(&source, &local, &evaluation, &servtd_ext).is_ok());
        evaluation.migtd_isvsvn = Some(0);
        assert!(matches!(
            verify_init_servtd_svn_order(&source, &local, &evaluation, &servtd_ext),
            Err(PolicyError::SvnMismatch)
        ));
        evaluation.migtd_isvsvn = None;
        assert!(matches!(
            verify_init_servtd_svn_order(&source, &local, &evaluation, &servtd_ext),
            Err(PolicyError::UnqualifiedMigTdInfo)
        ));
        evaluation.migtd_isvsvn = Some(2);
        servtd_ext.init_attr = [0; 8];
        assert!(matches!(
            verify_init_servtd_svn_order(&source, &local, &evaluation, &servtd_ext),
            Err(PolicyError::UnqualifiedMigTdInfo)
        ));
    }

    #[test]
    fn conflicting_initial_hash_assignments_fail_closed() {
        let mask = policy::SERVTD_ATTR_IGNORE_MROWNER;
        let source = continuity_policy_with_entries(&[(0x11, mask, 1)]);
        let local = continuity_policy_with_entries(&[(0x11, mask, 2)]);
        let mut servtd_ext =
            ServtdExt::read_from_bytes(&[0; core::mem::size_of::<ServtdExt>()]).unwrap();
        servtd_ext.init_servtd_info_hash = [0x11; SHA384_DIGEST_SIZE];
        servtd_ext.init_attr = mask.to_le_bytes();
        let evaluation = PolicyEvaluationInfo {
            migtd_isvsvn: Some(2),
            ..Default::default()
        };
        assert!(matches!(
            verify_init_servtd_svn_order(&source, &local, &evaluation, &servtd_ext),
            Err(PolicyError::SvnMismatch)
        ));
        let local_other_attr = continuity_policy_with_entries(&[(0x11, 0, 2)]);
        assert!(
            verify_init_servtd_svn_order(&source, &local_other_attr, &evaluation, &servtd_ext)
                .is_ok()
        );
    }

    #[test]
    fn initial_hash_missing_from_both_mappings_fails_closed() {
        assert!(matches!(
            resolve_init_servtd_svn(None, None),
            Err(PolicyError::UnqualifiedMigTdInfo)
        ));
    }

    #[test]
    fn source_mapping_can_authorize_release_unknown_to_destination() {
        let source_mapping = continuity_policy();
        let mut destination_mapping = continuity_policy();
        destination_mapping.servtd_tcb_mapping = Some(TdTcbMapping {
            id: String::from("DESTINATION"),
            version: 1,
            issue_date: String::new(),
            next_update: String::new(),
            svn_mappings: [(0x11u8, 1u16), (0x33, 2)]
                .iter()
                .map(|(tag, isvsvn)| SvnMapping {
                    td_measurements: Measurements::new_from_bytes(&[*tag; SHA384_DIGEST_SIZE]),
                    isvsvn: *isvsvn,
                })
                .collect(),
        });

        assert!(verify_continuity_order(
            &source_mapping,
            &[0x11; 48],
            &[0; 8],
            &[0x22; 48],
            &[0; 8],
        )
        .is_ok());
        assert!(matches!(
            verify_continuity_order(
                &destination_mapping,
                &[0x11; 48],
                &[0; 8],
                &[0x22; 48],
                &[0; 8],
            ),
            Err(PolicyError::UnqualifiedMigTdInfo)
        ));
    }

    #[test]
    fn unsupported_servtd_attr_bits_are_rejected() {
        let mapping = continuity_policy();
        for bad in [1u64, 1 << 32, 1 << 42, 1 << 48, 1 << 63] {
            assert!(matches!(
                verify_continuity_order(
                    &mapping,
                    &[0x11; 48],
                    &bad.to_le_bytes(),
                    &[0x22; 48],
                    &[0; 8],
                ),
                Err(PolicyError::UnqualifiedMigTdInfo)
            ));
            assert!(matches!(
                verify_continuity_order(
                    &mapping,
                    &[0x11; 48],
                    &[0; 8],
                    &[0x22; 48],
                    &bad.to_le_bytes(),
                ),
                Err(PolicyError::UnqualifiedMigTdInfo)
            ));
        }
    }

    #[test]
    fn masked_servtd_attr_resolves_initial_and_current_entries() {
        let mask = policy::SERVTD_ATTR_IGNORE_MROWNER | policy::SERVTD_ATTR_IGNORE_MROWNERCONFIG;
        let mapping = continuity_policy_with_entries(&[(0x11, mask, 1), (0x22, mask, 2)]);
        let attr = mask.to_le_bytes();
        assert!(verify_continuity_order(&mapping, &[0x11; 48], &attr, &[0x22; 48], &attr).is_ok());
        assert!(matches!(
            verify_continuity_order(&mapping, &[0x22; 48], &attr, &[0x11; 48], &attr),
            Err(PolicyError::SvnMismatch)
        ));
    }

    #[test]
    fn initial_attr_must_match_the_mapping_entry() {
        let mask = policy::SERVTD_ATTR_IGNORE_MROWNER;
        let mapping = continuity_policy_with_entries(&[(0x11, mask, 1), (0x22, 0, 2)]);
        // The 0x11 entry was computed with `mask`; claiming attr 0 is a miss.
        assert!(matches!(
            verify_continuity_order(&mapping, &[0x11; 48], &[0; 8], &[0x22; 48], &[0; 8]),
            Err(PolicyError::UnqualifiedMigTdInfo)
        ));
        assert!(verify_continuity_order(
            &mapping,
            &[0x11; 48],
            &mask.to_le_bytes(),
            &[0x22; 48],
            &[0; 8],
        )
        .is_ok());
    }

    #[test]
    fn peer_cur_attr_comes_from_servtd_ext() {
        let mask = policy::SERVTD_ATTR_IGNORE_MROWNER;
        let mut servtd_ext =
            ServtdExt::read_from_bytes(&[0; core::mem::size_of::<ServtdExt>()]).unwrap();
        assert!(matches!(peer_cur_servtd_attr(servtd_ext.as_bytes()), Ok(0)));
        servtd_ext.cur_servtd_attr = mask.to_le_bytes();
        assert!(matches!(
            peer_cur_servtd_attr(servtd_ext.as_bytes()),
            Ok(attr) if attr == mask
        ));
        servtd_ext.cur_servtd_attr = (1u64 << 32).to_le_bytes();
        assert!(matches!(
            peer_cur_servtd_attr(servtd_ext.as_bytes()),
            Err(PolicyError::UnqualifiedMigTdInfo)
        ));
        assert!(matches!(
            peer_cur_servtd_attr(&[0; 8]),
            Err(PolicyError::InvalidParameter)
        ));
    }
}

fn get_rtmrs_from_suppl_data(
    suppl_data: &[u8],
) -> Result<[[u8; SHA384_DIGEST_SIZE]; 4], PolicyError> {
    if suppl_data.len() < REPORT_DATA_SIZE {
        return Err(PolicyError::InvalidParameter);
    }

    let mut rtmrs = [[0u8; SHA384_DIGEST_SIZE]; 4];
    rtmrs[0].copy_from_slice(&suppl_data[Report::R_MIGTD_RTMR0]);
    rtmrs[1].copy_from_slice(&suppl_data[Report::R_MIGTD_RTMR1]);
    rtmrs[2].copy_from_slice(&suppl_data[Report::R_MIGTD_RTMR2]);
    rtmrs[3].copy_from_slice(&suppl_data[Report::R_MIGTD_RTMR3]);

    Ok(rtmrs)
}
