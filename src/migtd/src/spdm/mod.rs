// Copyright (c) 2025 Intel Corporation
//
// SPDX-License-Identifier: BSD-2-Clause-Patent

#![cfg(feature = "spdm_attestation")]

#[cfg(all(feature = "main", feature = "policy_v2", feature = "vmcall-raw"))]
mod spdm_rebind;
mod spdm_req;
mod spdm_rsp;
mod spdm_vdm;
#[cfg(test)]
mod tests;
mod vmcall_msg;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use async_trait::async_trait;
use codec::Codec;
use codec::Reader;
use codec::Writer;
use log::error;
use spdmlib::common::{SpdmContext, SpdmDeviceIo};
use spdmlib::error::*;
use spdmlib::protocol::{SpdmDigestStruct, SPDM_MAX_HASH_SIZE};
use spin::Mutex;
use zeroize::Zeroize;
use zeroize::ZeroizeOnDrop;

use async_io::AsyncRead;
use async_io::AsyncWrite;
use crypto::hash::digest_sha384;
#[cfg(all(feature = "main", feature = "policy_v2", feature = "vmcall-raw"))]
pub use spdm_rebind::spdm_requester_rebind_old;
#[cfg(all(feature = "main", feature = "policy_v2", feature = "vmcall-raw"))]
pub use spdm_rebind::spdm_responder_rebind_new;
pub use spdm_req::spdm_requester;
pub use spdm_req::spdm_requester_transfer_msk;
pub use spdm_rsp::spdm_responder;
pub use spdm_rsp::spdm_responder_transfer_msk;

pub use spdm_vdm::*;

use crate::migration::MigrationResult;
use crate::migration::MigtdMigrationInformation;
use crate::spdm::vmcall_msg::VMCALL_SPDM_MESSAGE_HEADER_SIZE;

pub(crate) type SpdmDeviceIoArc<T> = Arc<Mutex<MigtdTransport<T>>>;

// Borrow the whole context so the exchange can keep using it while its session
// keys and raw application-buffer signing key are cleared on return or cancellation.
struct AppContextGuard<'a, T> {
    context: &'a mut T,
    common: fn(&mut T) -> &mut SpdmContext,
}

impl<T> Drop for AppContextGuard<'_, T> {
    fn drop(&mut self) {
        let common = (self.common)(self.context);
        teardown_sessions(common);
        common.app_context_data_buffer.zeroize();
    }
}

pub struct MigtdTransport<T: AsyncRead + AsyncWrite + Unpin + Send> {
    pub transport: T,
}

pub(crate) fn teardown_session(context: &mut SpdmContext, session_id: u32) {
    if let Some(session) = context.get_session_via_id(session_id) {
        session.teardown();
    }
}

pub(crate) fn teardown_sessions(context: &mut SpdmContext) {
    // FINISH clears last_session_id while the established session still holds keys.
    // Each context belongs to one exchange, so retire every slot before shutdown.
    for session in &mut context.session {
        session.teardown();
    }
}

#[async_trait]
impl<T: AsyncRead + AsyncWrite + Unpin + Send> SpdmDeviceIo for MigtdTransport<T> {
    async fn send(&mut self, buffer: Arc<&[u8]>) -> SpdmResult {
        let mut sent = 0;
        while sent < buffer.len() {
            match self.transport.write(&buffer[sent..]).await {
                Ok(len) => {
                    // Fail closed when the VMM-mediated transport reports
                    // success without progress to avoid an infinite loop.
                    if len == 0 {
                        log::error!("SPDM MigtdTransport::send: zero-length transport write\n");
                        return Err(SPDM_STATUS_SEND_FAIL);
                    }
                    sent += len;
                }
                // ConnectionAborted maps from VmcallRawError::VmmCanceled.
                // The SpdmDeviceIo trait cannot represent this error, so just
                // log and return the generic SPDM_STATUS_SEND_FAIL.
                Err(e) => {
                    if e.kind() == rust_std_stub::io::ErrorKind::ConnectionAborted {
                        log::warn!("VMM canceled migration session during SPDM send\n");
                    }
                    return Err(SPDM_STATUS_SEND_FAIL);
                }
            }
        }
        Ok(())
    }

    async fn receive(
        &mut self,
        buffer: Arc<Mutex<&mut [u8]>>,
        _timeout: usize,
    ) -> Result<usize, usize> {
        let mut buffer = buffer.lock();
        if buffer.len() < VMCALL_SPDM_MESSAGE_HEADER_SIZE {
            return Err(0_usize);
        }

        let mut recvd = 0;
        while recvd < VMCALL_SPDM_MESSAGE_HEADER_SIZE {
            let n = self
                .transport
                .read(&mut buffer[recvd..VMCALL_SPDM_MESSAGE_HEADER_SIZE])
                .await
                // ConnectionAborted maps from VmcallRawError::VmmCanceled.
                // The SpdmDeviceIo trait cannot represent this error, so just
                // log and return the generic receive error.
                .map_err(|e| {
                    if e.kind() == rust_std_stub::io::ErrorKind::ConnectionAborted {
                        log::warn!("VMM canceled migration session during SPDM receive\n");
                    }
                    0_usize
                })?;
            // Fail closed when the transport reports success without progress.
            if n == 0 {
                log::error!("SPDM MigtdTransport::receive header: zero-length transport read\n");
                return Err(0_usize);
            }
            recvd += n;
        }

        let mut reader = Reader::init(&buffer);
        let vmcall_msg_header =
            vmcall_msg::VmCallMessageHeader::read(&mut reader).ok_or(0_usize)?;
        let payload_size = vmcall_msg_header.length as usize;

        if payload_size > buffer.len().saturating_sub(VMCALL_SPDM_MESSAGE_HEADER_SIZE) {
            return Err(0_usize);
        }

        let total = payload_size + VMCALL_SPDM_MESSAGE_HEADER_SIZE;
        while recvd < total {
            let n = self
                .transport
                .read(&mut buffer[recvd..total])
                .await
                .map_err(|e| {
                    if e.kind() == rust_std_stub::io::ErrorKind::ConnectionAborted {
                        log::warn!("VMM canceled migration session during SPDM receive\n");
                    }
                    0_usize
                })?;
            // Fail closed when the transport reports success without progress.
            if n == 0 {
                log::error!("SPDM MigtdTransport::receive payload: zero-length transport read\n");
                return Err(0_usize);
            }
            recvd += n;
        }

        Ok(total)
    }

    async fn flush_all(&mut self) -> SpdmResult {
        Ok(())
    }
}

pub(crate) struct GeneratedQuote {
    quote: Vec<u8>,
    #[cfg(feature = "policy_v2")]
    local_evidence: Option<crate::mig_policy::LocalTcbEvidence>,
}

pub(crate) fn gen_quote_spdm(report_data: &[u8]) -> Result<GeneratedQuote, MigrationResult> {
    let hash = digest_sha384(report_data)?;

    // Bind the TDREPORT to SHA384(role || TH1).
    let mut additional_data = [0u8; 64];
    additional_data[..hash.len()].copy_from_slice(hash.as_ref());

    let (quote, report) = crate::quote::get_quote_with_retry(&additional_data).map_err(|e| {
        log::error!("get_quote_with_retry failed: {:?}\n", e);
        MigrationResult::MutualAttestationError
    })?;
    #[cfg(all(feature = "policy_v2", not(feature = "test_disable_ra_and_accept_all")))]
    let local_evidence = Some(
        crate::mig_policy::verify_local_tcb_evidence(&quote, &report).map_err(|e| {
            log::error!("Local quote verification failed: {e:?}\n");
            MigrationResult::MutualAttestationError
        })?,
    );
    #[cfg(any(not(feature = "policy_v2"), feature = "test_disable_ra_and_accept_all"))]
    crate::quote::verify_local_quote(&quote, &report).map_err(|e| {
        log::error!(
            "Local quote does not match the generated TD report: {:?}\n",
            e
        );
        MigrationResult::MutualAttestationError
    })?;

    Ok(GeneratedQuote {
        quote,
        #[cfg(all(feature = "policy_v2", not(feature = "test_disable_ra_and_accept_all")))]
        local_evidence,
        #[cfg(all(feature = "policy_v2", feature = "test_disable_ra_and_accept_all"))]
        local_evidence: None,
    })
}

/// Verify that the peer's quote contains the expected REPORTDATA.
///
/// The REPORTDATA in the verified report should equal SHA384(expected_report_data),
/// mirroring the binding created by gen_quote_spdm().
///
/// `supplemental_data` is the output of verify_quote() (`servtd_tdx_quote_suppl_data`),
/// which contains the REPORTDATA at offset 520..568 (48 bytes).
pub fn verify_peer_report_data(
    supplemental_data: &[u8],
    expected_report_data: &[u8],
) -> Result<(), MigrationResult> {
    const REPORT_DATA_OFFSET: usize = 520;
    const REPORT_DATA_SIZE: usize = 48;

    if supplemental_data.len() < REPORT_DATA_OFFSET + REPORT_DATA_SIZE {
        return Err(MigrationResult::InvalidParameter);
    }

    let hash = digest_sha384(expected_report_data)?;
    let actual = &supplemental_data[REPORT_DATA_OFFSET..REPORT_DATA_OFFSET + REPORT_DATA_SIZE];

    if actual != hash.as_slice() {
        return Err(MigrationResult::InvalidParameter);
    }

    Ok(())
}

/// Build report data by concatenating a prefix and the TH1 digest.
///
/// Returns a `Vec<u8>` containing `prefix || th1.data[..th1.data_size]`.
pub fn build_report_data(prefix: &[u8], th1: &SpdmDigestStruct) -> SpdmResult<Vec<u8>> {
    let th1_len = th1.data_size as usize;
    if th1_len > SPDM_MAX_HASH_SIZE {
        error!("th1 length is too large: {}\n", th1_len);
        return Err(SPDM_STATUS_BUFFER_FULL);
    }
    let mut report_data = vec![0u8; prefix.len() + th1_len];
    report_data[..prefix.len()].copy_from_slice(prefix);
    report_data[prefix.len()..].copy_from_slice(&th1.data[..th1_len]);
    Ok(report_data)
}

/// Verify a quote, returning the supplemental data on success.
///
/// When the `test_disable_ra_and_accept_all` feature is enabled, verification
/// is bypassed and an empty `Vec` is returned.
pub fn spdm_verify_quote(#[allow(unused_variables)] quote: &[u8]) -> SpdmResult<Vec<u8>> {
    #[cfg(not(feature = "test_disable_ra_and_accept_all"))]
    let res = attestation::verify_quote(quote);
    #[cfg(feature = "test_disable_ra_and_accept_all")]
    let res: Result<Vec<u8>, ()> = Ok(vec![]);

    res.map_err(|_| {
        error!("Quote verification failed!\n");
        SPDM_STATUS_INVALID_MSG_FIELD
    })
}

/// Verify that the peer's REPORTDATA is bound to the expected prefix and TH1.
pub fn verify_report_data_binding(
    supplemental_data: &[u8],
    peer_prefix: &[u8],
    th1: &SpdmDigestStruct,
) -> Result<(), MigrationResult> {
    if cfg!(feature = "use-mock-quote") {
        // The mock quote is static test data and does not embed the live
        // SHA384(prefix || TH1) binding for the current SPDM handshake.
        // Skip this check in that development-only mode.
        log::warn!(
            "use-mock-quote mode: Skipping REPORTDATA TH1 binding verification. This is NOT secure for production use.\n"
        );
        return Ok(());
    }

    let report_data =
        build_report_data(peer_prefix, th1).map_err(|_| MigrationResult::InvalidParameter)?;
    verify_peer_report_data(supplemental_data, &report_data)
}

/// Verify that a TDREPORT's REPORTDATA is bound to the expected prefix and TH1.
///
/// This is the rebind-path counterpart of [`verify_report_data_binding`], which
/// operates on quote supplemental data.  In the rebind flow the peer provides a
/// raw TDREPORT instead of a quote; the REPORTDATA field is accessed via the
/// parsed `TdxReport.report_mac.report_data` struct field.
pub fn verify_tdreport_data_binding(
    tdreport_bytes: &[u8],
    peer_prefix: &[u8],
    th1: &SpdmDigestStruct,
) -> Result<(), MigrationResult> {
    use scroll::Pread;
    use tdx_tdcall::tdreport::TdxReport;

    const REPORT_DATA_HASH_SIZE: usize = 48;

    let tdreport: TdxReport = tdreport_bytes.pread(0).map_err(|_| {
        error!("Failed to parse TDREPORT\n");
        MigrationResult::InvalidParameter
    })?;

    let expected_report_data =
        build_report_data(peer_prefix, th1).map_err(|_| MigrationResult::InvalidParameter)?;
    let expected_hash = digest_sha384(&expected_report_data)?;
    let actual = &tdreport.report_mac.report_data[..REPORT_DATA_HASH_SIZE];

    if actual != expected_hash.as_slice() {
        return Err(MigrationResult::InvalidParameter);
    }

    Ok(())
}

const ECDSA_P384_SHA384_PRIVATE_KEY_LENGTH: usize = 0xb9;

#[derive(Debug, Clone, Zeroize, ZeroizeOnDrop, Eq, PartialEq)]
pub struct PrivateKeyDer {
    pub data_size: u16,
    pub data: Box<[u8; ECDSA_P384_SHA384_PRIVATE_KEY_LENGTH]>,
}

impl Default for PrivateKeyDer {
    fn default() -> Self {
        Self {
            data_size: 0,
            data: Box::new([0u8; ECDSA_P384_SHA384_PRIVATE_KEY_LENGTH]),
        }
    }
}
impl From<&[u8]> for PrivateKeyDer {
    fn from(value: &[u8]) -> Self {
        assert!(value.len() <= ECDSA_P384_SHA384_PRIVATE_KEY_LENGTH);
        let data_size = value.len() as u16;
        let mut data = Box::new([0u8; ECDSA_P384_SHA384_PRIVATE_KEY_LENGTH]);
        data[0..value.len()].copy_from_slice(value.as_ref());
        Self { data_size, data }
    }
}

impl Codec for PrivateKeyDer {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut size = 0usize;
        size += self.data_size.encode(bytes)?;
        for d in self.data.iter().take(self.data_size as usize) {
            size += d.encode(bytes)?;
        }
        Ok(size)
    }

    fn read(r: &mut Reader) -> Option<PrivateKeyDer> {
        let data_size = u16::read(r)?;
        if data_size > ECDSA_P384_SHA384_PRIVATE_KEY_LENGTH as u16 {
            return None;
        }
        let mut data = Box::new([0u8; ECDSA_P384_SHA384_PRIVATE_KEY_LENGTH]);
        for d in data.iter_mut().take(data_size as usize) {
            *d = u8::read(r)?;
        }
        Some(PrivateKeyDer { data_size, data })
    }
}

#[derive(Debug)]
struct SpdmAppContextData {
    pub migration_info: MigtdMigrationInformation,
    pub private_key: PrivateKeyDer,
}

impl Codec for SpdmAppContextData {
    fn encode(&self, bytes: &mut Writer) -> Result<usize, codec::EncodeErr> {
        let mut size = 0;
        size += self.migration_info.mig_request_id.encode(bytes)?;
        size += self.migration_info.migration_source.encode(bytes)?;
        size += self.migration_info.target_td_uuid.encode(bytes)?;
        size += self.migration_info.binding_handle.encode(bytes)?;

        #[cfg(not(feature = "vmcall-raw"))]
        {
            size += self.migration_info.mig_policy_id.encode(bytes)?;
            size += self.migration_info.communication_id.encode(bytes)?
        }

        size += self.private_key.encode(bytes)?;

        Ok(size)
    }

    fn read(reader: &mut Reader) -> Option<Self> {
        let mut migration_info = MigtdMigrationInformation::default();
        migration_info.mig_request_id = u64::read(reader)?;
        migration_info.migration_source = u8::read(reader)?;
        migration_info.target_td_uuid = <[u64; 4]>::read(reader)?;
        migration_info.binding_handle = u64::read(reader)?;

        #[cfg(not(feature = "vmcall-raw"))]
        {
            migration_info.mig_policy_id = u64::read(reader)?;
            migration_info.communication_id = u64::read(reader)?;
        }

        let private_key = PrivateKeyDer::read(reader)?;

        Some(Self {
            migration_info,
            private_key,
        })
    }
}

impl From<SpdmStatus> for MigrationResult {
    fn from(spdm_status: SpdmStatus) -> Self {
        if spdm_status.severity == StatusSeverity::SUCCESS {
            MigrationResult::Success
        } else if let StatusCode::VDM(vdm_error) = &spdm_status.status_code {
            decode_error_path_status(vdm_error.vdm_error_code as u8)
        } else {
            MigrationResult::SecureSessionError
        }
    }
}

impl From<MigrationResult> for SpdmStatus {
    fn from(mig_result: MigrationResult) -> Self {
        if mig_result == MigrationResult::Success {
            SpdmStatus {
                severity: StatusSeverity::SUCCESS,
                status_code: StatusCode::SUCCESS,
                error_data: None,
            }
        } else {
            SpdmStatus {
                severity: StatusSeverity::ERROR,
                status_code: StatusCode::VDM(StatusCodeVdmError {
                    vdm_error_code: mig_result as u16,
                }),
                error_data: None,
            }
        }
    }
}

/// Decode a raw application status code that arrived on a path that is only
/// ever taken for SPDM *errors* (a `StatusCode::VDM` error status, or the
/// vendor-defined Param2 of an SPDM ERROR message). The wire encoding reuses
/// `MigrationResult::Success` (discriminant 0) as an ordinary enum value, so
/// a bare `TryFrom<u8>` decode could otherwise turn a peer-reported error
/// into a false `Success`. Reject that case (and any undecodable value) so
/// an error path can never produce `Success`.
fn decode_error_path_status(value: u8) -> MigrationResult {
    match MigrationResult::try_from(value) {
        Ok(MigrationResult::Success) | Err(()) => MigrationResult::SecureSessionError,
        Ok(result) => result,
    }
}

/// Decode an SpdmStatus returned by an SPDM session body into a
/// MigrationResult, preserving application-level errors carried over the wire
/// as `SpdmErrorVendorDefined`.
///
/// On the destination (local responder failure) the application code is
/// already encoded as `StatusCode::VDM` and decoded by the existing
/// `From<SpdmStatus>` impl. On the source (requester receiving a peer ERROR
/// response) the code arrives in `error_data` as Param2 of the SPDM ERROR
/// message; that path is not covered by `From<SpdmStatus>` so we extract it
/// here.
pub(crate) fn decode_spdm_session_err(e: SpdmStatus) -> MigrationResult {
    let local = MigrationResult::from(e);
    if local != MigrationResult::SecureSessionError {
        return local;
    }
    if let Some(ref ed) = e.error_data {
        if ed.length >= 4
            && ed.data[2] == spdmlib::message::SpdmErrorCode::SpdmErrorVendorDefined.get_u8()
        {
            return decode_error_path_status(ed.data[3]);
        }
    }
    MigrationResult::SecureSessionError
}
