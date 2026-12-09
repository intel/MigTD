// Copyright (c) 2025 Intel Corporation
//
// SPDX-License-Identifier: BSD-2-Clause-Patent

#[cfg(feature = "policy_v2")]
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::mem::MaybeUninit;
use core::time::Duration;
#[cfg(not(feature = "spdm_attestation"))]
use crypto::tls::SecureChannel;
use ring::rand::{SecureRandom, SystemRandom};
use tdx_tdcall::tdx::{tdcall_servtd_rebind_approve, tdcall_vm_write};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[cfg(not(feature = "spdm_attestation"))]
use crate::migration::servtd_ext::get_servtd_ext_from_cert;
#[cfg(not(feature = "spdm_attestation"))]
use crate::migration::servtd_ext::read_servtd_ext;
#[cfg(all(not(feature = "spdm_attestation"), feature = "policy_v2"))]
use crate::migration::servtd_ext::rebinding_new_servtd_ext;
#[cfg(any(
    not(feature = "spdm_attestation"),
    all(
        feature = "spdm_attestation",
        feature = "policy_v2",
        feature = "vmcall-raw"
    )
))]
use crate::migration::servtd_ext::write_approved_servtd_attr;
use crate::migration::servtd_ext::EXPECTED_SERVTD_ATTR;
use crate::migration::transport::*;
#[cfg(all(
    feature = "spdm_attestation",
    feature = "policy_v2",
    feature = "vmcall-raw"
))]
use crate::spdm;

#[cfg(feature = "policy_v2")]
use crate::migration::pre_session_data::pre_session_data_exchange;

use crate::{
    driver::ticks::with_timeout,
    migration::{data::MigrationInformation, MigrationResult, MigtdMigrationInformation},
};
#[cfg(not(feature = "spdm_attestation"))]
use crate::{migration::servtd_ext::write_approved_servtd_ext_hash, ratls};
pub use tdx_tdcall::tdx::TargetTdUuid;

/// Rebind session token held by the Service TD. This field is written by the ServiceTD
/// executing TDG.VM.WR.
pub const TDCS_FIELD_SERVTD_REBIND_ACCEPT_TOKEN: u64 = 0x191000030000021E;
/// The intended SERVTD_ATTR for the Service TD about to be bound to the TD.
pub const TDCS_FIELD_SERVTD_REBIND_ATTR: u64 = 0x1910000300000222;
const TDCS_FIELD_WRITE_MASK: u64 = u64::MAX;

#[cfg(not(feature = "spdm_attestation"))]
const TLS_TIMEOUT: Duration = Duration::from_secs(60); // 60 seconds
                                                       // FIXME: Need VMM provide socket information

#[repr(C)]
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RebindingToken {
    token: [u8; 32],
}

impl RebindingToken {
    pub fn read_from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < size_of::<Self>() {
            return None;
        }

        let mut uinit: MaybeUninit<Self> = MaybeUninit::uninit();
        // Safety: MaybeUninit<RebindingToken> has same layout with RebindingToken
        Some(unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                uinit.as_mut_ptr() as *mut u8,
                size_of::<Self>(),
            );
            uinit.assume_init()
        })
    }

    pub fn token(&self) -> &[u8] {
        &self.token
    }

    pub fn as_bytes(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self as *const _ as *const u8, size_of::<Self>()) }
    }
}

#[cfg(any(
    not(feature = "spdm_attestation"),
    all(
        feature = "spdm_attestation",
        feature = "policy_v2",
        feature = "vmcall-raw"
    )
))]
pub async fn start_rebinding(
    info: &MigrationInformation,
    data: &mut Vec<u8>,
) -> Result<(), MigrationResult> {
    let mig_info = &info.mig_info;

    write_approved_servtd_attr().map_err(|e| {
        log::error!(
            "start_rebinding: write_approved_servtd_attr error: {:?}\n",
            e
        );
        e
    })?;

    let transport = setup_transport(
        mig_info.mig_request_id,
        #[cfg(any(feature = "vmcall-vsock", feature = "virtio-vsock"))]
        info.mig_socket_info.mig_td_cid,
        #[cfg(any(feature = "vmcall-vsock", feature = "virtio-vsock"))]
        info.mig_socket_info.mig_channel_port,
    )
    .await?;

    // Exchange peer-data (policy + issuer chain) first because of the message size limitation of TLS protocol.
    #[cfg(feature = "policy_v2")]
    const PRE_SESSION_TIMEOUT: Duration = Duration::from_secs(60); // 60 seconds
    #[cfg(feature = "policy_v2")]
    let mut transport = transport;

    if mig_info.migration_source == 1 {
        #[cfg(feature = "policy_v2")]
        let peer_data = Box::pin(with_timeout(
            PRE_SESSION_TIMEOUT,
            pre_session_data_exchange(&mut transport),
        ))
        .await
        .map_err(|e| {
            log::error!(
                "start_rebinding: pre_session_data_exchange timeout error: {:?}\n",
                e
            );
            e
        })?
        .map_err(|e| {
            log::error!(
                "start_rebinding: pre_session_data_exchange error: {:?}\n",
                e
            );
            e
        })?;

        rebinding_old_prepare(
            transport,
            mig_info,
            data,
            #[cfg(feature = "policy_v2")]
            peer_data,
        )
        .await?;
    } else {
        #[cfg(feature = "policy_v2")]
        let peer_data = Box::pin(with_timeout(
            PRE_SESSION_TIMEOUT,
            pre_session_data_exchange(&mut transport),
        ))
        .await
        .map_err(|e| {
            log::error!(
                "start_rebinding: pre_session_data_exchange timeout error: {:?}\n",
                e
            );
            e
        })?
        .map_err(|e| {
            log::error!(
                "start_rebinding: pre_session_data_exchange error: {:?}\n",
                e
            );
            e
        })?;

        rebinding_new_prepare(
            transport,
            mig_info,
            data,
            #[cfg(feature = "policy_v2")]
            peer_data,
        )
        .await?;
    }
    #[cfg(feature = "vmcall-raw")]
    {
        use crate::migration::logging::entrylog;

        entrylog(
            &format!("Complete rebinding and report status\n").into_bytes(),
            log::Level::Info,
            mig_info.mig_request_id,
        );
        log::info!("Complete rebinding and report status\n");
    }
    Ok(())
}

#[cfg(all(
    feature = "spdm_attestation",
    not(all(feature = "policy_v2", feature = "vmcall-raw"))
))]
pub async fn start_rebinding(
    _info: &MigrationInformation,
    _data: &mut Vec<u8>,
) -> Result<(), MigrationResult> {
    log::error!(
        "SPDM rebinding requires the policy_v2 and vmcall-raw features; use RA-TLS for virtio rebinding\n"
    );
    Err(MigrationResult::UnsupportedOperationError)
}

#[cfg(all(
    feature = "spdm_attestation",
    feature = "policy_v2",
    feature = "vmcall-raw"
))]
pub async fn rebinding_old_prepare(
    transport: TransportType,
    info: &MigtdMigrationInformation,
    data: &mut Vec<u8>,
    #[cfg(feature = "policy_v2")] peer_data: Vec<u8>,
) -> Result<(), MigrationResult> {
    use core::ops::DerefMut;

    const SPDM_TIMEOUT: Duration = Duration::from_secs(60); // 60 seconds
    let (mut spdm_requester, device_io_ref) = spdm::spdm_requester(transport).map_err(|_e| {
        #[cfg(feature = "vmcall-raw")]
        data.extend_from_slice(
            &format!(
                "Error: rebinding_old_prepare(): Failed in spdm_requester transport. Migration ID: {:x}\n",
                info.mig_request_id,
            )
            .into_bytes(),
        );
        log::error!(
            "rebinding: Failed in spdm_requester transport. Migration ID: {}\n",
            info.mig_request_id
        );
        MigrationResult::SecureSessionError
    })?;
    let session_result = with_timeout(
        SPDM_TIMEOUT,
        spdm::spdm_requester_rebind_old(
            &mut spdm_requester,
            info,
            #[cfg(feature = "policy_v2")]
            peer_data,
        ),
    )
    .await
    .map_err(|e| {
        #[cfg(feature = "vmcall-raw")]
        data.extend_from_slice(
            &format!(
                "Error: rebinding_old_prepare(): spdm_requester_rebind_old timed out ({:?}). Migration ID: {:x}\n",
                e, info.mig_request_id,
            )
            .into_bytes(),
        );
        log::error!(
            "rebinding: spdm_requester_rebind_old timeout error: {:?}\n",
            e
        );
        MigrationResult::from(e)
    })
    .and_then(|result| {
        result.map_err(|e| {
            #[cfg(feature = "vmcall-raw")]
            data.extend_from_slice(
                &format!(
                    "Error: rebinding_old_prepare(): spdm_requester_rebind_old failed ({:?}). Migration ID: {:x}\n",
                    e, info.mig_request_id,
                )
                .into_bytes(),
            );
            log::error!("rebinding: spdm_requester_rebind_old error: {:?}\n", e);
            spdm::decode_spdm_session_err(e)
        })
    });

    spdm::teardown_sessions(&mut spdm_requester.common);
    let mut transport_lock = device_io_ref.lock();
    let transport = transport_lock.deref_mut();
    let shutdown_result = shutdown_transport(&mut transport.transport, info.mig_request_id).await;

    if let Err(error) = session_result {
        let _ = shutdown_result;
        return Err(error);
    }
    shutdown_result?;
    log::info!("Rebind completed\n");
    Ok(())
}

#[cfg(all(
    feature = "spdm_attestation",
    feature = "policy_v2",
    feature = "vmcall-raw"
))]
pub async fn rebinding_new_prepare(
    transport: TransportType,
    info: &MigtdMigrationInformation,
    data: &mut Vec<u8>,
    #[cfg(feature = "policy_v2")] peer_data: Vec<u8>,
) -> Result<(), MigrationResult> {
    use core::ops::DerefMut;

    const SPDM_TIMEOUT: Duration = Duration::from_secs(60); // 60 seconds
    let (mut spdm_responder, device_io_ref) = spdm::spdm_responder(transport).map_err(|_e| {
        #[cfg(feature = "vmcall-raw")]
        data.extend_from_slice(
            &format!(
                "Error: rebinding_new_prepare(): Failed in spdm_responder transport. Migration ID: {:x}\n",
                info.mig_request_id,
            )
            .into_bytes(),
        );
        log::error!(
            "rebinding: Failed in spdm_responder transport. Migration ID: {}\n",
            info.mig_request_id
        );
        MigrationResult::SecureSessionError
    })?;

    let session_result = with_timeout(
        SPDM_TIMEOUT,
        spdm::spdm_responder_rebind_new(
            &mut spdm_responder,
            info,
            #[cfg(feature = "policy_v2")]
            peer_data,
        ),
    )
    .await
    .map_err(|e| {
        #[cfg(feature = "vmcall-raw")]
        data.extend_from_slice(
            &format!(
                "Error: rebinding_new_prepare(): spdm_responder_rebind_new timed out ({:?}). Migration ID: {:x}\n",
                e, info.mig_request_id,
            )
            .into_bytes(),
        );
        log::error!(
            "rebinding: spdm_responder_rebind_new timeout error: {:?}\n",
            e
        );
        MigrationResult::from(e)
    })
    .and_then(|result| {
        result.map_err(|e| {
            #[cfg(feature = "vmcall-raw")]
            data.extend_from_slice(
                &format!(
                    "Error: rebinding_new_prepare(): spdm_responder_rebind_new failed ({:?}). Migration ID: {:x}\n",
                    e, info.mig_request_id,
                )
                .into_bytes(),
            );
            log::error!("rebinding: spdm_responder_rebind_new error: {:?}\n", e);
            spdm::decode_spdm_session_err(e)
        })
    });

    spdm::teardown_sessions(&mut spdm_responder.responder_context.common);
    let mut transport_lock = device_io_ref.lock();
    let transport = transport_lock.deref_mut();
    let shutdown_result = shutdown_transport(&mut transport.transport, info.mig_request_id).await;

    if let Err(error) = session_result {
        let _ = shutdown_result;
        return Err(error);
    }
    shutdown_result?;
    log::info!("Rebind completed\n");
    Ok(())
}

#[cfg(not(feature = "spdm_attestation"))]
#[cfg_attr(not(feature = "vmcall-raw"), allow(unused_variables))]
async fn rebinding_old_prepare(
    transport: TransportType,
    info: &MigtdMigrationInformation,
    data: &mut Vec<u8>,
    #[cfg(feature = "policy_v2")] peer_data: Vec<u8>,
) -> Result<(), MigrationResult> {
    let servtd_ext = read_servtd_ext(info.binding_handle, &info.target_td_uuid)?;

    // TLS client
    let mut ratls_client = ratls::client_rebinding(
        transport,
        #[cfg(feature = "policy_v2")]
        peer_data,
        &servtd_ext,
    )
    .map_err(|_| {
        #[cfg(feature = "vmcall-raw")]
        data.extend_from_slice(
            &format!(
                "Error: rebinding_old(): Failed in ratls transport. Migration ID: {:x}\n",
                info.mig_request_id,
            )
            .into_bytes(),
        );
        log::error!(
            "rebinding_old(): Failed in ratls transport. Migration ID: {}\n",
            info.mig_request_id
        );
        MigrationResult::SecureSessionError
    })?;

    let rebind_token = create_rebind_token()?;
    tls_send_rebind_token(&mut ratls_client, &rebind_token).await?;

    approve_rebinding(info, &rebind_token)?;

    shutdown_transport(ratls_client.transport_mut(), info.mig_request_id).await?;
    Ok(())
}

#[cfg(not(feature = "spdm_attestation"))]
#[cfg_attr(not(feature = "vmcall-raw"), allow(unused_variables))]
async fn rebinding_new_prepare(
    transport: TransportType,
    info: &MigtdMigrationInformation,
    data: &mut Vec<u8>,
    #[cfg(feature = "policy_v2")] peer_data: Vec<u8>,
) -> Result<(), MigrationResult> {
    // TLS server
    let mut ratls_server = ratls::server_rebinding(
        transport,
        #[cfg(feature = "policy_v2")]
        peer_data,
        #[cfg(feature = "policy_v2")]
        &rebinding_new_servtd_ext(),
    )
    .map_err(|e| {
        #[cfg(feature = "vmcall-raw")]
        data.extend_from_slice(
            &format!(
                "Error: rebinding_new(): Failed in ratls transport. Migration ID: {:x}\n",
                info.mig_request_id
            )
            .into_bytes(),
        );
        log::error!(
            "rebinding_new(): Failed in ratls transport. Migration ID: {} Error: {:?}\n",
            info.mig_request_id,
            e
        );
        e
    })?;

    let rebind_token = tls_receive_rebind_token(&mut ratls_server).await?;

    // The TLS session is established; we can now extract servtd_ext from the peer certificates.
    let mut servtd_ext = get_servtd_ext_from_cert(&ratls_server.peer_certs())?;
    write_rebinding_session_token(&rebind_token.token)?;
    write_expected_servtd_rebind_attr()?;
    servtd_ext.cur_servtd_info_hash.fill(0);
    servtd_ext.cur_servtd_attr.fill(0);
    write_approved_servtd_ext_hash(&servtd_ext.calculate_approved_servtd_ext_hash()?)?;

    shutdown_transport(ratls_server.transport_mut(), info.mig_request_id).await?;
    Ok(())
}

pub fn write_rebinding_session_token(rebind_token: &[u8]) -> Result<(), MigrationResult> {
    if rebind_token.len() != 32 {
        return Err(MigrationResult::InvalidParameter);
    }

    for (idx, chunk) in rebind_token.chunks_exact(size_of::<u64>()).enumerate() {
        let elem = u64::from_le_bytes(chunk.try_into().unwrap());
        tdcall_vm_write(
            TDCS_FIELD_SERVTD_REBIND_ACCEPT_TOKEN + idx as u64,
            elem,
            TDCS_FIELD_WRITE_MASK,
        )?;
    }

    Ok(())
}

/// Write this MigTD's own `EXPECTED_SERVTD_ATTR` as the attribute of the new
/// binding. MigTD-old may be built with another mask, so its `CUR_ATTR` must not
/// decide how this TD is bound; the new MigTD later requires
/// `CURR_SERVTD_ATTR == EXPECTED_SERVTD_ATTR`.
pub fn write_expected_servtd_rebind_attr() -> Result<(), MigrationResult> {
    write_servtd_rebind_attr(&EXPECTED_SERVTD_ATTR.to_le_bytes())
}

pub fn write_servtd_rebind_attr(servtd_attr: &[u8]) -> Result<(), MigrationResult> {
    if servtd_attr.len() != 8 {
        return Err(MigrationResult::InvalidParameter);
    }

    let elem = u64::from_le_bytes(servtd_attr.try_into().unwrap());
    tdcall_vm_write(TDCS_FIELD_SERVTD_REBIND_ATTR, elem, TDCS_FIELD_WRITE_MASK)?;

    Ok(())
}

pub fn approve_rebinding(
    info: &MigtdMigrationInformation,
    rebind_token: &RebindingToken,
) -> Result<(), MigrationResult> {
    tdcall_servtd_rebind_approve(
        info.binding_handle,
        &rebind_token.token,
        &info.target_td_uuid,
    )?;
    Ok(())
}

pub fn create_rebind_token() -> Result<RebindingToken, MigrationResult> {
    let mut token = [0u8; 32];
    let rng = SystemRandom::new();
    rng.fill(&mut token)
        .map_err(|_| MigrationResult::InvalidParameter)?;

    Ok(RebindingToken { token })
}

#[cfg(not(feature = "spdm_attestation"))]
async fn tls_send_rebind_token(
    tls_session: &mut SecureChannel<TransportType>,
    rebind_token: &RebindingToken,
) -> Result<(), MigrationResult> {
    // MigTD old send rebinding session token to peer
    with_timeout(
        TLS_TIMEOUT,
        tls_session_write_all(tls_session, rebind_token.as_bytes()),
    )
    .await
    .map_err(|e| {
        log::error!(
            "tls_send_rebind_token: tls_session_write_all timeout error: {:?}\n",
            e
        );
        e
    })?
    .map_err(|e| {
        log::error!(
            "tls_send_rebind_token: tls_session_write_all error: {:?}\n",
            e
        );
        e
    })?;
    Ok(())
}

#[cfg(not(feature = "spdm_attestation"))]
async fn tls_receive_rebind_token(
    tls_session: &mut SecureChannel<TransportType>,
) -> Result<RebindingToken, MigrationResult> {
    let mut data = Zeroizing::new([0u8; size_of::<RebindingToken>()]);
    // MigTD old send rebinding session token to peer
    with_timeout(TLS_TIMEOUT, tls_session_read_exact(tls_session, &mut *data))
        .await
        .map_err(|e| {
            log::error!(
                "tls_receive_rebind_token: tls_session_read_exact timeout error: {:?}\n",
                e
            );
            e
        })?
        .map_err(|e| {
            log::error!(
                "tls_receive_rebind_token: tls_session_read_exact error: {:?}\n",
                e
            );
            e
        })?;

    let rebind_token =
        RebindingToken::read_from_bytes(&*data).ok_or(MigrationResult::InvalidParameter)?;
    Ok(rebind_token)
}

#[cfg(not(feature = "spdm_attestation"))]
async fn tls_session_write_all(
    tls_session: &mut SecureChannel<TransportType>,
    data: &[u8],
) -> Result<(), MigrationResult> {
    let mut sent = 0;
    while sent < data.len() {
        let n = tls_session
            .write(&data[sent..])
            .await
            .map_err(|_| MigrationResult::SecureSessionError)?;
        sent += n;
    }
    Ok(())
}

#[cfg(not(feature = "spdm_attestation"))]
async fn tls_session_read_exact(
    tls_session: &mut SecureChannel<TransportType>,
    data: &mut [u8],
) -> Result<(), MigrationResult> {
    let mut recvd = 0;
    while recvd < data.len() {
        let n = tls_session
            .read(&mut data[recvd..])
            .await
            .map_err(|_| MigrationResult::NetworkError)?;
        if n == 0 {
            return Err(MigrationResult::NetworkError);
        }
        recvd += n;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rebinding_token_zeroize_clears_the_token_bytes() {
        // RebindingToken carries a plaintext rebind secret and derives
        // Zeroize/ZeroizeOnDrop so the bytes can never linger un-wiped,
        // whether the struct is dropped normally or zeroized explicitly.
        let mut token = RebindingToken {
            token: [0xABu8; 32],
        };
        token.zeroize();
        assert_eq!(token.token, [0u8; 32]);
    }

    #[test]
    fn create_rebind_token_produces_a_32_byte_token() {
        let token = create_rebind_token().unwrap();
        assert_eq!(token.token().len(), 32);
    }

    #[test]
    fn rebinding_token_round_trips_through_bytes() {
        let token = RebindingToken {
            token: [0x42u8; 32],
        };
        let bytes = token.as_bytes().to_vec();
        let decoded = RebindingToken::read_from_bytes(&bytes).unwrap();
        assert_eq!(decoded.token(), &[0x42u8; 32]);
    }
}
