//! Pure-safe `#![no_std]` Cyrene platform hardware cores for Elysia (`M6.8a`).
//!
//! Provides hardware-neutral, allocation-free protocol codecs, register
//! constants, and state machines:
//! - [`ftpm_crb`]: ACPI `MSFT0101` fTPM 2.0 Command Response Buffer (CRB)
//!   layout validation, locality/command state machine, and TPM 2.0 header codec.
//! - [`psp_ccp`]: AMD PSP/CCP (`1022:1649`) mailbox doorbell/header codec,
//!   capability flags, and state machine.
//! - [`smbus_tco`]: AMD FCH SMBus (`1022:790b` `i2c_piix4`) transaction/PEC
//!   codec and `sp5100_tco` watchdog timer state machine.
//! - [`hwmon`]: AMD Zen 5 `k10temp` (`1022:14e3`) and JEDEC `spd5118` DDR5
//!   thermal sensor decoders.
//! - [`profiles`]: Cyrene platform PCI/ACPI/SMBus device ID table.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod ftpm_crb;
pub mod hwmon;
pub mod philia_handoff;
pub mod profiles;
pub mod psp_ccp;
pub mod smbus_tco;

#[cfg(kani)]
mod kani_proofs;

pub use ftpm_crb::{
    CrbBufferLayout, CrbError, CrbLocState, CrbMmio, CrbState, FTPM_ACPI_HID, FtpmCrbMachine,
    TPM2_ALG_NULL, TPM2_ALG_SHA256, TPM2_CC_FLUSH_CONTEXT, TPM2_CC_POLICY_PCR,
    TPM2_CC_START_AUTH_SESSION, TPM2_CC_UNSEAL, TPM2_FLUSH_CONTEXT_CMD_LEN, TPM2_HEADER_LEN,
    TPM2_MAX_CRB_BUFFER_SIZE, TPM2_POLICY_PCR_CMD_LEN_NO_DIGEST, TPM2_POLICY_PCR_CMD_LEN_SHA256,
    TPM2_RC_HANDLE, TPM2_RC_SUCCESS, TPM2_RH_NULL, TPM2_RS_PW, TPM2_SE_POLICY, TPM2_ST_NO_SESSIONS,
    TPM2_ST_SESSIONS, TPM2_START_POLICY_SESSION_CMD_LEN, TPM2_UNSEAL_CMD_LEN,
    TPM2_UNSEAL_MAX_SECRET_LEN, TPM2_UNSEAL_RSP_MIN_LEN, Tpm2Header, crb_unseal_persistent_handle,
    crb_unseal_with_policy_pcr, decode_tpm2_simple_rsp, decode_tpm2_start_auth_session_rsp,
    decode_tpm2_unseal_rsp, encode_tpm2_flush_context_cmd, encode_tpm2_policy_pcr_cmd,
    encode_tpm2_start_policy_session_cmd, encode_tpm2_unseal_cmd,
    encode_tpm2_unseal_with_session_cmd, zeroize_bytes,
};
pub use hwmon::{
    AMD_K10TEMP_ZEN5_DEVICE_ID, SPD5118_DEVICE_TYPE_ID, Spd5118Status, decode_k10temp_tccd_mc,
    decode_k10temp_tctl_mc, decode_spd5118_temp_mc, is_spd5118_id, is_spd5118_smbus_addr,
    k10temp_tccd_smn_addr, k10temp_tdie_mc,
};
pub use philia_handoff::{
    PHILIA_ACPI_DMAR_PRESENT, PHILIA_ACPI_IVRS_PRESENT, PHILIA_ACPI_RSDP_FOUND,
    PHILIA_FLAG_DMA_LOCKED, PHILIA_FLAG_DRIVER_BLOCKLIST_LOADED,
    PHILIA_FLAG_DRIVER_BLOCKLIST_REQUIRED, PHILIA_FLAG_DRTM_ACTIVE, PHILIA_HANDOFF_BINARY_LEN,
    PHILIA_HANDOFF_CRC_RANGE_LEN, PHILIA_HANDOFF_GUID_BYTES, PHILIA_HANDOFF_GUID_STR,
    PHILIA_HANDOFF_MAGIC, PHILIA_HANDOFF_SCHEMA_VERSION, ParsedPhiliaHandoff, PhiliaBootPoolKind,
    PhiliaBootStage, PhiliaDmaPolicy, PhiliaDrtmPolicy, PhiliaHandoffError, PhiliaSecureBootMode,
    crc32_ieee, parse_philia_handoff_v1, validate_slb_range,
};
pub use profiles::{
    CYRENE_FTPM_ACPI_HID, CYRENE_PLATFORM_PCI_DEVICES, CYRENE_SPD5118_ADDRS, PlatformPciEntry,
    PlatformRole, lookup_cyrene_platform_pci,
};
pub use psp_ccp::{
    AMD_PSP_CCP_DEVICE_ID, AMD_VENDOR_ID, PSP_CMD_HEADER_LEN, PSP_MAX_CMD_BUF_SIZE,
    PspCapabilities, PspCmdHeader, PspError, PspMailbox, PspStatus, decode_mailbox_resp,
    encode_mailbox_cmd,
};
pub use smbus_tco::{
    AMD_FCH_SMBUS_DEVICE_ID, SMBUS_MAX_BLOCK_LEN, SP5100_MAX_TIMEOUT_SECS, SP5100_MIN_TIMEOUT_SECS,
    SmbusError, SmbusProtocol, SmbusTransaction, Sp5100Watchdog, TcoError, decode_smbus_status,
    smbus_pec_crc8,
};
