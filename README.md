# Core_ac — Kernel Anti-Cheat

A Windows x64 kernel-mode anti-cheat driver designed for competitive multiplayer titles. Core_ac is a self-contained reference implementation focused on clean modular architecture, verifiable detection techniques, and a hardened user-mode channel protected by per-session AES-GCM sealing.

> **Status:** Reference implementation. Everything in this tree compiles against the Windows WDK and the Visual Studio 2022 kernel-mode toolset. There are no stubs, no VM shims, and no vendored third-party crypto — all cryptography is delegated to the Windows CNG (`BCrypt*`) kernel surface.

> **⚠ The backend signing key in this repository is public.** This is a proof of concept, so the ECDSA P-256 private key the driver trusts is committed at `keys/backend_dev_private.pem`, next to the public half pinned in `src/backend_pubkey.h`. Anyone can use it to sign handshake tickets and handler-gate pushes. If you build on this project you **must** generate your own pair, rebuild, and keep the new private key out of the repository:
>
> ```powershell
> python tools/backend_key.py gen --force   # rewrites keys/backend_dev_private.pem + src/backend_pubkey.h
> ```
>
> See §17.8 for what the key authenticates.

---

## Table of contents

<details>
<summary><b>Overview & architecture</b> — why, what, how it boots</summary>

- [1. Why Core_ac](#1-why-core_ac)
- [2. Architecture at a glance](#2-architecture-at-a-glance)
- [3. Module map](#3-module-map)
- [4. Boot flow](#4-boot-flow)
- [5. Device + DACL hardening](#5-device--dacl-hardening)
- [6. Anti-tamper](#6-anti-tamper)

</details>

<details>
<summary><b>Detection surfaces</b> — 28 detectors, what each one closes</summary>

- [7. Detection surfaces](#7-detection-surfaces)
  - [7.1 BYOVD scanner](#71-byovd-scanner)
  - [7.2 PML4 physical walker](#72-pml4-physical-walker)
  - [7.3 HWID collection](#73-hwid-collection)
  - [7.4 Image + process callbacks](#74-image--process-callbacks)
  - [7.5 Unbacked execution regions](#75-unbacked-execution-regions)
  - [7.6 Input class callback integrity](#76-input-class-callback-integrity)
  - [7.7 PiDDBCache / MmUnloadedDrivers mutation](#77-piddbcache--mmunloadeddrivers-mutation)
  - [7.8 Game-process PML4 drift](#78-game-process-pml4-drift)
  - [7.9 Protected-process hook / handle audit](#79-protected-process-hook--handle-audit)
  - [7.10 Overlay detection (window flags + parent chain)](#710-overlay-detection-window-flags--parent-chain)
  - [7.11 DMA-card detection (PCI config-space + PDO cross-check)](#711-dma-card-detection-pci-config-space--pdo-cross-check)
  - [7.12 Page-walker image backing](#712-page-walker-image-backing)
  - [7.13 win32kbase mouse-synthesis guard](#713-win32kbase-mouse-synthesis-guard)
  - [7.14 Mouse polling-rate anomaly detector](#714-mouse-polling-rate-anomaly-detector)
  - [7.15 Secure Boot ↔ TPM PCR attestation](#715-secure-boot--tpm-pcr-attestation)
  - [7.16 HVCI / Core Isolation requirement](#716-hvci--core-isolation-requirement)
  - [7.17 OS version gate (advisory)](#717-os-version-gate-advisory)
  - [7.18 VBS requirement](#718-vbs-requirement)
  - [7.19 IOMMU / Kernel DMA Protection requirement](#719-iommu--kernel-dma-protection-requirement)
  - [7.20 TPM 2.0 attestation](#720-tpm-20-attestation)
  - [7.21 Suspended / unbacked-start thread detector](#721-suspended--unbacked-start-thread-detector)
  - [7.22 VHD / Hyper-V storage mount detector](#722-vhd--hyper-v-storage-mount-detector)
  - [7.23 SSDT / KiSystemCall64 integrity](#723-ssdt--kisystemcall64-integrity)
  - [7.24 DXGK guard (dxgkrnl bulk hash)](#724-dxgk-guard-dxgkrnl-bulk-hash)
  - [7.25 Deep hypervisor probes](#725-deep-hypervisor-probes)
  - [7.26 Self-integrity and attested session key](#726-self-integrity-and-attested-session-key)
  - [7.27 Code-integrity image verification callback](#727-code-integrity-image-verification-callback)
  - [7.28 File-system minifilter](#728-file-system-minifilter)

</details>

<details>
<summary><b>Protocol & integration</b> — wire format, IOCTLs, crypto, companion</summary>

- [8. Wire protocol](#8-wire-protocol)
- [9. IOCTL surface](#9-ioctl-surface)
- [10. Cryptography](#10-cryptography)
- [13. User-mode companion contract](#13-user-mode-companion-contract)

</details>

<details>
<summary><b>Build & deployment</b></summary>

- [11. Build](#11-build)
- [12. Deployment](#12-deployment)

</details>

<details>
<summary><b>Reference & conventions</b></summary>

- [14. Threat model and limits](#14-threat-model-and-limits)
- [15. Code conventions](#15-code-conventions)
- [16. License and authorization](#16-license-and-authorization)
- [17. IOCTL surface hardening](#17-ioctl-surface-hardening)
  - [17.1 Single multiplexor for every post-handshake operation](#171-single-multiplexor-for-every-post-handshake-operation)
  - [17.2 Cross-field operation × version anchor](#172-cross-field-operation--version-anchor)
  - [17.3 Session key bound to the caller's PID](#173-session-key-bound-to-the-callers-pid)
  - [17.4 Combined effect](#174-combined-effect)
  - [17.5 Hash-based kernel import resolution](#175-hash-based-kernel-import-resolution)
  - [17.6 Descriptor-encoded import table](#176-descriptor-encoded-import-table)
  - [17.7 Readiness gate + return-site anchor](#177-readiness-gate--return-site-anchor)
  - [17.8 Backend-authenticated session and signed handler gate](#178-backend-authenticated-session-and-signed-handler-gate)
- [18. Roadmap](#18-roadmap)
- [19. Diagram authoring notes](#19-diagram-authoring-notes)

</details>

> GitHub also auto-generates a floating outline on the right side of the rendered page (hamburger icon at the top of the file view) that mirrors every heading in this document — useful on a wide screen when jumping between sections.

---

## 1. Why Core_ac

Modern anti-cheats are judged by three qualities:

1. **Correctness in the kernel.** Allocations are NX-tagged, callbacks are symmetrical, every acquired resource has a clear owner, and dispatch respects IRQL.
2. **Resistance to tampering.** Boot-time secrets live as XOR-pairs, the LSTAR MSR is tracked across every IOCTL *and* from NMI context, and the control device is DACL-locked to SYSTEM + Administrators only.
3. **Observability without blind spots.** Image loads, process creation, PML4 drift, BYOVD loads, and HWID state all surface as typed wire records on a lock-free SPSC ring that user mode drains via `IOCTL_AC_EVENT_POLL`.

Core_ac is structured so each of those three qualities can be audited independently: no module reaches into another's private state, every subsystem exposes a short `*_Init` / `*_Shutdown` lifetime, and the only global state lives in a single `CORE_AC_GLOBAL`.

---

## 2. Architecture at a glance

```mermaid
flowchart TB
    classDef sync    fill:#1f2937,stroke:#f59e0b,color:#f3f4f6,stroke-width:2px
    classDef passive fill:#0f172a,stroke:#38bdf8,color:#e0f2fe,stroke-width:1px
    classDef hot     fill:#1e293b,stroke:#f472b6,color:#fce7f3,stroke-width:1px
    classDef sink    fill:#0b1120,stroke:#4ade80,color:#dcfce7,stroke-width:2px

    DE["DriverEntry (sync)<br/>boot cookie · env gates · spawn worker"]:::sync
    DEF["Deferred init worker (PASSIVE_LEVEL)"]:::passive
    DEV["IoCreateDevice<br/>\\Device\\CoreAC + CoreAC_EVT<br/>DACL: SYSTEM + Admins"]:::passive
    SVC["ChannelInit · CryptoInit · EventsInit<br/>AcTamperArm (LSTAR) · NmiWatchdogRegister"]:::passive
    NTF["PsSetLoadImageNotifyRoutineEx<br/>PsSetCreateProcessNotifyRoutineEx"]:::passive
    SNAP["KldrSnapshotModules · Pml4InitSnapshot<br/>ExecRegionScanSnapshot · InputIntegritySnapshot<br/>TamperRootkitSnapshot · HookAuditInit<br/>OverlayDetectInit · DmaDetectSnapshot<br/>ImageBackingBaseline (page-walker)<br/>SecureBootAttestBaseline (TPM PCR[0/7/14])<br/>HvciRequireBaseline (CI options · hypervisor)<br/>OsVersionGateBaseline (RtlGetVersion + UBR)<br/>VbsRequireBaseline (IUM flag · hv · DG)<br/>IommuRequireBaseline (DmaProtection + ACPI)<br/>TpmAttestBaseline (EK ReadPublic + caps + bundle)"]:::passive

    WORKER["CorePollWorker<br/>30 s heartbeat loop"]:::hot
    RING[("SPSC wire ring<br/>IOCTL_AC_EVENT_POLL")]:::sink

    DE --> DEF
    DEF --> DEV --> SVC --> NTF --> SNAP --> WORKER
    WORKER -.heartbeat.-> RING
    NTF -.image/process notifies.-> RING
    SNAP -.late BYOVD / anomaly.-> RING
```

Only `DriverEntry` runs synchronously. Device registration, callback installation, and detection pipelines boot from a worker so static analysis of the entry point never reveals the full surface. Every detection module ultimately pushes typed records into the SPSC ring, which user mode drains through `IOCTL_AC_EVENT_POLL`.

---

## 3. Module map

| File | Role |
|---|---|
| `driver_entry.c` | DriverEntry, deferred init worker, DACL hardening, DriverUnload, callback plumbing |
| `anti_tamper.{c,h}` | Boot cookie XOR-pair, LSTAR / DEBUGCTL / stack-cookie checks, readiness XOR-pair (`InitReadyFlag`) that gates `HandleMux` until every baseline module is armed |
| `ac_anchor.{c,h}` | Return-site anchor — captures `DriverStart` / `DriverSize` from the kldr entry at `DriverEntry` time; `AcAnchorCheckCallerRip()` uses `_ReturnAddress()` to validate every IOCTL caller's RIP against the driver's own `.text` range so a transplanted dispatcher running from a relocated copy fails the check |
| `nmi_watchdog.{c,h}` | NMI callback + cross-CPU sweep via `HalSendNMI` |
| `env_checks.{c,h}` | Safe boot (`InitSafeBootMode` resolved by export-name hash, no string and no `MmGetSystemRoutineAddress`), hypervisor cpuid gate, kernel-debugger probe, module enumeration |
| `ioctl.{c,h}` | Major function dispatch and IOCTL handlers |
| `channels.{c,h}` | SPSC event ring, per-kind blob slots with case-insensitive wide-char lookup |
| `wire_records.{c,h}` | Typed record layouts (heartbeat, process attach, image load, BYOVD, PML4 anomaly, tamper, HWID, unbacked exec, input hijack, PiDDB/MmUnloaded tamper, signature reject, hook/handle audit, overlay detect) |
| `events.{c,h}` | Record producers for the detection pipelines |
| `crypto.{c,h}` | CNG-backed SHA-256, random, AES-GCM session sealing, ephemeral ECDH-P256 handshake gated on a backend-signed ticket, ECDSA-P256 verification against the pinned backend key, session state (key, binding, owner PID) |
| `backend_pubkey.h` | Pinned backend ECDSA-P256 public key, generated by `tools/backend_key.py` |
| `byovd_scanner.{c,h}` | Baked substring blacklist of 60+ vulnerable drivers (BYOVD) |
| `driver_ts_blacklist.{c,h}` | PE `TimeDateStamp` denylist |
| `kldr.{c,h}` | Kernel module inventory, FNV1a64 fingerprints, diff rescan |
| `pml4_scan.{c,h}` | Physical PML4 walker via `MmCopyMemory(MM_COPY_MEMORY_PHYSICAL)`; snapshots system CR3 and up to 8 user-registered game CR3s |
| `physmem.{c,h}` | Physical-memory read helper |
| `smbios.{c,h}` | SMBIOS table parse (BIOS, system, baseboard, memory) via `ZwQuerySystemInformation(RSMB)` |
| `hwid.{c,h}` | Multi-source hardware fingerprint for backend bans: SMBIOS (BIOS / system / baseboard / UUID / memory), CPU (`CPUID` vendor + brand + signature + feature bitmaps + addressing bits + microcode revision from `MSR_IA32_BIOS_SIGN_ID`), GPU + NIC (PCI config-space enumeration with class-code filtering via `HalGetBusDataByOffset`), monitor EDID (per-display registry walk under `\Registry\Machine\SYSTEM\CurrentControlSet\Enum\DISPLAY\…\Device Parameters\EDID`), TPM EK public-key SHA-256 (folded in from `tpm_attest` after it baselines), ACPI table enumeration; emits `WIRE_HWID_HELLO` for the compact SMBIOS roll-up and `WIRE_HWID_EXTENDED` for the full fingerprint bundle, with a composite SHA-256 + FNV1a64 over everything |
| `game_integrity.{c,h}` | Per-image load PE validation, threads `CiValidateFileObject` when available, binds PID to PML4 watcher on matched process load |
| `exec_region_scan.{c,h}` | `SystemBigPoolInformation` sweep; emits `UNBACKED_EXEC` for non-paged allocations ≥ 256 B that fall outside any known kernel module |
| `input_integrity.{c,h}` | Snapshots `MouClass`/`KbdClass` service-callback slots inside the upper filter's `DeviceExtension`; emits `INPUT_HIJACK` on drift |
| `tamper_rootkit.{c,h}` | Pattern-resolves `PiDDBCacheTable`, snapshots count + FNV, emits `PIDDB_TAMPER` on silent mutation |
| `hook_audit.{c,h}` | `PsSetCreateThreadNotifyRoutine` + `ObRegisterCallbacks` + user-image heuristic over protected game PIDs; emits `HOOK_AUDIT` / `HANDLE_AUDIT` for the `SetWindowsHookEx` / `SetProp[2]` abuse surface — the user-mode plumbing for parasite-DLL injection and foreign window-ownership mutation against the game process |
| `overlay_detect.{c,h}` | Overlay detector: parses window extended-style flags pushed from the companion, walks the owner's parent chain (built from `PsSetCreateProcessNotifyRoutineEx`), checks for a whitelisted shell ancestor, matches cheat-style class names, and sets bits on a module-wide flag variable; emits `OVERLAY_DETECT` |
| `dma_detect.{c,h}` | DMA-card detector: enumerates PCI config space via `HalGetBusDataByOffset`, fingerprints known DMA FPGA VID:DID (pcileech-fpga / Screamer / LeetDMA / Captain-DMA / ZDMA), walks the PCIe extended capability chain for a zeroed Device Serial Number, cross-checks against the `\Driver\pci` PDO list for hidden devices, and diffs each heartbeat scan against a boot baseline for hot-plug / header-type mutation; emits `DMA_HIT` |
| `page_walker.{c,h}` | Read-only x64 page-table walker (PML5/PML4/PDPT/PD/PT) via `MmCopyMemory(MM_COPY_MEMORY_PHYSICAL)`; detects LA57, MAXPHYADDR; resolves VA→PA with accumulated R/W/U/NX flags; handles 4K / 2M / 1G leaves; exposes `PwReadVirtualRange` for gap-tolerant VA reads |
| `image_backing.{c,h}` | Image-backing integrity scanner driven by `page_walker`: per-module PE parse through physical reads, SHA-256 of the first executable section, per-leaf classification (RWX, writable .text, NX cleared, large-page backing), hole-ratio and hash-drift diff vs. the boot baseline; emits `PAGE_WALK_ANOMALY` |
| `win32k_guard.{c,h}` | Session-space inline-hook detector for `win32kbase!SynthesizeMouseInput`: attaches to a GUI session process (winlogon / explorer) so win32k is addressable, pattern-locates the function, hashes a 256-byte sample via `page_walker`, diffs each heartbeat; also flags a jmp-shaped prologue (`E9 ??`, `FF 25`, `mov rax, imm64; jmp rax`); emits `WIN32K_HOOK` |
| `mouse_polling.{c,h}` | Passive polling-statistics detector for synthetic-input hardware (Macku / KMBox-class devices): a 1 ms `KTIMER` + DPC samples each `MouClass` device's `DeviceExtension.WritePointer` without hooking anything, derives per-packet Δt, rolls a 100-sample window, and computes σ, burst rate (Δt < 0.5 ms), instant Hz, and max-packets-per-tick; emits `MOUSE_POLLING` with verdict `WAITING` / `NATURAL` / `SUSPICIOUS` / `INJECTION` |
| `secureboot_attest.{c,h}` | Secure Boot ↔ TPM PCR cross-check: reads the `SecureBoot` and `SetupMode` EFI variables (`EFI_GLOBAL_VARIABLE_GUID`), `SystemSecureBootInformation` (class `0x91`), `SystemSecureBootPolicyInformation` (class `0x92`), the syscall-free `KUSER_SHARED_DATA.SharedDataFlags` bit, the `UEFISecureBootEnabled` registry value, and submits `TPM2_PCR_Read` against `\Device\TPM` (falling back to `\Device\TCM`) for PCR[0] (CRTM / firmware), PCR[7] (Secure Boot policy — PK/KEK/db/dbx), and PCR[14] (boot authority / CustomKernelSigners); fails closed when no TPM is addressable, exposes each software claim independently so disagreements are themselves a signal, re-reads PCR[7] at every heartbeat to catch runtime TPM-answer drift, and emits `WIRE_REC_SECUREBOOT_REPORT` with the full set of flags, state and raw SHA-256 digests |
| `hvci_require.{c,h}` | HVCI / Core Isolation requirement check: queries `SystemCodeIntegrityInformation` (class `103`) for the live `CodeIntegrityOptions` bitmap, probes `CPUID.1:ECX[31]` + leaf `0x40000000` for hypervisor presence and vendor id (`Microsoft Hv` vs anything else), reads the `DeviceGuard\EnableVirtualizationBasedSecurity` + `DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity\Enabled` registry DWORDs, cross-checks the layers, classifies into `UNSUPPORTED` / `AVAILABLE_OFF` / `AUDIT_ONLY` / `ENFORCING` / `STRICT` / `TEST_SIGNING`, and emits `WIRE_REC_HVCI_REPORT` + `WIRE_REC_TAMPER(AC_TAMPER_REASON_HVCI)` when HVCI is not actually enforcing or when the state drifts at runtime |
| `os_version_gate.{c,h}` | Advisory Windows build gate (informational, not enforcing): calls `RtlGetVersion` and reads `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\UBR` to capture major/minor/build/UBR/product-type/suite, classifies against a minimum build (default `26200` for Windows 11 25H2), emits `WIRE_REC_OS_VERSION` with full version metadata and a flag bitmap the backend can use to soft-kick or audit; never raises tamper on its own |
| `vbs_require.{c,h}` | VBS / VSM (Virtualization-Based Security — the secure kernel) requirement: `SystemIsolatedUserModeInformation` (class `165`) for the first flag byte that indicates secure kernel running + HVCI running + firmware page protection + encryption key availability, CPUID hypervisor probe for presence + vendor, `DeviceGuard\EnableVirtualizationBasedSecurity` + `RequirePlatformSecurityFeatures` + LSA `LsaCfgFlags` registry, cross-check for policy-vs-live disagreement, classify into `UNSUPPORTED` / `AVAILABLE_OFF` / `ENABLED` / `STRICT`, runtime drift on the IUM flag byte; emits `WIRE_REC_VBS_REPORT` + `TAMPER(VBS)` when the secure kernel is not running |
| `iommu_require.{c,h}` | IOMMU / Kernel DMA Protection requirement: `SystemDmaProtectionInformation` (class `141`) for `{ DmaProtectionsAvailable, DmaProtectionsInUse }`, cross-check against `DeviceGuard\Scenarios\KernelDmaProtection\Enabled` and `DmaSecurity\AllowBootDMA`, probes ACPI firmware tables for `DMAR` (Intel VT-d) and `IVRS` (AMD-Vi) via `SystemFirmwareTableInformation`, classifies into `UNSUPPORTED` / `AVAILABLE_OFF` / `IN_USE`, runtime drift on the live state; emits `WIRE_REC_IOMMU_REPORT` + `TAMPER(IOMMU)` when Kernel DMA Protection is not in use |
| `tpm_attest.{c,h}` | TPM 2.0 attestation: opens `\Device\TPM` (falls back to `\Device\TCM`), submits `TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES)` for manufacturer + vendor-string + firmware-version-1/2 via per-property round-trips, submits `TPM2_ReadPublic(0x81010001)` to extract the RSA-2048 EK's `TPM2B_PUBLIC` + `TPM2B_NAME`, hashes the public area with SHA-256 for a stable TPM identity, accepts a 32-byte companion-pushed challenge nonce via `IOCTL_AC_PUSH_TPM_NONCE`, pulls the current PCR[0]/PCR[7]/PCR[14] digests from `secureboot_attest`'s report, and produces a composite `BundleSha256 = SHA-256(nonce || EK_name || EK_public_hash || PCR[0] || PCR[7] || PCR[14])` that the backend verifies as a (nonce-bound, replay-safe) attestation; emits `WIRE_REC_TPM_ATTEST` + `TAMPER(TPM_ATTEST)` on EK drift between boot and heartbeat |
| `sus_threads.{c,h}` | Suspended / unbacked-start thread detector gated on protected game PIDs: enumerates `SystemExtendedProcessInformation` every heartbeat, pulls `StartAddress` + `Win32StartAddress` + `WaitReason` for each thread of each protected process, walks the owning process's PEB `InLoadOrderModuleList` through `UsermodWalkProcessModules` to collect `[base, base+size)` ranges, and flags threads whose `Win32StartAddress` (or fallback `StartAddress`) does not land in any loaded module — the terminal observable of reflective loaders, manual mappers, and thread-hijack shellcode stubs. Also maintains a 256-slot `{pid,tid,streak}` tracker that keeps count of how many consecutive heartbeats each TID stays in `KWAIT_REASON Suspended`; a thread suspended for ≥ 3 passes trips `STUCK_SUSPENDED` (the pattern of manual-mapper stubs that get spawned suspended, patched, then never resumed). Reap of stale TIDs runs per-tick so the slot table does not grow. Emits `WIRE_REC_SUS_THREAD` + `TAMPER(SUS_THREAD)` on composite `SUSPICIOUS` |
| `vhd_detect.{c,h}` | Virtual-disk mount detector: references `\Driver\vhdmp` (Microsoft VHD miniport), `\Driver\storvsp` (Hyper-V storage VSP), `\Driver\arcsas` via `ObReferenceObjectByName` and walks each `DriverObject->DeviceObject->NextDevice` chain, snapshotting every PDO exposed at boot as baseline; each heartbeat re-walks the chains and flags any device pointer not in the baseline as `VHD_FLAG_HOTPLUG_MOUNT` — the canonical loader shape for a cheat that boots a signed loader off a VHD mounted post-game-start so artifacts leave no trace on the physical disk after unmount. Resolves the DOS name through `IoVolumeDeviceToDosName` for diagnostics (clears `VHD_FLAG_MISSING_DOSNAME` on success) and captures the lower device via `IoGetLowerDeviceObject`. Emits `WIRE_REC_VHD_MOUNT` for every mount with `VHD_FLAG_PRESENT_AT_BOOT` at baseline and `VHD_FLAG_HOTPLUG_MOUNT | SUSPICIOUS` + `TAMPER(VHD_MOUNT)` on verify |
| `ssdt_integrity.{c,h}` | SSDT / `KiSystemCall64` dispatcher integrity, passive and HVCI-friendly: physical-reads 512 B at `LSTAR` and 128 B at each of 10 hot `Nt*` export prologues via `page_walker`, SHA-256 at baseline + heartbeat, prologue shape check for `E9 / FF 25 / mov rax,imm64;jmp rax / mov r10,imm64;jmp r10`. Also pattern-scans `KiSystemCall64` for the rip-relative `lea r10/r11` that resolves `KeServiceDescriptorTable`, validates the descriptor shape (ServiceTable inside ntoskrnl, `TableSize` ∈ [0x80, 0x400]), and hashes the descriptor (32 B) + the full `ServiceTable` array (`TableSize*4` B). Emits `WIRE_REC_SSDT_HOOK` (type `0x68`) + `TAMPER(0x1017)` on any drift, with separate flag bits for syscall / export / KSDT / service-table drift. The physical read returns the actual bytes the CPU will execute, which no virtual-address hook can lie about |
| `dxgk_guard.{c,h}` | Display-pipeline integrity: resolves `dxgkrnl.sys` base + size from the kldr list, physical-hashes the first 32 KB of the image via `page_walker` at baseline + heartbeat, and flags inline-JMP prologues or bulk drift. Baseline is lazy — `dxgkrnl` loads with the display stack, often after `DriverEntry`, so the worker retries baseline each heartbeat until it succeeds and surfaces `DXGK_HOOK_FLAG_NOT_LOADED` once at attempt 10 if it never does. Also detects module relocation (`MODULE_SHIFTED`) and re-baselines against the new address rather than emitting a drift stream. Emits `WIRE_REC_DXGK_HOOK` (type `0x69`) + `TAMPER(0x101A)`; this is the surface ESP / aimbot overlay drivers hit when they patch `DxgkPresent` / flip / render-km paths |
| `usermod.{c,h}` | User-mode module walker (PEB `InLoadOrderModuleList`); every read of target memory is probed and copied out under `__try`, and a failed walk is reported to the caller |
| `strings.{c,h}` | Kernel-safe string primitives, FNV1a 32/64, memmem, hex formatter, and `CoreStrDecodeA/W`: encoded strings use a splitmix64 keystream under a 64-bit per-string seed (`tools/str_enc.py` is the encoder) |
| `core.h` | Shared types, pool tags, device names, status codes |
| `imports.h` | NT/ZW signatures not exposed by the WDK headers |
| `imports_hash.{c,h}` | Descriptor-encoded kernel import table: each API lives as a 24-byte `AC_IMPORT_DESC { EncodedPtr, Salt, Decoy }`. No key is stored: `AcResolveImportA` (`ac_asm.asm`) recomputes `splitmix64(Salt ^ g_AcImportSecret ^ &row)` on every call and XORs it into `EncodedPtr`, with the secret in its own `.data$zz` subsection (§17.6). Also exposes `AcImportsResolveNtExportByHash` / `AcImportsFindModule` for `ssdt_integrity`, `dxgk_guard`, `env_checks` and `image_verify` |
| `hv_deep.{c,h}` | Deep hypervisor probes (§7.25): TF single-step across `cpuid`, `mov cr3` exit latency, CPUID↔CR4↔XCR0 coherence, hidden `0x40000000` leaf, cross-CPU feature consistency. Emits `WIRE_REC_HV_DEEP` (`0x6A`) + trust signals |
| `self_integrity.{c,h}` | Reloc-normalized SHA-256 of our own executable sections, baselined at load and re-hashed each heartbeat with first-byte drift localization; also produces the branchless attest digest folded into the session KDF (§7.26). Emits `WIRE_REC_SELF_INTEGRITY` (`0x6B`) + `TAMPER(0x101B)` |
| `image_verify.{c,h}` | `SeRegisterImageVerificationCallback` (resolved by hash) for every driver image code integrity validates: authenticode image hash, signer thumbprint, publisher / issuer, CI failure flag. Emits `WIRE_REC_IMAGE_VERIFY` (`0x6C`) (§7.27) |
| `fs_filter.{c,h}` | File-system minifilter (altitude `385201`): user-mode creates-for-write and renames that produce a `.sys` file, flagged when they land in `\Windows\System32\drivers\`. Emits `WIRE_REC_FILE_EVENT` (`0x6D`) (§7.28) |

---

## 4. Boot flow

```
DriverEntry
 ├─ AcTamperInitBootCookie()
 │    perf = KeQueryPerformanceCounter()
 │    tsc  = __rdtsc()
 │    seed = perf ^ tsc ^ (pid << 17)
 │    BootCookie[0] = seed
 │    BootCookie[1] = ~seed          // XOR pair: a ^ b == -1
 │    InitReadyFlag[0] = 0; InitReadyFlag[1] = 0  // readiness xor-pair starts cleared
 │
 ├─ AcAnchorInit(DriverObject)
 │    DriverStart = DriverObject->DriverStart  (fallback: kldr entry DllBase)
 │    DriverSize  = DriverObject->DriverSize   (fallback: kldr entry SizeOfImage)
 │
 ├─ AcImportsResolve(DriverObject)     // writes encoded descriptors into g_AcImports[]
 │
 ├─ EnvRunBootGates()
 │    ├─ InitSafeBootMode  → fail if non-zero
 │    └─ ZwQuerySystemInformation(SystemKernelDebuggerInformation)
 │       → fail if KernelDebuggerEnabled && !KernelDebuggerNotPresent
 │
 ├─ SelfIntegrityCaptureLayout()      exec sections + DIR64 fixups (reloc dir is discardable)
 ├─ FsFilterPrepare(RegistryPath)     Instances\DefaultInstance + Altitude under the service key
 │
 └─ ExQueueWorkItem(CoreDeferredInit, CriticalWorkQueue)
        ├─ CoreCreateDevices()                 \Device\CoreAC + \Device\CoreAC_EVT
        ├─ CoreApplyDeviceDacl()               SYSTEM + Admins GENERIC_ALL, deny-all otherwise
        ├─ ChannelInit() CryptoInit() EventsInit()
        ├─ SelfIntegrityBaseline()             normalized .text hash + baseline copy for diffing
        ├─ AcTamperArm()                       snapshot LSTAR (0xC0000082)
        ├─ NmiWatchdogRegister()               KeRegisterNmiCallback
        ├─ PsSetLoadImageNotifyRoutine         image-load pipeline
        ├─ PsSetCreateProcessNotifyRoutineEx   process-create pipeline
        ├─ KldrSnapshotModules()               full kernel-module inventory + PE timestamps
        ├─ Pml4InitSnapshot()                  copy current CR3 PML4 via physical read
        ├─ ByovdScannerInit()                  prime FNV1a64 of blacklist
        ├─ GameIntegrityInit()                 resolve CiValidateFileObject if present
        ├─ HwidCollectBoot()                   SMBIOS fanout → wire record HWID_HELLO
        ├─ ExecRegionScanInit + Snapshot       baseline of non-paged big pool outside known modules
        ├─ InputIntegrityInit + Snapshot       MouClass / KbdClass service-callback slot snapshot
        ├─ TamperRootkitInit + Snapshot        resolve + hash PiDDBCacheTable
        ├─ HookAuditInit + RegisterCallbacks   PsSetCreateThreadNotifyRoutine + ObRegisterCallbacks
        ├─ OverlayDetectInit()                 pid→parent map + overlay flag variable
        ├─ DmaDetectInit + Snapshot            PCI config-space + \Driver\pci PDO baseline
        ├─ ImageBackingInit + Baseline         page-walker baseline: PE hash + per-leaf flags
        ├─ Win32kGuardInit + Baseline          win32kbase!SynthesizeMouseInput prolog hash
        ├─ MousePollingInit + DiscoverDevices  mouclass write-pointer snapshot, start 1 ms DPC
        ├─ SecureBootAttestInit + Baseline     EFI/sysinfo/registry/TPM collect, PCR[0/7/14] snapshot
        ├─ HvciRequireInit + Baseline          CI options · CPUID hv · DeviceGuard registry collect
        ├─ OsVersionGateInit + Baseline        RtlGetVersion + UBR (advisory, flag only)
        ├─ VbsRequireInit + Baseline           SystemIsolatedUserModeInformation + CPUID hv + DG reg
        ├─ IommuRequireInit + Baseline         SystemDmaProtectionInformation + ACPI DMAR/IVRS + KDP reg
        ├─ TpmAttestInit + Baseline            TPM2_GetCapability + TPM2_ReadPublic(EK) + PCR fold + bundle
        ├─ HwidRefreshTpmBinding               fold TPM EK hash into HWID composite, re-emit extended
        ├─ SusThreadsInit                      256-slot per-TID suspend-streak tracker
        ├─ VhdDetectInit + Snapshot            \Driver\vhdmp / storvsp / arcsas PDO baseline
        ├─ SsdtIntegrityInit + Baseline        KiSystemCall64 hash + KSDT scan + hot Nt* prologue hashes
        ├─ DxgkGuardInit + Baseline            dxgkrnl bulk hash (lazy — retries from heartbeat if absent)
        ├─ HvDeepInit                          TF / CR3 / CPUID-coherence probes (trap probes gated off by default)
        ├─ ImageVerifyInit                     SeRegisterImageVerificationCallback(SeImageTypeDriver)
        ├─ FsFilterStart                       FltRegisterFilter + FltStartFiltering
        ├─ CoreStartWorker()                   30 s heartbeat loop
        └─ AcTamperSetInitComplete()           flip readiness xor-pair → HandleMux unblocks
```

The heartbeat loop then fans out every 30 s into one documented producer per detector, each of which writes typed records into the SPSC ring:

```mermaid
flowchart LR
    classDef tick fill:#0f172a,stroke:#38bdf8,color:#e0f2fe,stroke-width:2px
    classDef det  fill:#1e293b,stroke:#f472b6,color:#fce7f3,stroke-width:1px
    classDef nmi  fill:#1f2937,stroke:#f59e0b,color:#fde68a,stroke-width:1px
    classDef ring fill:#0b1120,stroke:#4ade80,color:#dcfce7,stroke-width:2px

    T["Heartbeat tick (30 s)"]:::tick

    NMI1["NmiWatchdogRequestCrossCpuSweep<br/>cross-CPU LSTAR / DEBUGCTL"]:::nmi
    NMI2["AcTamperDrainNmiFlags<br/>replay NMI-context violations"]:::nmi
    HB["EventsEmitHeartbeat"]:::det
    PML["Pml4Rescan<br/>system CR3 + game CR3s"]:::det
    KL["KldrDiffScan<br/>FNV1a64 diff + late BYOVD"]:::det
    EX["ExecRegionScanDiff<br/>big-pool exec regions"]:::det
    IN["InputIntegrityVerify<br/>Mou/Kbd slot drift"]:::det
    TR["TamperRootkitVerify<br/>PiDDB"]:::det
    DMA["DmaDetectVerify<br/>PCI sweep + PDO diff"]:::det
    PW["ImageBackingVerify<br/>page-walker per-module scan"]:::det
    W32K["Win32kGuardVerify<br/>SMI prolog hash + jmp detect"]:::det
    MPV["MousePollingVerify<br/>jitter window · σ · burst rate"]:::det
    SB["SecureBootAttestVerify<br/>EFI/sysinfo/reg + PCR[7] drift"]:::det
    HV["HvciRequireVerify<br/>CI options · hypervisor · DG reg"]:::det
    OSG["OsVersionGateVerify<br/>build / UBR drift (advisory)"]:::det
    VBS["VbsRequireVerify<br/>IUM flag byte · hv vendor · DG reg"]:::det
    IOM["IommuRequireVerify<br/>DmaProtectionsInUse · ACPI · KDP reg"]:::det
    TPM["TpmAttestVerify<br/>EK public hash · bundle nonce+PCRs"]:::det
    SUS["SusThreadsVerify<br/>protected-PID threads · suspend streak · unbacked start"]:::det
    VHD["VhdDetectVerify<br/>vhdmp/storvsp/arcsas PDO hot-plug diff"]:::det
    SSDT["SsdtIntegrityVerify<br/>KiSystemCall64 hash · KSDT + ServiceTable · Nt* prologues"]:::det
    DXGK["DxgkGuardVerify<br/>dxgkrnl bulk hash · jmp entry · module shift"]:::det
    HA["hook_audit (async)<br/>thread notify · ObReg · image load"]:::det
    MPD["mouse_polling DPC (1 ms)<br/>passive WritePointer sampling"]:::det
    FLUSH["ChannelFlushPending"]:::det

    RING[("SPSC wire ring")]:::ring

    T --> NMI1 --> NMI2 --> HB --> PML --> KL --> EX --> IN --> TR --> DMA --> PW --> W32K --> MPV --> SB --> HV --> OSG --> VBS --> IOM --> TPM --> SUS --> VHD --> SSDT --> DXGK --> FLUSH
    MPD -.updates window-.-> MPV
    HA -.-> RING
    NMI2 -.-> RING
    HB -.-> RING
    PML -.anomaly.-> RING
    KL -.BYOVD hit.-> RING
    EX -.unbacked exec.-> RING
    IN -.input hijack.-> RING
    TR -.PiDDB.-> RING
    DMA -.DMA hit.-> RING
    PW -.page-walk anomaly.-> RING
    W32K -.win32k hook.-> RING
    MPV -.polling verdict.-> RING
    SB -.secureboot mismatch.-> RING
    HV -.hvci off / drift.-> RING
    OSG -.build / ubr drift.-> RING
    VBS -.vbs off / ium drift.-> RING
    IOM -.kdp off / state drift.-> RING
    TPM -.ek drift / bundle.-> RING
    SUS -.suspicious thread.-> RING
    VHD -.hotplug mount.-> RING
    SSDT -.syscall / KSDT / Nt* drift.-> RING
    DXGK -.dxgkrnl bulk drift.-> RING
```

---

## 5. Device + DACL hardening

| Object | Path | Access |
|---|---|---|
| Control device | `\Device\CoreAC` (`\??\CoreAC`) | SYSTEM, Administrators — everyone else denied |
| Event device   | `\Device\CoreAC_EVT`              | SYSTEM, Administrators — everyone else denied |

The DACL is applied with `ObSetSecurityObjectByPointer` after device creation. Both ACEs are `GENERIC_ALL`; everyone else inherits the empty DACL and gets no access. Standard anti-cheat practice: user-mode companion runs as a SYSTEM service, nothing else can `CreateFile` on the device.

---

## 6. Anti-tamper

Six complementary checks:

1. **LSTAR (`0xC0000082`).** Snapshotted during `AcTamperArm` into an XOR-pair. On every IOCTL dispatch and every NMI callback the current value is compared to the reference. Mismatch → tamper event is enqueued and the MSR is rewritten to the known-good value.
2. **DEBUGCTL (`0x1D9`).** The LBR bit is checked from NMI context. If userland or a hypervisor flipped it to steal callstacks, we observe it where we can't be masked.
3. **Stack cookie.** A per-boot XOR-pair derived from `__rdtsc`. Mismatch is routed through the tamper event producer.
4. **Readiness XOR-pair.** `InitReadyFlag[0..1]` is cleared at boot and only flipped at the very end of `CoreDeferredInit`, after every baseline module has armed and `CoreStartWorker` returned OK. Verification is `a ^ b == 0xD15EA5EDBADC0FFE ^ CoreBootCookie()`. `HandleMux` consults this gate before every post-handshake operation and returns `CORE_AC_STATUS_NO_SESSION` + `TAMPER(AC_TAMPER_REASON_READINESS)` if the pair is not armed. Anything that zeros the pair at runtime (corruption, driver-image mutation that re-zeros `.data`) immediately locks the IOCTL surface instead of silently serving stale state.
5. **Return-site anchor.** `AcAnchorInit` captures `DriverStart` / `DriverSize` from the kldr entry at `DriverEntry` time. `AcAnchorCheckCallerRip` reads `_ReturnAddress()` at every `HandleMux` entry and verifies the return site lives inside the driver's own `.text` range. A dispatcher transplanted to a relocated copy would run outside our image bounds and trip `TAMPER(AC_TAMPER_REASON_ANCHOR)` with the observed RIP.

6. **Self-integrity.** `self_integrity` re-hashes our own executable sections each heartbeat against the load-time baseline and reports the first drifted byte; the same hash also feeds the session KDF, so a patched driver cannot hold a working session even if the drift report is suppressed (§7.26).

Boot cookie, LSTAR reference, stack cookie and readiness flag are all stored exclusively as XOR-pairs so a lazy scanner looking for the live value by signature finds nothing. The boot cookie itself is 64 bits from the CNG system RNG (falling back to a TSC / performance-counter mix if the RNG is unavailable), stored as `{ mask, mask ^ cookie }` with an independent random mask.

---

## 7. Detection surfaces

### 7.1 BYOVD scanner

Catches vulnerable drivers using four independent signals:

- **Manual substring match (lowercase case-fold Unicode).** A hand-curated list of ~60 names (`winring0`, `rtcore64`, `mhyprot2`, `dbutil_2_3`, `iqvw64`, `winio`, `phymem`, `atillk64`, `rwdrv`, …) baked into `byovd_scanner.c`. Kept separate from the imported feed so a bad upstream entry can never evict a local addition.
- **loldrivers.io substring match.** 490 additional lowercase basename stems (`.sys`/`.exe` stripped, ≥ 4 chars, not in the Microsoft-component denylist) derived from the loldrivers.io dataset.
- **loldrivers.io SHA-256 match.** 3,501 on-disk SHA-256 fingerprints baked in; on each kernel image load, the module computes `CryptoSha256File(FullImageName, …)` and compares against the blob. Catches recompiled variants that change strings or TimeDateStamp but keep the same bytes.
- **PE `TimeDateStamp` denylist.** `driver_ts_blacklist.c` carries timestamps known to belong to signed-but-weaponizable drivers.

All signals produce `WIRE_REC_BYOVD_HIT` records tagged with `ImageBase`, `ImageSize`, a `MatchFlags` bitmap (`SUBSTRING_MANUAL` / `SUBSTRING_LOL` / `SHA256_LOL` / `FILE_HASH_FAILED`), the matched substring, the full image path, a path FNV1a64, and the SHA-256 digest when the file hash succeeded. A single hit can carry multiple flag bits — e.g. a loldrivers entry whose SHA-256 also matches lights both `SUBSTRING_LOL` and `SHA256_LOL` in one record, which the backend can use for confidence weighting.

**Updating the loldrivers feed.** The two LOL arrays live in `src/byovd_blob.inc`, auto-generated by `tools/gen_byovd_list.py`:

```bat
python tools/gen_byovd_list.py            # pull live feed, overwrite .inc
python tools/gen_byovd_list.py --dry-run  # summarize without writing
python tools/gen_byovd_list.py --input drivers.json  # from local snapshot
```

The generator pulls `https://www.loldrivers.io/api/drivers.json`, filters entries where `Category` contains `"vulnerable"`, extracts lowercase stems from `Tags[]` + legacy `KnownVulnerableSamples[].Filename`, and extracts SHA-256 digests from `KnownVulnerableSamples[].SHA256` and `KnownVulnerableSamples[].Authentihash.SHA256`. The tree ships with a zero-entry placeholder `.inc` so the driver builds even if the generator has never been run.

### 7.2 PML4 physical walker

Reads the current CR3-pointed PML4 page via `MmCopyMemory` with `MM_COPY_MEMORY_PHYSICAL`. This bypasses virtual-address hooks placed by non-root hypervisors or EPT shadows. The initial snapshot is compared against each rescan; drift surfaces as `WIRE_REC_PML4_ANOMALY` records with observed vs. expected entries and the physical base.

### 7.3 HWID collection

The HWID module exists to give the backend something strong to ban against — not one serial that can be flashed over, but a multi-source fingerprint that survives spoofing of any single layer. It runs at boot through a single `HwidCollectBoot` pass (at `PASSIVE_LEVEL` from the deferred-init worker) and emits two records: the compact `WIRE_HWID_HELLO` (BIOS vendor, system manufacturer / product, baseboard serial, system UUID, RAM module count) and the full `WIRE_HWID_EXTENDED` with everything below. Both are hashed together into a composite SHA-256 + FNV1a64 for easy backend-side joins.

Sources:

- **SMBIOS roll-up.** `ZwQuerySystemInformation(SystemFirmwareTableInformation)` with provider `'RSMB'` → parser walks types 0 (BIOS), 1 (system), 2 (baseboard), and 17 (memory device) to extract vendor / product / UUID / serial / module count. BIOS-flashed spoofers can lie here, which is why it is folded in alongside the other sources rather than used alone.
- **CPU fingerprint.** CPUID sequence captures the stable identity bits that survive any software spoofer short of a hypervisor doing CPUID interception: vendor string from leaf 0, full brand string from `0x80000002..0x80000004`, signature (family/model/stepping) from leaf 1 EAX, feature bitmaps from leaf 1 ECX/EDX and leaf 7 EBX/ECX, logical processor count from leaf 1 EBX bits 16..23, physical addressing bits from `0x80000008` EAX. The **microcode revision** comes from `MSR_IA32_BIOS_SIGN_ID (0x8B)` under `__try/__except` so a filtered MSR read does not crash the driver; a non-zero microcode revision binds the fingerprint to the exact µcode patch running on the CPU. Microcode updates after a ban are visible as a mutation of the composite digest, which is by design — a backend doing CPU-side bans usually wants to re-verify after µcode roll-outs.
- **GPU + NIC PCI enumeration.** Full 0–255 bus scan via `HalGetBusDataByOffset(PCIConfiguration, …)`. For each `(bus, device, function)` whose vendor ≠ `0xFFFF`, the first 64 bytes of config space are captured and filtered by class code: `0x03` (display) → `Gpus[]` (up to 4), `0x02` (network) → `Nics[]` (up to 8). Each entry records VID / DID / subsys VID / subsys DID / class / subclass / prog-if / revision / BDF. This is the same primitive `dma_detect` uses, just projected onto a different class filter.
- **Monitor EDID.** Per-display registry walk under `\Registry\Machine\SYSTEM\CurrentControlSet\Enum\DISPLAY\<ManufacturerCode>\<Instance>\Device Parameters\EDID`. Each 128-byte EDID (manufacturer code, product code, serial, manufacture week/year, preferred timings) is kept verbatim plus SHA-256'd; the `InstanceId` from the registry path is kept as a stable identifier even when the EDID itself is parasitized (some docks and KVM switches rewrite it). Up to 4 monitors.
- **TPM EK.** The SHA-256 of the RSA-2048 EK's `TPM2B_PUBLIC` (handle `0x81010001`) is folded in from `tpm_attest`'s report after it baselines (see §7.19). This is the strongest single bit in the whole fingerprint — the EK is burned into the TPM silicon at manufacture, cannot be rewritten, and uniquely identifies the TPM part. Combined with manufacturer-cert chain verification, it is an identity the user cannot spoof without physically swapping the TPM.
- **ACPI table enumeration.** Best-effort `SystemFirmwareTableInformation` enumeration — VBS/HVCI systems may return `STATUS_NOT_IMPLEMENTED`, which the caller tolerates. Used to seed the §7.18 DMAR/IVRS presence check as a side effect.

**Composite digest.** After every collection pass (boot, and again after the TPM-binding refresh), the SMBIOS + extended fingerprint buffers are concatenated and SHA-256'd into `CompositeDigest` and FNV1a64'd into `CompositeFnv64`. These are what the backend hashes to decide ban-list membership. Any single-layer spoof changes one of the sub-fields; the composite moves, and the ban joins by hash.

**Why the TPM EK fold happens post-baseline.** HWID collection runs early (before any attestation modules), because the heavy wire records and SMBIOS enumeration need to be ready for the backend before telemetry starts. The TPM EK is read later by `tpm_attest` (§7.19) because it requires `TPM2_ReadPublic` and the full command/response plumbing. `HwidRefreshTpmBinding` is called after `TpmAttestBaseline` returns: it pulls the EK hash from the TPM module's report, writes it into the extended fingerprint, re-computes the composite, and re-emits `WIRE_HWID_EXTENDED`. Backends see both records — the first with `TpmEkPresent = 0`, the second with the real TPM binding — and keep the latter.

**What this does and doesn't ban.**

- Changing RAM, adding a GPU, swapping an NVMe: the SMBIOS roll-up changes partially, the composite moves. Backend-side policy decides whether to re-ban or re-provision.
- BIOS-flashed spoofer that rewrites UUID, baseboard serial, SMBIOS strings: the SMBIOS roll-up matches the spoofer's target, but the CPU brand / signature / microcode, the PCI VID:DID of GPU + NIC, the monitor EDID chain, and the TPM EK hash do not. The composite is a different machine.
- VM with a well-formed SMBIOS table: CPU signature probably matches the host (hypervisor exposes it), but the GPU enumeration will land on a VMware / VirtualBox / QEMU display adapter VID, the TPM EK will be a software TPM (or absent), monitor EDID will be a vendored default. The composite is a VM, not the host.
- Physical TPM swap: the EK hash changes. The composite is a different machine. Legitimate (motherboard RMA with replaced TPM) or not — the backend's ban policy decides.

### 7.4 Image + process callbacks

- `PsSetLoadImageNotifyRoutineEx` (resolved dynamically through `MmGetSystemRoutineAddress`, falling back to `PsSetLoadImageNotifyRoutine`) demultiplexes into kernel-image path (BYOVD scanner, module inventory diff) and user-image path (`WIRE_REC_IMAGE_LOAD`).
- When `ExtendedInfoPresent` is set and `CiValidateFileObject` resolved, the shim is invoked under `__try/__except`; a failing return produces `WIRE_REC_SIG_REJECT` with the image path, base and NTSTATUS.
- `PsSetCreateProcessNotifyRoutineEx` produces `WIRE_REC_PROCESS_ATTACH` (with parent PID + image path) and `WIRE_REC_PROCESS_EXIT` on teardown; exits also drop the PML4 watcher entry.

### 7.5 Unbacked execution regions

`exec_region_scan.c` drives `ZwQuerySystemInformation(SystemBigPoolInformation)` (class `0x42`). For each non-paged entry ≥ 256 B whose base does not fall inside a module from the boot `KldrSnapshotModules`:

- At boot it is written to the baseline (up to 1024 entries).
- At each heartbeat, anything new relative to that baseline is enqueued as `WIRE_REC_UNBACKED_EXEC` with up to 64 bytes of leading content, the pool tag, and a `Flags` bit set when the tag has non-printable bytes (useful heuristic for tags such as `'llehS'` left by shellcode trampolines).

Capped at 32 hits per pass to prevent telemetry floods.

### 7.6 Input class callback integrity

`input_integrity.c` references `\Driver\MouHID`, `\Driver\KbdHid` and `\Driver\i8042prt`, walks each upper device's `AttachedDevice` chain, and for every paired `\Driver\MouClass` / `\Driver\KbdClass` device scans the upper device's `DeviceExtension`. When it finds a slot whose value equals the class `PDEVICE_OBJECT` and whose next slot points above the class `PDRIVER_OBJECT`, that next slot holds the service callback. The slot address, the current value, **and the owning class driver's `DriverStart`/`DriverSize`** are snapshotted.

Two independent anomalies are emitted:

- **Baseline out-of-range.** The baseline callback pointer must live inside the matching class driver's image (`mouclass.sys` for mouse slots, `kbdclass.sys` for keyboard slots). If an attacker hooks the slot *before* Core_ac loads — modern synthetic-input drivers do this intentionally so drift-only detectors stay silent — the discovered pointer points at the attacker's driver instead. We raise `WIRE_REC_INPUT_HIJACK` + `WIRE_REC_TAMPER(AC_TAMPER_REASON_INPUT)` immediately at `InputIntegritySnapshot` time with observed == expected (the drift is zero, but the geometry is already wrong).
- **Runtime drift.** On every heartbeat the slot is re-read under `__try/__except`; anything that no longer equals the snapshot and no longer lands inside the class driver's range emits the same record pair.

The class-driver-range check is what catches the "interceptor installed before anti-cheat" path; the drift check continues to cover the normal "cheat loaded after" case.

### 7.7 PiDDBCache / MmUnloadedDrivers mutation

`tamper_rootkit.c` pattern-scans `ci.dll:.text` with the 21H1 and 22H2 signatures to resolve `PiDDBCacheTable`. The snapshot captures `RTL_AVL_TABLE.NumberGenericTableElements` combined with `DeleteCount` as a composite FNV.

On rescan, a drop in the AVL element count, or any FNV mismatch, produces `WIRE_REC_PIDDB_TAMPER` and routes a `WIRE_REC_TAMPER` with the matching reason code. Legitimate growth is folded into the expected state so the detector does not become sticky.

**`MmUnloadedDrivers` is not checked in this build.** The previous implementation located the table with a generic `mov rax, [rip+x]; test rax, rax; jz` signature and took the first match in `ntoskrnl:.text`, which is not a reliable way to find it; walking whatever that pointed at as an array of unloaded-driver entries could fault on an invalid kernel address, which `__try` does not catch. The resolver and the check were removed. `WIRE_REC_MMUNLOADED_TAMPER` (`0x53`) and `AC_TAMPER_REASON_MMUNLOADED` (`0x1006`) stay reserved on the wire and are never emitted. Bringing the check back needs a build-specific, verified way to locate the table.

### 7.8 Game-process PML4 drift

When the companion pushes an executable path via `IOCTL_AC_PUSH_PROCESS_PATH`, `game_integrity.c` matches the next user-image load's `FullImageName` against that blob (case-insensitive, tail match on wide chars). On a hit, `Pml4RegisterGameProcessByPid` resolves the target CR3 by attaching with `KeStackAttachProcess` + `__readcr3()` and snapshots its PML4 physical page. The heartbeat rescans each registered CR3 the same way the system CR3 is rescanned and emits `WIRE_REC_PML4_ANOMALY` with the owning physical base.

Up to `PML4_MAX_WATCHED` (8) processes can be registered concurrently. Entries are released on process-exit or driver unload.

### 7.9 Protected-process hook / handle audit

`hook_audit.c` closes the attack surface exposed through `NtUserSetWindowsHookEx`, `NtUserSetProp` and `NtUserSetProp2` — all three are the user-mode plumbing for parasite-DLL injection and foreign window-ownership mutation against the game process. Core_ac refuses to install an SSDT or inline detour (section 14 of this document); instead it collects the same audit intent through three documented kernel surfaces and gates every signal on the protected-PID set published by `game_integrity`:

- **Cross-process thread creation.** `PsSetCreateThreadNotifyRoutine` fires in the context of the thread being created. On every `Create == TRUE` whose target PID is a protected game PID and whose creator PID is not the target, we emit `WIRE_REC_HOOK_AUDIT` with `Operation = REMOTE_THREAD`, caller image path (`SeLocateProcessImageName`), caller TID, target image name (`PsGetProcessImageFileName`), and a KUSER_SHARED timestamp read under `__try/__except`. We also route a `WIRE_REC_TAMPER` with `AC_TAMPER_REASON_REMOTE_THREAD`. This is the terminal observable of SWHE-style injection, CreateRemoteThread, QueueUserAPC-into-a-worker, and most reflective-loader stubs.

- **Handle-right stripping on process / thread opens.** `ObRegisterCallbacks` with altitude `L"320800.4210"` installs a pre-op callback on `PsProcessType` and `PsThreadType` for both `HANDLE_CREATE` and `HANDLE_DUPLICATE`. For every user-mode (`KernelHandle == 0`) cross-process open against a protected target, the callback masks out `PROCESS_TERMINATE | PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_DUP_HANDLE | PROCESS_SET_INFORMATION | PROCESS_SUSPEND_RESUME` on process handles and `THREAD_TERMINATE | THREAD_SUSPEND_RESUME | THREAD_SET_CONTEXT | THREAD_SET_INFORMATION | THREAD_SET_THREAD_TOKEN | THREAD_IMPERSONATE | THREAD_DIRECT_IMPERSONATION` on thread handles, then emits `WIRE_REC_HANDLE_AUDIT` (original mask, stripped mask, caller image path, `WIRE_HANDLE_FLAG_THREAD` / `WIRE_HANDLE_FLAG_DUP`) and a paired `WIRE_REC_HOOK_AUDIT` with `Operation = HANDLE_STRIP`. The matching tamper reason is `AC_TAMPER_REASON_HANDLE_STRIP`. Same decision as an inline prefilter would make, no detour.

  Two refinements sit on top of the strip. **Trusted callers are exempt:** the System process and any protected process (`PsIsProtectedProcess` / `PsIsProtectedProcessLight`) keep their requested access, which covers `csrss`, `services`, `wininit` and antimalware engines that need real access to the game to keep the system working. The companion service is *not* exempt. **Reports are de-duplicated:** the access is stripped on every open, but the three records are only emitted once per `(caller PID, target PID, thread/dup flags)` per 30-second window (64-slot table, oldest evicted), and again inside the window only if a right that was not reported yet gets stripped. Without this, any tool that polls the game in a loop would push real detections out of the event ring. Stripping `PROCESS_VM_READ` also affects legitimate non-protected tools that read the game's memory from outside (external crash reporters, for instance).

- **Parasite-DLL image load.** The existing user-image notify now routes a second pass through `hook_audit`. When the target PID is protected we evaluate the full image path against three independent signals: (1) does it live under `\Windows\System32\`, `\SysWOW64\`, `\WinSxS\`, `\Assembly\` or `\Microsoft.NET\`; (2) does it live under the game executable's own directory (captured on the matching user-image load that triggered the protected-PID registration); (3) does the filename carry a suspect substring (`hook`, `inject`, `overlay`, `cheat`, `aimbot`, `wallhack`, …) and is the file unsigned (`IMAGE_INFO_EX.ImageSignatureLevel == 0 && ImageSignatureType == 0`). Any image that fails system-backed and game-dir checks, or that is unsigned, or that matches a suspect substring, produces `WIRE_REC_HOOK_AUDIT` with `Operation = PARASITE_DLL`, the composed `DecisionFlags`, the full target path, and the loading PID — plus `AC_TAMPER_REASON_HOOK_INJECT`.

The audit record carries operation code, decision flags, caller image, target image, and system time — every field derived from documented kernel calls. Nothing hooks `NtUser*`, nothing patches the SSDT, nothing writes to kernel code pages, and the stripping path is HVCI-safe.

Protected PIDs are published by `game_integrity.c` whenever a user-image load matches the companion-registered path (`CHANNEL_BLOB_PROCESS`), and cleared on process exit from the shared `PsSetCreateProcessNotifyRoutineEx` sink. Both the thread notify and the object callback no-op when the PID is not in that set, so the hot path cost on normal system traffic is a single interlocked read.

### 7.10 Overlay detection (window flags + parent chain)

`overlay_detect.c` catches overlay cheats by inspecting the extended-style flags that overlay windows almost always set, and cross-referencing the owning process against a parent-chain lineage built from the kernel's own process callback. Window enumeration itself is session-specific win32k state, so the companion service does the `EnumWindows` + `GetWindowLongPtr(GWL_EXSTYLE)` + `GetWindowThreadProcessId` pass and pushes each candidate into the driver through `IOCTL_AC_REPORT_WINDOW` as an `OVERLAY_WINDOW_REPORT`. The driver then evaluates:

- **Flag parse.** `WS_EX_LAYERED (0x80000)`, `WS_EX_TRANSPARENT (0x20)`, `WS_EX_TOPMOST (0x8)`, `WS_EX_NOACTIVATE (0x08000000)`, `WS_EX_TOOLWINDOW (0x80)`, `WS_EX_COMPOSITED (0x02000000)`, `WS_POPUP (0x80000000)`. The combination `WS_EX_LAYERED | WS_EX_TRANSPARENT` is tagged as `OVERLAY_FLAG_CLICKTHROUGH_COMBO` — this is the signature of a window that draws on top of the game but passes clicks through to it, i.e. the overlay rendering primitive used by essentially every ESP/aimbot overlay stack. Any three-of-five hit across `{TOPMOST, NOACTIVATE, TOOLWINDOW, LAYERED, POPUP}` is treated as overlay-shaped and triggers deeper analysis.

- **Process whitelist short-circuit.** The owning PID is resolved to its short image name through `PsGetProcessImageFileName`. Legitimate systems paint layered-topmost windows constantly — `dwm.exe`, `explorer.exe`, `sihost.exe`, `TextInputHost.exe`, `ApplicationFrameHost.exe`, `StartMenuExperienceHost.exe`, `ShellExperienceHost.exe`, `SearchUI.exe`, `SearchHost.exe`, `LockApp.exe`, `RuntimeBroker.exe`, `winlogon.exe`, `csrss.exe`, `fontdrvhost.exe`, `nvcontainer.exe`, `NVIDIA Share.exe`, `NVIDIA Overlay.exe`, and so on. A direct hit on that list ends evaluation.

- **Parent chain.** `overlay_detect` maintains its own `pid → parent_pid` map (1024 slots, spinlock-guarded) that is populated from the existing `PsSetCreateProcessNotifyRoutineEx` callback — `CreateInfo->ParentProcessId` on create, slot cleared on exit. Evaluation walks up to 16 ancestors looking for a whitelisted shell process. No whitelisted ancestor + overlay flags → `OVERLAY_FLAG_UNRELATED_PROCESS`. A missing parent entry (e.g. a process older than the driver load) raises `OVERLAY_FLAG_FOREIGN_PARENT`.

- **Class-name heuristic.** Tail-matches the reported class name against known cheat-overlay suffixes (`ImGui`, `ImGui Platform`, `CEF-OSC-WIDGET`, `Chrome_WidgetWin_0/1`, `*Overlay`). A hit sets `OVERLAY_FLAG_KNOWN_CLASS` and marks the window suspicious on its own.

- **Verdict.** A window is suspicious when any of (a) click-through combo + topmost/noactivate/toolwindow, (b) click-through combo + unrelated-process, or (c) known cheat class name hold. On a suspicious hit the module `InterlockedOr`s the full detect bitmap into the module-wide `volatile LONG g_OverlayFlag`, emits `WIRE_REC_OVERLAY_DETECT` (owner PID, parent PID, HWND, style/ex-style, detect flags, class name, title), and routes a `WIRE_REC_TAMPER(AC_TAMPER_REASON_OVERLAY)` carrying the owner PID.

The flag variable is the "set a bit when overlay seen" surface the detector exposes outside its own module. User mode can read it back directly via `IOCTL_AC_QUERY_OVERLAY_FLAG`; other kernel modules can call `OverlayDetectGetFlag()` / `OverlayDetectClearFlag()`. Detect-flag bits exposed in `overlay_detect.h`:

| Bit | Name | Meaning |
|---:|---|---|
| `0x0001` | `LAYERED`           | `WS_EX_LAYERED` present |
| `0x0002` | `TRANSPARENT`       | `WS_EX_TRANSPARENT` present (click-through) |
| `0x0004` | `TOPMOST`           | `WS_EX_TOPMOST` present |
| `0x0008` | `NOACTIVATE`        | `WS_EX_NOACTIVATE` present (window does not steal focus) |
| `0x0010` | `TOOLWINDOW`        | `WS_EX_TOOLWINDOW` present (hidden from Alt-Tab / taskbar) |
| `0x0020` | `COMPOSITED`        | `WS_EX_COMPOSITED` present |
| `0x0040` | `POPUP`             | `WS_POPUP` present |
| `0x0100` | `CLICKTHROUGH_COMBO`| `LAYERED` + `TRANSPARENT` co-occur |
| `0x0200` | `UNRELATED_PROCESS` | No whitelisted ancestor within 16 hops |
| `0x0400` | `FOREIGN_PARENT`    | Parent PID not tracked (process predates driver load) |
| `0x0800` | `KNOWN_CLASS`       | Class name matched a cheat-overlay suffix |
| `0x1000` | `SUSPICIOUS`        | Composite verdict — at least one of the suspicious conditions held |

### 7.11 DMA-card detection (PCI config-space + PDO cross-check)

`dma_detect.c` catches hardware DMA attack cards (pcileech-fpga / PCIeScreamer / LeetDMA / Captain-DMA / ZDMA and their derivatives) by sweeping the PCI config space the same way firmware does and matching several independent signals against each function:

- **Enumeration.** `HalGetBusDataByOffset(PCIConfiguration, bus, slot, …)` reads the first 64 bytes of config for every function on every (bus, device) across the full 0–255 bus range. Function 0 is probed first; multi-function devices (header-type bit 7) are expanded to all eight functions. The scan runs at `PASSIVE_LEVEL` from the deferred init thread (baseline pass) and from the heartbeat worker (verify pass). On the baseline pass every reachable function is captured as `{Bus, Device, Function, HeaderType, VendorId, DeviceId, Flags}`; the subsequent verify passes diff against that snapshot.

- **Fingerprint match.** A baked VID:DID list covers the canonical pcileech-fpga device identifiers (Xilinx `10EE:0007 / 0666 / 7011 / 7012 / 7014 / 7021 / 7022 / 7024 / 7028 / 7038 / 7A37 / 7D02 / 8011 / 8021 / 8024 / 8038 / 9011 / 9021 / 9024 / A011 / A021`, Altera `1172:E001 / 0004`, test VIDs `6666:6666 / 1234:1234`). An exact match sets `DMA_FLAG_KNOWN_DEVICE` and trips `DMA_FLAG_SUSPICIOUS` immediately — this is the smoking-gun case. A broader FPGA-vendor check (`10EE`, `1172`, `1204`, bogus VIDs) sets `DMA_FLAG_FPGA_VENDOR` as a secondary signal that only trips suspicious when combined with another anomaly below.

- **PCIe Device Serial Number.** For non-bridge devices the detector walks the standard-capability list (ptr `0x34` for header type 0, `0x14` for CardBus), locates the PCI Express capability (`CapID = 0x10`), then walks the extended-capability list from `0x100` looking for the Device Serial Number cap (`ExtCapID = 0x0003`). Legitimate PCIe silicon populates the DSN with a vendor-assigned EUI-64. DMA cards that spoof real VID:DIDs frequently leave the DSN zeroed — on any FPGA-vendor or known-device hit with `SerialNumber == 0`, `DMA_FLAG_ZERO_SERIAL` is set. When the PCIe cap is missing entirely on an FPGA-vendor device, `DMA_FLAG_NO_CAPABILITIES` is set instead.

- **PDO cross-check.** `\Driver\pci` is referenced through `ObReferenceObjectByName`, and every PDO on its `DeviceObject` chain is queried for `DevicePropertyBusNumber` and `DevicePropertyAddress`. A function visible to HAL config-space reads but absent from the pci.sys PDO list is the pattern a stealth DMA card produces when it attaches to a bus without allowing the enumerator to publish a device node — `DMA_FLAG_HIDDEN_PDO` is set on an FPGA-vendor or known-device hit under those conditions.

- **Hot-plug and header mutation.** Every verify-pass function is matched against the baseline on `(Bus, Device, Function, VendorId, DeviceId)`. A new function appearing after boot sets `DMA_FLAG_HOTPLUG`; the same slot reporting a different header type sets `DMA_FLAG_HEADER_MISMATCH`. A hot-plugged function with bus-master-enable set in Command register and no PDO backing is tagged `DMA_FLAG_BUSMASTER_UNCLAIMED` — the terminal state of a card that just powered on, enabled DMA, and never allowed itself to be enumerated by PnP.

- **Bridges.** Type-1 headers are read for `SecondaryBus` and `SubordinateBus`. A bridge whose subordinate falls below its secondary — a shape sometimes left behind by firmware that reroutes a captured bus — sets `DMA_FLAG_BRIDGE_ANOMALY`.

- **Verdict.** A function is suspicious when any of (a) known-device match, (b) FPGA-vendor + any of `{ZERO_SERIAL, NO_CAPABILITIES, HIDDEN_PDO, HOTPLUG}`, (c) `HOTPLUG` + `HIDDEN_PDO`, (d) `BUSMASTER_UNCLAIMED`, or (e) `HEADER_MISMATCH` holds. On a suspicious hit the module `InterlockedOr`s the detect bitmap into module-wide `volatile LONG g_DmaFlag`, emits `WIRE_REC_DMA_HIT` (`Bus/Device/Function`, `HeaderType`, VID/DID/subsys, Command/Status, class triplet, BAR[0..5], DSN, `DetectFlags`), and routes a `WIRE_REC_TAMPER(AC_TAMPER_REASON_DMA)` carrying `(bus<<16)|(dev<<8)|fn` as locator.

The flag variable is exposed outside the module the same way `g_OverlayFlag` is: user mode reads it with `IOCTL_AC_QUERY_DMA_FLAG`, other kernel modules call `DmaDetectGetFlag()` / `DmaDetectClearFlag()`. Detect-flag bits exposed in `dma_detect.h`:

| Bit | Name | Meaning |
|---:|---|---|
| `0x0001` | `KNOWN_DEVICE`        | VID:DID matched the baked DMA-card fingerprint list |
| `0x0002` | `FPGA_VENDOR`         | Vendor id is a known FPGA silicon vendor (Xilinx, Altera, Lattice, bogus test VID) |
| `0x0004` | `ZERO_SERIAL`         | PCIe Device Serial Number capability present but EUI-64 is zero |
| `0x0008` | `NO_CAPABILITIES`     | Status says capabilities present but the cap list did not surface the PCIe cap |
| `0x0010` | `HIDDEN_PDO`          | Function visible in PCI config space but no PDO under `\Driver\pci` |
| `0x0020` | `HOTPLUG`             | Function appeared on a slot that was empty at boot baseline |
| `0x0040` | `BUSMASTER_UNCLAIMED` | Hot-plugged function with bus-master-enable and no PDO backing |
| `0x0080` | `BRIDGE_ANOMALY`      | Bridge with `SubordinateBus < SecondaryBus` |
| `0x0100` | `HEADER_MISMATCH`     | Header type changed between baseline and verify on the same slot |
| `0x1000` | `SUSPICIOUS`          | Composite verdict — at least one of the suspicious conditions held |

### 7.12 Page-walker image backing

`page_walker.c` + `image_backing.c` answer "what is actually mapped for this driver?" instead of trusting what the module list claims. The walker takes a CR3-equivalent `DirectoryTableBase`, masks PCID and cache bits with the CPU's own `MAXPHYADDR` (`CPUID 0x80000008`), detects 5-level paging from `CR4.LA57`, and walks PML5 → PML4 → PDPT → PD → PT through `MmCopyMemory(MM_COPY_MEMORY_PHYSICAL)` — a PTE is never dereferenced as a kernel pointer. R/W and U/S are AND'd along the walk; NX is OR'd; PSE leaves at PDPTE (1 GB) and PDE (2 MB) are resolved correctly and tagged as large-page backed.

`image_backing` sits on top of the walker and runs three workflows:

- **Boot baseline.** For every module from `EnvEnumKernelModules`, PE headers are copied through the walker, the first executable section's VA range is walked granule-by-granule, each present leaf is `PhysMemReadRaw`'d into an 8 MiB staging buffer (holes stay zeroed, deterministic hash), and `CryptoSha256` fingerprints it. The baseline entry (`ImageBase`, `SizeOfImage`, text RVA + size, hash, `LargePageBacked`, path FNV) lands in a spinlock-guarded 1024-slot table.
- **Heartbeat verify.** Same scan path runs every 30 s. Per-module the module compares live counters against its baseline entry and the in-flight scan state; a non-zero `Flags` bitmap produces a `WIRE_PAGE_WALK_ANOMALY`.
- **Image-load hook.** `PsSetLoadImageNotifyRoutine`'s `SystemModeImage` leg routes through `ImageBackingOnKernelImageLoad`, which scans the freshly-loaded driver, snapshots it into the baseline table, and emits an immediate `PAGE_WALK_ANOMALY` with `NEW_MODULE` set when anything is already wrong (RWX, large-page backing, parse failure, …).

```mermaid
flowchart TB
    classDef src  fill:#1f2937,stroke:#f59e0b,color:#fde68a,stroke-width:1px
    classDef pw   fill:#0f172a,stroke:#38bdf8,color:#e0f2fe,stroke-width:1px
    classDef ib   fill:#1e293b,stroke:#f472b6,color:#fce7f3,stroke-width:1px
    classDef anom fill:#450a0a,stroke:#f87171,color:#fecaca,stroke-width:2px
    classDef ring fill:#0b1120,stroke:#4ade80,color:#dcfce7,stroke-width:2px

    MOD["EnvEnumKernelModules<br/>ZwQuery(SystemModuleInformation)"]:::src
    LDI["PsSetLoadImageNotifyRoutine<br/>(SystemModeImage)"]:::src

    DTB["PwGetSystemDtb<br/>KPROCESS.DirectoryTableBase"]:::pw
    WALK["PwWalk<br/>PML5 → PML4 → PDPT → PD → PT<br/>flags: R/W/U AND · NX OR"]:::pw
    RD["PhysMemReadRaw<br/>MmCopyMemory(PHYS)"]:::pw

    PE["Read PE headers via<br/>PwReadVirtualRange<br/>(gap-tolerant)"]:::ib
    SCAN["Per-granule classify<br/>4K / 2M / 1G · RWX · NX · W^X"]:::ib
    HASH["Fill 8 MiB .text staging<br/>SHA-256 over present+zero"]:::ib
    DIFF["Compare vs baseline<br/>hash drift · hole ratio · shrink"]:::ib

    RWX["RWX / W-text / NX-cleared"]:::anom
    LP["LARGE_PAGE backed kernel image"]:::anom
    HD["HASH_DRIFT .text"]:::anom
    HR["HOLE_RATIO_HIGH · TEXT_MISSING"]:::anom
    NM["NEW_MODULE"]:::anom
    PF["PARSE_FAIL"]:::anom

    RING[("WIRE_REC_PAGE_WALK_ANOMALY · 0x5A")]:::ring

    MOD --> DTB
    LDI --> DTB
    DTB --> WALK --> RD --> PE --> SCAN --> HASH --> DIFF
    SCAN --> RWX --> RING
    SCAN --> LP  --> RING
    DIFF --> HD  --> RING
    DIFF --> HR  --> RING
    DIFF --> NM  --> RING
    PE   --> PF  --> RING
```

Detect-flag bits exposed in `wire_records.h`:

| Bit | Name | Meaning |
|---:|---|---|
| `0x0001` | `PARSE_FAIL`         | PE headers unreadable or malformed through the walker |
| `0x0002` | `RWX`                | Leaf PTE had both Writable and !NX — RWX kernel page |
| `0x0004` | `WRITABLE_TEXT`      | Pages inside the first executable section are PTE-writable |
| `0x0008` | `NX_CLEARED_TEXT`    | Pages inside the first executable section have NX cleared along the walk (expected; combined with Writable → RWX) |
| `0x0010` | `HASH_DRIFT`         | SHA-256 of resident .text changed from the baseline hash |
| `0x0020` | `TEXT_MISSING`       | At least one granule inside .text was `NotPresent` or unreadable |
| `0x0040` | `LARGE_PAGE`         | Image backed by 2 MB / 1 GB granules — not how `MmLoadDriver` lays out images |
| `0x0080` | `HOLE_RATIO_HIGH`    | ≥ 60 % of .text granules are missing — unload race or a badly manual-mapped stub |
| `0x0100` | `SECTION_SHRUNK`     | Observed `SizeOfImage` dropped below the baseline value |
| `0x0200` | `RACE_OR_UNMAPPED`   | No resident leaf found across the whole image |
| `0x0400` | `NEW_MODULE`         | Module not present in the baseline (first-time sighting) |

What this closes that the prior PML4 scanner could not:

- Manual mappers that land their payload inside a legitimate module's `.text` but patch the page policy to `RWX` show up as `RWX | WRITABLE_TEXT` on the module that was co-opted, even when the patch stays inside a single PTE.
- EFI / early boot "LARGE_PAGE" hidden drivers surface because `MmLoadDriver` never backs an image with 2 MB / 1 GB leaves — any kernel image that walks that way is anomalous by construction.
- Rootkits that patch exported function bodies change the SHA-256 of `.text` deterministically, which trips `HASH_DRIFT` on the next 30 s verify.

### 7.13 win32kbase mouse-synthesis guard

Modern synthetic-input drivers reach the game through a small set of mouse-injection strategies: calling `MouseClassServiceCallback` directly with a trampolined stack frame, writing packets into mouclass's buffered data queue, forging a HID report in mouhid's device extension, completing a shadow IRP whose completion routine is `MouHid_ReadComplete`, and the terminal one — queueing a kernel APC into a GUI thread so `win32kbase!SynthesizeMouseInput` fires the packet directly. The first four all route through mouclass's service callback and are caught by §7.6 combined with §7.12 (the callback pointer has to land inside `mouclass.sys .text`, and `mouclass.sys .text` has to hash the same as it did at boot). The fifth bypasses the entire driver stack — the APC lands the synthetic packet directly in win32k's raw-input queue after every filter driver.

`win32k_guard.c` closes that gap:

- **Attach.** `win32kbase.sys` is a session driver — it is only visible in the loaded-module list from a thread attached to a session that has brought up win32k. `Win32kGuardBaseline` walks `SystemProcessInformation` for `winlogon.exe` (first choice; it owns the secure desktop from boot) or `explorer.exe` (fallback), takes a reference, and `KeStackAttachProcess`es onto it just long enough to read the module list.
- **Resolve.** Pattern-scan the attached `win32kbase.sys` `.text` for the 24-byte prologue that `SynthesizeMouseInput` has carried since Windows 10 1809: `48 8B C4 48 89 58 10 48 89 70 18 48 89 78 20 55 41 54 41 55 41 56 41 57`. Store the function VA, detach, drop the reference.
- **Baseline.** Through the page-walker, copy a 256-byte sample starting at the function VA, SHA-256 it, store both the hash and the first 16 bytes verbatim. This runs through `MmCopyMemory(MM_COPY_MEMORY_PHYSICAL)` so a non-root hypervisor cannot show us a clean read of a hooked page.
- **Verify.** Every heartbeat the same 256-byte sample is re-walked. A hash drift sets `W32K_HOOK_FLAG_HASH_DRIFT`. A prologue that starts with `E9 ??`, `EB ??`, `FF 25 ??`, `48 B8 ?? ?? ?? ?? ?? ?? ?? ??` or `49 BB ?? ?? ?? ?? ?? ?? ?? ??` (the canonical inline-detour openings) sets `W32K_HOOK_FLAG_JMP_PROLOGUE`. A `win32kbase` image base that moved between sessions sets `W32K_HOOK_FLAG_MODULE_SHIFTED`. Any non-zero flag emits `WIRE_REC_WIN32K_HOOK` with baseline + observed hash + the first 32 bytes of the live prologue, and routes `WIRE_REC_TAMPER(AC_TAMPER_REASON_W32K_SYNTHMOUSE)`.

What this does **not** cover yet, and is scheduled next:

- **APC injection detection.** The cheat does not need to hook `SynthesizeMouseInput` — it calls the pristine function from a GUI thread that it reached via a kernel APC. Detecting that requires walking the ApcState of the target thread, which depends on undocumented offsets; the record type `0x100E W32K_APC_INJECT` is already reserved in `anti_tamper.h` so the plumbing lands before the detector.
- **HID report MAC.** Tagging real HID reports in `MOUSE_INPUT_DATA.ExtraInformation` with a per-boot MAC and requiring the companion to verify the MAC before trusting a packet. This closes strategies 1–4 at the semantic layer — the cheat can forge the data, but not the MAC — at the cost of owning the service-callback slot ourselves at boot. HVCI-safe but feature-gated; planned as `mouse_mac.c`.

### 7.14 Mouse polling-rate anomaly detector

Kernel-side mouse-queue jitter analysis, **passive — no slot replacement, no code hooking, nothing written into mouclass**. Real USB HID silicon delivers packets with natural jitter the signal injection path cannot reproduce: a physical mouse at 1 kHz has σ(Δt) ≥ 60 µs and almost never produces a packet with Δt < 500 µs; a synthetic burst from `MouseClassServiceCallback` + trampoline or the shadow-IRP strategy delivers packets at rates that are flatly impossible on the USB bus.

Detection loop:

- **Discovery.** `MousePollingDiscoverDevices` walks `\Driver\MouClass`'s device chain. For each class device it sanity-checks the extension layout (`WritePointer @ +0x70`, `ReadPointer @ +0x78`, `QueueSize @ +0x88`, `DataQueueBase @ +0x68`): `QueueSize` must be in `[24 × 8, 0x10000]` and divisible by 24; read / write pointers must lie inside the queue; `DataQueueBase` must look like a non-paged kernel pointer. A device that fails sanity is skipped without ever being read from the DPC — a single BSOD from a mis-offsetted read would waste the whole detector.
- **1 ms DPC sample.** A `KTIMER` scheduled with `KeSetTimerEx` at `Period = 1 ms` fires `MpTimerDpc` at `DISPATCH_LEVEL`. For every valid device the DPC reads `WritePointer` under `__try/__except` (device extensions are non-paged, torn reads are tolerated), computes `deltaBytes` with wrap-around across `QueueSize`, divides by `sizeof(MOUSE_INPUT_DATA) = 24` to get `deltaPackets`, and distributes the elapsed tick-delta uniformly across those packets into a 100-sample rolling window. The per-device state is guarded by its own `KSPIN_LOCK`; the DPC uses `KeAcquireSpinLockAtDpcLevel`.
- **Heartbeat verdict.** Every 30 s `MousePollingVerify` takes each device's spinlock from PASSIVE_LEVEL, computes σ, burst rate (Δt < 500 µs), average, instantaneous Hz (packets in the trailing 1 s), and the max packets observed in a single 1 ms tick. The verdict thresholds match the C# reference project calibrated against real hardware:

| Flag | Condition | Verdict contribution |
|---|---|---|
| `LOW_STDDEV`        | σ ≤ 15 µs                       | `INJECTION` |
| `HIGH_BURST`        | burst rate ≥ 20.00 %            | `INJECTION` |
| `SUPER_HIGH_HZ`     | instant Hz > 10 000             | `INJECTION` |
| `MONSTER_BURST`     | > 20 packets in a single 1 ms tick | `INJECTION` |
| (soft) σ ≤ 60 µs    | one soft signal                 | `SUSPICIOUS` |
| (soft) burst rate ≥ 10 % | one soft signal            | `SUSPICIOUS` |

Any `INJECTION` verdict emits `WIRE_REC_MOUSE_POLLING` + `WIRE_REC_TAMPER(AC_TAMPER_REASON_MOUSE_POLLING)` with the owning class device, total packets / bursts, instant Hz, window averages, verdict and the exact set of flags that tripped. `SUSPICIOUS` emits the record alone (no tamper). `NATURAL` and `WAITING` emit nothing — this detector is designed to stay silent on honest hardware and scream on the Macku / KMBox / 2PC-HID / cheat-driver shapes.

What this closes:

- Any injection path that routes packets through `MouClassServiceCallback` (direct-call, trampolined-stack, buffered-queue-write, mouhid devExt forgery, shadow-IRP completion, or a capture-and-reinject interceptor) flows through `WritePointer`; the DPC sees the writes regardless of how the callback is called, who calls it, or what the stack says. The `SynthesizeMouseInput` path bypasses mouclass and is covered by §7.13 instead.
- No code is modified, no slot is reassigned, no interrupt is intercepted. The only observable side effect is a 1 ms periodic DPC, which costs a few hundred nanoseconds per CPU per tick — well inside the budget of a session that already runs NMI sweeps.

What this does **not** cover:

- Natively 8 kHz mice push ~8 packets per 1 ms tick, which collapses this detector's effective σ resolution for those devices. The `MaxPacketsPerTick` watermark + instant Hz still catch malicious bursts above ~10 kHz, but the σ-based path is best for 1–2 kHz hardware. A future mode with `KeSetHighResolutionTimer`-backed 250 µs sampling would restore full σ resolution on 8 kHz devices.
- An injector that rate-limits itself to one packet per 1 ms and includes artificial jitter above 60 µs can defeat this detector by construction. Combined with §7.6 (callback has to land in `mouclass.sys`) and §7.12 (`mouclass.sys .text` has to hash the same), the attack surface is pushed to "legitimate-looking packets that still enter through a legitimate callback" — at which point the HID-report MAC in the §7.13 roadmap is the right answer.

### 7.15 Secure Boot ↔ TPM PCR attestation

`secureboot_attest.c` answers the question competitive-integrity backends actually care about — *was Secure Boot policy really measured by firmware, or is the OS just repeating a value that user mode wrote in?* The module fails closed when the TPM is absent, splits software claims instead of OR-ing them, uses the `CONFIGURED` state for "keys enrolled, SB off," reads `PCR[0]` and `PCR[14]` alongside `PCR[7]`, and keeps the raw 32-byte digests rather than a boolean, so a backend can audit disagreements between layers rather than taking a single verdict on faith.

Four independent sources are collected at baseline (deferred-init worker, `PASSIVE_LEVEL`):

- **EFI variables.** `ExGetFirmwareEnvironmentVariable` is called with `EFI_GLOBAL_VARIABLE_GUID` (`8BE4DF61-93CA-11D2-AA0D-00E0-9803-2B8C`) for `SecureBoot` (firmware claim: `1` → on) and `SetupMode` (`1` → no Platform Key enrolled, i.e. not a production SB config even if `SecureBoot` reads `1`). Each flag lands in the report independently — `SB_FLAG_EFI_READABLE`, `SB_FLAG_EFI_ENABLED`, `SB_FLAG_EFI_SETUP_MODE`.
- **Kernel cached view.** `ZwQuerySystemInformation(0x91)` → `SystemSecureBootInformation` packs `{ BOOLEAN enabled; BOOLEAN capable; }`. Captured as `SB_FLAG_SYSINFO_READABLE / _ENABLED / _CAPABLE`. This is the cached OS view, not a TPM quote.
- **Registry.** `\Registry\Machine\SYSTEM\CurrentControlSet\Control\SecureBoot\State\UEFISecureBootEnabled` (`REG_DWORD`). Same class of data as the EFI var, just persisted by the OS, captured as `SB_FLAG_REGISTRY_ENABLED`.
- **TPM 2.0 `PCR_Read`.** `ZwCreateFile` on `\Device\TPM` (falling back to `\Device\TCM`), then `ZwDeviceIoControlFile` with `CTL_CODE(FILE_DEVICE_UNKNOWN, 0x200, METHOD_BUFFERED, FILE_ANY_ACCESS)` carrying `TPM_ST_NO_SESSIONS` + `TPM_CC_PCR_Read` + one SHA-256 selection (`sizeofSelect = 3`, bit set for the index). The response parser skips the 10-byte header, `pcrUpdateCounter`, `TPML_PCR_SELECTION`, then copies the first 32-byte digest. We read three PCRs:

| PCR | Role | Flag |
|---:|---|---|
| `0`  | CRTM / firmware measurement                                     | `SB_FLAG_PCR0_VALID` |
| `7`  | Secure Boot policy (PK / KEK / db / dbx)                        | `SB_FLAG_PCR7_VALID`, with `SB_FLAG_PCR7_ALL_ZERO` on the smoking-gun spoof |
| `14` | Boot authority / CustomKernelSigners                            | `SB_FLAG_PCR14_VALID`, with `SB_FLAG_BOOT_AUTHORITY_ZERO` if non-extended |

The collector preserves each 32-byte digest verbatim in the report (and in the wire record) so the backend can compare against known-good quotes or a previous boot — it is never collapsed to a boolean.

**Classification states** (`report.State` → `SB_STATE_*`):

| State | Condition |
|---|---|
| `UNKNOWN`          | nothing conclusive — software readable but no TPM path and no clear capable/disabled evidence |
| `UNSUPPORTED`      | no EFI vars, no sysinfo, no PCR7 — legacy BIOS boot, pre-UEFI firmware, or SB path entirely absent |
| `CAPABLE_DISABLED` | sysinfo says capable (or EFI vars readable), every software claim says disabled, `SetupMode == 0` |
| `CONFIGURED`       | PK enrolled (`SetupMode == 0`), SB readable, every software claim says disabled — "keys loaded, SB off" |
| `ENABLED`          | at least one software claim says enabled, PCR[7] readable and non-zero, `SetupMode == 0` |
| `PCR_MISMATCH`     | software claims enabled but PCR[7] is 32 zero bytes, OR software claims enabled and no TPM is addressable at all |

**Verdict — `SB_FLAG_SUSPICIOUS` trips when:**

- *Software claims enabled but PCR[7] is all zero* (`SB_FLAG_PCR7_ALL_ZERO`). PCR[7] is extended by firmware during measured boot; 32 zeroes means the measurement never happened. If the OS believes SB is on, either the EFI var / sysinfo / registry was spoofed by a bootkit / userland patch, or the TPM is being answered by something that will return whatever is asked for.
- *Software claims enabled and no TPM is present* (`SB_FLAG_OS_CLAIMS_NO_HARDWARE`). A Secure-Boot-enabled Windows install without a TPM is not a normal shape; it is what you see when the attestation hardware has been disabled or hidden from the OS. The earlier PoC left this path producing `ENABLED` from EFI/sysinfo alone — we fail closed.
- *EFI vs sysinfo vs registry disagree* (`SB_FLAG_CLAIM_DISAGREEMENT`). The three software layers answer independently; if they drift from each other, the layer that drifted is itself a signal about which plumbing was tampered.

**Runtime drift.** `PCR[7]` is append-only across a boot session — firmware extends it before the OS loads and nothing legitimate extends it afterwards. `SecureBootAttestVerify` re-reads PCR[7] every 30 s and diffs against the boot baseline. Any drift sets `SB_FLAG_PCR7_DRIFT | SB_FLAG_SUSPICIOUS` and routes `WIRE_REC_TAMPER(AC_TAMPER_REASON_SECUREBOOT)` — the only realistic way to see this in-session is a hypervisor / vTPM that will answer `PCR_Read` with whatever you want, which is exactly the class of attack this detector is designed to surface.

**Emission.** On baseline the module emits `WIRE_REC_SECUREBOOT_REPORT` unconditionally (so the backend always has the raw state for the session) and emits `WIRE_REC_TAMPER` only when `SUSPICIOUS` is set. On verify the wire record is re-emitted only when `SUSPICIOUS` transitions *into* set or when PCR[7] drifted, so the detector stays quiet on honest hardware.

**Flag bits** exposed in `secureboot_attest.h`:

| Bit | Name | Meaning |
|---:|---|---|
| `0x00000001` | `EFI_READABLE`           | `ExGetFirmwareEnvironmentVariable(SecureBoot)` returned success |
| `0x00000002` | `EFI_ENABLED`            | `SecureBoot` EFI byte == `1` |
| `0x00000004` | `EFI_SETUP_MODE`         | `SetupMode` EFI byte == `1` (no PK enrolled) |
| `0x00000008` | `SYSINFO_READABLE`       | `ZwQuerySystemInformation(0x91)` returned success |
| `0x00000010` | `SYSINFO_ENABLED`        | `SystemSecureBootInformation.Enabled == TRUE` |
| `0x00000020` | `SYSINFO_CAPABLE`        | `SystemSecureBootInformation.Capable == TRUE` |
| `0x00000040` | `REGISTRY_ENABLED`       | `UEFISecureBootEnabled` DWORD != 0 |
| `0x00000080` | `TPM_PRESENT`            | `\Device\TPM` (or `\Device\TCM`) opened |
| `0x00000100` | `PCR0_VALID`             | `PCR[0]` SHA-256 extracted |
| `0x00000200` | `PCR7_VALID`             | `PCR[7]` SHA-256 extracted |
| `0x00000400` | `PCR14_VALID`            | `PCR[14]` SHA-256 extracted |
| `0x00000800` | `PCR7_ALL_ZERO`          | `PCR[7]` digest is 32 zero bytes — Secure Boot policy never measured |
| `0x00001000` | `PCR7_DRIFT`             | `PCR[7]` observed at runtime differs from the boot baseline |
| `0x00002000` | `CLAIM_DISAGREEMENT`     | EFI / sysinfo / registry do not all agree on enabled vs disabled |
| `0x00004000` | `OS_CLAIMS_NO_HARDWARE`  | software claims enabled but no TPM is addressable |
| `0x00008000` | `BOOT_AUTHORITY_ZERO`    | `PCR[14]` (boot-authority / CustomKernelSigners) is 32 zero bytes |
| `0x00010000` | `SUSPICIOUS`             | composite verdict — at least one of the mismatch conditions held |

**Syscall-free fourth source.** The loader passes the firmware Secure Boot state to ntoskrnl, which mirrors it into `KUSER_SHARED_DATA.SharedDataFlags` (`+0x2F0`, `SHARED_GLOBAL_FLAGS_SECURE_BOOT_ENABLED`, bit 7). Reading it is a plain memory load with no syscall or EFI runtime call behind it, so a hook that fakes class `0x91` and the EFI variable together leaves it untouched. It is deliberately not a vote toward "enabled": it only dissents, and disagreement raises `SB_FLAG_KUSER_DISAGREE` (a flag, not `SUSPICIOUS`, until the backend has confirmed the bit per build). Class `0x92` adds the active policy publisher GUID, version and options (`SB_FLAG_POLICY_READABLE`). Some public write-ups place that bit at `+0x3C8`, but the WDK `C_ASSERT` pins `SharedDataFlags` at `+0x2F0`, and the driver uses the named field so it cannot drift.

**What this closes that an EFI-only check cannot.** Anything that only reads `SecureBoot` / `SystemSecureBootInformation` / `UEFISecureBootEnabled` is reading software-visible state. All three can be made to agree while the boot measurements never happened — a bootkit, a kernel patch applied before Core_ac loads, or a spoofed userland response to the service's own query. PCR[7] is written by firmware before the boot manager hands off, and a hypervisor / vTPM that answers `PCR_Read` with whatever is asked can be caught by the runtime drift check (a real TPM's PCR[7] does not change inside a boot session). Doing this in-driver means the measurement is read where the attacker cannot sit between the OS and the attestation hardware through a userland shim.

**What this does not cover yet** (tracked in §17):

- No quote. A raw `PCR_Read` is local and replayable. Binding PCR[7] to the EK name (`0x81010001`) through `TPM2_Quote` is the next step — the same `ReadPublic` / name-parse plumbing is already present in the reference implementation and will land as `secureboot_attest`'s next pass.
- No TCG event log parse. A non-zero `PCR[7]` only says *something* was extended. The `EV_EFI_VARIABLE_AUTHORITY` / `db` / `dbx` events are what tell you *what* was measured; replaying them against the running digest is how a backend upgrades from "the SB bank is not empty" to "the SB bank contains the policy this machine is supposed to be on."
- No "same-as-last-boot" baseline. The driver captures the boot digest; comparing it against a backend-persisted previous-boot value catches a quiet policy swap (PCR[7] non-zero both times, but different) that the local check cannot see.

### 7.16 HVCI / Core Isolation requirement

`hvci_require.c` is the gate competitive-integrity backends want when they are willing to say "no HVCI, no match." HVCI (Hypervisor-protected Code Integrity — the kernel half of Windows' Core Isolation / Memory Integrity) runs KMCI inside the root hypervisor's VTL1, which makes the kernel code-integrity decision one the guest VTL0 (where attackers run) can observe but cannot override. On an HVCI-enforcing host, unsigned kernel drivers do not load, kernel code pages are frozen read-execute by SLAT and cannot be made writable from inside the guest, and the entire class of BYOVD → disable-PatchGuard / inline-ntoskrnl attacks stops at the first write. Anti-cheats that want to raise the floor past BYOVD check for HVCI before letting a session start.

Three independent sources are collected at baseline, every layer tracked independently so a disagreement between them is itself a signal:

- **Kernel: live `CodeIntegrityOptions`.** `ZwQuerySystemInformation(SystemCodeIntegrityInformation = 103)` returns `{ ULONG Length; ULONG CodeIntegrityOptions; }`. The bitmap is the runtime truth — bit `0x0001` `ENABLED` (CI on), `0x0002` `TESTSIGN` (test-signing — kernel will load unsigned drivers signed with a user-generated key, bad for AC), `0x0080` `DEBUGMODE_ENABLED` (kernel debugger attached, bad for AC), `0x0400` `HVCI_KMCI_ENABLED` (HVCI actually running), `0x0800` `HVCI_KMCI_AUDITMODE` (HVCI reports violations but doesn't block), `0x1000` `HVCI_KMCI_STRICTMODE` (strict code-integrity policy on top of HVCI), `0x4000` `WHQL_ENFORCEMENT_ENABLED` (WHQL-signed-only). Each bit lands in the report as a dedicated `HVCI_FLAG_*`.

- **Hardware: CPUID hypervisor probe.** `__cpuid(1)` leaves `ECX[31] = hypervisor present`. On a set bit, `__cpuid(0x40000000)` returns the hypervisor vendor string in `EBX|ECX|EDX` — `"Microsoft Hv"` for the Hyper-V root scheduler (which is what HVCI runs on), `"VMwareVMware"` / `"KVMKVMKVM"` / `"VBoxVBoxVBox"` / `"XenVMMXenVMM"` / `"TCGTCGTCGTCG"` / `"QNXQVMBSQG"` for guests running under non-Microsoft hypervisors. The vendor string is both kept verbatim in the report and FNV1a32-hashed into a stable `HypervisorVendorHash` so backend joins are cheap. A foreign vendor is tagged with both `HVCI_FLAG_HV_VENDOR_FOREIGN` **and** `HVCI_FLAG_SUSPICIOUS` on its own — a cheater running the game inside a userland-visible VM is a well-known shape to isolate kernel-level modification from the host AC.

- **Policy: DeviceGuard registry.** `\Registry\Machine\SYSTEM\CurrentControlSet\Control\DeviceGuard\EnableVirtualizationBasedSecurity` (`REG_DWORD`) is the VBS master switch; `…\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity\Enabled` (`REG_DWORD`) is the HVCI scenario switch. These are the *intended* configuration, not the live state. Divergence between "policy says on" and "kernel says off" (or vice-versa) sets `HVCI_FLAG_CLAIM_DISAGREEMENT`.

**The specific shapes this detector catches that an EFI-only or registry-only check cannot:**

- **Hypervisor hidden from CPUID.** DeviceGuard registry says VBS is on, but `CPUID.1:ECX[31]` is clear — a non-root hypervisor is sitting between the guest and real hardware, filtering the CPUID the OS sees and answering MSR / hypercall reads with whatever will keep the kernel's cached HVCI story intact. Flagged as `HVCI_FLAG_HV_HIDDEN_FROM_CPUID | SUSPICIOUS`.
- **Foreign hypervisor vendor.** `Microsoft Hv` is Hyper-V's root scheduler, the only vendor HVCI actually runs on. Any other string — VMware, KVM, VirtualBox, Xen, QEMU, bhyve, bespoke — tells you the guest is being executed by something that is not the OS's HVCI stack, which is the setup commercial game-cheat VMs ship with.
- **Audit mode.** `HVCI_KMCI_AUDITMODE` set without `HVCI_KMCI_ENABLED` escalating to enforce is Microsoft's "report but don't block" mode — it looks like HVCI is on in the UI, but the guest VTL0 will still successfully load unsigned kernel code. Classified as `AUDIT_ONLY` and treated as `SUSPICIOUS`.
- **Test-signing or debug mode.** `CI_OPT_TESTSIGN` or `CI_OPT_DEBUGMODE_ENABLED` on top of anything else short-circuits to `TEST_SIGNING` state. A box in test-signing or with a kernel debugger attached does not need HVCI to be bypassed — the signing floor is already gone.
- **Runtime drift.** `HvciRequireVerify` re-reads `CodeIntegrityOptions` and the vendor string every 30 s and diffs both the raw options bitmap and the derived state against the boot baseline. A bit that moves at runtime (e.g. an attacker who got code to clear `HVCI_KMCI_ENABLED` through a shadow CI edit) sets `HVCI_FLAG_STATE_DRIFT | SUSPICIOUS` and routes `WIRE_REC_TAMPER(AC_TAMPER_REASON_HVCI)`.

**State classification:**

| State | Condition |
|---|---|
| `UNKNOWN`         | no CI info, no hypervisor, no registry — nothing to conclude |
| `UNSUPPORTED`     | hypervisor absent, VBS registry off, CI info unreadable — pre-VBS Windows, no HV capability, or kernel class blocked |
| `AVAILABLE_OFF`   | hypervisor present or registry says VBS on, but kernel bit `HVCI_KMCI_ENABLED` is clear — HVCI capable, deliberately disabled |
| `AUDIT_ONLY`      | `HVCI_KMCI_ENABLED` + `HVCI_KMCI_AUDITMODE` — reporting without enforcing |
| `ENFORCING`       | `HVCI_KMCI_ENABLED` set, no audit, no strict |
| `STRICT`          | `HVCI_KMCI_ENABLED` + `HVCI_KMCI_STRICTMODE` — strongest in-box setting |
| `TEST_SIGNING`    | `CI_OPT_TESTSIGN` or `CI_OPT_DEBUGMODE_ENABLED` set — kernel will accept unsigned drivers |

Anything that is not `ENFORCING` or `STRICT` sets `HVCI_FLAG_REQUIRED_NOT_MET` and raises `HVCI_FLAG_SUSPICIOUS`. The detector always emits `WIRE_REC_HVCI_REPORT` once at baseline (so the backend has the live state, the vendor string and the hash regardless of outcome) and emits it again only when `SUSPICIOUS` transitions into set or when `STATE_DRIFT` fires on verify — honest HVCI-enforcing hardware stays quiet after the hello.

**Flag bits** exposed in `hvci_require.h`:

| Bit | Name | Meaning |
|---:|---|---|
| `0x00000001` | `CI_READABLE`           | `ZwQuerySystemInformation(SystemCodeIntegrityInformation)` returned success |
| `0x00000002` | `CI_ENABLED`            | `CI_OPT_ENABLED` bit set in `CodeIntegrityOptions` |
| `0x00000004` | `CI_TEST_SIGN`          | `CI_OPT_TESTSIGN` set — test-signing accepted |
| `0x00000008` | `CI_DEBUG_MODE`         | `CI_OPT_DEBUGMODE_ENABLED` set — kernel debugger context |
| `0x00000010` | `CI_UMCI_ENABLED`       | `CI_OPT_UMCI_ENABLED` — user-mode CI active (WDAC) |
| `0x00000020` | `HVCI_KMCI_ENABLED`     | `CI_OPT_HVCI_KMCI_ENABLED` — HVCI actually enforcing KMCI |
| `0x00000040` | `HVCI_AUDIT_MODE`       | `CI_OPT_HVCI_KMCI_AUDITMODE` — report-only HVCI |
| `0x00000080` | `HVCI_STRICT_MODE`      | `CI_OPT_HVCI_KMCI_STRICTMODE` — strict policy on top of HVCI |
| `0x00000100` | `WHQL_ENFORCEMENT`      | `CI_OPT_WHQL_ENFORCEMENT_ENABLED` — WHQL-signed-only |
| `0x00000200` | `HYPERVISOR_PRESENT`    | `CPUID.1:ECX[31]` set |
| `0x00000400` | `HV_VENDOR_MICROSOFT`   | `CPUID.0x40000000` vendor == `"Microsoft Hv"` |
| `0x00000800` | `HV_VENDOR_FOREIGN`     | hypervisor present, vendor is not Microsoft Hv |
| `0x00001000` | `REG_VBS_ENABLED`       | `DeviceGuard\EnableVirtualizationBasedSecurity` DWORD != 0 |
| `0x00002000` | `REG_HVCI_ENABLED`      | `DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity\Enabled` DWORD != 0 |
| `0x00004000` | `CLAIM_DISAGREEMENT`    | registry policy and kernel live state disagree on HVCI |
| `0x00008000` | `STATE_DRIFT`           | `CodeIntegrityOptions` bitmap or derived state moved since boot |
| `0x00010000` | `HV_HIDDEN_FROM_CPUID`  | registry says VBS on but CPUID hypervisor bit is clear |
| `0x00020000` | `REQUIRED_NOT_MET`      | final state is not `ENFORCING` or `STRICT` |
| `0x00040000` | `SUSPICIOUS`            | composite verdict — any of the above required the detector to speak up |

**What this closes, concretely.** Everything a modern kernel cheat ships with — unsigned drivers loaded through a BYOVD, inline hooks on `ntoskrnl`, SSDT patches, `cr0.WP` clears, DKOM against the `ActiveProcessLinks` chain — needs the kernel to accept writes to kernel code pages or to load the attacker's driver. HVCI closes both. A backend that treats `HvciRequireGetFlag()` as a boot-time precondition (fail the session unless the flag is `HVCI_FLAG_HVCI_KMCI_ENABLED` without `HVCI_FLAG_HVCI_AUDIT_MODE` and without `HVCI_FLAG_HV_VENDOR_FOREIGN`) has removed BYOVD + inline-hook as a cheat-development path on that machine. The detector ships the full state to the backend rather than making the policy call in-driver, so operators can roll out the requirement gradually (log-only, soft-kick, hard-kick) without re-building the driver.

**What this does not cover** (tracked in §17):

- No Measured Boot replay. The detector sees the *runtime* answer the OS gives; a backend that wants ground-truth asks the TPM (via §7.15) for PCR[7] + PCR[11] + the TCG event log and verifies that HVCI was actually in the measurement chain. HVCI without a measured boot is a configuration the user can revert at reboot without the backend noticing.
- No VBS second-stage checks. VBS carries Credential Guard, Secure Launch, and System Guard alongside HVCI; these use their own `CodeIntegrityOptions` siblings (`SystemSecureKernelInformation`) that are not read here yet.
- No hypercall probe. A real Hyper-V root scheduler answers Hv#1 / Hv#2 hypercalls; a hostile hypervisor that returns `"Microsoft Hv"` from `CPUID.0x40000000` can still fail to implement the hypercall interface — a `HvHypercall(HvCallGetVpIndexFromApicId, …)` round-trip would catch that.

### 7.17 OS version gate (advisory)

`os_version_gate.c` is the one gate in the tree that intentionally does not escalate — it reports and lets the backend decide. The use case is Windows 11 25H2+ (build ≥ `26200`): a lot of competitive-integrity shops want to require current-gen Windows (HVCI defaults flipped on, PlayReady updates, Admin Protection, MMIO-restricted Windows), but they want to roll the requirement out in stages (log → soft-warn → soft-kick → hard-kick) rather than brick half the player base on day one.

Collection runs at `PASSIVE_LEVEL` from the deferred-init worker:

- **`RtlGetVersion`** → `RTL_OSVERSIONINFOEXW`: `MajorVersion`, `MinorVersion`, `BuildNumber`, `PlatformId`, `ServicePackMajor/Minor`, `ProductType`, `SuiteMask`, `szCSDVersion`. `RtlGetVersion` is the right call in the kernel — it ignores the manifest-based version shim that `GetVersion` honors in user mode, so a cheat cannot lie about the version through manifest compat.
- **UBR**: `\Registry\Machine\SOFTWARE\Microsoft\Windows NT\CurrentVersion\UBR` (`REG_DWORD`) — the patch-tuesday revision (`26200.1948` → UBR `1948`). Captured as `Ubr` in the report.

Classification is deliberately minimal — `UNREADABLE`, `WRONG_PLATFORM`, `TOO_OLD`, `MEETS_MIN`. No flag ever sets `SUSPICIOUS` on its own, no `TAMPER` ever fires. The backend reads `OsVersionGateGetFlag()` and decides policy. If the build moves at runtime (e.g. an in-session update bumps UBR), the wire record is re-emitted so the backend can observe the drift, still without raising tamper.

**Flag bits** exposed in `os_version_gate.h`:

| Bit | Name | Meaning |
|---:|---|---|
| `0x0001` | `READABLE`              | `RtlGetVersion` succeeded |
| `0x0002` | `IS_NT`                 | `PlatformId == VER_PLATFORM_WIN32_NT` |
| `0x0004` | `IS_WORKSTATION`        | `ProductType == VER_NT_WORKSTATION` (client SKU, not Server) |
| `0x0008` | `UBR_READABLE`          | UBR DWORD read from registry |
| `0x0010` | `MEETS_MIN_BUILD`       | `BuildNumber >= MinimumBuildRequired` |
| `0x0020` | `BELOW_MIN_BUILD`       | `BuildNumber <  MinimumBuildRequired` — the one the backend acts on |
| `0x0040` | `INSIDER_LEAK`          | reserved: Insider / preview build detection via UBR heuristic |
| `0x0080` | `SERVICE_PACK_PRESENT`  | legacy service-pack fields non-zero |

The minimum build is `OSG_DEFAULT_MIN_BUILD = 26200` and is a compile-time constant — the backend only needs to inspect the flag, not configure the driver. A future revision that moves the floor to `26300` is a one-line change.

### 7.18 VBS requirement

`vbs_require.c` is the VBS platform check: *is the secure kernel actually running inside VTL1?* HVCI (§7.16) runs on top of VBS; a backend that only checks the HVCI bit will accept a system where VBS is down but the `CodeIntegrityOptions` byte has not been refreshed. `vbs_require` goes to the authoritative source.

Collection:

- **IUM info.** `ZwQuerySystemInformation(SystemIsolatedUserModeInformation = 165)` returns a buffer whose first byte is a bitfield: bit 0 `SecureKernelRunning`, bit 1 `HvciEnabled`, bit 2 `HvciStrictMode`, bit 3 `DebugEnabled`, bit 4 `FirmwarePageProtection`, bit 5 `EncryptionKeyAvailable`. We parse the first byte only and surface each bit as its own flag.
- **Hypervisor identity.** Same CPUID probe as `hvci_require` — vendor string must be `"Microsoft Hv"` for VBS to actually be VBS. Foreign hypervisor sets `SUSPICIOUS` on its own, since VBS does not run under VMware / KVM / VBox.
- **Registry policy.** `DeviceGuard\EnableVirtualizationBasedSecurity` + `DeviceGuard\RequirePlatformSecurityFeatures` + `Lsa\LsaCfgFlags` for Credential Guard. A disagreement between `RegVbsEnabled` and the live `SecureKernelRunning` is the marker for policy pushed but not honored (common pattern on consumer hardware where VBS is configured but the firmware path blocks it).

Classification: `UNKNOWN` / `UNSUPPORTED` / `AVAILABLE_OFF` / `ENABLED` / `STRICT`. Anything not `ENABLED` or `STRICT` sets `REQUIRED_NOT_MET | SUSPICIOUS` and emits `TAMPER(VBS)`. Runtime drift on the IUM byte or state value triggers the same.

**Flag bits** exposed in `vbs_require.h` (abbreviated — `IUM_INFO_READABLE`, `SECURE_KERNEL_RUNNING`, `HVCI_RUNNING`, `HVCI_STRICT_MODE`, `IUM_DEBUG_ENABLED`, `FW_PAGE_PROTECTION`, `ENCRYPTION_KEY_AVAILABLE`, `REG_VBS_ENABLED`, `REG_VBS_REQUIRED`, `REG_LSA_CFG_ENABLED`, `CPUID_HV_PRESENT`, `HV_VENDOR_MICROSOFT`, `HV_VENDOR_FOREIGN`, `HV_HIDDEN_FROM_CPUID`, `CLAIM_DISAGREEMENT`, `STATE_DRIFT`, `REQUIRED_NOT_MET`, `SUSPICIOUS`). `IUM_DEBUG_ENABLED` alone trips `SUSPICIOUS` because the secure-kernel debugger attached to the TrustletRunningWithTcb path is not a normal consumer config and lowers the attestation ceiling.

### 7.19 IOMMU / Kernel DMA Protection requirement

`iommu_require.c` is the gate against PCI DMA cards (pcileech / Screamer / LeetDMA / Captain-DMA / ZDMA — the same hardware `dma_detect` §7.11 fingerprints after the fact). If Kernel DMA Protection is in use, the IOMMU — VT-d on Intel, AMD-Vi on AMD — refuses DMA from any device that was plugged in without a signed PnP binding, which is the boot-time + hotplug surface those cards exploit. A backend that requires Kernel DMA Protection has removed the physical class of DMA attack from in-session threats.

Collection:

- **Live state.** `ZwQuerySystemInformation(SystemDmaProtectionInformation = 141)` → `{ BOOLEAN DmaProtectionsAvailable; BOOLEAN DmaProtectionsInUse; }`. `Available` means the firmware exposed an IOMMU table and Windows picked it up; `InUse` means Windows is actively routing DMA through it.
- **Hardware presence.** `SystemFirmwareTableInformation` against provider `'ACPI'` with `TableID = 'DMAR'` (Intel VT-d DMA Remapping) and `'IVRS'` (AMD-Vi I/O Virtualization Reporting Structure). A zero-byte get returning `STATUS_BUFFER_TOO_SMALL` or `STATUS_SUCCESS` means the table exists on this box. These are the firmware-level markers for IOMMU capability.
- **Registry policy.** `DeviceGuard\Scenarios\KernelDmaProtection\Enabled` (KDP policy switch) + `DmaSecurity\AllowBootDMA` (whether external DMA is accepted before login). `AllowBootDMA == 0` sets `REG_BOOT_DMA_BLOCK`, which is the strongest policy — blocks hotplug DMA until user login.

Classification: `UNKNOWN` / `UNSUPPORTED` / `AVAILABLE_OFF` / `IN_USE`. Anything not `IN_USE` sets `REQUIRED_NOT_MET | SUSPICIOUS` and emits `TAMPER(IOMMU)`. Policy + live state disagreement (registry says on, live says off) sets `CLAIM_DISAGREEMENT`. Runtime drift on the state triggers re-emission.

**Flag bits** exposed in `iommu_require.h`: `DMA_INFO_READABLE`, `DMA_PROT_AVAILABLE`, `DMA_PROT_IN_USE`, `REG_KDP_ENABLED`, `REG_BOOT_DMA_BLOCK`, `DMAR_TABLE_PRESENT`, `IVRS_TABLE_PRESENT`, `CLAIM_DISAGREEMENT`, `STATE_DRIFT`, `REQUIRED_NOT_MET`, `SUSPICIOUS`.

This complements §7.11 — `dma_detect` catches a DMA card that is *already in the machine*; `iommu_require` catches a machine configured in a way that would let any future DMA card land its payload. One is "is a card there right now," the other is "is the hardware policy against DMA cards actually on."

### 7.20 TPM 2.0 attestation

`tpm_attest.c` is the strongest identity signal the driver produces, and the module `secureboot_attest` (§7.15) was always a stepping stone toward. Reading PCR[7] locally proves "this host saw a Secure Boot measurement at boot"; it does *not* prove "this specific TPM part saw it." A real attestation binds the measurement to an identity the attacker cannot forge — the EK (Endorsement Key), burned into the TPM silicon at manufacture, signed by the manufacturer's CA, uniquely identifying the TPM part.

What this module collects:

- **TPM properties via `TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES)`.** Per-property round-trips to pull `TPM_PT_MANUFACTURER (0x105)`, `TPM_PT_VENDOR_STRING_1 (0x106)`, `TPM_PT_FIRMWARE_VERSION_1 (0x10B)`, `TPM_PT_FIRMWARE_VERSION_2 (0x10C)`. The manufacturer four-char string (e.g. `"IFX "` = Infineon, `"INTC"` = Intel PTT fTPM, `"AMD "` = AMD fTPM, `"STM "` = STMicroelectronics, `"NTC "` = Nuvoton, `"IBM "` = SW-TPM) tells the backend whether this is discrete TPM silicon or a firmware TPM; firmware versions tell it whether the TPM is patched against the published vulnerability sets (TPM-FAIL / TPM-Spark / ROCA).
- **EK public key via `TPM2_ReadPublic(0x81010001)`.** The handle `0x81010001` is the standard persistent RSA-2048 EK (TCG EK Credential Profile section 2.1.5). We parse the response as `TPM2B_PUBLIC` (2-byte size + `TPMT_PUBLIC`) followed by `TPM2B_NAME` (2-byte size + name blob). The name is `SHA-256(TPMT_PUBLIC)` — a stable identity for this TPM. We also SHA-256 the raw `TPMT_PUBLIC` ourselves to produce a second identity hash (`EkPublicSha256`). Both are stored in the report and emitted on the wire.
- **PCR fold from `secureboot_attest`.** Rather than re-reading the TPM, we pull the already-cached PCR[0], PCR[7], and PCR[14] digests from §7.15's report. This keeps the two modules consistent and halves the number of TPM round-trips.
- **Companion-pushed nonce.** The companion issues `IOCTL_AC_PUSH_TPM_NONCE` with 32 fresh bytes before the attestation round. The nonce is stored under the report lock and consumed on the next baseline / verify pass. A real session rotates the nonce every cycle.

**The attestation bundle.** On every pass where EK + nonce + PCRs are all present, the module computes:

```
BundleSha256 = SHA-256( Nonce || EkName || EkPublicSha256 || PCR[0] || PCR[7] || PCR[14] )
```

This is not a *signed* quote — we do not hold the private half of any key the TPM would sign with — but it is a nonce-bound, replay-safe projection of (TPM identity, measured boot state) that the backend verifies as the four things it gets together:

1. The nonce the backend issued this round (so an old captured bundle cannot be replayed).
2. The TPM name + public hash (so it is bound to a specific TPM part, which the backend can cross-check against a manufacturer-cert catalog it owns).
3. The measured boot digests (so Secure Boot policy is tied to this TPM, not to some other TPM a replay attack would substitute).
4. All of it, hashed, under one commitment the backend verifies with its own copy of the inputs.

A real `TPM2_Quote` with an AK is the natural next step and is in the §17 roadmap — it signs the bundle with a key the TPM proves is bound to the EK. The current bundle is strictly weaker than that, but strictly stronger than §7.15's raw `PCR_Read` alone: it adds the identity binding and the challenge nonce.

**State classification:** `UNKNOWN` / `NO_TPM` / `EK_FAILED` / `PROPS_ONLY` / `EK_READY` / `BUNDLE_READY`. `NO_TPM`, `EK_FAILED`, and `PROPS_ONLY` all trip `SUSPICIOUS` + `TAMPER(TPM_ATTEST)`. `BUNDLE_READY` is the terminal happy state and is what the backend verifies.

**Runtime drift.** Every heartbeat re-reads the EK public and the PCRs. An EK name / hash that moves is a TPM swap mid-session (physically impossible without a boot) — trips `EK_DRIFTED | SUSPICIOUS`. A bundle hash that moves without an EK change means the PCRs moved — PCR[7] drift is already called out by §7.15, but the bundle drift gets its own flag so the backend can observe it even if the SB module's wire record was missed.

**IOCTLs:** `IOCTL_AC_PUSH_TPM_NONCE (0x81D)` pushes 32 bytes, `IOCTL_AC_QUERY_TPM_ATTEST_FLAG (0x81E)` returns the live flag bitmap, `IOCTL_AC_QUERY_TPM_ATTEST_REPORT (0x81F)` returns the full report including the EK name, EK public hash, nonce, PCR digests, and bundle hash.

**Flag bits** exposed in `tpm_attest.h`: `TPM_PRESENT`, `PROPS_READABLE`, `MANUFACTURER_KNOWN`, `EK_READABLE`, `EK_NAME_EXTRACTED`, `EK_PUBLIC_HASHED`, `PCRS_PRESENT`, `NONCE_PRESENT`, `BUNDLE_READY`, `BUNDLE_DRIFTED`, `EK_DRIFTED`, `SUSPICIOUS`.

### 7.21 Suspended / unbacked-start thread detector

`sus_threads.c` is the kernel side of a check that the forensic scanner in `detectac src` runs post-mortem against prefetch and USN journal evidence — in the driver it runs *live*, every heartbeat, and only against protected game PIDs so the hot path on normal system traffic is a single interlocked read. The target is the terminal observable of two cheat shapes the other detectors cannot see at the thread granularity:

1. **Manual-mapped stubs.** A reflective loader allocates `RWX` memory in the game process, copies a PE in by hand, and spawns a thread whose `Win32StartAddress` lands inside that allocation. The allocation never shows up in the PEB `InLoadOrderModuleList`, so the start address is *not backed by any loaded module*. `image_backing` (§7.12) catches this when the allocation goes through the kernel-side big pool; `sus_threads` catches it when the allocation lives in user-mode heap / private memory, which is the overwhelmingly common case for game-side injectors.
2. **Thread-hijack shellcode.** A cheat `SuspendThread`s an existing game thread, patches its context (or walks a trampoline), and either leaves it suspended indefinitely or resumes it. A thread stuck in `KWAIT_REASON Suspended` across many heartbeats is not a normal shape — real suspensions are either brief (worker throttling) or come from well-known shells (dbgsrv / kdcom). Tracking the streak catches the slow-drip hijack that a single-snapshot detector would miss as noise.

Collection runs through `ZwQuerySystemInformation(SystemExtendedProcessInformation = 0x39)`, which hands back `SYSTEM_PROCESS_INFORMATION` records each followed by a `SYSTEM_EXTENDED_THREAD_INFORMATION[]`. The extended thread info carries `Win32StartAddress` alongside the regular `StartAddress` — the former is what `CreateThread` / `NtCreateThreadEx` sets as the user-visible entry (and is what Process Hacker displays); the latter is what the kernel actually schedules (`ntdll!RtlUserThreadStart` for normal threads, i.e. not useful for backing checks). We prefer `Win32StartAddress` when non-zero and fall back to `StartAddress` otherwise.

Per protected PID the module:

- Walks `UsermodWalkProcessModules` (which `KeStackAttachProcess`es into the target and reads `PEB.Ldr.InLoadOrderModuleList`) to collect up to 1024 `[base, base+size)` ranges. The backing check below only runs when that walk completed: if it faulted partway (the target controls everything behind its PEB) or hit the range cap, a partial list would flag every thread starting in a module the walk never reached, so the pass skips `UNBACKED_*` for that process.
- Reads the short image name via `PsGetProcessImageFileName` for the wire record.
- For each thread entry:
    - If `WaitReason == 5` (`Suspended`), looks up `(pid, tid)` in a 256-slot spin-locked tracker, increments the per-slot `SuspendStreak`, and stamps `LastTick` with the current verify-pass counter. A streak of `≥ ST_STUCK_STREAK_THRESH` (3) sets `STUCK_SUSPENDED`.
    - If `Win32StartAddress != 0` and does not fall inside any collected module range → `UNBACKED_WIN32`. If `Win32StartAddress == 0` and `StartAddress` is likewise unbacked → `UNBACKED_START`.
- At end of pass, `ReapSlots` clears every tracker entry whose `LastTick` is not the current tick — a TID that has gone away (process exited, thread terminated, no longer suspended) is forgotten immediately, so the slot table never grows and the streak resets if a thread briefly leaves suspended and comes back.

A composite `SUSPICIOUS` verdict fires when `STUCK_SUSPENDED` or any `UNBACKED_*` flag is set; a bare `SUSPENDED` without a streak or unbacked start does not emit (worker pools, dbgeng, and the win32k message pump all legitimately sit in Suspended for short windows). On a hit the module emits `WIRE_REC_SUS_THREAD` with `(pid, tid, StartAddress, Win32StartAddress, CreateTime, WaitReason, ThreadState, SuspendStreak, Flags, ImageName[16])`, routes `WIRE_REC_TAMPER(AC_TAMPER_REASON_SUS_THREAD)` with the TID as locator, and `InterlockedOr`s the flags into module-wide `g_Flag` for fast read-through by other modules.

**Flag bits** exposed in `wire_records.h`:

| Bit | Name | Meaning |
|---:|---|---|
| `0x00000001` | `SUSPENDED`         | `SYSTEM_THREAD_INFORMATION.WaitReason == Suspended (5)` this pass |
| `0x00000002` | `STUCK_SUSPENDED`   | Same `(pid,tid)` suspended across ≥ 3 consecutive verify passes |
| `0x00000004` | `UNBACKED_START`    | `StartAddress` does not land in any loaded module of the owning process |
| `0x00000008` | `UNBACKED_WIN32`    | `Win32StartAddress` does not land in any loaded module of the owning process |
| `0x00000010` | `FOREIGN_START`     | reserved: start address outside the game's primary image |
| `0x00000020` | `NEW_THREAD`        | reserved: thread not seen in the previous pass (TID first-sighting) |
| `0x00001000` | `SUSPICIOUS`        | composite verdict — at least one of the suspicious conditions held |

**What this closes that `hook_audit` alone could not.** `hook_audit` catches cross-process thread creates (`CreateRemoteThread`) via `PsSetCreateThreadNotifyRoutine`. That fires at creation time — fine for the "parasite spawns a worker" case, blind to the "same-process injector spawns its own worker from inside the target" case (a loader DLL that already lives in-process). `sus_threads` catches the surviving thread by fingerprint of where its code lives, so a same-process spawn whose `Win32StartAddress` points into private memory still trips. Combined, the two modules cover both the cross-process and in-process spawn paths.

**What this does not cover.** Threads whose `Win32StartAddress` is forged to point inside a legitimate module (e.g. a cheat that spawns the worker with an entry equal to `ntdll!RtlUserThreadStart` and then redirects RIP via a trampoline inside its own private allocation) will slip past the backing check. Pairing with §7.12's image-backing walker — which validates that the `.text` of the pointed-at module actually hashes the same — closes that window; `sus_threads` and `image_backing` together refuse to accept both "the entry points into a known module" *and* "the known module is unmodified" simultaneously.

### 7.22 VHD / Hyper-V storage mount detector

`vhd_detect.c` is a boot-baseline + hot-plug detector for virtual disks. The attacker shape it targets is well-known in the cheat ecosystem: a signed loader that boots off a VHD / VHDX mounted *after* the game starts, so every file artifact the loader writes (prefetch, USN journal, executed-files list, PE caches) lives on a volume that gets unmounted when the match ends. Forensic post-mortem scanners like `detectac src` never see the trace. A kernel detector that fingerprints the mount in real time is the only way to surface this.

Detection is topology-level, not path-level: the module does not scan file paths looking for `\Device\VhdHardDisk...` — it goes to the owning driver stack directly. Three driver names are probed through `ObReferenceObjectByName` with `*IoDriverObjectType`:

- `\Driver\vhdmp` — Microsoft's VHD miniport (VHD / VHDX / VHDS, PowerShell `Mount-VHD`, `New-VHD`, the Windows Storage Spaces plumbing).
- `\Driver\storvsp` — Hyper-V storage VSP (containers / child-partition pass-through disks).
- `\Driver\arcsas` — ARC-attached SAS (less common VHD-adjacent attach stack; kept for completeness).

For each driver the module walks `DriverObject->DeviceObject->NextDevice` (same primitive `dma_detect` §7.11 uses for `\Driver\pci`) and treats each PDO on the chain as one mounted VHD. The walk runs twice:

- **Snapshot (boot).** Every PDO pointer visible on the chain is captured in a 32-slot baseline array and emitted immediately as `WIRE_REC_VHD_MOUNT` with `VHD_FLAG_PRESENT_AT_BOOT` — informational, no tamper. A machine that legitimately runs on a VHD (containers, Windows-to-Go, Hyper-V guests) sees all of them at baseline and nothing after, which is the happy quiet state.
- **Verify (every heartbeat).** The chain is re-walked. Any PDO pointer not in the baseline is a new mount — `VHD_FLAG_HOTPLUG_MOUNT | VHD_FLAG_SUSPICIOUS` is set, the new PDO is appended to the baseline (so it does not re-fire every heartbeat), the record is emitted, and `WIRE_REC_TAMPER(AC_TAMPER_REASON_VHD_MOUNT)` is routed with the device pointer as locator.

For each emitted mount the module also resolves two diagnostics:

- **DOS name** via `IoVolumeDeviceToDosName`. On VHD PDOs this often returns `STATUS_INVALID_PARAMETER` (the PDO vhdmp exposes is not itself the volume device — the real volume device sits higher in the stack, past volmgr → partmgr → volsnap). The caller tolerates that: on failure, `VolumePathLen` stays zero and `VHD_FLAG_MISSING_DOSNAME` is set. On success, the DOS name (e.g. `\DosDevices\F:`) lands in the record.
- **Lower device** via `IoGetLowerDeviceObject` — the one immediately below the vhdmp PDO on the attached-device stack, dereferenced after capture. Useful to the backend for distinguishing a vhdmp PDO attached directly to the volmgr stack (a standalone VHD) from one attached to another virtual disk (nested / differencing).

**Flag bits** exposed in `wire_records.h`:

| Bit | Name | Meaning |
|---:|---|---|
| `0x0001` | `PRESENT_AT_BOOT`    | PDO was visible on the driver chain at snapshot time — informational |
| `0x0002` | `HOTPLUG_MOUNT`      | PDO appeared on the chain after boot — the one the backend acts on |
| `0x0004` | `MISSING_DOSNAME`    | `IoVolumeDeviceToDosName` did not resolve a DOS path (common on vhdmp PDOs — not fatal, informational) |
| `0x1000` | `SUSPICIOUS`         | Composite verdict — currently equivalent to `HOTPLUG_MOUNT` |

**What this closes that a file-path scan cannot.** A path-based check against the running image list is reactive — the loader has to have *already run* for the game process to have an image loaded from `\Device\VhdHardDisk<guid>\...`. The topology check sees the VHD the moment the mount IRP completes, which is before the first image under it is loaded. Combined with `image_backing` (§7.12), the backend learns both "a VHD was just mounted" (`vhd_detect`) and "a driver / module loaded off an unbacked path" (`image_backing`) as two independent records naming the same session.

**What this does not cover.**

- **Pre-game mount.** A VHD that is already mounted when the driver loads lands in the baseline and emits `PRESENT_AT_BOOT` without tamper. Distinguishing a legitimate always-on VHD from a cheat VHD the player mounted before launching the game is a backend policy call — the record carries the driver name + DOS name + lower device so the backend can allow-list containers / Windows-to-Go disks and treat the rest as suspicious.
- **Non-Microsoft VHD stacks.** VeraCrypt / BestCrypt / third-party disk encryption that exposes a virtual volume under its own driver name is not in the probe list. Adding a driver is a one-line change to `g_VhdDriverNames[]`; the detection shape (`DriverObject->DeviceObject` walk) is identical.

### 7.23 SSDT / KiSystemCall64 integrity

`ssdt_integrity.c` is a passive, HVCI-friendly detector for syscall-dispatcher patching. It reaches the same signal an inline SSDT hook or a stack-walk / frame-rewrite interceptor would — without hooking anything — by reading the dispatcher and the service-table through the `page_walker` physical-read primitive. A virtual-address hook can lie to any read that goes through the kernel's own RIP; `MmCopyMemory(MM_COPY_MEMORY_PHYSICAL)` returns the actual bytes the CPU will execute, which is what we want to verify.

Three independent surfaces are baselined and re-checked each heartbeat:

- **KiSystemCall64 dispatcher.** `LSTAR` (`0xC0000082`) is read at baseline, its target physical-read for 512 bytes, SHA-256 digested. Each heartbeat re-reads + re-hashes and compares. Any drift raises `SSDT_HOOK_FLAG_SYSCALL_DRIFT`. A prologue-shape detector also flags `JMP_PROLOGUE` when the first bytes match `E9 ?? ?? ?? ??` (rel32 jmp), `FF 25 ?? ?? ?? ??` (abs pointer jmp), `push imm32; ret`, `mov rax, imm64; jmp rax`, or `mov r10, imm64; jmp r10` — the five shapes an inline detour typically installs. `LSTAR_SHIFTED` catches the MSR itself moving between baseline and verify (complementary to the MSR tamper detector).

- **KeServiceDescriptorTable.** A pattern-scan over the first 4 KB of `KiSystemCall64` locates the rip-relative `lea r10, [rip+disp32]` / `lea r11, [rip+disp32]` that the dispatcher uses to resolve the descriptor. Each candidate target is validated as a `KSERVICE_TABLE_DESCRIPTOR`: `ServiceTable` must point inside `ntoskrnl.exe`, and `TableSize` must land in `[0x80, 0x400]`. The first candidate that passes all checks wins. The descriptor's 32 bytes and the full `ServiceTable` array (`TableSize * 4` bytes) are both SHA-256 at baseline; `KSDT_DRIFT` fires on descriptor mutation (wholesale redirect to a shadow table), `SERVICETABLE_DRIFT` fires on per-entry swap. If the scan cannot locate the descriptor on this host, `KSDT_NOT_FOUND` surfaces once so the backend knows this layer is dark on this box rather than silently idle.

- **Hot Nt* export prologues.** 10 export targets — `NtAllocateVirtualMemory`, `NtProtectVirtualMemory`, `NtReadVirtualMemory`, `NtWriteVirtualMemory`, `NtQueryVirtualMemory`, `NtCreateFile`, `NtDeviceIoControlFile`, `NtQuerySystemInformation`, `NtMapViewOfSection`, `NtUnmapViewOfSection` — are resolved through `AcImportsResolveNtExportByHash` and their first 128 bytes are SHA-256 at baseline. Per-export drift raises `EXPORT_DRIFT`. These are the syscalls an injection / memory-scan cheat is most likely to target directly rather than through the SSDT slot.

Emits `WIRE_REC_SSDT_HOOK` (type `0x68`) containing `LstarValue`, `KiSystemCall64Va`, `NtoskrnlBase`, `KeServiceDescriptorTableVa`, `ServiceTableVa`, `ServiceTableSize`, the baseline + observed hashes for the LSTAR region, the KSDT descriptor, the ServiceTable array, and per-export entries with `BaselineHash` / `ObservedHash` / `ObservedFirstBytes` / per-entry `Flags`. Any trip of the drift / jmp-prologue / KSDT-drift mask also routes `WIRE_REC_TAMPER(AC_TAMPER_REASON_SSDT)` with the live LSTAR value as locator.

### 7.24 DXGK guard (dxgkrnl bulk hash)

`dxgk_guard.c` fingerprints the display pipeline. The attacker shape it closes is the ESP / aimbot overlay driver that hooks `DxgkPresent`, flip / render-km, or framebuffer-map paths inside `dxgkrnl.sys`: any such patch rewrites the first few kilobytes of the image, which is exactly what we snapshot.

- **Resolution.** `AcImportsFindModule(FnvI(L"dxgkrnl.sys"))` returns the live base and `SizeOfImage` from the kernel loader list. A boot-time baseline attempt is scheduled, but `dxgkrnl` typically loads with the display stack after `DriverEntry` — so when the base is not yet resolvable, baseline is retried on each heartbeat. If ten consecutive attempts fail, `DXGK_HOOK_FLAG_NOT_LOADED` is surfaced once so the backend knows this detector is dark on this host (headless server, OpenHCK probe, etc.) rather than silently silent.
- **Hash window.** The first 32 KB (`DXGK_BULK_HASH_BYTES`) is physical-read via `page_walker` and SHA-256 at baseline. 32 KB is chosen to cover the entry point, the dispatch vtables, and every interior function within range of a typical `E9` / `FF 25` detour from the entry area. Anything beyond that range is handled by `image_backing` §7.12's full-text scan.
- **Verify.** Each heartbeat re-reads + re-hashes the same window. `BULK_DRIFT` fires on hash mismatch. The entry prologue is also checked for the same five jmp-shaped patterns `ssdt_integrity` watches for, raising `JMP_ENTRY`.
- **Module relocation.** If `dxgkrnl` reloads at a new base between baseline and verify (common during driver updates / display-adapter hot reload), the module records `MODULE_SHIFTED`, re-baselines against the new address, and emits a single event — avoiding a drift stream for an event that is legitimately not a hook.

Emits `WIRE_REC_DXGK_HOOK` (type `0x69`) + `WIRE_REC_TAMPER(AC_TAMPER_REASON_DXGK)` on `BULK_DRIFT` or `JMP_ENTRY`. `MODULE_SHIFTED` and `NOT_LOADED` are informational events (no tamper).

### 7.25 Deep hypervisor probes

`hv_deep.c` goes after the hypervisors that `hv_probe` (timing + vendor leaf) does not catch: the ones that hide the HV bit, spoof CPUID, or virtualize only part of the machine. It runs every heartbeat at `PASSIVE_LEVEL` and emits `WIRE_REC_HV_DEEP` (`0x6A`). Each newly-set flag also produces one `WIRE_REC_TRUST_SIGNAL` under `AC_H_HVDEEP`.

Always on (`AC_H_HVDEEP`):

- **OSXSAVE coherence.** Silicon derives `CPUID.1:ECX.OSXSAVE` from `CR4.OSXSAVE` on every query. A VMM that serves a canned leaf 1 gets this wrong → `HVD_FLAG_OSXSAVE_MISMATCH`.
- **XCR0 ⊆ leaf 0xD.** `xsetbv` faults on any component the CPU does not enumerate, so an XCR0 bit missing from `CPUID.(0xD,0).EDX:EAX` means leaf 0xD is being rewritten (typically to hide AVX-512) while the real XCR0 was left alone → `HVD_FLAG_XCR0_UNSUPPORTED`.
- **Hidden vendor leaf.** With the HV bit clear, Intel answers `0x40000000` with the highest basic leaf and AMD answers zeros. A populated range that matches neither, with a plausible max-leaf in EAX, is a VMM that cleared the bit and forgot its own leaves → `HVD_FLAG_HIDDEN_HV_LEAF`.
- **Cross-CPU consistency.** The ISA feature words (leaf 1 ECX/EDX, leaf 7 EBX/ECX/EDX, `0x80000001` ECX/EDX, HV vendor) are collected on every logical processor via group affinity and compared to the current one. APIC ids, cache topology and hybrid core type are excluded because they differ legitimately → `HVD_FLAG_CPU_MISMATCH` with `FirstMismatchCpu` and a per-leaf mask.

Gated, **off by default** (`AC_H_HVTRAP`, see §17.8): these execute privileged sequences and should be canaried per OS build through a signed gate push before going wide.

- **TF across a VM-exit (`AcTfCpuidProbe`).** `EFLAGS.TF` is armed with `popfq`, then `cpuid` executes. On bare metal, and under any VMM that handles pending debug exceptions correctly (Hyper-V included), the single-step `#DB` lands exactly on `AcTfCpuidExpected`. A VMM that emulates `cpuid` and forgets the pending trap either drops it (it surfaces one instruction later at `AcTfCpuidLate` → `TF_LATE`), loses it entirely (`TF_MISSING`), or delivers it on the wrong RIP (`TF_MISPLACED`). The trap is caught by a kernel SEH filter that records `ExceptionAddress`, clears TF in the context record, and returns `EXCEPTION_CONTINUE_EXECUTION`. The asm proc is `PROC FRAME` with `.pushreg rbx` so the dispatcher can walk out of it. The same trick can wrap `mov cr3` sites; here it is pointed at an instruction that always exits.
- **`mov cr3` exit latency (`AcCr3ReloadTimed`).** A same-value CR3 reload with interrupts masked. Hyper-V runs with EPT and never intercepts CR3 loads, so on a clean box this costs a TLB flush. A VMM with CR3-load exiting (common in cheat hypervisors that track the game's address space) pays a full round trip. Flags: `CR3_SLOW` (≥ 1500 TSC absolute, or ≥ half a `cpuid` exit when an HV is visible) and `CR3_DRIFT` (> 4× the first-run baseline, i.e. a VMM that arrived after we did).

### 7.26 Self-integrity and attested session key

Anyone attacking us will diff our image on disk against memory to find what we check, and patch what they find. `self_integrity.c` makes our own code a monitored surface and, more importantly, ties it to the session.

- **Layout capture (inside `DriverEntry`).** Every executable, non-discardable section is recorded (`INIT` is skipped because it is freed after `DriverEntry`), together with every `DIR64` fixup that lands inside one. The reloc directory is discardable too, so this has to happen before `DriverEntry` returns. Non-`DIR64` fixups in code set `ODD_RELOC`; more than 4096 set `RELOC_OVERFLOW`.
- **Normalized hash.** Each section is copied and every fixup is rewritten to `value − ImageBase`, i.e. back to an RVA. `tools/self_hash.py` does the same from the file with the preferred base, so both sides agree wherever the loader mapped us. `image_hash = SHA-256("coreac-self-v1\0\0" || {rva, size, SHA-256(section')}*)`.
- **Drift.** The baseline keeps a normalized copy of each section. A heartbeat mismatch reports the section, the first differing offset and 32 observed bytes, and raises `TAMPER(AC_TAMPER_REASON_SELF_TEXT)` once per distinct image hash. `AC_H_SELFINTG` ignores the gate like `AC_H_TAMPER`.
- **Attested session key.** `attest = SHA-256("coreac-attest-v1" || image_hash || SafeBootMode u32 || KdAttached u8 || 3×00)`, where `KdAttached = KdDebuggerEnabled & ~KdDebuggerNotPresent`, computed arithmetically. It is recomputed live at every handshake and appended to the KDF input (§17.8). Nothing in the driver compares it to anything. The backend publishes the clean value for each build and the companion folds that value in. Patching out a debugger or safe-boot gate, or touching `.text`, changes the driver's digest, so the two keys silently disagree and no record ever opens. There is no `cmp` to NOP, because the verdict only exists as key material.

```powershell
python tools/self_hash.py build\Release\Core_ac.sys
# section rva=0x001000 size=0x0164a6
# dir64 fixups in code : 0
# image hash           : <64 hex>
# clean attest digest  : <64 hex>   ← publish this per build
```

Re-run it after every build: any code change moves both values.

### 7.27 Code-integrity image verification callback

`image_verify.c` registers `SeRegisterImageVerificationCallback(SeImageTypeDriver, Informational)`, resolved by export hash so builds without it still load and the name never appears in our import table. Code integrity calls it for every driver image it validates, *before* the image initializes. The call carries what `PsSetLoadImageNotifyRoutine` never sees: the authenticode image hash and algorithm, the signer certificate thumbprint and algorithm, the publisher and issuer names, CI's classification, and `BDCB_IMAGEFLAGS_FAILED_CODE_INTEGRITY`.

Each call emits `WIRE_REC_IMAGE_VERIFY` (`0x6C`). `FAILED_CI` or a known-bad classification also raises a high-confidence trust signal. Thumbprints are the point of the module: they let the backend block a vulnerable driver *family* by signer, which survives the re-signing and rebuilds that defeat the file-hash list in §7.1.

### 7.28 File-system minifilter

`fs_filter.c` turns the driver into a minifilter in the FSFilter Activity Monitor band. `FsFilterPrepare` writes `Instances\DefaultInstance` and `Instances\Core_ac Instance\{Altitude=385201, Flags=0}` under the service key from `DriverEntry`. Without those keys `FltRegisterFilter` fails with `STATUS_OBJECT_NAME_NOT_FOUND`, which is what happens when a minifilter is loaded as a plain kernel service. **385201 is not a Microsoft-assigned altitude.** A production build needs an allocated one.

Two user-mode operations are watched:

- **Create with write intent** (write/append access, or a supersede/create/overwrite disposition) on a name ending in `.sys`. The raw `FileObject->FileName` is checked in pre-create, so normalization is only paid for candidates. The normalized name is resolved in post-create (`NEW_FILE` / `OVERWRITE` from `IoStatus.Information`).
- **Rename to `.sys`** (`FileRenameInformation[Ex]`), which catches loaders and installers that write `x.tmp` / `x.dll_e` and rename. Both source and destination are reported.

A target whose parent directory is `\Windows\System32\drivers\` sets `FILE_EVT_FLAG_DRIVERS_DIR` and raises a low-confidence trust signal. That directory is the staging step of nearly every BYOVD loader, and also of legitimate installers, so it is a signal and not a verdict. Events are de-duplicated on path + operation. There is no `FilterUnloadCallback`, so `fltmc unload` cannot detach the filter; teardown happens only through our `DriverUnload`.

---

## 8. Wire protocol

All records share a common header:

```c
struct WIRE_RECORD_HEADER {
    uint32_t Magic;        // 'rCaC' (0x43416352)
    uint8_t  Version;      // 1
    uint8_t  Type;         // WIRE_REC_*
    uint16_t Flags;
    uint32_t Length;       // payload length in bytes
    uint64_t Sequence;     // monotonically increasing
    uint64_t Timestamp;    // KeQuerySystemTimePrecise
    uint8_t  Payload[Length];
};
```

Payload types in this build:

| Code | Name | Payload |
|---:|---|---|
| `0x02` | `TEARDOWN` | 1 byte |
| `0x12` | `PML4_ANOMALY` | `WIRE_PML4_ANOMALY` |
| `0x1E` | `PROCESS_ATTACH` | `WIRE_PROCESS_ATTACH` |
| `0x1F` | `PROCESS_EXIT` | `uint64_t pid` |
| `0x24` | `HEARTBEAT` | `WIRE_HEARTBEAT` |
| `0x26` | `IMAGE_LOAD` | `WIRE_IMAGE_LOAD` |
| `0x29` | `BYOVD_HIT` | `WIRE_BYOVD_HIT` |
| `0x2B` | `MODULE_VERIFY` | reserved |
| `0x30` | `TAMPER` | `WIRE_TAMPER` |
| `0x40` | `HWID_HELLO` | `WIRE_HWID_HELLO` |
| `0x41` | `HWID_DISK` | reserved |
| `0x42` | `HWID_MEMORY` | reserved |
| `0x43` | `HWID_EXTENDED` | `HWID_EXTENDED_FINGERPRINT` (CPU + GPU + NIC + monitor EDID + TPM EK hash) |
| `0x50` | `UNBACKED_EXEC` | `WIRE_UNBACKED_EXEC` |
| `0x51` | `INPUT_HIJACK` | `WIRE_INPUT_HIJACK` |
| `0x52` | `PIDDB_TAMPER` | `WIRE_PIDDB_TAMPER` |
| `0x53` | `MMUNLOADED_TAMPER` | `WIRE_MMUNLOADED_TAMPER` (reserved, not emitted — §7.7) |
| `0x55` | `SIG_REJECT` | `WIRE_SIG_REJECT` |
| `0x56` | `HOOK_AUDIT` | `WIRE_HOOK_AUDIT` |
| `0x57` | `HANDLE_AUDIT` | `WIRE_HANDLE_AUDIT` |
| `0x58` | `OVERLAY_DETECT` | `WIRE_OVERLAY_DETECT` |
| `0x59` | `DMA_HIT` | `WIRE_DMA_HIT` |
| `0x5A` | `PAGE_WALK_ANOMALY` | `WIRE_PAGE_WALK_ANOMALY` |
| `0x5B` | `WIN32K_HOOK` | `WIRE_WIN32K_HOOK` |
| `0x5C` | `MOUSE_POLLING` | `WIRE_MOUSE_POLLING` |
| `0x5D` | `SECUREBOOT_REPORT` | `WIRE_SECUREBOOT_REPORT` |
| `0x5E` | `HVCI_REPORT`       | `WIRE_HVCI_REPORT` |
| `0x5F` | `OS_VERSION`        | `WIRE_OS_VERSION_REPORT` |
| `0x60` | `VBS_REPORT`        | `WIRE_VBS_REPORT` |
| `0x61` | `IOMMU_REPORT`      | `WIRE_IOMMU_REPORT` |
| `0x62` | `TPM_ATTEST`        | `WIRE_TPM_ATTEST_REPORT` |
| `0x63` | `SUS_THREAD`        | `WIRE_SUS_THREAD` — suspicious thread in a protected game PID (suspended streak, unbacked `Win32StartAddress`) |
| `0x64` | `VHD_MOUNT`         | `WIRE_VHD_MOUNT` — virtual-disk mount visible under `\Driver\vhdmp` / `storvsp` / `arcsas` (baseline or hot-plug) |
| `0x65` | `HV_TIMING`         | `HV_PROBE_REPORT` |
| `0x66` | `HWID_HISTORY`      | `WIRE_HWID_HISTORY` |
| `0x67` | `TRUST_SIGNAL`      | `WIRE_TRUST_SIGNAL` (severity `1..3`, confidence `25..100`) |
| `0x68` | `SSDT_HOOK`         | `WIRE_SSDT_HOOK` |
| `0x69` | `DXGK_HOOK`         | `WIRE_DXGK_HOOK` |
| `0x6A` | `HV_DEEP`           | `WIRE_HV_DEEP` — TF trap placement, CR3 / cpuid latency, CPUID↔CR4↔XCR0 coherence, cross-CPU mismatch (§7.25) |
| `0x6B` | `SELF_INTEGRITY`    | `WIRE_SELF_INTEGRITY` — live / baseline image hash, attest digest, drift location (§7.26) |
| `0x6C` | `IMAGE_VERIFY`      | `WIRE_IMAGE_VERIFY` — CI image hash, signer thumbprint, publisher / issuer (§7.27) |
| `0x6D` | `FILE_EVENT`        | `WIRE_FILE_EVENT` — user-mode `.sys` create-for-write / rename (§7.28) |

Tamper reason codes carried by `WIRE_TAMPER.Reason`:

| Code | Name | Trigger |
|---:|---|---|
| `0x1001` | `LSTAR`      | `KiSystemCall64` MSR drift (IOCTL + NMI) |
| `0x1002` | `STACK`      | Boot stack-cookie XOR pair mismatch |
| `0x1003` | `DEBUGCTL`   | `IA32_DEBUGCTL.LBR` set (NMI context) |
| `0x1004` | `NMI_SKEW`   | reserved for cross-CPU timing drift |
| `0x1005` | `PIDDB`      | `PiDDBCacheTable` count/FNV drift |
| `0x1006` | `MMUNLOADED` | `MmUnloadedDrivers` FNV drift (reserved, not emitted — §7.7) |
| `0x1007` | `INPUT`      | Input class service callback drift |
| `0x1008` | `REMOTE_THREAD` | Cross-process thread create into protected game PID |
| `0x1009` | `HOOK_INJECT`   | Parasite DLL load into protected game PID |
| `0x100A` | `HANDLE_STRIP`  | Dangerous access rights stripped on cross-process open |
| `0x100B` | `OVERLAY`       | Overlay-shaped window owned by an untrusted process lineage |
| `0x100C` | `DMA`           | PCI device matched a known DMA fingerprint, zeroed DSN, hidden PDO, or hot-plugged with bus-master |
| `0x100D` | `W32K_SYNTHMOUSE` | `win32kbase!SynthesizeMouseInput` sample hash drifted, jmp-shaped prologue, or module shifted |
| `0x100E` | `W32K_APC_INJECT` | reserved: APC queued to a GUI thread with a `NormalRoutine` outside a trusted kernel module |
| `0x100F` | `MOUSE_POLLING`  | Mouclass write-pointer sampling returned σ ≤ 15 µs, burst rate ≥ 20 %, instant Hz > 10 000, or > 20 packets in one 1 ms tick |
| `0x1010` | `SECUREBOOT`     | Secure Boot ↔ TPM PCR cross-check: PCR[7] all-zero while OS claims SB on, OS claims SB on without a TPM, EFI/sysinfo/registry disagreement, or runtime PCR[7] drift |
| `0x1011` | `HVCI`           | HVCI not enforcing, audit-only, test-signing / debug mode, foreign hypervisor vendor, hypervisor hidden from CPUID, registry / kernel disagreement, or runtime `CodeIntegrityOptions` drift |
| `0x1012` | `VBS`            | VBS secure kernel not running, IUM flag byte drift, foreign hypervisor vendor, IUM debug enabled, or policy / live state disagreement |
| `0x1013` | `IOMMU`          | `DmaProtectionsInUse == FALSE`, DMAR / IVRS table absent on a machine the policy claims is protected, or runtime state drift on `SystemDmaProtectionInformation` |
| `0x1014` | `TPM_ATTEST`     | TPM absent, EK ReadPublic failed, props-only (no EK), or EK name / public hash drift between boot and heartbeat |
| `0x1015` | `SUS_THREAD`     | Protected-PID thread whose `Win32StartAddress` / `StartAddress` is unbacked by any loaded module, or that stayed in `KWAIT_REASON Suspended` across ≥ 3 consecutive heartbeats |
| `0x1016` | `VHD_MOUNT`      | A VHD / VHDX / Hyper-V storage PDO appeared under `\Driver\vhdmp` / `storvsp` / `arcsas` after the boot baseline |
| `0x1017` | `SSDT`           | `KiSystemCall64` / KSDT / ServiceTable / hot `Nt*` prologue drift |
| `0x1018` | `ANCHOR`         | `HandleMux` return site outside our image |
| `0x1019` | `READINESS`      | Mux traffic before the readiness pair was armed |
| `0x101A` | `DXGK`           | `dxgkrnl` bulk drift or jmp-shaped entry |
| `0x101B` | `SELF_TEXT`      | Our own executable section drifted from the load-time baseline (locator = first drifted byte) |

User mode drains the ring by issuing `IOCTL_AC_EVENT_POLL` with an output buffer; the driver copies as many whole records as fit and returns the byte count via `IoStatus.Information`.

---

## 9. IOCTL surface

The driver exposes **four** `CTL_CODE` values in total. Three of them are the bootstrap handshake; the fourth is the single multiplexor through which every other operation flows, with its body sealed under AES-GCM using a session key that only the process that completed the handshake can use (§17.3, §17.8).

| Code | Name | Direction | Purpose |
|---|---|---|---|
| `0x801` | `IOCTL_AC_PING` | — | Liveness check. Returns immediately. |
| `0x802` | `IOCTL_AC_BOOTSTRAP` | 0 in / 32 out | Attach the channel and return a fresh single-use 32-byte challenge for the handshake ticket. |
| `0x803` | `IOCTL_AC_KEY_EXCHANGE` | 128 in / 64 out | In: client ephemeral P-256 public key (`X \|\| Y`, 64 B) followed by the backend's ticket signature (`r \|\| s`, 64 B). Out: the driver's ephemeral public key (`X \|\| Y`). Fails with `CORE_AC_STATUS_BAD_HANDSHAKE` without a valid ticket. |
| `0x850` | `IOCTL_AC_MUX`       | sealed packet in / sealed packet out | Multiplexor for every post-handshake operation. |

**Mux packet layout** (`ioctl.c`):

```c
#pragma pack(push, 1)
struct AC_MUX_INPUT_HEADER {       // 32 bytes
    uint32_t Magic;                // 'MCAC' = 0x4341434D
    uint32_t HeaderVersion;        // 1
    uint32_t Operation;            // AC_OP_*
    uint32_t OperationVersion;     // must match g_OpVersions[op].Version
    uint32_t NonceDirection;       // 1 = request
    uint64_t NonceSequence;        // must be greater than the last accepted one
    uint32_t CiphertextLen;        // sealed body length (incl. 16-byte GCM tag)
    // uint8_t Ciphertext[CiphertextLen];
};

struct AC_MUX_OUTPUT_HEADER {      // 32 bytes
    uint32_t Magic;                // 'CACM' = 0x4D434143
    uint32_t HeaderVersion;        // 1
    uint32_t Status;               // NTSTATUS from the inner op (plaintext)
    uint32_t Reserved;
    uint32_t NonceDirection;       // 2 = response
    uint64_t NonceSequence;        // echoes the request's sequence
    uint32_t CiphertextLen;        // sealed response length, always >= 16 (GCM tag)
    // uint8_t Ciphertext[CiphertextLen];
};
#pragma pack(pop)
```

The driver reads `AC_MUX_INPUT_HEADER` from `AssociatedIrp.SystemBuffer`, validates `(Operation, OperationVersion)` against `g_OpVersions[]` before touching the crypto, fetches the session key with `CryptoGetSessionKey(PsGetCurrentProcessId(), …)`, opens the ciphertext with `CryptoOpenRecord`, checks the sequence number, dispatches to the matching handler, and seals the response into the output half of the same buffer.

The 12 bytes after the first four header fields are the AES-GCM nonce, built as `direction (u32 LE) || sequence (u64 LE)` instead of random bytes. The first 16 bytes of each header (`Magic`, `HeaderVersion`, `Operation`, `OperationVersion` on the way in; `Magic`, `HeaderVersion`, `Status`, `Reserved` on the way out) are passed as GCM associated data, so the operation selector and the response status are covered by the tag. The response is sealed even when its body is empty; the output buffer must hold the 32-byte header, the body, and the 16-byte tag. See §17.8 for the replay rules.

**Operation codes** carried inside the sealed body (`enum AC_OP` in `ioctl.c`, never present in any public header):

| `Operation` | Name | Body / response |
|---:|---|---|
| `0x9A3B1C04` | `AC_OP_PUSH_SESSION_UUID` | 16-byte `GUID` in |
| `0xC7E52F15` | `AC_OP_EVENT_POLL` | drain of the event ring (sealed response) |
| `0x4E1D8306` | `AC_OP_PUSH_MATCH` | match metadata blob → `CHANNEL_BLOB_MATCH` |
| `0x2F3A9B07` | `AC_OP_MATCH_OVER` | — (fires teardown) |
| `0x6B48D208` | `AC_OP_PUSH_WATCHLIST` | BYOVD watchlist → `CHANNEL_BLOB_WATCHLIST` |
| `0xA1C57309` | `AC_OP_PUSH_PROCESS_PATH` | expected game exe path → `CHANNEL_BLOB_PROCESS` |
| `0x8E9F160A` | `AC_OP_PUSH_HASH` | expected module hash → `CHANNEL_BLOB_HASH` |
| `0xD2B4780B` | `AC_OP_PUSH_VENDOR_CN` | trusted signing CN → `CHANNEL_BLOB_VENDOR` |
| `0x5C3A610C` | `AC_OP_PUSH_USB_DEVICE` | USB device descriptor → `CHANNEL_BLOB_USB` |
| `0x79E8420D` | `AC_OP_PUSH_U64_SET` | opaque u64 set → `CHANNEL_BLOB_GENERIC` |
| `0xB8D52E0E` | `AC_OP_DRIVER_EVENT` | companion-origin event → `CHANNEL_BLOB_GENERIC` |
| `0x4F1B9A0F` | `AC_OP_PUSH_CMD` | companion → driver command → `CHANNEL_BLOB_GENERIC` |
| `0x38CF2D10` | `AC_OP_REPORT_WINDOW` | `OVERLAY_WINDOW_REPORT` |
| `0xE9A7B011` | `AC_OP_QUERY_OVERLAY_FLAG` | 4 B flag bitmap |
| `0x1A5F4C12` | `AC_OP_QUERY_DMA_FLAG` | 4 B flag bitmap |
| `0xC3E82F13` | `AC_OP_QUERY_SECUREBOOT_FLAG` | 4 B flag bitmap |
| `0x7D4A6B14` | `AC_OP_QUERY_SECUREBOOT_REPORT` | `SECUREBOOT_ATTEST_REPORT` |
| `0x95B1D715` | `AC_OP_QUERY_HVCI_FLAG` | 4 B flag bitmap |
| `0x2E738A16` | `AC_OP_QUERY_HVCI_REPORT` | `HVCI_REQUIRE_REPORT` |
| `0xF46C5917` | `AC_OP_QUERY_OS_VERSION_FLAG` | 4 B flag bitmap |
| `0xB1E2A718` | `AC_OP_QUERY_OS_VERSION_REPORT` | `OS_VERSION_REPORT` |
| `0x683DC419` | `AC_OP_QUERY_VBS_FLAG` | 4 B flag bitmap |
| `0xDA51F11A` | `AC_OP_QUERY_VBS_REPORT` | `VBS_REQUIRE_REPORT` |
| `0x27A8E31B` | `AC_OP_QUERY_IOMMU_FLAG` | 4 B flag bitmap |
| `0xC9F56B1C` | `AC_OP_QUERY_IOMMU_REPORT` | `IOMMU_REQUIRE_REPORT` |
| `0x4B2E981D` | `AC_OP_PUSH_TPM_NONCE` | 32 B challenge nonce |
| `0x8F74531E` | `AC_OP_QUERY_TPM_ATTEST_FLAG` | 4 B flag bitmap |
| `0x63A9C21F` | `AC_OP_QUERY_TPM_ATTEST_REPORT` | `TPM_ATTEST_REPORT` |
| `0x5E83D920` | `AC_OP_PUSH_HANDLER_FLAGS` | backend-signed `AC_GATE_PUSH` (104 B, §17.8) |
| `0x3A91B521` | `AC_OP_QUERY_HANDLER_EPOCH` | 4 B current gate epoch |

Each op has its own `OperationVersion` constant (see `g_OpVersions[]`) — a request whose `(Operation, OperationVersion)` pair is not in the table is rejected before the crypto runs, so an attacker fuzzing the op space cannot even force a decrypt attempt until they have guessed the correct version for that specific op.

Blob slots are keyed by `CHANNEL_BLOB_KIND`, replaced in place on a repeat push, and read back by subsystems via `ChannelGetBlob` or the suffix-match helper `ChannelBlobEqualsW`.

Every IOCTL dispatch runs through `AcTamperCheckLstar()` first. The mux also checks `PsGetCurrentProcessId()` against the session owner on every call, so a handle duplicated out of the companion process gets `STATUS_AUTH_TAG_MISMATCH` — the same status a forged record gets, not a bespoke "wrong-PID" error.

---

## 10. Cryptography

Everything is CNG. No vendored primitives.

| Primitive | Algorithm | Provider |
|---|---|---|
| Hash | SHA-256 | `BCRYPT_SHA256_ALGORITHM` |
| Random | SP800-90 DRBG | `BCRYPT_RNG_ALGORITHM` |
| Symmetric | AES-256-GCM | `BCRYPT_AES_ALGORITHM` + `BCRYPT_CHAIN_MODE_GCM` |
| Key agreement | ECDH-P256, ephemeral per handshake | `BCRYPT_ECDH_P256_ALGORITHM` |
| Signature verification | ECDSA-P256 over SHA-256, pinned key | `BCRYPT_ECDSA_P256_ALGORITHM` |

- `CryptoHandshake` verifies the backend's ticket, imports the client's public key (which also rejects points off the curve), generates a fresh server key pair, runs the ECDH agreement and derives the 32-byte session key with `BCRYPT_KDF_HASH`. The exact byte layout is in §17.8.
- `CryptoVerifyBackendSignature` checks a raw `r || s` signature against the key in `src/backend_pubkey.h`. It authenticates handshake tickets and handler-gate pushes.
- `CryptoSealRecord` / `CryptoOpenRecord` wrap AES-GCM with a caller-supplied 12-byte nonce, associated data, and a 16-byte tag. The mux builds the nonce from a direction word and the request's sequence number, which is unique per key because each sequence number is accepted once and each session has its own key.

---

## 11. Build

Requirements:

- Visual Studio 2022 (17.x)
- Windows Driver Kit 10 (any version shipping with VS 2022)
- Target: `x64` only (`Debug|x64`, `Release|x64`)

```powershell
# From a Developer Command Prompt
msbuild Core_ac.sln /p:Configuration=Release /p:Platform=x64
```

Output lands in `build\Release\Core_ac.sys`.

Preprocessor flags:

| Flag | Effect |
|---|---|
| `POOL_NX_OPTIN=1` | Required for NX pool |
| `CORE_AC_DEBUG=1` | Enables `DbgPrintEx` logging (Debug config only) |

Link dependencies: `ntoskrnl.lib`, `hal.lib`, `ksecdd.lib`, `cng.lib`, `fltMgr.lib`.

Release links with `/PDBALTPATH:%_PDB%`, so the CodeView record carries only `Core_ac.pdb` and not the build machine's directory layout. Earlier builds shipped the full `Z:\...` path, which leaks the build layout and project names to anyone reading the PE.

Build-time tools:

| Tool | Purpose |
|---|---|
| `tools/str_enc.py` | Emits encoded byte arrays + 64-bit seeds for `CoreStrDecodeA/W`. `--decode SEED BYTES` round-trips. |
| `tools/self_hash.py` | Computes the normalized image hash and the clean attest digest the backend must publish per build (§7.26). |
| `tools/backend_key.py` | Backend key generation and ticket / gate signing (§17.8). |
| `tools/gen_byovd_list.py` | Regenerates the loldrivers arrays (§7.1). |

The image is linked with `/INTEGRITYCHECK`. `PsSetCreateProcessNotifyRoutineEx` and `ObRegisterCallbacks` return `STATUS_ACCESS_DENIED` for an image without that flag, which would stop `CoreDeferredInit` at callback registration. The flag also means Windows refuses to load the driver unless it is signed, so the signing step in §12.1 is not optional.

**Backend key.** `src/backend_pubkey.h` is compiled into the driver. The pair committed here is a public development key (see the notice at the top). Before building for anything other than local experiments:

```powershell
python tools/backend_key.py gen --force
```

That needs the `openssl` CLI on `PATH`. It writes a new private key to `keys/backend_dev_private.pem` and regenerates the header; rebuild afterwards, move the private key to wherever your backend keeps its secrets, and do not commit it.

---

## 12. Deployment

### 12.1 Development / test machines

1. Enable test-signing: `bcdedit /set testsigning on`, then reboot.
2. Sign the output: `signtool sign /v /ph /fd SHA256 /a build\Release\Core_ac.sys`.
3. Install the service:

   ```powershell
   sc.exe create CoreAc type= filesys binPath= C:\path\to\Core_ac.sys start= demand group= "FSFilter Activity Monitor" depend= FltMgr
   sc.exe start  CoreAc
   ```

   `type= kernel` also works, because the driver writes its own `Instances` keys before `FltRegisterFilter`. Declaring it as a file-system filter just keeps the load order honest. If the minifilter fails to register, the rest of the driver comes up normally and §7.28 stays dark.

4. The user-mode companion opens `\\.\CoreAC` and runs the handshake in §13 to bring the session up. Without a backend you can sign the ticket locally with `python tools/backend_key.py sign-ticket`.

### 12.2 Production

- Submit the driver to the Microsoft Hardware Dev Center for a WHQL signature. HVCI compatibility is intentionally preserved: no self-modifying code, no RWX allocations, no runtime import patching.
- Pin the service `Start` to `SYSTEM_START` (`1`) once you have validated the environment-gate codepath across your target population.

---

## 13. User-mode companion contract

The companion service is expected to:

1. Open `\\.\CoreAC`.
2. Issue `IOCTL_AC_BOOTSTRAP` and read the 32-byte challenge. Generate an ephemeral ECDH-P256 keypair, send `challenge` and the public key to the backend, and get back the ticket signature.
3. Send `client_pub || ticket_sig` to `IOCTL_AC_KEY_EXCHANGE`, read the driver's public key, and derive the session key as described in §17.8. The KDF input includes the **clean attest digest for the exact driver build** (§7.26), which the backend hands out with the ticket. If the companion holds the wrong digest, or the driver is not clean, every mux record fails its tag. Treat that as "driver state unacceptable" and do not retry in a loop. A challenge is good for one attempt; on failure start again from `IOCTL_AC_BOOTSTRAP`. From here on every mux request carries a sequence number that starts at 1 and only goes up, so issue mux calls from one thread or under one lock — a request that arrives after a higher-numbered one is rejected.
4. Issue `IOCTL_AC_PUSH_SESSION_UUID` with the match's GUID.
5. Issue `IOCTL_AC_PUSH_PROCESS_PATH` with the game executable's path (wide-char, UTF-16, raw buffer — not a UNICODE_STRING). The driver tail-matches it case-insensitively against each new user-image load's `FullImageName`, so sending the bare filename (e.g. `cs2.exe`) or a full `\Device\HarddiskVolumeN\...\cs2.exe` both work. Push this **before** the game launches; the driver resolves the CR3 off the first matching image load and starts watching that PML4.
6. Poll `IOCTL_AC_EVENT_POLL` on a cadence that keeps the ring from wrapping (10–30 Hz is comfortable for competitive sessions).
7. Enumerate top-level windows (`EnumWindows` + `GetWindowLongPtrW(GWL_STYLE/GWL_EXSTYLE)` + `GetWindowThreadProcessId` + `GetClassNameW` + `GetWindowTextW`) at 1–2 Hz and push each candidate to `IOCTL_AC_REPORT_WINDOW` as an `OVERLAY_WINDOW_REPORT`. The driver filters internally — it is fine to feed every top-level window. Optionally re-read `IOCTL_AC_QUERY_OVERLAY_FLAG` to pull back the current `g_OverlayFlag` bitmap for the companion's own UI.
8. On match end, issue `IOCTL_AC_MATCH_OVER`.

The driver does not initiate outbound traffic. All telemetry flows through poll.

---

## 14. Threat model and limits

Core_ac assumes:

- The attacker runs user-mode code with Administrator privileges and can load signed vulnerable drivers (BYOVD).
- The attacker may install a non-root hypervisor (type-2) and hook virtual addresses.
- The attacker cannot run inside the same ring-0 as Core_ac without first breaking Secure Boot / HVCI, which is explicitly out of scope for the sandbox we validate against.

What Core_ac does **not** try to do:

- It is not an EDR. There is no file-scanning, no YARA, no behavioral ML.
- It does not install inline function hooks or SSDT hooks. Monitoring is strictly via documented notify routines, documented MSR reads, and documented physical-memory APIs.
- It does not implement its own loader or manual mapper.

---

## 15. Code conventions

- Modern C (C11 subset the WDK compiler accepts). No C++.
- Allocations go through `CoreAlloc` / `CoreFree` with per-subsystem pool tags for easy triage in `!poolused`.
- Every subsystem exposes `*_Init` + `*_Shutdown` and is reentrancy-safe at `PASSIVE_LEVEL`.
- No code comments. Documentation lives in this README, in header prototypes, and in commit messages.
- Code style is lowercase-identifier, early-return heavy, `const`-correct, and avoids any pattern that would break obfuscation of the final `.sys` (no RTTI, no C++ exceptions, no indirect calls through generated vtables).

---

## 16. License and authorization

This driver was authored as a reference implementation for authorized anti-cheat security research. Deployment on third-party machines without informed consent is not acceptable use. If you reuse the code for a shipping anti-cheat, make sure your end-user license agreement explicitly covers kernel-level monitoring and that your binaries are signed through the official Microsoft kernel-mode signing path.

---

## 17. IOCTL surface hardening

Four structural changes to the dispatch surface (§17.1–§17.3) plus a static-analysis layer (§17.5), all live in this build. None of them replace the cryptography (§10) — that already does the heavy lifting. They change how the surface is *shaped*, both at run time and at rest, so an attacker that has not yet broken the session cannot even enumerate what to attack.

### 17.1 Single multiplexor for every post-handshake operation

The driver publishes four `CTL_CODE` values in total (§9). Three of them are the bootstrap handshake; the fourth, `IOCTL_AC_MUX` (`0x850`), is the single entry point through which every other operation flows. The operation selector lives *inside the sealed body*, so static analysis sees one generic handler plus three opaque bootstrap codes.

```
read AC_MUX_INPUT_HEADER → validate (Operation, OperationVersion) →
fetch session key for caller PID → AES-GCM open → sequence check → DispatchOperation(Operation, body) →
AES-GCM seal response → write AC_MUX_OUTPUT_HEADER
```

What this changes concretely:

- **Every `IOCTL_AC_*` constant became an `AC_OP_*` constant** that lives only inside the sealed payload. The `.sys` string table no longer carries operation names at all — the per-op `enum AC_OP` and the `g_OpVersions[]` table live entirely inside `ioctl.c` as `static const` state.
- **The handler's `switch` cannot be reached without a valid session.** Without `IOCTL_AC_KEY_EXCHANGE` having completed there is no session key, so `CryptoGetSessionKey` returns `CORE_AC_STATUS_NO_SESSION` and the body stays encrypted. An attacker cannot even replay old payloads to probe behaviour because every call that is not a key exchange must be sealed.
- **Static analysis sees a single generic handler** with one `method = METHOD_BUFFERED`, one `access = FILE_ANY_ACCESS`, and a call to `CryptoOpenRecord` in front of everything. Mapping which physical code path is `AC_OP_EVENT_POLL` vs. which one is `AC_OP_PUSH_TPM_NONCE` becomes a dynamic exercise on a session the attacker has to first compromise.
- **The bootstrap IOCTLs (`PING`, `BOOTSTRAP`, `KEY_EXCHANGE`) stay on their own `CTL_CODE` values** — those have to run before a session exists and so cannot be sealed. Three bootstrap codes + one post-handshake mux is the minimal visible surface the protocol can have.

Cost paid: the companion loses the ability to pass plaintext input to the driver for diagnostic IOCTLs. In practice that is the right shape — anything the driver accepts in production should be authenticated by the session key regardless.

### 17.2 Cross-field operation × version anchor

Even with the surface collapsed to one IOCTL, the `Operation` field inside the sealed payload is a 32-bit namespace with 28 valid entries. To prevent fuzzing of that space, every operation carries its own version constant, and the driver rejects any `(Operation, OperationVersion)` pair that is not in the hard-coded allow-list. The table lives in `ioctl.c`:

```c
static const AC_OP_VERSION_ENTRY g_OpVersions[] = {
    { AC_OP_PUSH_SESSION_UUID,       0x01350015 },
    { AC_OP_EVENT_POLL,              0x01350042 },
    { AC_OP_PUSH_MATCH,              0x01350089 },
    { AC_OP_MATCH_OVER,              0x013500A7 },
    /* … 28 entries total, every op gets its own version */
};
```

`ValidateOpVersion(Operation, OperationVersion)` runs before `CryptoOpenRecord` is even called. A single, driver-wide `kVersion` is deliberately avoided — if every operation shared one version value, discovering the value from one operation would unlock all of them.

What this closes:

- **Fuzzing the operation space.** Sending `AC_OP_EVENT_POLL` with the version of `AC_OP_QUERY_SECUREBOOT_REPORT` is rejected; an attacker fuzzing operation codes without knowing the per-op version constant learns only *that something was rejected*, not *why* — and gets rejected before the crypto runs, so there is no decrypt timing signal to lean on.
- **Replay across operations.** An old sealed payload for `AC_OP_X` cannot be replayed into the slot for `AC_OP_Y` — the operation and its version are GCM associated data (§9), so the tag only verifies for the op the record was sealed for, and the sequence number (§17.8) stops the exact replay.
- **Backward-compat drift.** Because the version is per-operation, bumping one op's wire format (adding a field, changing a layout) only moves that op's version constant; other ops stay on their original version. No driver-wide compat flag.

Cost paid: one `u32` field in each mux header. A rounding error on the AES-GCM overhead that already exists.

### 17.3 Session key bound to the caller's PID

The session key comes out of a real ECDH agreement (§17.8), and the caller's PID is part of the key derivation input, so the key is tied to the process that ran the handshake. `CryptoHandshake` stores the key, the session binding and the owner PID in `crypto.c` under a spin lock.

The mux handler calls `CryptoGetSessionKey(PsGetCurrentProcessId(), …)` before every `CryptoOpenRecord` / `CryptoSealRecord`. The copy it gets lives on the stack for one dispatch and is zeroed with `RtlSecureZeroMemory` on every exit path.

If the handle has been duplicated out of the companion, or a different process is invoking the mux, `CryptoGetSessionKey` returns `STATUS_AUTH_TAG_MISMATCH` — the same status `BCryptDecrypt` gives for a forged or corrupted record. An attacker cannot distinguish "wrong PID" from "wrong key" from "corrupted packet."

The session ends when its owner process exits: the process-exit notify calls `CryptoSessionEndForPid`, which wipes the key and drops the mux back to `CORE_AC_STATUS_NO_SESSION` until a new handshake completes.

What this closes:

- **Handle hijack.** `NtDuplicateObject` from a privileged helper into a cheat loader no longer yields a usable channel. The attacker holds the handle but not the session key, and the driver refuses any PID other than the session owner's.
- **Shared-handle races.** A second opener that observed the handshake traffic learns two public keys and a signature. None of that yields the ECDH secret, so it can neither read nor forge records.
- **Debugger / cheat-loader injection.** A userland injector that reaches into the companion process to issue its own IOCTLs can still talk to the driver (same PID), which is correct — the gate here is cross-process, not in-process. In-process injection into the companion is the separate problem `hook_audit` (§7.9) and `sus_threads` (§7.21) exist to catch.

Cost paid: one spin-lock acquisition and a 32-byte copy on every mux call, and the session key now sits in driver memory for the life of the session instead of being recomputed from public values.

### 17.4 Combined effect

Each of the three on its own is modest. Combined, the external shape of the protocol is:

- **One visible IOCTL** post-handshake (`IOCTL_AC_MUX = 0x850`); everything else is encrypted body.
- **No operation code** readable without the session — `enum AC_OP` lives only in `ioctl.c`, never in a public header, never in the symbol table.
- **No way to enumerate operations** by fuzzing — `ValidateOpVersion` drops any (Operation, OperationVersion) pair that is not in `g_OpVersions[]` before the body parser is reached.
- **The session key is bound to one process** — the PID goes into the key derivation and is checked on every dispatch. A leaked handle is inert in any process other than the one that did the handshake.
- **A session cannot be opened without the backend** — `IOCTL_AC_KEY_EXCHANGE` requires a ticket signed over a fresh driver challenge (§17.8).

A reverser going from zero to "I can read memory through this driver" has to, in order: open the device (DACL-locked to SYSTEM + Admins — §5), find the three bootstrap codes (visible, three total), obtain a backend signature over the driver's current challenge and their own ephemeral key, complete the ECDH handshake from the exact process whose PID they will use at dispatch, pass `ValidateOpVersion` for each op by having guessed both the operation id *and* its matching version constant, and only then reach the dispatcher documented in §9. Each of those is a separate step with a separate failure mode, and the failure modes are deliberately indistinguishable from each other on the wire.

### 17.5 Hash-based kernel import resolution

Everything in §17.1–17.4 hides the *run-time* protocol. §17.5 hides the *static* threat model — what the driver cares about *before anyone issues a single IOCTL*. The names of the kernel APIs a driver imports are a free reconnaissance signal: `strings Core_ac.sys | grep Ps` on a vanilla build lays out the detection surface in one grep. The resolver shuts that off for the APIs that reveal intent.

The targets picked are the ones that give the most information about what the driver is watching:

| API | What it tells a reader |
|-----|------------------------|
| `PsSetCreateProcessNotifyRoutineEx` | process-creation hooks |
| `PsSetLoadImageNotifyRoutine` / `*Ex` | module-load hooks |
| `PsRemoveLoadImageNotifyRoutine` | ditto (and the shutdown path) |
| `ZwQuerySystemInformation` | process/thread/module enumeration |
| `ObReferenceObjectByName` | named-object (driver / device) lookup |

At boot, before any gate runs, `AcImportsResolve(DriverObject)` locates `ntoskrnl.exe` by walking `DriverObject->DriverSection` as a `KLDR_DATA_TABLE_ENTRY` list, hashing each `BaseDllName` case-insensitively with FNV-1a 64-bit, and matching against a single precomputed constant:

```c
#define AC_HASH_NTOSKRNL  0x9BE7F70164F3DBF0ULL
```

Once the base is known, the export directory is walked: each exported name is hashed with the same FNV-1a 64 and compared to the targets. On match, the resolver writes the function pointer into a typed global (`AcZwQuerySystemInformation`, `AcObReferenceObjectByName`, etc.). All call sites in the driver reach the APIs through those globals — for the two forward-declared ones (`ZwQuerySystemInformation`, `ObReferenceObjectByName`) via `#define` aliases in `imports.h`, so not a single call site had to change.

```c
// imports.h
#define ZwQuerySystemInformation  AcZwQuerySystemInformation
#define ObReferenceObjectByName   AcObReferenceObjectByName

// callsite is unchanged
ZwQuerySystemInformation(CORE_SysExtendedProcessInformation, buf, cap, &got);
```

What this changes concretely:

- **The `.sys` import table loses five sensitive names.** `dumpbin -imports Core_ac.sys` on the current build does not list `PsSetCreateProcessNotifyRoutineEx`, `PsSetLoadImageNotifyRoutine`, `PsRemoveLoadImageNotifyRoutine`, `PsSetLoadImageNotifyRoutineEx`, `ZwQuerySystemInformation` or `ObReferenceObjectByName`. The driver still calls them — through pointers resolved from hashes.
- **The string table loses the same names.** `strings Core_ac.sys` on those six names returns nothing. There is no `MmGetSystemRoutineAddress(L"PsSetLoadImageNotifyRoutineEx")` fallback anymore (the previous code in `CoreRegisterCallbacks` carried that exact plaintext string, and it is gone).
- **The name `"ntoskrnl.exe"` is never written by the resolver.** It is only stored as `AC_HASH_NTOSKRNL` (an FNV-1a 64 constant). The string does still appear in the final `.sys` — but only because the import table for the non-hashed APIs still names its parent module `ntoskrnl.exe`, which is the standard loader metadata any kernel driver carries regardless.
- **Resolution runs once.** `AcImportsResolve` is called from `DriverEntry` before anything else; failure is a hard boot failure (`STATUS_NOT_FOUND` propagates up). There is no per-call overhead, no `MmGetSystemRoutineAddress` cache, no pointer obfuscation at rest — the pointers sit in writable globals exactly like any ordinary function pointer.

What this does *not* change:

- **Live debugging.** A reverser running the driver under WinDbg can trap at any call site and dump the resolved pointer. The resolver is anti-static-analysis, not anti-dynamic.
- **Export-table heuristics.** A tool that hashes every ntoskrnl export with FNV-1a 64 and searches the `.sys` for those hashes would still find the targets. That is a one-off effort by a determined reverser; the point is to raise the cost of the drive-by `strings | grep` pass, not to defeat someone who actually sat down with the file.
- **Other sensitive imports.** `PsSetCreateThreadNotifyRoutine`, `PsLookupProcessByProcessId`, `KeStackAttachProcess`, `IoVolumeDeviceToDosName` and similar are *not* yet behind the resolver. The scope of this pass was the six highest-signal names; widening the net is mechanical and can grow incrementally.

Cost paid: one PE-export walk at boot, six comparisons per export entry, and a `imports_hash.{h,c}` translation unit of roughly 160 lines total. The runtime footprint is zero after init.

### 17.6 Descriptor-encoded import table

The hash-based resolver (§17.5) stops the drive-by `strings | grep` pass, but the resolved pointers still have to live somewhere. The first version stored them as `{ ptr ^ key, key, BootCookie ^ idx }`. That put the key next to the value it protected, so one read of `.data` decoded the whole table and the third field leaked the boot cookie. Decoded kernel pointers then fall to a simple attack: for each stored pointer, subtract every known export RVA and keep the candidates that agree on a single `ntoskrnl` base, which names the whole table.

The current row stores no key:

```c
typedef struct _AC_IMPORT_DESC {
    ULONG64 EncodedPtr;    // real_ptr ^ splitmix64(Salt ^ g_AcImportSecret ^ &row)
    ULONG64 Salt;          // per-row CNG random
    ULONG64 Decoy;         // per-row CNG random, never read
} AC_IMPORT_DESC;
```

- `g_AcImportSecret` is 64 CNG-random bits per boot. It lives in a `.data$zz` subsection, so the linker places it at the far end of `.data`, away from the rows.
- Mixing in the row's own address means two rows that resolve the same API still encode differently, and a row copied elsewhere does not decode.
- `Decoy` gives every row the same "three random qwords" shape, so the encoded pointer column cannot be picked out by entropy.

The key exists only in `rax`, for the length of the stub:

```asm
AcResolveImportA PROC
    mov     ecx, ecx                    ; idx is a ULONG; upper rcx is undefined
    lea     r10, [g_AcImports]
    lea     r11, [rcx + rcx*2]
    lea     r10, [r10 + r11*8]          ; row
    mov     rax, qword ptr [r10 + 8]    ; salt
    xor     rax, qword ptr [g_AcImportSecret]
    xor     rax, r10
    ; splitmix64 finalizer (30/27/31, 0xbf58476d1ce4e5b9, 0x94d049bb133111eb)
    ...
    xor     rax, qword ptr [r10]        ; encoded ptr
    ret
AcResolveImportA ENDP
```

`ImportRowKey()` in `imports_hash.c` is the C mirror used at install time. The two must stay identical. The `mov ecx, ecx` also fixes a latent bug in the previous stub, which indexed with the full `rcx` even though the argument is 32-bit.

The stub's shape is still a signature, and anyone who reverses it can decode the table. What it removes is the *static* path: a `.data` dump alone, without the secret and the derivation, yields nothing to export-match against.

The accessor `AcResolveImport(idx)` is a `__forceinline` wrapper over `AcResolveImportA`, so the 93 call sites in the driver didn't change — `AcMmCopyMemory(...)` still reads as a plain function-pointer call at the source level.

Helper exports `AcImportsGetNtBase()`, `AcImportsGetNtSize()`, `AcImportsResolveNtExportByHash(hash)`, and `AcImportsFindModule(hash, &base, &size)` give `ssdt_integrity` and `dxgk_guard` access to the cached ntoskrnl layout and the ability to resolve arbitrary module / export by hash without duplicating the kldr walker.

### 17.7 Readiness gate + return-site anchor

Two small checks sit at the top of `HandleMux`, before the session-active test:

**Readiness gate.** `g_Core.InitReadyFlag[0..1]` is an XOR-pair cleared at `AcTamperInitBootCookie` time and only armed at the very last line of `CoreDeferredInit`, after `CoreStartWorker` returned OK. The armed invariant is:

```
InitReadyFlag[0] ^ InitReadyFlag[1] == 0xD15EA5EDBADC0FFE ^ CoreBootCookie()
```

`AcTamperIsInitComplete()` reads both halves and compares the XOR. `HandleMux` rejects post-handshake operations with `CORE_AC_STATUS_NO_SESSION` + `WIRE_REC_TAMPER(AC_TAMPER_REASON_READINESS)` whenever the invariant fails. Two effects:

- **A companion that races the deferred-init worker cannot drain state partway through init.** The current design already defers device DACL application, callback installation, and baseline snapshotting through the worker; the readiness gate makes it explicit that `HandleMux` is dark until every one of those is armed.
- **Any tamper that zeros `.data` to defuse the driver automatically locks the IOCTL surface.** An attacker who zeroes the flag halves fails the XOR invariant and gets refused instead of continuing to see the pre-init state.

Both halves are stored as independent 64-bit values whose relation is not `a ^ b == -1` but `a ^ b == magic ^ boot_cookie` — a scanner that spots the pattern of boot-cookie XOR-pairs still cannot recover either half without knowing the magic.

**Return-site anchor.** `AcAnchorInit` captures `DriverStart` and `DriverSize` from `DriverObject` during `DriverEntry` (falling back to the kldr entry's `DllBase` / `SizeOfImage` if the loader zero-fills them). `AcAnchorCheckCallerRip()` reads `_ReturnAddress()` at every `HandleMux` entry and verifies the return site falls inside `[DriverStart, DriverStart + DriverSize)`. If the dispatcher was transplanted — our `.text` relocated or a copy was patched into a foreign page — the return site lands outside our image and the check fails with `WIRE_REC_TAMPER(AC_TAMPER_REASON_ANCHOR)` + `CORE_AC_STATUS_TAMPER`.

The anchor check is cheap (one compare against two cached values) and runs on every multiplexed operation after readiness is confirmed. Combined with the descriptor-encoded import table and the readiness gate, the IOCTL surface is now covered by three independent checks per post-handshake operation: *we are initialised*, *we are running from where we were linked*, and *our resolver is intact (XOR-decode succeeds)*.

### 17.8 Backend-authenticated session and signed handler gate

The device DACL (§5) lets any elevated process open `\\.\CoreAC`, so "can open the device" cannot be what decides who is allowed to drive the driver. Two things are authenticated against a backend key pinned at build time instead: opening a session, and changing the handler gate.

**The pinned key.** `src/backend_pubkey.h` holds an ECDSA P-256 public key as `X || Y` (64 bytes, big-endian). `CryptoInit` imports it once. All signatures are ECDSA over SHA-256 of the message, encoded as raw `r || s` (64 bytes, big-endian — IEEE P1363, not DER).

> The pair in this repository is a development key and its private half is committed (`keys/backend_dev_private.pem`). It protects nothing. Run `python tools/backend_key.py gen --force` and rebuild before relying on any of this.

**Handshake.**

```
companion                         driver                          backend
    │── IOCTL_AC_BOOTSTRAP ────────▶│
    │◀─ challenge (32 B) ───────────│
    │   generate ephemeral P-256 key pair
    │── challenge, client_pub ─────────────────────────────────────▶│
    │◀─ ticket_sig = Sign("coreac-kx-v1" || challenge || client_pub) │
    │── IOCTL_AC_KEY_EXCHANGE: client_pub || ticket_sig ──▶│
    │                                verify ticket, fresh server key pair,
    │                                ECDH, derive session key
    │◀─ server_pub (64 B) ──────────│
```

- The challenge is 32 random bytes, replaced by every `IOCTL_AC_BOOTSTRAP` and consumed by the next `IOCTL_AC_KEY_EXCHANGE` whether or not it succeeds. A ticket is therefore good for one attempt against one challenge, and every session needs the backend to take part.
- The ticket message is the 12 ASCII bytes `coreac-kx-v1`, then the challenge, then `client_pub` (`X || Y`): 108 bytes.
- The driver's key pair is generated per handshake and destroyed before `CryptoHandshake` returns.
- Session key: `K = SHA-256("coreac-session-v2" || Z || client_pub || server_pub || pid || attest)`, where `Z` is the ECDH shared secret (the X coordinate, 32 bytes big-endian, as hashed by CNG's `BCRYPT_KDF_HASH`), `pid` is the calling process ID as a 32-bit little-endian integer, and `attest` is the 32-byte digest from §7.26. The driver computes `attest` live; the companion uses the clean value the backend published for that build (`tools/self_hash.py`). `K` is the AES-256-GCM key for every mux record. The label moved from `v1` to `v2` with the attest field, so an old companion fails cleanly instead of deriving a near-miss key.
- Session binding: `B = SHA-256(client_pub || server_pub)`. Both sides can compute it; it identifies the session in signed gate pushes.
- A successful handshake replaces any existing session. The session ends when its owner process exits (§17.3).

**Handler gate.** `handler_gate.c` holds a 256-bit flag set that lets the backend switch individual detection handlers off (for a module that turns out to be noisy on some hardware, say) and an epoch that only moves forward. `AC_OP_PUSH_HANDLER_FLAGS` carries:

```c
#pragma pack(push, 1)
struct AC_GATE_PUSH {              // 104 bytes
    uint32_t Magic;                // 'GATE' = 0x47415445
    uint32_t Epoch;                // must be greater than the current epoch
    uint8_t  Flags[32];            // bit AC_GATE_BIT_INDEX(id) set = handler enabled
    uint8_t  Signature[64];        // r || s over the message below
};
#pragma pack(pop)
```

The signed message is the 14 ASCII bytes `coreac-gate-v1`, then the session binding `B`, then the first 40 bytes of the push (`Magic`, `Epoch`, `Flags`). Because `B` is in the message, a push signed for one session is rejected in every other one, including after a driver reload when the epoch counter starts over. Holding a session is not enough to change the gate: the companion only relays what the backend signed.

`AC_H_TAMPER`, `AC_H_HEARTBEAT` and `AC_H_SELFINTG` ignore the gate entirely and always run. Those are how the backend learns that the driver is alive and unmodified, so no push can turn them off.

The opposite exception also exists: handlers in `kDefaultOff` (`handler_gate.c`, currently only `AC_H_HVTRAP`) start **disabled**, both before the gate is initialised and in the initial flag set. They run privileged trap / CR3 sequences and are turned on with a signed push once they have been canaried on a given OS build.

New handler ids in this build: `AC_H_HVDEEP 0x1E`, `AC_H_HVTRAP 0x1F`, `AC_H_IMGVERIFY 0x20`, `AC_H_SELFINTG 0x21`, `AC_H_FSFILTER 0x22`. None of them collide under `AC_GATE_BIT_INDEX`.

**Mux records.** Requests and responses are sealed with `K` under these rules:

- Nonce: `direction (u32 LE) || sequence (u64 LE)`, with direction `1` for requests and `2` for responses. Both directions use the same key, and the direction word keeps their nonces apart.
- The companion numbers its requests from 1 after each handshake. The driver accepts a request only if its tag verifies *and* its sequence is greater than the last one accepted in this session; the counter moves only after the tag check, so a forged record cannot advance it. A replayed or out-of-order request gets `STATUS_AUTH_TAG_MISMATCH`, the same as a forged one.
- The response to request `n` is sealed with nonce `(2, n)`. The companion should check that the sequence in the response header matches the request it just sent.
- Associated data is the first 16 bytes of the header (§9). Changing `Operation`, `OperationVersion` or `Status` in transit breaks the tag.
- A new handshake resets the counter along with the key.

**Tooling.** `tools/backend_key.py` covers the backend's side for local testing:

```powershell
python tools/backend_key.py gen --force
python tools/backend_key.py sign-ticket --challenge <64 hex> --client-pub <128 hex>
python tools/backend_key.py sign-gate --binding <64 hex> --epoch 2 --flags <64 hex>
```

`sign-ticket` prints the 64-byte signature; `sign-gate` prints the complete 104-byte `AC_GATE_PUSH` body.

**What this does not cover.** The ticket proves that the backend approved a key pair, not which binary is holding it. An attacker with code execution inside the companion process can use the companion's session, and one who can read the companion's memory can lift the ephemeral private key. Checking the caller's identity when the device is opened (signer of the image, or requiring the companion to run as a protected process) is the missing piece and is not implemented.

---

## 18. Roadmap

Suggested next steps for anyone taking this further:

- Replace the baked BYOVD list with a service-pushed, signature-verified blob delivered through `IOCTL_AC_PUSH_WATCHLIST` (`CHANNEL_BLOB_WATCHLIST` is already captured; `byovd_scanner` just needs to consume it).
- Add disk + NIC MAC fingerprinting to the HWID pipeline (`IOCTL_STORAGE_QUERY_PROPERTY`, `NDIS_OID_802_3_PERMANENT_ADDRESS`).
- Add a per-record AES-GCM sealing step on egress through `IOCTL_AC_EVENT_POLL` so the companion never sees plaintext on the wire; the CNG primitives (`CryptoSealRecord` / `CryptoOpenRecord`) are already in place.
- Add a VBS/HVCI gate that upgrades the HWID pipeline from "best effort" to "required" when the host is already running a Microsoft-measured launch.
- Walk the interrupted thread's `TrapFrame` from inside the NMI callback and attribute `RIP` to a known module — current coverage reaches that execution surface through the periodic `exec_region_scan` baseline, but a per-NMI check closes the gap for very short-lived trampolines.
- Grow the `KldrSnapshotModules` baseline incrementally on legitimate image-load notifies so that drivers loaded post-boot do not raise `UNBACKED_EXEC` for their own pool.
- Hash individual PE sections instead of only the first executable one in `image_backing` — some rootkits land payloads in `.rdata` or `.data` sections they then flip to executable through PTE tampering, which `PAGE_WALK_ANOMALY.RWX` catches but a per-section hash would localize to the exact section.
- Extend `input_integrity` to HIDClass filter chains (gamepads / tablet drivers) once the per-device-type extension layout is codified.
- Add signature-based device-namespace enumeration (`\Device\{GUID}` lookups) to flag drivers that create devices named with raw GUIDs under drivers not covered by a trusted vendor whitelist.
- Promote the overlay detector from companion-driven window reports to a direct kernel walk of `tagWND` through `PsGetProcessWin32Process`, so the detector covers windows the companion cannot see (hidden toplevel, cross-session, injected via `NtUserCreateWindowEx` from a sandboxed process).
- Finish the EK-bound quote path in `secureboot_attest`: build a `TPM2_ReadPublic` for `0x81010001`, cache the EK `TPM2B_NAME`, and issue `TPM2_Quote` over PCR[0] / PCR[7] / PCR[14] so the backend can verify the digests against the EK rather than trusting a raw `PCR_Read` — the plumbing in `pcr_compare`'s reference port already parses the name blob.
- Parse the TCG EFI event log in `secureboot_attest` and replay `EV_EFI_VARIABLE_AUTHORITY` / `db` / `dbx` events against the observed PCR[7] digest. A non-zero PCR[7] only means something was extended; the event log tells the backend *what* policy was measured.
- Persist the boot PCR[7] baseline per HWID at the backend and feed it back through `IOCTL_AC_PUSH_HASH`; `secureboot_attest` then raises a mismatch when PCR[7] does not match the prior boot for the same machine — catches a quiet policy swap that the in-session check cannot see.
- Round-trip a cheap Hyper-V hypercall (`HvCallGetVpIndexFromApicId`) from `hvci_require` to catch a hostile hypervisor that spoofs `CPUID.0x40000000` to `"Microsoft Hv"` without implementing the Hv#1 interface — a Microsoft-vendored hypervisor answers the hypercall, a fake one returns an invalid-opcode fault.
- Extend `hvci_require` to read `SystemSecureKernelInformation` and surface Credential Guard, Secure Launch and System Guard state alongside HVCI — same shape of detector, different VBS sibling, same backend record type.
- Bind `hvci_require` to §7.15 so HVCI being `ENFORCING` is cross-checked against the TCG event log's `EV_EFI_HANDOFF_TABLES` entries — the backend wants "HVCI is on *and* was measured," not just "the live bit is set right now."
- Replace §7.20's local bundle hash with a real `TPM2_Quote` signed by an AIK bound to the EK. Requires session management (password / HMAC auth) and either a Windows-provisioned AK handle (persistent at `0x81000001` on TBS-provisioned boxes) or `TPM2_Create` + `TPM2_Load` against the SRK — more plumbing but the quote is then cryptographically unforgeable, not just nonce-bound.
- Fold the disk serial into HWID via `IOCTL_STORAGE_QUERY_PROPERTY(StorageDeviceProperty)` on each `\Device\HarddiskN\PartitionM` — closes the "swap NVMe to dodge the ban" path. Currently skipped because the driver-level IRP build + storage-filter stack is more involved than the registry + PCI paths already landed.
- NIC MAC fingerprinting through `NDIS_OID_802_3_PERMANENT_ADDRESS` or an NDIS filter — the PCI VID:DID of the NIC lands in HWID but the MAC itself does not. Would need an NDIS driver layer rather than a plain WDM device.
- `os_version_gate` currently has no `INSIDER_LEAK` heuristic — reserve the flag bit, implement by UBR / branch-name parsing from `BuildLabEx` once the backend asks for it.
- Cross-wire `sus_threads` and `image_backing`: when `sus_threads` flags `UNBACKED_WIN32` but the start address *does* land inside a loaded module, pull that module through the page-walker and require the `.text` hash to match the backend's catalog — refuses the "entry forged into a legitimate module + RIP redirected via trampoline" shape the §7.21 note calls out.
- `sus_threads` currently only reports — a natural extension is to attach to the target, read a small window around `Win32StartAddress` via the page-walker, and ship a SHA-256 of the first page of code alongside the record so the backend can YARA-match known reflective-loader stubs without a second round-trip.
- `vhd_detect` driver list is baked (`vhdmp` / `storvsp` / `arcsas`). Replace with a companion-pushed, signature-verified list so third-party virtual-disk stacks (VeraCrypt, BestCrypt) can be added without re-signing the driver — `CHANNEL_BLOB_*` already has the plumbing.
- `vhd_detect` could cross-wire into `game_integrity`: on a user-image load whose `FullImageName` starts with a device path that resolves to a VHD-exposed PDO, emit a paired record that names both the game module and the underlying VHD — the single highest-confidence signal that a cheat loader is live in-session.
- Widen the §17.5 import resolver to cover the remaining sensitive names still visible in the IAT — `PsSetCreateThreadNotifyRoutine`, `PsLookupProcessByProcessId`, `KeStackAttachProcess` / `KeUnstackDetachProcess`, `IoVolumeDeviceToDosName`, `IoGetLowerDeviceObject` — same mechanism, one hash constant per name.
- Precompute hashes at compile time via a `constexpr`-style macro (C++ TU for the resolver, or a build-step codegen) so the hash table can be audited against the names without the names landing in the final `.sys`. Current approach keeps hashes as literal `#define`s next to a commented-out list of the plaintext names — the names still have to be known to a reader with access to the source but not to one with access only to the binary.

---

**Core_ac** — competitive-integrity kernel driver, built to be read before it is trusted.

---

## 19. Diagram authoring notes

Diagrams in this README are authored in [Mermaid](https://mermaid.js.org/) and render natively on github.com and any Markdown viewer that ships with the Mermaid plugin (VS Code's built-in preview, Obsidian, Notion, Quarto, mdBook via `mdbook-mermaid`, etc.). Mermaid wins over ASCII art for three reasons that matter here:

1. **Diff-able text.** Each node is a single line; renaming `HookAudit` → `HookAuditPipeline` is one `sed`, not a re-paint of box art.
2. **Semantic edges.** Dotted edges mark "writes into the SPSC ring" vs. solid edges marking "direct call" — ASCII can't carry that distinction without extra legend boxes.
3. **Themes.** `classDef` blocks give per-node palettes (`sync` / `passive` / `hot` / `sink` / `anom`) that keep the architecture, heartbeat, and page-walker diagrams visually consistent without each caller defining its own colours.

Guidelines when adding or editing a diagram:

- Pick `flowchart TB` for lifecycle pipelines, `flowchart LR` for timer-tick fan-outs, `sequenceDiagram` for IOCTL conversations with the companion, `stateDiagram-v2` for the overlay / DMA flag transitions. Mermaid also carries `gantt` for long-running roadmap charts if that ever becomes useful.
- Reuse the shared `classDef` palette (`sync`, `passive`, `hot`, `det`, `sink`, `anom`, `src`, `pw`, `ib`, `tick`, `nmi`, `ring`) — it is already understood by every diagram in this file. Add a new class only when a genuinely new role appears (e.g. `vbs` for a VBS-only subsystem).
- Keep each diagram under ~15 nodes. Past that density Mermaid starts routing edges through other nodes and the picture loses meaning.
- When a diagram shows a producer/consumer path, draw solid edges for synchronous control flow and dotted edges (`-.->`) for asynchronous drops into a queue (ring, SPSC, anomaly bus). This is the single convention that keeps the architecture, heartbeat and page-walker diagrams readable side-by-side.
- GitHub strips HTML from Mermaid labels, but `<br/>` line breaks and standard Unicode (`→`, `·`, `≥`) survive — use them to keep labels compact.
- For a physical-topology picture (PCI bus / IRP stack / win32k raw input queue), reach for `graph LR` with sub-boxed drivers rather than cramming it into a flowchart — `subgraph` blocks map 1:1 to driver names and are the clearest way to show "where in the stack is this detector?".

If a diagram needs more expressive power than Mermaid gives (pixel-accurate layouts, custom shapes), the escape hatch is to commit a hand-authored SVG under `docs/diagrams/` and reference it with `![alt](docs/diagrams/foo.svg)` — SVG renders cleanly on GitHub, scales, and stays reviewable as text in PRs. PlantUML and `drawio-desktop --export` are both workable authoring sources for the SVG. Prefer that over a PNG: a rasterized screenshot can't be grep'd, can't be diffed, and goes blurry on every monitor after the first.
"# Anti-cheat-Kernel-Driver" 
