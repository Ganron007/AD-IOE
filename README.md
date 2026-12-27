<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/adioe-logo.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/adioe-logo-light.svg">
    <img src="assets/adioe-logo-light.svg" alt="AD-IOE — Investigate, Operate, Emulate" width="520">
  </picture>

  <p><strong>Active Directory security across the full engagement lifecycle.</strong></p>

  <p>
    <img src="https://img.shields.io/badge/status-pre--release-orange.svg" alt="Status: pre-release">
    <img src="https://img.shields.io/badge/Go-1.25-00ADD8.svg?logo=go&amp;logoColor=white" alt="Go 1.25">
    <img src="https://img.shields.io/badge/CGO-disabled-success.svg" alt="CGO disabled">
    <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg" alt="Platforms: Windows, Linux, macOS">
    <img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT">
    <img src="https://img.shields.io/badge/lab%20validation-pending-yellow.svg" alt="Lab validation pending">
  </p>
</div>

> [!IMPORTANT]
> **Pre-release.** The v1.0 implementation and Phase 1 security hardening are complete, and the local build/vet/test suites pass. AD-IOE has **not** yet been validated against a live AD/KDC/CA/SMB lab and has no published signed releases. Use only in authorized labs and engagements.

---

## Why AD-IOE

**AD-IOE** stands for **Active Directory — Investigate | Operate | Emulate**: a single suite that connects offline evidence analysis, policy-gated operations, and adversary emulation around one local workspace (`<name>.adioe/`), one normalized environment model, and one fail-closed policy gate.

Most Active Directory tools are isolated scripts, single-purpose attack utilities, or reporting layers with no shared evidence model. AD-IOE brings all three pillars together:

<table>
  <tr>
    <td width="33%" valign="top">
      <h3>Investigate</h3>
      <p><strong>Read-only by construction.</strong></p>
      <p>Parse offline evidence (NTDS, SAM, SECURITY, hives, PCAPs, DPAPI), capture live LDAP snapshots, and enumerate SMB/RPC hosts. Mutating adapter packages are not linked in.</p>
    </td>
    <td width="33%" valign="top">
      <h3>Operate</h3>
      <p><strong>Policy-gated &amp; audited.</strong></p>
      <p>Run authorized Kerberos, AD, ADCS, host, and relay operations behind scope checks, bounded engagement authorization, <code>--confirm</code> flags, and a hash-chained audit trail.</p>
    </td>
    <td width="33%" valign="top">
      <h3>Emulate</h3>
      <p><strong>Detection &amp; telemetry validation.</strong></p>
      <p>Stand up SMB/RPC/LLMNR/NBNS decoy sensors and execute YAML adversary scenarios through the same operate capability registry to verify defenses.</p>
    </td>
  </tr>
</table>

The design principle is simple: **Manticore does the bytes; AD-IOE does the meaning.** Protocol mechanics and format parsing stay behind `internal/adapters`; `internal/core` owns the model, rules, policy, workspace, and reporting.

---

## At a glance

| | |
|---|---|
| **Module** | `github.com/Ganron007/AD-IOE` (`go 1.25.0`, pure Go, `CGO_ENABLED=0`) |
| **Binaries** | 14 tools named `adioe-<tool>`, packaged as pillar bundles |
| **Workspace** | `<name>.adioe/` — manifest, hash-chained audit log, SQLite store, evidence, reports |
| **Rule catalog** | `AD-EXP-001–016`, `REG-PER-001–010`, `REG-REC-001`, `AD-PER-001–004`, `ADCS-001–009`, `ACT-001–009` |
| **Provider** | [Manticore](https://github.com/TheManticoreProject/Manticore) (MIT) pinned and vendored read-only |
| **License** | [MIT](LICENSE) |

---

## The suite

| Pillar | Binary | Purpose |
|---|---|---|
| **Investigate** | `adioe-adforensics` | Offline AD/local secret & exposure analysis: NTDS, SAM, LSA/cache, DPAPI, KeyCredentialLink, registry, reports |
| **Investigate** | `adioe-reghive` | Registry workbench: browse, triage, recover deleted items, replay logs, diff, offline edit-to-copy |
| **Investigate** | `adioe-adsnap` | Read-only LDAP snapshot & AD audit: ACLs, delegation, RBCD, key credentials, ADCS posture, baseline diff |
| **Investigate** | `adioe-netenum` | Read-only SMB/RPC host enumeration: shares, sessions, services, tasks, registry, event logs, LSA, printers, DNS/DHCP/DFS/VSS |
| **Investigate** | `adioe-capscope` | PCAP/PCAPNG ingestion: TCP reassembly, SMB/RPC/Kerberos/NTLM/LLMNR/NBNS events, timelines, activity findings |
| **Operate** | `adioe-kerbops` | Kerberos tradecraft: TGT/TGS, roasting, S4U, U2U, FAST, PKINIT, forging, UnPAC, renew/validate |
| **Operate** | `adioe-adops` | AD operations: DCSync, RBCD, shadow credentials, targeted Kerberoast, gMSA, ACL operations, backup key, SAMR, explicit export |
| **Operate** | `adioe-adcsops` | ADCS enumeration & ESC posture, certificate request, PKINIT/PFX, request → TGT → UnPAC chain |
| **Operate** | `adioe-winops` | Host operations: remote exec, services, tasks, registry/SMB writes, coercion, event-log clear, raw RPC, admin wrappers |
| **Operate** | `adioe-relayops` | LLMNR/NBNS poisoning, NTLM capture listeners, SMB2 and DCE/RPC relay |
| **Emulate** | `adioe-decoy` | SMB/RPC/LLMNR/NBNS decoy sensor with NTLM capture and JSONL/workspace events |
| **Emulate** | `adioe-scenarios` | Scripted adversary scenarios over the operate registry for detection validation |
| **Utility** | `adioe-ticketkit` | Offline ticket/cache/keytab inspection, hash helpers, GPP decryption, error-code decoding |
| **Utility** | `adioe-workspace` | Workspace init, info, verification, and combined reporting |

Release bundles split cleanly by pillar: **`ADIOE-Investigate`**, **`ADIOE-Operate`**, **`ADIOE-Emulate`**, and the combined **`ADIOE-Suite`**.

---

## Architecture

```mermaid
flowchart LR
    E["Evidence & live sources<br/>NTDS · SAM · SECURITY · hives · PCAP · LDAP · SMB/RPC"] --> A["Adapters<br/>Manticore / winacl boundary"]
    A --> C["Core<br/>model · rules · policy · workspace · report"]
    C --> I["Investigate"]
    C --> O["Operate"]
    C --> M["Emulate"]
    I --> W["Workspace: name.adioe"]
    O --> W
    M --> W
```

- `internal/core` has **zero** provider imports.
- Only `internal/adapters/...` may import Manticore or `winacl`.
- Investigator binaries link only read-side adapter surfaces (`smb/read`, `rpc/read`, `directory/read`, `kerberos/ticket`, `keycred`, base `acl`).
- Packs cannot call `net.Dial*` or `net.Listen*` directly; mechanical boundary tests enforce every rule above.

---

## Quick start

Requirements: **Go 1.25+** and no C toolchain (pure Go build).

```powershell
# Build all 14 binaries
$env:CGO_ENABLED = '0'
go build -o .\bin\ ./cmd/...
$env:PATH = "$PWD\bin;$env:PATH"

# Initialize an investigation workspace
adioe-workspace init .\case01 --kind case --profile investigate --scope-host dc01.lab.local

# Offline forensics & capture analysis
adioe-adforensics triage .\evidence -w .\case01.adioe --format json
adioe-reghive triage .\SYSTEM -w .\case01.adioe
adioe-capscope pcap ingest .\capture.pcapng -w .\case01.adioe

# Read-only live enumeration (scope must include the target)
adioe-adsnap snapshot --dc dc01.lab.local -w .\case01.adioe --include-acls --include-adcs
adioe-netenum rpc rpcdump --workspace .\case01.adioe dc01.lab.local
```

Operate and emulate tools require an **engagement** workspace, scoped targets, a bounded authorization window, and `--authorized`:

```powershell
adioe-workspace init .\eng01 --kind engagement --profile operate `
  --authorized-by "CISO" --reference ENG-001 `
  --valid-from 2026-12-20T00:00:00Z --valid-until 2027-01-20T00:00:00Z `
  --scope-host dc01.lab.local

# Policy-checked dry run (no DNS lookup, no network I/O)
adioe-kerbops gettgt -w .\eng01.adioe --authorized --dry-run `
  --dc dc01.lab.local -u alice -p $env:LAB_PASSWORD -d lab.local
```

<details>
<summary><strong>Linux / macOS build snippet</strong></summary>

```bash
CGO_ENABLED=0 go build -o ./bin/ ./cmd/...
export PATH="$PWD/bin:$PATH"
adioe-workspace init ./case01 --kind case --profile investigate --scope-host dc01.lab.local
```

</details>

---

## Workspace & safety model

Every tool reads and writes the same local container:

```text
case01.adioe/
├── workspace.json     # identity, kind, profile, scope, authorization
├── manifest.jsonl     # SHA-256 artifact ledger
├── audit.jsonl        # hash-chained action ledger (started/final records)
├── workspace.db       # SQLite: snapshots, entities, relations, findings, timeline
├── raw/               # content-addressed ingested evidence
├── reports/           # Markdown / HTML / JSON / CSV reports
├── exports/           # explicit secret exports (0600, never automatic)
└── vault.bin          # optional Argon2id + AES-256-GCM secret vault
```

- **Read-only by construction** — investigator binaries cannot reach mutating adapter packages.
- **Fail-closed policy** — engagement workspace, bounded authorization, target scope, `--authorized`, and flag-only `--confirm` for destructive capabilities.
- **Resolved & pinned targets** — live authorization resolves A/AAAA records, checks exclusions on every address, enforces scoped ports, and dials pinned endpoints across `netenum`, `winops`, `adops`, `kerbops`, `adcsops`, relay/poison/decoy listeners, and `adsnap` plain/Kerberos LDAP. *(Verified LDAPS/StartTLS validates resolved addresses at authorization time but dials by hostname pending upstream Manticore support.)*
- **Auditable execution** — a `started` record is committed before any target-side effect and finalized with duration and artifacts on success or error.
- **Secret-aware by default** — no secrets in reports, manifests, or audit logs; private keys/exports use atomic `0600` helpers (`0700` dirs); KeyCredentialLink private material is rejected.
- **Offline unit tests** — default tests use synthetic fixtures and fake transports only; live tests are env-gated.

The workspace is an evidence container, not an encrypted enclave. Protect it with OS permissions (NTFS ACLs on Windows). See [`docs/SECURITY.md`](docs/SECURITY.md) for the full threat model and known limitations.

---

## Documentation

| Document | Contents |
|---|---|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Canonical design: tool specs, layers, data model, policy, rule packs, Manticore utilization, decision log |
| [`docs/USER-GUIDE.md`](docs/USER-GUIDE.md) | End-user guide: build, workspaces, target authorization, tool reference, limitations |
| [`docs/SECURITY.md`](docs/SECURITY.md) | Threat model, trust boundaries, secret handling, parser risks |
| [`docs/COOKBOOK.md`](docs/COOKBOOK.md) | Operational examples per tool |

---

## Repository layout

```text
AD-IOE/
├── assets/                  # Theme-aware SVG logos & app mark
├── cmd/                     # 14 thin adioe-* entry points
├── internal/
│   ├── adapters/            # Manticore/winacl boundary; read/write split
│   ├── cli/                 # Shared flags, exit codes, redaction, output
│   ├── core/                # model, policy, rules, workspace, report, vault
│   ├── packs/               # investigate / operate / emulate / utility
│   └── testutil/            # Boundary & fixture helpers
├── docs/                    # Architecture, security, user guide, cookbook
├── examples/                # Example decoy configuration
├── scenario-lib/            # Built-in YAML scenarios
├── scripts/                 # Reproducible release packaging
├── third_party/manticore/   # Read-only vendored dependency
├── .github/workflows/       # CI and release workflows
├── LICENSE                  # MIT
├── THIRD_PARTY_NOTICES.md
└── go.mod / go.sum
```

---

## Validation status

**Verified locally (v1.0 + Phase 1 hardening):**

- `go build ./...`, `go build ./cmd/...`, `go vet ./...` (`CGO_ENABLED=0`)
- `go test -count=1 ./...` and `go test -shuffle=on -count=1 ./...`
- Race tests for core workspace, policy, and CLI packages
- Cross-builds for Linux/amd64, Darwin/arm64, and Windows/arm64
- Release packaging for six targets with SPDX 2.3 SBOM and checksum verification
- Phase 1 hardening completed: scenario cleanup/confirm safety, plain-TCP LDAP NTLM sealing, DPAPI HMAC-first order, `ICertPassage` attribute validation, atomic `0600`/`0700` file helpers, Manticore `TargetedKerberoast`, SPDX/zip reproducibility, listener pre-bind & relay state cleanup, CSV/MD/HTML escaping & provenance, capture resource limits (128 MiB global cap), and pinned endpoints across operate/emulate/investigate callers

**Pending environment validation:**

- Live AD/KDC/CA/SMB interoperability and relay target flows in an authorized lab
- Signed release artifacts
- Real-world performance on very large NTDS databases and captures

---

## Authorized use & license

AD-IOE is intended strictly for authorized security testing, incident response, labs, and engagements with explicit written authorization. Operate and emulate capabilities are mutating or destructive; you are responsible for scope, authorization, and impact. **IBM i / AS/400 is explicitly out of scope.**

Released under the [MIT License](LICENSE). Built on [Manticore](https://github.com/TheManticoreProject/Manticore) (MIT) and [winacl](https://github.com/TheManticoreProject/winacl) — see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
