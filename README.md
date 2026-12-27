# AD-IOE

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/adioe-logo.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/adioe-logo-light.svg">
    <img src="assets/adioe-logo-light.svg" alt="AD-IOE logo" width="620">
  </picture>
</p>

<p align="center">
  <strong>Active Directory Security Platform</strong>
</p>

<p align="center">
  <sub><strong>AD</strong> | Investigate · Operate · Emulate</sub>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/status-pre--release-orange.svg" alt="Status: pre-release">
  <img src="https://img.shields.io/badge/Go-1.25-00ADD8.svg?logo=go&amp;logoColor=white" alt="Go 1.25">
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg" alt="Platforms: Windows, Linux, macOS">
  <img src="https://img.shields.io/badge/CGO-disabled-success.svg" alt="CGO disabled">
  <img src="https://img.shields.io/badge/lab%20validation-pending-yellow.svg" alt="Lab validation pending">
</p>

**AD-IOE** (suite acronym **ADIOE**) is a modular Go suite for the full Active Directory engagement lifecycle: **I**nvestigate, **O**perate and **E**mulate. Fourteen `adioe-*` binaries share one workspace format, one normalized environment model, and one policy engine, so evidence collected by one tool can be analyzed, acted on, and reported by another.

> [!IMPORTANT]
> **Pre-release.** The v1.0 implementation is complete and the local build/vet/test suites pass, but AD-IOE has not yet been validated against a real AD/KDC/CA/SMB lab environment and has not been released. No signed artifacts or public installers are published. Use it only in authorized labs and engagements.

---

## At a glance

| | |
|---|---|
| **Focus** | Active Directory and Windows security across the engagement lifecycle |
| **Pillars** | Investigate · Operate · Emulate |
| **Binaries** | 14 tools named `adioe-<tool>` |
| **Workspace** | `<name>.adioe/` — manifest, hash-chained audit log, SQLite store, evidence, reports |
| **Runtime** | Go 1.25, pure Go (`CGO_ENABLED=0`), local-first, no daemon |
| **Provider** | [Manticore](https://github.com/TheManticoreProject/Manticore) pinned and vendored read-only |
| **Status** | v1.0 implementation complete · pre-release · live lab validation pending |

---

## Why AD-IOE

Most AD tooling is either a collection script, a single-purpose attack tool, or a reporting layer with no shared evidence model. AD-IOE connects the whole lifecycle:

- **Investigate** — parse offline evidence (NTDS, SAM, SECURITY, registry hives, PCAPs, DPAPI material), take read-only LDAP snapshots, and enumerate remote hosts over SMB/RPC without linking mutating code into the investigator binaries.
- **Operate** — run authorized Kerberos, AD, ADCS, host and relay operations through a fail-closed policy gate, with scope checks, destructive-action confirmation, and a hash-chained audit trail.
- **Emulate** — deploy decoy sensors and run YAML adversary scenarios through the same operate capability registry to validate detections and telemetry.
- **Correlate** — every pillar writes the same normalized entities, findings and evidence references into one workspace, so a baseline diff or report can span offline and live sources.

The design rule is simple: **Manticore does the bytes; AD-IOE does the meaning.** Protocol mechanics and format parsing stay in adapters. Core owns the model, rules, policy, workspace, and reporting.

---

## The suite

| Pillar | Binary | What it does |
|---|---|---|
| **Investigate** | `adioe-adforensics` | Offline AD/local secret and exposure analysis: NTDS, SAM, LSA/cache, DPAPI, KeyCredentialLink, registry, reports |
| **Investigate** | `adioe-reghive` | Registry workbench: browse, triage, recover deleted items, replay logs, diff, offline edit-to-copy |
| **Investigate** | `adioe-adsnap` | Read-only LDAP snapshot and AD audit: ACLs, delegation, RBCD, key credentials, ADCS posture, baseline diff |
| **Investigate** | `adioe-netenum` | Read-only SMB/RPC host enumeration: shares, sessions, services, tasks, registry, event logs, LSA, printers, DNS/DHCP/DFS/VSS |
| **Investigate** | `adioe-capscope` | PCAP/PCAPNG ingestion: TCP reassembly, SMB/RPC/Kerberos/NTLM/LLMNR/NBNS events, timelines, activity findings |
| **Operate** | `adioe-kerbops` | Kerberos tradecraft: TGT/TGS, roasting, S4U, U2U, FAST, PKINIT, forging, UnPAC, renew/validate |
| **Operate** | `adioe-adops` | AD operations: DCSync, RBCD, shadow credentials, targeted Kerberoast, gMSA, ACL operations, backup key, SAMR, explicit export |
| **Operate** | `adioe-adcsops` | ADCS enumeration and ESC posture, certificate request, PKINIT/PFX, request → TGT → UnPAC chain |
| **Operate** | `adioe-winops` | Host operations: remote exec, services, tasks, registry/SMB writes, coercion, event-log clear, raw RPC, admin RPC wrappers |
| **Operate** | `adioe-relayops` | LLMNR/NBNS poisoning, NTLM capture listeners, SMB2 and DCE/RPC relay |
| **Emulate** | `adioe-decoy` | SMB/RPC/LLMNR/NBNS decoy sensor with NTLM capture and JSONL/workspace events |
| **Emulate** | `adioe-scenarios` | Scripted adversary scenarios over the operate registry for detection validation |
| **Utility** | `adioe-ticketkit` | Offline ticket/cache/keytab inspection, hash helpers, GPP decryption, error-code decoding |
| **Utility** | `adioe-workspace` | Workspace init, info, verification and combined reporting |

Release bundles are split by pillar: `ADIOE-Investigate`, `ADIOE-Operate`, `ADIOE-Emulate`, and the combined `ADIOE-Suite`.

---

## Architecture

```mermaid
flowchart LR
    E["Evidence and live sources<br/>NTDS · SAM · SECURITY · hives · PCAP · LDAP · SMB/RPC"] --> A["Adapters<br/>Manticore / winacl boundary"]
    A --> C["Core<br/>model · rules · policy · workspace · report"]
    C --> I["Investigate"]
    C --> O["Operate"]
    C --> M["Emulate"]
    I --> W["Workspace: name.adioe"]
    O --> W
    M --> W
```

- `internal/core` has no provider imports.
- Only `internal/adapters/...` may import Manticore or `winacl`.
- Investigator binaries link only read-side adapter surfaces; a mechanical boundary test enforces this.
- The full design, tool specifications, data model, policy model, rule catalog and decision log live in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Quick start

Requirements: Go 1.25 or newer, and no C toolchain (the build is pure Go).

```powershell
# From a source checkout
$env:CGO_ENABLED = '0'
go build -o .\bin\ ./cmd/...
$env:PATH = "$PWD\bin;$env:PATH"

# Create a case workspace
adioe-workspace init .\case01 --kind case --profile investigate --scope-host dc01.lab.local

# Offline investigation
adioe-adforensics triage .\evidence -w .\case01.adioe --format json
adioe-reghive triage .\SYSTEM -w .\case01.adioe

# Capture analysis
adioe-capscope pcap ingest .\capture.pcapng -w .\case01.adioe

# Read-only live enumeration (workspace scope must include the host)
adioe-adsnap snapshot --dc dc01.lab.local -w .\case01.adioe --include-acls --include-adcs
adioe-netenum rpc rpcdump --workspace .\case01.adioe dc01.lab.local
```

Operate and emulate tools require an **engagement** workspace, a scoped target, a valid authorization window, and `--authorized`:

```powershell
adioe-workspace init .\eng01 --kind engagement --profile operate `
  --authorized-by "CISO" --reference ENG-001 `
  --valid-from 2026-12-20T00:00:00Z --valid-until 2027-01-20T00:00:00Z `
  --scope-host dc01.lab.local

# Policy-checked dry run: no network I/O
adioe-kerbops gettgt -w .\eng01.adioe --authorized --dry-run `
  --dc dc01.lab.local -u alice -p $env:LAB_PASSWORD -d lab.local
```

Use `--dry-run` on operate/emulate commands to evaluate policy and write an audit record without touching the network.

---

## Workspace model

Every tool reads and writes the same local container:

```text
case01.adioe/
├── workspace.json     # identity, kind, profile, scope, authorization
├── manifest.jsonl     # SHA-256 artifact ledger
├── audit.jsonl        # hash-chained action ledger (started/final records)
├── workspace.db       # SQLite: snapshots, entities, relations, findings, timeline
├── raw/               # ingested evidence, content-addressed
├── reports/           # rendered Markdown/HTML/JSON/CSV
├── exports/           # explicit secret exports (0600, never automatic)
└── vault.bin          # optional Argon2id + AES-256-GCM secret vault
```

The workspace is an evidence container, not an encrypted enclave. Protect it with OS permissions; use the optional vault for explicitly saved secrets.

---

## Safety model

- **Read-only by construction** for investigator binaries: mutating adapter packages are not linked in.
- **Fail-closed policy** for operate/emulate: engagement workspace, bounded authorization, target scope, `--authorized`, and `--confirm` for destructive capabilities.
- **Resolved target guard**: live authorization resolves A/AAAA records, checks exclusions on every address, enforces scoped ports, and pins dial endpoints for `netenum`, `winops`, `adops`, `kerbops`, `adcsops`, relay/poison/decoy listeners, and `adsnap` plain/Kerberos LDAP. Verified LDAPS/StartTLS validates resolved addresses at authorization but dials the logical hostname (documented DNS-rebinding residual pending upstream Manticore support).
- **Auditable actions**: a `started` record is committed before target-side effects and finalized with duration and artifacts on success or error.
- **Secret-aware by default**: no secrets in reports, manifests or audit logs; explicit exports only; KeyCredentialLink private material is rejected.
- **No live network in default tests**: fixtures and fake transports only; live tests are environment-gated.

See [`docs/SECURITY.md`](docs/SECURITY.md) for the threat model and known limitations.

---

## Documentation

| Document | Contents |
|---|---|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Canonical design: tool specs, layers, data model, policy, rule packs, Manticore utilization, roadmap, decision log |
| [`docs/USER-GUIDE.md`](docs/USER-GUIDE.md) | End-user guide: build, workspaces, target authorization, tool reference, limitations |
| [`docs/SECURITY.md`](docs/SECURITY.md) | Threat model, trust boundaries, secret handling, parser risks |
| [`docs/COOKBOOK.md`](docs/COOKBOOK.md) | Operational examples per tool |

---

## Repository layout

```text
AD-IOE/
├── assets/                  # logo and app mark (SVG)
├── cmd/                     # 14 thin adioe-* entry points
├── internal/
│   ├── adapters/            # Manticore/winacl boundary; read/write split
│   ├── cli/                 # shared flags, exit codes, redaction, output
│   ├── core/                # model, policy, rules, workspace, report, vault
│   ├── packs/               # investigate / operate / emulate / utility
│   └── testutil/            # boundary and fixture helpers
├── docs/                    # architecture, security, user guide, cookbook
├── examples/                # example decoy configuration
├── scenario-lib/            # built-in YAML scenarios
├── scripts/                 # reproducible release packaging
├── third_party/manticore/   # read-only vendored dependency
├── .github/workflows/       # CI and release workflows
├── .gitignore
├── LICENSE
├── README.md
├── go.mod / go.sum
└── THIRD_PARTY_NOTICES.md
```

---

## Validation status

Verified locally on 2026-12-20:

- `go build ./...`, `go build ./cmd/...`, `go vet ./...`
- `go test -count=1 ./...` and `go test -shuffle=on -count=1 ./...`
- Race tests for core workspace/policy/CLI packages
- Cross-builds for Linux/amd64, Darwin/arm64 and Windows/arm64
- Release packaging for six targets, with SBOM and checksum verification

Not yet verified:

- Live AD/KDC/CA/SMB interoperability and relay target flows in an authorized lab
- Signed release artifacts
- Real-world performance against very large NTDS databases and captures

See [`docs/SECURITY.md`](docs/SECURITY.md) for the threat model, known limitations, and post-1.0 backlog.

---

## Platform support

AD-IOE targets Windows, Linux and macOS on amd64 and arm64 with `CGO_ENABLED=0`. Windows-specific evidence workflows are first-class; POSIX permission guarantees are best-effort on Windows, where NTFS ACLs should be applied to sensitive workspaces.

---

## Authorized use

AD-IOE is intended only for authorized security testing, incident response, labs and engagements with explicit written authorization. Operate and emulate capabilities are mutating or destructive; you are responsible for scope, authorization, and the consequences of running them. Never use these tools against systems you do not own or have permission to test.

IBM i / AS/400 is explicitly out of scope.

---

## Acknowledgements

Built on [Manticore](https://github.com/TheManticoreProject/Manticore) (MIT) and [winacl](https://github.com/TheManticoreProject/winacl). Manticore is vendored read-only; see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

<p align="center"><sub>AD-IOE · AD | Investigate · Operate · Emulate</sub></p>
