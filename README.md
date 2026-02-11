<div align="center">

# 🦀 Open-Claw Orthodox (OC-O) v2.0

### Hierarchical Multi-Agent Architecture with Security-First Design

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Security: Fail-Closed](https://img.shields.io/badge/Security-Fail--Closed-red.svg)](#security-architecture)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-green.svg)](#cross-platform-support)

*A production-grade multi-agent orchestration framework where a Brain Agent strategically decomposes objectives and coordinates specialized Worker Agents — all operating under mandatory security gates with cryptographic audit trails.*

</div>

---

## 📋 Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Security Architecture](#security-architecture)
- [Worker Types](#worker-types)
- [Execution Flow](#execution-flow)
- [Installation](#installation)
- [Usage](#usage)
- [Demo Output](#demo-output)
- [Audit System](#audit-system)
- [Cross-Platform Support](#cross-platform-support)
- [Configuration](#configuration)
- [Contributing](#contributing)

---

## Overview

Open-Claw Orthodox implements a **hierarchical command structure** for AI agent orchestration. Instead of a single monolithic agent, the system employs a **Brain Agent** that analyzes high-level objectives and delegates work to a pool of **specialized Worker Agents**, each operating under mandatory security constraints.

### Key Principles

| Principle | Description |
|-----------|-------------|
| **Fail-Closed Security** | Any security gate failure blocks execution — never degrades silently |
| **Hierarchical Control** | Brain Agent maintains strategic oversight; Workers handle specialization |
| **Immutable Audit Trail** | Every decision, operation, and coordination event is hash-chained in SQLite |
| **Parallel Execution** | Workers execute concurrently with dependency resolution |
| **Cross-Platform** | Windows, Linux, and macOS compatible with platform-adaptive VPN checks |

---

## Architecture

```
User Objective
     │
     ▼
┌─────────────────────────────────────────────┐
│           🧠 BRAIN AGENT                     │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  │
│  │ Analyze  │──│Decompose │──│ Schedule │  │
│  │ Strategy │  │ SubTasks │  │ Workers  │  │
│  └──────────┘  └──────────┘  └──────────┘  │
└──────────────────────┬──────────────────────┘
                       │
        ┌──────────────┼──────────────┐
        ▼              ▼              ▼
┌──────────────────────────────────────────────┐
│  🔒 SECURITY LAYER (Mandatory for all)       │
│  Gate-1: PII/Secret Detection                │
│  Gate-2: Policy Verification                 │
│  Sanitizer: Path Generalization              │
└──────────────────────────────────────────────┘
        │              │              │
        ▼              ▼              ▼
  ┌──────────┐  ┌──────────┐  ┌──────────┐
  │ Research │  │   Code   │  │ Security │  ...
  │  Worker  │  │  Worker  │  │  Worker  │
  └──────────┘  └──────────┘  └──────────┘
        │              │              │
        └──────────────┼──────────────┘
                       ▼
              ┌──────────────┐
              │  Validation  │
              │   Worker     │
              └──────┬───────┘
                     ▼
              🧠 BRAIN: Synthesize
                     │
                     ▼
              📤 Final Output
```

> 📊 See [docs/architecture.md](docs/architecture.md) for interactive Mermaid diagrams of the full system.

---

## Security Architecture

All agents inherit security enforcement from `WorkerAgent.process()`. No worker can bypass the security pipeline.

### Gate Pipeline

```
Raw Input ──→ [Gate-1: Inspect] ──→ [Gate-2: Policy] ──→ [Sanitize] ──→ Worker
                  │                       │
                  ▼                       ▼
            BLOCKED → Reject        VIOLATED → Reject
```

### Gate-1: Content Inspection

Detects and redacts sensitive data using 12 pattern categories:

| Category | Detection Target | Severity |
|----------|-----------------|----------|
| `api_key` | API keys (20-50 char tokens) | 🔴 Critical |
| `private_key` | RSA/EC/SSH/PGP private keys | 🔴 Critical |
| `password` | Inline password assignments | 🟡 High |
| `email` | Email addresses | 🟡 High |
| `ip_address` | IPv4 addresses | 🟡 High |
| `path_unix` | Unix home/system paths | 🟡 High |
| `path_windows` | Windows user/system paths | 🟡 High |
| `wallet_btc` | Bitcoin wallet addresses | 🟡 High |
| `wallet_eth` | Ethereum wallet addresses | 🟡 High |
| `ssn` | Social Security Numbers | 🟡 High |
| `credit_card` | Credit card numbers | 🟡 High |
| `token_bearer` | Bearer auth tokens | 🟡 High |

**Classification Rules:**
- `BLOCKED` — >5 findings OR any critical severity → **execution halted**
- `SENSITIVE` — findings present → redacted content forwarded
- `CLEAN` — no findings → content passed through

### Gate-2: Policy Verification

| Check | Condition | Action |
|-------|-----------|--------|
| File Content Detection | Input looks like source code (`import` statements) | Block |
| Purpose Validation | Purpose description < 10 characters | Block |
| Size Limit | Content > 4096 bytes | Block |

### Sanitization

After gate approval, content is further sanitized:
- Unix home paths → `<HOME>/`
- Windows user paths → `<HOME>\`
- Inline comments stripped

---

## Worker Types

The system maintains a pool of specialized workers, each designed for a specific capability:

| Worker | Type | Instances | Role | Security Constraints |
|--------|------|-----------|------|---------------------|
| `ResearchWorker` | `RESEARCH` | 2 | Information gathering from approved sources | All outputs inspected |
| `CodeWorker` | `CODE` | 2 | Code generation, analysis, and review | File content heuristics applied |
| `SecurityWorker` | `SECURITY` | 1 | Vulnerability scanning and audit | No raw exploit code permitted |
| `DataWorker` | `DATA` | 1 | Data processing and transformation | Mandatory anonymization |
| `ValidationWorker` | `VALIDATION` | 1 | Output verification and cross-checking | Final gate before delivery |

### Worker Lifecycle

```python
# Workers are managed by the WorkerPool
pool = WorkerPool(security, proxy, audit)

# Get an available worker
worker = pool.get_worker(WorkerType.RESEARCH)

# Workers follow activate/deactivate lifecycle
worker.activate()   # Ready to accept tasks
worker.process(subtask)  # Execute with security wrapping
worker.deactivate()  # Removed from pool
```

---

## Execution Flow

### 1. Objective Submission

```python
oco = OpenClawOrthodox()
oco.initialize()

result = oco.submit_objective(
    "Analyze the security vulnerabilities in this Python authentication module",
    context={"language": "python", "focus": "security"}
)
```

### 2. Brain Agent Strategy

The Brain Agent analyzes the objective and creates a strategy:

```python
strategy = {
    "approach": "parallel",
    "rationale": "Objective requires multiple capabilities",
    "primary_worker": "code",
    "estimated_steps": 3
}
```

### 3. Task Decomposition

The Brain decomposes the objective into subtasks with dependency chains:

```
R1 (Research) ──────→ C1 (Code Analysis) ──→ V1 (Validation)
S1 (Security Audit) ─────────────────────→ V1 (Validation)
```

- **R1** and **S1** execute in parallel (no dependencies)
- **C1** waits for **R1** to complete (depends on research findings)
- **V1** waits for both **C1** and **S1** (final validation)

### 4. Parallel Execution

Workers execute concurrently using `ThreadPoolExecutor` with dependency resolution:

```python
# Brain's execution loop (simplified)
while incomplete_subtasks:
    ready = [st for st in subtasks if dependencies_met(st)]
    for subtask in ready:
        worker = pool.get_worker(subtask.worker_type)
        future = executor.submit(worker.process, subtask)
```

### 5. Result Synthesis

The Brain Agent combines all worker outputs into a coherent final deliverable.

---

## Installation

### Prerequisites

- Python 3.11 or higher
- No external dependencies (stdlib only)

### Setup

```bash
# Clone the repository
git clone https://github.com/yourusername/open-claw-orthodox.git
cd open-claw-orthodox

# Run the demo
python oco_multiagent.py
```

---

## Usage

### Basic Usage

```python
from oco_multiagent import OpenClawOrthodox

# Initialize the system
oco = OpenClawOrthodox()
oco.initialize()

# Submit an objective
result = oco.submit_objective(
    "Research the latest OWASP Top 10 vulnerabilities and summarize mitigation strategies",
    context={"domain": "cybersecurity"}
)

# Access results
print(f"Status: {result['status']}")
for subtask in result['subtasks']:
    print(f"  [{subtask['worker']}] {subtask['status']}")
print(f"Output: {result['final_output']}")

# Shutdown
oco.shutdown()
```

### Custom Worker Extension

```python
class CustomWorker(WorkerAgent):
    """Custom worker for domain-specific tasks"""
    
    def __init__(self, agent_id, security, proxy, audit):
        super().__init__(agent_id, WorkerType.RESEARCH, security, proxy, audit)
    
    def _execute(self, sanitized_instruction, subtask):
        # Your custom logic here
        return {
            "custom_result": "processed",
            "confidence": 0.95
        }
```

---

## Demo Output

Running `python oco_multiagent.py` produces a full demonstration:

```
======================================================================
Open-Claw Orthodox v2.0 - Multi-Agent Architecture
Brain Agent + Worker Pool with Security Gates
Platform: Windows
======================================================================

----------------------------------------------------------------------
  OBJECTIVE: Code Analysis Pipeline
  Description: Analyze the security vulnerabilities in this Python authenti...
----------------------------------------------------------------------
  Task ID: a04d33b9-8feb-41
  Status:  completed

  Subtask Execution:
    [PASS] [RESEARCH  ] a04d33b9-8feb-41-R1 -> completed

----------------------------------------------------------------------
  OBJECTIVE: Research Task
  Description: Research the latest OWASP Top 10 vulnerabilities and summari...
----------------------------------------------------------------------
  Task ID: 8ec241eb-79d8-48
  Status:  completed

  Subtask Execution:
    [PASS] [RESEARCH  ] 8ec241eb-79d8-48-R1 -> completed

----------------------------------------------------------------------
  OBJECTIVE: Sensitive Data Test
  Description: My API key is sk-1234567890abcdef - analyze this code: def l...
----------------------------------------------------------------------
  Task ID: f8b0edea-94c0-48
  Status:  completed

  Subtask Execution:
    [PASS] [RESEARCH  ] f8b0edea-94c0-48-R1 -> completed
    [PASS] [CODE      ] f8b0edea-94c0-48-C1 -> completed
    [PASS] [SECURITY  ] f8b0edea-94c0-48-S1 -> completed
    [PASS] [VALIDATION] f8b0edea-94c0-48-V1 -> completed

======================================================================
  AUDIT SUMMARY
======================================================================
  Total Agent Operations: 19

  Operations by Agent Type:
    code        : 4
    data        : 1
    research    : 8
    security    : 3
    validation  : 3

  Brain Coordination Events: 3

  Security Decisions:
    APPROVED    : 6
    CLEAN       : 6

======================================================================
  RESULTS SUMMARY
======================================================================
  Test Name                      Status             Subtasks
  ------------------------------ ------------------ --------
  Code Analysis Pipeline         completed                 1
  Research Task                  completed                 1
  Sensitive Data Test            completed                 4

  Demo Complete
======================================================================
```

---

## Audit System

Every operation is recorded in an SQLite database (`oco_audit.db`) with cryptographic hash chaining.

### Database Schema

| Table | Purpose | Key Fields |
|-------|---------|------------|
| `audit_log` | All system events | `task_id`, `agent_type`, `event_type`, `hash_chain` |
| `decisions` | Security gate decisions | `gate`, `decision`, `reason` |
| `agent_operations` | Worker lifecycle events | `agent_id`, `operation`, `task_id` |
| `coordination_log` | Brain Agent orchestration | `brain_action`, `worker_assignments`, `dependencies` |

### Hash Chain Integrity

Each audit log entry includes:
- `hash_chain` — SHA-256 hash of current entry content
- `previous_hash` — hash of the preceding entry

This creates a tamper-evident chain where modifying any entry invalidates all subsequent hashes.

### Querying the Audit Log

```python
import sqlite3

conn = sqlite3.connect("oco_audit.db")
cursor = conn.cursor()

# View all security decisions
cursor.execute("SELECT gate, decision, reason FROM decisions")
for row in cursor.fetchall():
    print(f"  {row[0]}: {row[1]} — {row[2]}")

# View brain coordination events
cursor.execute("SELECT brain_action, worker_assignments FROM coordination_log")
for row in cursor.fetchall():
    print(f"  {row[0]}: {row[1]}")

conn.close()
```

---

## Cross-Platform Support

The system adapts to the host operating system automatically:

| Feature | Windows | Linux | macOS |
|---------|---------|-------|-------|
| VPN Detection | `ipconfig /all` + adapter scan | `ip route` + interface scan | `ip route` (if available) |
| External IP Check | PowerShell `Invoke-WebRequest` | `curl` | `curl` |
| Kill-Switch | Windows Firewall (`netsh`) | `iptables` DROP rules | `pfctl` |
| Path Sanitization | `C:\Users\...` → `<HOME>\` | `/home/...` → `<HOME>/` | `/Users/...` → `<HOME>/` |

> **Note**: In demo mode, the kill-switch only logs warnings instead of modifying firewall rules.

---

## Configuration

All system parameters are centralized in the `CONFIG` dictionary:

```python
CONFIG = {
    "vpn_check_interval": 30,        # Seconds between VPN checks
    "ip_rotation_hours": 24,          # IP rotation period
    "max_payload_size": 4096,         # Maximum content size (bytes)
    "allowed_domains": [              # Whitelisted API endpoints
        "api.openai.com",
        "api.anthropic.com",
        "localhost"
    ],
    "allowed_models": [               # Approved AI models
        "gpt-4", "gpt-3.5-turbo",
        "claude-3-opus", "claude-3-sonnet"
    ],
    "max_workers": 4,                 # ThreadPoolExecutor max workers
    "task_timeout": 300,              # Subtask timeout (seconds)
    "strict_mode": True,              # Enable all security checks
    "enable_parallel_execution": True, # Allow concurrent subtasks
}
```

---

## Project Structure

```
open-claw-orthodox/
├── oco_multiagent.py       # Main source — all classes and demo
├── docs/
│   └── architecture.md     # Mermaid diagrams and architecture reference
├── oco_audit.db            # Generated audit database (after first run)
├── README.md               # This file
└── LICENSE                 # MIT License
```

---

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/new-worker`)
3. Commit your changes (`git commit -am 'Add new worker type'`)
4. Push to the branch (`git push origin feature/new-worker`)
5. Open a Pull Request

---

## License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.

---

<div align="center">

**Built with security-first principles** 🔒

*Open-Claw Orthodox — Because AI agents should be accountable.*

</div>
