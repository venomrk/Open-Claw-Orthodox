# Architecture Reference

## System Architecture Diagram

```mermaid
graph TB
    subgraph INPUT["🎯 Input Layer"]
        USER["User Objective"]
    end

    subgraph BRAIN["🧠 Brain Agent — Strategic Controller"]
        ANALYZE["Strategy Analysis"]
        DECOMPOSE["Task Decomposition"]
        DEPS["Dependency Resolution"]
        SYNTH["Result Synthesis"]
        ANALYZE --> DECOMPOSE --> DEPS --> SYNTH
    end

    subgraph SECURITY["🔒 Security Layer"]
        GATE1["Gate-1: Content Inspection"]
        GATE2["Gate-2: Policy Verification"]
        SANITIZE["Sanitizer"]
        GATE1 --> GATE2 --> SANITIZE
    end

    subgraph WORKERS["⚙️ Worker Pool"]
        RW["🔍 Research Worker"]
        CW["💻 Code Worker"]
        SW["🛡️ Security Worker"]
        DW["📊 Data Worker"]
        VW["✅ Validation Worker"]
    end

    subgraph INFRA["🏗️ Infrastructure"]
        AUDIT["📋 Audit Logger — SQLite"]
        VPN["🌐 VPN Manager"]
        PROXY["🔗 Secure API Proxy"]
    end

    USER --> BRAIN
    BRAIN --> SECURITY
    SECURITY --> WORKERS
    WORKERS --> SYNTH
    WORKERS --> AUDIT
    BRAIN --> AUDIT
    PROXY --> VPN
    WORKERS -.-> PROXY

    style INPUT fill:#f59e0b,stroke:#d97706,color:#000
    style BRAIN fill:#06b6d4,stroke:#0891b2,color:#000
    style SECURITY fill:#ef4444,stroke:#dc2626,color:#fff
    style WORKERS fill:#8b5cf6,stroke:#7c3aed,color:#fff
    style INFRA fill:#6b7280,stroke:#4b5563,color:#fff
```

## Execution Flow

```mermaid
sequenceDiagram
    participant U as User
    participant B as Brain Agent
    participant S as Security Layer
    participant WP as Worker Pool
    participant W as Worker
    participant A as Audit Logger

    U->>B: Submit Objective
    B->>A: Log TASK_CREATED
    B->>B: Analyze Objective
    B->>B: Decompose into SubTasks
    B->>A: Log DECOMPOSE (coordination)
    
    loop For each ready SubTask
        B->>WP: Get available Worker
        WP-->>B: Return Worker
        B->>W: Submit SubTask
        W->>S: Gate-1: Inspect content
        S->>A: Log GATE-1 decision
        S-->>W: InspectionResult
        W->>S: Gate-2: Verify policy
        S->>A: Log GATE-2 decision
        S-->>W: Approved
        W->>S: Sanitize content
        S-->>W: Sanitized instruction
        W->>W: Execute specialized work
        W->>A: Log COMPLETE
        W-->>B: Return result
    end
    
    B->>B: Synthesize results
    B->>A: Log EXECUTION_COMPLETE
    B-->>U: Final Output
```

## Dependency Graph Example

```mermaid
graph LR
    subgraph TASK["Master Task: Code Analysis"]
        R1["R1: Research Worker<br/>Research best practices"]
        S1["S1: Security Worker<br/>Security review"]
        C1["C1: Code Worker<br/>Analyze code structure"]
        V1["V1: Validation Worker<br/>Cross-validate results"]
    end

    R1 --> C1
    S1 --> V1
    C1 --> V1

    style R1 fill:#3b82f6,stroke:#2563eb,color:#fff
    style S1 fill:#ef4444,stroke:#dc2626,color:#fff
    style C1 fill:#22c55e,stroke:#16a34a,color:#fff
    style V1 fill:#f59e0b,stroke:#d97706,color:#000
```

> **Note**: R1 and S1 execute in parallel. C1 waits for R1. V1 waits for both C1 and S1.

## Security Gate Pipeline

```mermaid
graph LR
    INPUT["Raw Input"] --> G1["Gate-1<br/>PII/Secret Detection"]
    G1 -->|CLEAN| G2["Gate-2<br/>Policy Verification"]
    G1 -->|BLOCKED| REJECT["❌ Rejected"]
    G2 -->|APPROVED| SAN["Sanitizer<br/>Path/Comment Strip"]
    G2 -->|VIOLATED| REJECT
    SAN --> EXEC["Worker Execution"]
    EXEC --> OUT["Validated Output"]

    style G1 fill:#ef4444,stroke:#dc2626,color:#fff
    style G2 fill:#f97316,stroke:#ea580c,color:#fff
    style SAN fill:#eab308,stroke:#ca8a04,color:#000
    style EXEC fill:#22c55e,stroke:#16a34a,color:#fff
    style REJECT fill:#991b1b,stroke:#7f1d1d,color:#fff
```
