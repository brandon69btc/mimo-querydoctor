        # MimoQuerydoctor

        AI-powered sql query security auditor using multi-agent orchestration with Xiaomi MiMo V2.5-Pro long-chain reasoning.

        ## Overview

        mimo-querydoctor analyzes SQL files (.sql) through a **3-pass audit pipeline**:

        1. **Pattern Analysis** — Static rule matching for 10+ sql query vulnerability classes (sub-second, ~60% recall on common cases)
        2. **Deep Reasoning** — MiMo V2.5-Pro performs context-aware analysis with chain-of-thought reasoning for complex issues
        3. **Cross-Validation** — MiMo re-examines findings across the full artifact for second-order effects, false-positive filtering, and remediation prioritization

        ## Architecture

        ```
        SQL Source -> Orchestrator -> Pattern Analyzer (Pass 1)
                                       -> Reasoning Agent (Pass 2) -> Report Generator
                                       -> Cross-Validation (Pass 3)
        ```

        - **Orchestrator** coordinates the pipeline, manages audit history
        - **Pattern Analyzer** detects known vulnerability patterns (10 rule categories)
        - **Reasoning Agent** uses MiMo V2.5-Pro for deep semantic analysis
        - **Report Generator** produces structured JSON and Markdown reports

        ## Features

        - 10+ vulnerability pattern categories (full-table-scan, missing-index, select-star, n-plus-one, ...)
        - MiMo V2.5-Pro deep reasoning for context-aware analysis
        - Cross-artifact interaction analysis
        - Risk scoring (0-100)
        - JSON and Markdown report export
        - Single file or batch directory audit
        - CLI and programmatic API

        ## Quick Start

        ```bash
        pip install -r requirements.txt
        export MIMO_API_KEY="tp-***"
        python scripts/run.py examples/ -o report.json -m report.md
        ```

        ## API Usage

        ```python
        from src.orchestrator import AuditOrchestrator

        orchestrator = AuditOrchestrator(
            api_key="tp-your-key",
            base_url="https://token-plan-sgp.xiaomimimo.com/v1",
            model="mimo-v2.5-pro",
        )

        report = orchestrator.audit_file("examples/SlowOrderQuery")
        print(f"Findings: {report['summary']['total_findings']}")
        print(f"Risk Score: {report['summary']['risk_score']}/100")
        ```

        ## Vulnerability Categories

        | Severity | Category | Description |
        |---|---|---|
        | High | full-table-scan | Query lacks WHERE clause or uses non-indexed columns |
| High | missing-index | JOIN performed on column without index |
| Low | select-star | Returning all columns wastes I/O and prevents covering index |
| High | n-plus-one | Loop executes one query per row |
| Medium | unused-index | Function on indexed column prevents index usage |
| Critical | cartesian-join | JOIN missing condition produces row explosion |
| High | subquery-in-loop | Subquery executed per outer row |
| Medium | large-in-list | IN list with 1000+ values degrades planner |
| Medium | implicit-cast | Column cast prevents index usage |
| Medium | like-leading-wildcard | %abc cannot use B-tree index |

        ## Testing

        ```bash
        pytest tests/ -v
        ```

        ## Tech Stack

        - **Language:** Python 3.10+
        - **AI Model:** Xiaomi MiMo V2.5-Pro (long-chain reasoning)
        - **Pattern Engine:** Regex-based static analysis
        - **Output:** JSON + Markdown reports
        - **Deployment:** CLI tool, cron-compatible

        ## License

        MIT
