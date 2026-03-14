# Neuro-Symbolic Auditor for ISO 27001 Control 8.22

**Segregation of Networks — Continuous Compliance via Bounded Model Checking**

A 5-stage pipeline that mathematically proves network isolation using a Neuro-Symbolic approach: an LLM extracts structured facts from raw network configurations, and the Z3 SMT Solver performs formal verification against a company's declarative audit policy.

---

## Architecture Overview

```
┌─────────────────┐     ┌──────────────────┐     ┌──────────────────────┐
│   Raw Config     │────▶│  Stage 1: Cache   │────▶│  Stage 2: LLM        │
│   (Cisco/AWS)    │     │  SHA-256 lookup   │     │  Fact Extraction     │
│   [Input A]      │     └──────────────────┘     └──────────────────────┘
└─────────────────┘          │ cache hit                   │
                             ▼                             ▼
                       NetworkFacts  ◀─────────────  NetworkFacts
                             │
                             ▼
                 ┌────────────────────────┐
                 │  Stage 3: Z3 Compiler   │
                 │  First-Order Logic      │
                 │  (Implicit Deny +       │
                 │   Directional Rules)    │
                 └────────────────────────┘
                             │
┌──────────────────┐         ▼
│  Audit Policy    │──▶┌────────────────────────┐
│  (JSON Rules)    │   │  Stage 4: BMC Engine    │
│  [Input B]       │   │  K-Hop Reachability     │
└──────────────────┘   │  (Transitive Bypass     │
                       │   Detection)            │
                       └────────────────────────┘
                             │
                             ▼
                 ┌────────────────────────┐
                 │  Stage 5: Reporting     │
                 │  Compliance Evidence /  │
                 │  Non-Conformity Report  │
                 └────────────────────────┘
```

### Separation of Concerns

| Component | Responsibility | Does NOT do |
|-----------|---------------|-------------|
| **LLM** (Stage 2) | Translates messy config text → structured JSON | Mathematical reasoning |
| **Z3 Solver** (Stage 3-4) | Deterministic formal verification | Text parsing |
| **Reporter** (Stage 5) | Evidence generation | Security decisions |

The **policy is defined by humans** — the software only verifies that infrastructure matches it.

---

## Quick Start

### 1. Install Dependencies

```bash
pip install -r requirements.txt
```

The only required package for the core engine is `z3-solver`. LLM packages (`openai`, `anthropic`) are only needed for Stage 2 extraction from raw configs.

### 2. Run Demo Mode (No API Key Needed)

```bash
python main.py --demo
```

This runs the full pipeline with a built-in network topology that demonstrates:
- ✅ **Transitive Bypass Detection** (Guest → TGW → Prod)
- ✅ **The Blackhole Case** (ACL allows, but no route)
- ✅ **Directionality** (A→B ≠ B→A)
- ✅ **Compliant connectivity** (Mgmt → Prod SSH)

### 3. Run with Pre-Extracted Facts

```bash
python main.py --facts sample_data/extracted_facts.json \
               --policy sample_data/audit_policy.json
```

### 4. Run with LLM Extraction

```bash
# OpenAI
export OPENAI_API_KEY="sk-..."
python main.py --config sample_data/sample_config.txt \
               --policy sample_data/audit_policy.json \
               --provider openai

# Anthropic
export ANTHROPIC_API_KEY="sk-ant-..."
python main.py --config sample_data/sample_config.txt \
               --policy sample_data/audit_policy.json \
               --provider anthropic
```

---

## Input Formats

### Input A: Raw Network Configuration

Any text-based network config — Cisco IOS `.cfg`, AWS Security Group JSON, iptables rules, etc. The LLM extracts structured facts from it.

See [`sample_data/sample_config.txt`](sample_data/sample_config.txt) for an example.

### Input B: Audit Policy (JSON)

```json
{
  "audit_policies": [
    {
      "rule_id": "8.22-01",
      "source_zone": "Guest",
      "destination_zone": "Prod",
      "target_port": "ANY",
      "expected_result": "UNSAT",
      "description": "Guest must be isolated from Production."
    }
  ]
}
```

| Field | Description |
|-------|-------------|
| `rule_id` | Unique identifier for the audit rule |
| `source_zone` | Source network zone name |
| `destination_zone` | Destination network zone name |
| `target_port` | Specific port (int) or `"ANY"` for all ports |
| `expected_result` | `"UNSAT"` = must be isolated, `"SAT"` = must be connected |
| `description` | Human-readable description |

---

## Z3 Logic Details

### Implicit Deny (Default-Closed)

All routes and firewall rules initialize to `False`. Only explicitly extracted facts override to `True`:

```
∀ x, y ∈ Nodes: has_route(x, y) = False
∀ x, y ∈ Nodes, p ∈ Ports: sg_allows(x, y, p) = False
```

### Reachability (K-Hop)

```
reachable(src, dst, k=0) ≡ (src = dst)
reachable(src, dst, k=1) ≡ has_route(src, dst) ∧ sg_allows(src, dst, port)
reachable(src, dst, k>1) ≡ ∃ mid: reachable(src, mid, 1) ∧ reachable(mid, dst, k-1)
```

### Edge Cases

| Case | How Z3 Handles It |
|------|------------------|
| **Blackhole** (ACL allows, no route) | `has_route = False` → hop blocked → UNSAT |
| **Transitive Bypass** (Guest→TGW→Prod) | K-hop (k≥2) discovers intermediate node |
| **Directionality** (A→B ≠ B→A) | Each route/ACL is a one-way assertion |
| **Physical Segregation** | Append LLDP neighbor data to `has_route` facts |

---

## Project Structure

```
Main_project/
├── main.py              # Pipeline orchestrator + CLI + demo mode
├── config.py            # Configuration constants
├── schemas.py           # Data structures (AuditPolicy, NetworkFacts, etc.)
├── stage1_cache.py      # SHA-256 cryptographic caching (SQLite)
├── stage2_extractor.py  # LLM-based fact extraction (OpenAI / Anthropic)
├── stage3_compiler.py   # Z3 SMT symbolic compilation
├── stage4_checker.py    # Bounded model checking (K-hop reachability)
├── stage5_reporter.py   # Markdown / JSON / NCR report generation
├── requirements.txt     # Python dependencies
├── sample_data/
│   ├── audit_policy.json       # Example audit policy (Input B)
│   ├── sample_config.txt       # Example Cisco IOS config (Input A)
│   └── extracted_facts.json    # Pre-extracted facts (skip LLM)
├── cache/               # SQLite extraction cache (auto-created)
└── reports/             # Generated audit reports (auto-created)
```

---

## CLI Reference

```
python main.py [OPTIONS]

Options:
  --demo                 Run built-in demo (no API key needed)
  --config PATH          Path to raw network config file (Input A)
  --facts PATH           Path to pre-extracted NetworkFacts JSON
  --policy PATH          Path to audit policy JSON file (Input B)
  --provider {openai,anthropic}  LLM provider (default: openai)
  --api-key KEY          API key (or use env vars)
  --model NAME           Override LLM model name
  --max-hops N           Max hop depth for reachability (default: 3)
  --no-cache             Disable SHA-256 extraction cache
  --ncr                  Generate LLM-enhanced Non-Conformity Reports
  -v, --verbose          Enable debug logging
```

---

## License

Internal audit tooling — ISO 27001 compliance verification.
