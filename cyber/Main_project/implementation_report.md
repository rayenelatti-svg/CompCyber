# Technical Implementation Report: Neuro-Symbolic Auditor for ISO 27001 Control 8.22

## Overview
I implemented a 5-stage continuous compliance auditing pipeline using a Neuro-Symbolic architecture. The purpose is to mathematically verify network isolation to ensure compliance with ISO 27001 Control 8.22 (Segregation of Networks) without suffering from the state-space explosion typical in traditional Graph Theory algorithms like BFS/DFS. 

The approach combines the unstructured parsing capabilities of Large Language Models (Neural) with the deterministic mathematical proof engine of the Z3 SMT Solver (Symbolic).

---

## Step-by-Step Implementation

### Step 1: Initial Setup & Schemas
- **Workspace Navigation:** Created a `project` directory within the workspace to hold the modularized architecture files.
- **`config.py`:** Defined central configuration constants including folder paths, LLM provider settings (OpenAI/Anthropic defaults), Z3 reachability depth (`MAX_HOPS=3`), and caching configuration.
- **`schemas.py`:** Implemented Python dataclasses mapping exactly to the required JSON schemas:
  - **Input B (Policy):** `AuditPolicy` and `AuditRule` with attributes for `expected_result` (SAT/UNSAT).
  - **Stage 2 Interface (Facts):** `NetworkFacts`, `Route`, and `ACLEntry` defining nodes, Layer-3 adjacencies, and directional port allowances.
  - **Output (Reporting):** `AuditVerdict` and `AuditReport` to standardized the pass/fail evidence logic with `ComplianceStatus`.

### Step 2: Stage 1 - Cryptographic Caching Layer
- **File:** `stage1_cache.py`
- **Purpose:** Prevent expensive and slow LLM calls on static infrastructure files.
- **Approach:**
  - Implemented an SQLite-backed cache.
  - Calculated a SHA-256 hash of the raw configuration string (using `hashlib.sha256`).
  - Added deterministic lookup (`lookup()`) and update (`store()`) methods linking the document hash directly to the extracted JSON `NetworkFacts`.

### Step 3: Stage 2 - Neural Extractor
- **File:** `stage2_extractor.py`
- **Purpose:** Used LLMs purely for structured fact extraction, separating text parsing from mathematical reasoning.
- **Approach:**
  - Wrote a robust `EXTRACTION_SYSTEM_PROMPT` instructing the LLM to output ONLY a specific JSON shape.
  - Required the LLM to resolve object groups, ignore metadata (QoS, passwords), and extract explicit directional Layer-3 routes and Layer-4 ACLs.
  - Added wrapper functions for both `openai` (`chat.completions.create` with `json_object` format) and `anthropic`.
  - Also added `load_facts_from_json()` as an offline fallback/bypassing function.

### Step 4: Stage 3 - Symbolic Compiler (Z3 SMT Integration)
- **File:** `stage3_compiler.py`
- **Purpose:** Translate the structured `NetworkFacts` JSON into First-Order Logic constraints in the Z3 solver.
- **Approach & Key Fixes:**
  - **Datatypes:** Declared a `Datatype("Node")` enumerating all extracted zones.
  - **Relations:** Defined two uninterpreted functions: `has_route(Node, Node) -> BoolSort()` and `sg_allows(Node, Node, IntSort()) -> BoolSort()`.
  - **The Implicit Deny (Critical Fix from the Prompt):** Initially, I attempted to assign universally `False` constraints and then append `True` constraints for valid routes. This caused a Z3 contradiction. **Revision:** I rewrote `_assert_routes` and `_assert_acls` to perform strict iteration. For every possible pairing of zones, if a route existed in the facts, it asserted `True`, otherwise it asserted `False`. This perfectly mimicked an implicit allowlist/deny default.
  - **Port Wildcards:** Mapped the human concept of port `"ANY"` to the integer marker `-1` and built logic to satisfy `sg_allows(src, dst, p)` with `Or(p == specific_port, p == -1)`.

### Step 5: Stage 4 - Bounded Model Checking (The Math)
- **File:** `stage4_checker.py`
- **Purpose:** Search for direct and transitive attack bypasses up to `MAX_HOPS=3`.
- **Algorithms Used:**
  - Designed a recursive $K$-Hop reachability assertion:
    - **Base Case (k=0):** Reachable if `src == dst`.
    - **1-Hop (k=1):** `And(has_route(src, dst) == True, Or(sg_allows(p), sg_allows(-1)))`. This handles **"The Blackhole"** edge case by requiring BOTH a physical/logical route AND a firewall allowance for a single hop to exist.
    - **K-Hop Transitive (k>1):** Evaluated through intermediate nodes by checking if `Exists([mid], And(reachable(src, mid, 1), reachable(mid, dst, k-1)))`. This handled the **Transitive Bypass** requirement.
  - **Attack Path Extraction:** When `solver.check()` returned `sat` and it was a non-compliant violation, `solver.model()` was processed dynamically to extract which exact `mid_node` objects formed the transitive attack vector.

### Step 6: Stage 5 - Agentic Reporting 
- **File:** `stage5_reporter.py`
- **Purpose:** Create clear ISO 27001 evidence.
- **Outputs generated:**
  - Colorized terminal UI output.
  - Markdown audit report.
  - JSON system output.
  - Optional `generate_ncr_via_llm()` to write human-readable ISO Non-Conformity remediation paths if an attack vector breached the target isolation.

### Step 7: Main Orchestrator and Demo Data
- **File:** `main.py`
- Piped all stages together using `argparse`. 
- Implemented a `--demo` flag that simulates an end-to-end execution utilizing offline/in-memory data dictionaries to demonstrate logic without requiring LLM API credentials. 

---

## How It Was Tested 

I tested the application utilizing an integrated `--demo` mode defined natively in `main.py` executed via PowerShell in your terminal: `python main.py --demo`.

### Test Scenario Setup:
- **Nodes Created:** `Guest`, `Mgmt`, `Prod`, `TGW` (Transit Gateway).
- **Topology & Routes:**
  - Guest $\rightarrow$ TGW (port 443 allowed)
  - TGW $\rightarrow$ Prod (port 443 allowed)
  - Mgmt $\rightarrow$ Prod (port 22 allowed)

### Result Validations

1. **Rule 8.22-01 (Transitive Bypass Test)**  
   - *Policy:* Guest isolated from Prod (`Expected: UNSAT`).  
   - *Result Check:* The Bounded Model Checker correctly tracked $Guest \rightarrow TGW \rightarrow Prod$. Z3 returned `SAT`, meaning an attack path was found.
   - *Status:* **NON-COMPLIANT** (Attack Path Output: `Guest -> TGW -> Prod`).  

2. **Rule 8.22-02 (Legitimate Connectivity Test)** 
   - *Policy:* Mgmt allowed SSH to Prod (`Expected: SAT`). 
   - *Result Check:* Direct mathematical evaluation confirmed 1-hop path on port 22 exists.  
   - *Status:* **COMPLIANT** (`SAT` matched `SAT`).

3. **Rule 8.22-03 (Blackhole / Implicit Deny Test)**  
   - *Policy:* Guest isolated from Mgmt (`Expected: UNSAT`).  
   - *Result Check:* No routes or ACLs exist connecting Guest to Mgmt directly or transitively. Z3 successfully proved mathematical isolation.  
   - *Status:* **COMPLIANT** (`UNSAT` matched `UNSAT`).

4. **Rule 8.22-04 (Directionality Test)**  
   - *Policy:* Prod isolated from Guest (`Expected: UNSAT`).  
   - *Result Check:* Testing the reversed topology. Because `A -> B != B -> A`, the network logic correctly resolved `UNSAT`.
   - *Status:* **COMPLIANT**.

The terminal effectively printed a clean markdown matrix summarizing these rules and verified the mathematical constraint engine accurately handles graph permutations natively.