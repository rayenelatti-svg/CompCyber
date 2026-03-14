"""
═══════════════════════════════════════════════════════════════════════════════
 STAGE 2: Neural Extractor (LLM Agent)
═══════════════════════════════════════════════════════════════════════════════

Purpose:
  Parse raw, unstructured network configuration files (Cisco IOS, AWS JSON,
  iptables, etc.) into a canonical NetworkFacts JSON structure using an LLM.

Separation of Concerns:
  The LLM ONLY translates messy text → structured JSON facts.
  It MUST NOT perform mathematical reasoning about reachability.
  All logical proofs are deferred to Stage 3/4 (Z3 Solver).

Supported LLM Providers:
  - OpenAI  (gpt-4o / gpt-4-turbo)
  - Anthropic (claude-sonnet-4-20250514 / claude-3-opus)

The extraction prompt instructs the LLM to:
  1. Identify network zones / nodes (subnets, VLANs, VPCs, security zones).
  2. Extract Layer-3 routing adjacencies (static routes, BGP, OSPF neighbors).
  3. Extract firewall / ACL / security-group rules with port + action.
  4. Resolve "object-group" references to their underlying CIDR/port values.
  5. IGNORE QoS, passwords, banners, and other non-routing metadata.
"""

from __future__ import annotations
import json
import logging
from typing import Optional

from schemas import NetworkFacts

logger = logging.getLogger(__name__)

# ─── System Prompt ───────────────────────────────────────────────────────────

EXTRACTION_SYSTEM_PROMPT = """You are a Network Configuration Fact Extractor.

Your ONLY job is to read raw network device configurations and output a
structured JSON object. You do NOT perform any security analysis or
reachability reasoning.

OUTPUT SCHEMA (respond with ONLY this JSON, no markdown fences):
{
  "nodes": ["<zone_or_node_name>", ...],
  "routes": [
    {"src": "<source_zone>", "dst": "<destination_zone>"},
    ...
  ],
  "acls": [
    {"src": "<source_zone>", "dst": "<destination_zone>", "port": <int_or_"ANY">, "action": "allow"|"deny"},
    ...
  ]
}

EXTRACTION RULES:
1. NODES: Identify every distinct network zone, VLAN, VPC, subnet, or
   security zone mentioned in the config. Use human-readable names
   (e.g., "Guest", "Prod", "Mgmt", "DMZ", "TGW") when labels are present.
   When only CIDR blocks exist, use them as node names.

2. ROUTES: Extract Layer-3 routing adjacencies:
   - Static routes (ip route ...)
   - BGP/OSPF neighbor adjacencies
   - AWS route-table entries
   - Connected interfaces imply a route between the interface zone
     and the directly-connected network.
   Routes are DIRECTIONAL: a route from A→B does NOT imply B→A unless
   explicitly configured.

3. ACLs / FIREWALL RULES:
   - Extract access-list, security-group, iptables, or NSG rules.
   - Resolve "object-group" references to underlying port/IP values.
   - Record both "allow" (permit) and "deny" actions.
   - If a rule references a port range (e.g., 1024-65535), list the
     range boundaries as separate entries OR use "ANY" if it covers
     the full ephemeral range.
   - ACL rules are DIRECTIONAL.

4. IGNORE: QoS policies, crypto keys, passwords, enable secrets,
   banner messages, NTP, DNS, SNMP, logging configs, line vty configs.

5. If the configuration is empty or contains no extractable network facts,
   return: {"nodes": [], "routes": [], "acls": []}

Respond with ONLY the JSON object. No explanations, no markdown."""


# ═══════════════════════════════════════════════════════════════════════════════
#  LLM Extraction Functions
# ═══════════════════════════════════════════════════════════════════════════════

def extract_with_openai(raw_config: str, api_key: str, model: str) -> dict:
    """Call OpenAI ChatCompletion and parse the JSON response."""
    try:
        from openai import OpenAI
    except ImportError:
        raise ImportError(
            "openai package not installed. Run: pip install openai"
        )

    client = OpenAI(api_key=api_key)

    response = client.chat.completions.create(
        model=model,
        temperature=0.0,
        response_format={"type": "json_object"},
        messages=[
            {"role": "system", "content": EXTRACTION_SYSTEM_PROMPT},
            {
                "role": "user",
                "content": (
                    "Extract network facts from the following configuration:\n\n"
                    f"{raw_config}"
                ),
            },
        ],
    )

    content = response.choices[0].message.content
    return json.loads(content)


def extract_with_anthropic(raw_config: str, api_key: str, model: str) -> dict:
    """Call Anthropic Messages API and parse the JSON response."""
    try:
        import anthropic
    except ImportError:
        raise ImportError(
            "anthropic package not installed. Run: pip install anthropic"
        )

    client = anthropic.Anthropic(api_key=api_key)

    response = client.messages.create(
        model=model,
        max_tokens=4096,
        temperature=0.0,
        system=EXTRACTION_SYSTEM_PROMPT,
        messages=[
            {
                "role": "user",
                "content": (
                    "Extract network facts from the following configuration:\n\n"
                    f"{raw_config}"
                ),
            },
        ],
    )

    content = response.content[0].text
    # Strip potential markdown fences
    if content.startswith("```"):
        lines = content.split("\n")
        content = "\n".join(lines[1:-1])
    return json.loads(content)


def extract_with_gemini(raw_config: str, api_key: str, model: str) -> dict:
    """Call Google Gemini and parse the JSON response."""
    try:
        
        import google.generativeai as genai
        # Optional: You can also use pedantic schemas for strict structured output if needed.
    except ImportError:
        raise ImportError(
            "google-genai package not installed. Run: pip install google-genai"
        )

    client = genai.Client(api_key=api_key)

    response = client.models.generate_content(
        model=model,
        contents=[
            EXTRACTION_SYSTEM_PROMPT,
            f"Extract network facts from the following configuration:\n\n{raw_config}"
        ],
        config=types.GenerateContentConfig(
            response_mime_type="application/json",
            temperature=0.0,
        ),
    )

    return json.loads(response.text)

def extract_with_deepseek(raw_config: str, api_key: str, model: str) -> dict:
    """Call DeepSeek (via OpenAI client) and extract JSON."""
    try:
        from openai import OpenAI
    except ImportError:
        raise ImportError("openai package not installed. Run: pip install openai")

    # DeepSeek API is compatible with the OpenAI python SDK
    client = OpenAI(api_key=api_key, base_url="https://api.deepseek.com/v1")

    response = client.chat.completions.create(
        model=model,
        messages=[
            {"role": "system", "content": EXTRACTION_SYSTEM_PROMPT},
            {"role": "user", "content": f"Extract network facts from the following configuration:\n\n{raw_config}"}
        ],
        temperature=0.0,
        response_format={"type": "json_object"}
    )
    
    content = response.choices[0].message.content
    return json.loads(content)

def extract_facts_via_llm(
    raw_config: str,
    provider: str = "deepseek",
    api_key: str = "",
    model: Optional[str] = None,
) -> NetworkFacts:
    """
    High-level extraction entry point.

    Args:
        raw_config: The raw network configuration text.
        provider:   "openai", "anthropic", "gemini", or "deepseek".
        api_key:    API key for the chosen provider.
        model:      Model name override (uses config defaults if None).

    Returns:
        NetworkFacts dataclass populated from the LLM response.
    """
    from config import OPENAI_MODEL, ANTHROPIC_MODEL, GEMINI_MODEL, DEEPSEEK_MODEL

    if provider == "openai":
        model = model or OPENAI_MODEL
        logger.info(f"[Stage 2] Extracting via OpenAI ({model})...")
        facts_dict = extract_with_openai(raw_config, api_key, model)
    elif provider == "anthropic":
        model = model or ANTHROPIC_MODEL
        logger.info(f"[Stage 2] Extracting via Anthropic ({model})...")
        facts_dict = extract_with_anthropic(raw_config, api_key, model)
    elif provider == "gemini":
        model = model or GEMINI_MODEL
        logger.info(f"[Stage 2] Extracting via Gemini ({model})...")
        facts_dict = extract_with_gemini(raw_config, api_key, model)
    elif provider == "deepseek":
        model = model or DEEPSEEK_MODEL
        logger.info(f"[Stage 2] Extracting via DeepSeek ({model})...")
        facts_dict = extract_with_deepseek(raw_config, api_key, model)
    else:
        raise ValueError(f"Unsupported LLM provider: {provider}")

    facts = NetworkFacts.from_dict(facts_dict)
    logger.info(
        f"[Stage 2] Extracted {len(facts.nodes)} nodes, "
        f"{len(facts.routes)} routes, {len(facts.acls)} ACL entries."
    )
    return facts


# ═══════════════════════════════════════════════════════════════════════════════
#  FALLBACK: Manual / Offline Extraction (No LLM Required)
# ═══════════════════════════════════════════════════════════════════════════════

def load_facts_from_json(path: str) -> NetworkFacts:
    """
    Load pre-extracted NetworkFacts from a JSON file.
    Useful for testing, offline mode, or when an engineer has manually
    authored the facts document.
    """
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return NetworkFacts.from_dict(data)
