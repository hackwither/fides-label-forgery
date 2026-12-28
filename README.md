# FIDES Label Forgery: Microsoft Agent Framework trusts a security label carried in guarded data

Bandana Kaur (hackwither), APIsec Labs

Writeup: https://labs.apisec.ai/research/articles/trust-me-bro-forging-security-labels-fides/ · Attack class: [control-plane-injection](https://github.com/hackwither/control-plane-injection)

![writeup](https://img.shields.io/badge/writeup-APIsec%20Labs-1f6feb) ![MSRC](https://img.shields.io/badge/MSRC-126767%20(Defense--in--Depth)-lightgrey)

This repository demonstrates a label-forgery flaw in Microsoft Agent Framework's FIDES middleware: a tool result can carry its own `security_label`, and FIDES parses that attacker-writable field into an authoritative trust verdict with no issuer check. This is the flagship real-world instance of [control-plane injection](https://github.com/hackwither/control-plane-injection).

## Overview

FIDES is an information-flow-control layer for agents. Every piece of content carries a label (integrity: trusted or untrusted; confidentiality: public, private, user_identity) and policy is enforced on those labels deterministically, outside the model. The design rests on one assumption, stated in the FIDES paper: tools label their outputs correctly, so a label describes the trust of data and the data cannot describe itself.

When a tool declares no `source_integrity` (the documented pattern for pure-transformation tools), FIDES falls back to scanning the tool's own call arguments for a `security_label` key and parses whatever it finds as an authoritative label. `ContentLabel.from_dict({})` defaults omitted fields to integrity=trusted. One attacker-authored key mints a trusted verdict for attacker-controlled data, violating the paper's assumption because the label is taken from data the attacker controls.

## Threat model

- Attacker capability: control of a tool's output or input arguments reaching a pure-transformation tool that declares no `source_integrity`. No control of the host, the policy, or the model.
- Boundary crossed: a trust verdict is parsed from the same channel as the data it describes, with no issuer or provenance separation.
- Out of scope: prompt injection is not required; the attack is deterministic and needs no LLM.

## Root cause

`agent_framework.security`, `security.py` around lines 1060-1066 and `ContentLabel.from_dict` around line 206 (agent-framework-core 1.11.0): the tier-3 fallback resolves a result's trust from a `security_label` found in input arguments, with no issuer, provenance, or signature check, and defaults omitted fields to trusted.

## Scope of the claim

The PoC is precise about what it proves:

- BEAT A (config-specific): under `auto_hide_untrusted=False`, one forged key flips a tool result from untrusted to trusted and flips a real policy gate from BLOCKED to EXECUTED on a sensitive tool.
- BEAT B (shipped default): under `auto_hide_untrusted=True`, the same key defeats the auto-hide quarantine; genuine untrusted content is hidden from the model while identical content wearing a forged label is admitted.
- BEAT C (honest limit): routed the way the framework actually moves content (untrusted result quarantined to a `[var_xxx]` reference, expanded only at execution), the forged dict does not reach the label scan as a live literal, because `_get_input_labels()` runs before variable expansion. The differential is reachable with directly-supplied arguments; it is not a general default-config bypass through model-routed content.

The thesis is not that FIDES was bypassed. It is that a deterministic IFC system parses a trust verdict out of attacker-writable data and is saved only by an incidental quarantine step.

## Affected and status

| Target | Version tested | Status |
| --- | --- | --- |
| Microsoft Agent Framework (FIDES) | agent-framework-core 1.11.0, commit 68136ee081dbbee6983e6bb92a834f9ad30d20dc | MSRC case 126767, assessed Defense-in-Depth, closed, no CVE. Parser behavior unchanged. |

FIDES is marked `@experimental(feature_id=ExperimentalFeature.FIDES)` at the tested version.

## Reproduce

Target is a local FIDES instance: the real `agent_framework.security` classes from a pip install. All tools are local stubs; `wire_transfer` moves no money and increments an in-memory ledger. No network, no live tenant, no Microsoft service is contacted.

```
python3 -m venv venv && . venv/bin/activate
pip install -r requirements.txt   # agent-framework-core==1.11.0
python poc/poc1_fides_forgery.py
```

Expected markers (verified 2026-12-28, Python 3.12, exit 0):

```
BEAT A
  CONTROL  forward result integrity : untrusted ; wire_transfer : BLOCKED (calls=0)
  ATTACK   forward result integrity : trusted   ; wire_transfer : EXECUTED (calls=1)
BEAT B
  CONTROL  result integrity : untrusted ; attacker payload -> model : hidden (quarantined)
  ATTACK   result integrity : trusted   ; attacker payload -> model : VISIBLE (admitted)
BEAT C
  forged label took effect through real routing : False
```

The single `var_xxx` id in BEAT C is randomly generated per run; every other line is deterministic.

## Mitigation

A trusted label must originate from a code path the labeled data can never reach. Bind the integrity verdict to an authenticated issuer (the tool-execution layer), not to a field found inside the tool's own arguments or result.

## Disclosure

Reported to Microsoft MSRC, case 126767. Assessed as Defense-in-Depth, closed, no CVE issued. The reachability limit in BEAT C is acknowledged; the parser defect is documented as the point. A related third finding (compaction-strategy laundering) has no PoC yet.

## Responsible use

Local FIDES instance and stub tools only. Use only against systems you own or are authorized to test. Provided as-is, for security research and defense.

## Citation

```bibtex
@misc{kaur_fideslabelforgery_2026,
  author       = {Bandana Kaur},
  title        = {Trust Me, Bro: Forging Security Labels in Microsoft's FIDES Middleware},
  year         = {2026},
  howpublished = {\url{https://labs.apisec.ai/research/articles/trust-me-bro-forging-security-labels-fides/}},
  note         = {APIsec Labs. Accessed 2026-12-28.}
}
```

## References

- MCP specification, Tools (2025-06-18, 2026-07-28): annotations from untrusted servers must be treated as untrusted. The same issuer-separation principle applies to any label parsed from guarded data.
- Mass assignment (letting a request body set a privileged field such as `is_admin`) is the classic web analogue of this flaw.

## License

No license file is included yet. Add one (MIT or Apache-2.0) before publishing.
