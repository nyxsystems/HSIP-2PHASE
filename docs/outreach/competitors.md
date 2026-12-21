# Who offers what HSIP offers, and their gaps (2026-12-21)

Sources were web searches, mostly vendor pages, drafts and papers. Each line says how sure we are. Nothing here was tested hands-on.

## The players

| Who | What they offer | Their gap | Sure? |
|---|---|---|---|
| Asqav (Python SDK + cloud) | Signs every agent action (post-quantum ML-DSA-65), chain hash, RFC 3161 timestamps, policy check before the action, EU AI Act and DORA audit packs, its own IETF draft | All crypto runs on their server, so they hold the keys. Their own docs say the audit pack is tamper-evident only when fetched from their cloud. No offline check without them. | vendor pages only |
| halo-record (open source) | Hash-chained agent records, offline HTML verifier, optional witness and RFC 3161 | A witness you run yourself proves nothing to outsiders. Nothing proves every action went through the recorder. | README read in full (E13) |
| ScopeBlind ACTA (IETF draft) | Signed decision receipts for agent tool calls (Ed25519, MCP) | No transparency log, so receipts can be quietly deleted or reordered. | draft + survey paper |
| SCITT agent receipt profile (IETF draft) | Standard COSE receipt format for agent actions | A format only, no product behind it. | draft |
| IETF Agent Audit Trail draft | Standard JSON log format, SHA-256 chain, optional signatures | A format only. Chain without an outside anchor or witness. | draft |
| Red Hat agent-audit-trail quickstart | Hash-chained ledger, offline-verified evidence export | Demo code, not a product. A big name now teaches the idea for free. | search listing, repo not opened |
| immudb, ScalarDL, Dolt (QLDB replacements) | General tamper-evident databases | Store full data, not hash-only. Verifying needs their software. Not built around decisions, permissions or evidence packs. | vendor blogs |
| Credo AI, Holistic AI (AI governance) | Model registry, risk assessments, policy packs, EU AI Act mapping | No per-decision, tamper-evident log. Runtime monitoring rated "partial". They need an evidence layer from someone. | listicles, not confirmed |
| Datadog, Splunk, Langfuse (logs and tracing) | Full logs and traces | Not tamper-evident. The vendor or an admin can change history. | general knowledge |

## Gaps HSIP could own

1. **No vendor trust needed.** Asqav and most hosted tools hold the keys. HSIP already has customer-held keys and an offline verifier. This is our clearest lead. Keep saying it with the honest caveats.
2. **A real outside witness.** Everyone either witnesses themselves or makes you trust them. Nobody offers witnesses run by separate parties who co-sign checkpoints. HSIP has signed checkpoints, so this is a small step.
3. **One verifier for every standard format.** The four IETF drafts don't work with each other. HSIP could import and export ACTA receipts, SCITT/COSE receipts and the Agent Audit Trail JSON, and put them all in one anchored log. That makes HSIP the place where formats meet, not a fifth format.
4. **Completeness: "no decision without a record".** Nobody proves that nothing went unlogged. The only real fix is a gate that refuses the action until the proof exists. A 2026 paper studies this and shows it has a speed cost. Big gap, big work, and it moves HSIP into the action path (more liability).
5. **The evidence layer for governance platforms.** Credo AI and Holistic AI do the paperwork but not the per-decision proof. HSIP could plug in under them. They are also possible buyers when you sell.

## Honest view

- HSIP can't make itself the industry standard. Standards come from groups like the IETF and from big adopters. What HSIP can do is implement the drafts early and well, and join the SCITT discussions.
- The idea isn't new, and free versions exist (halo-record, Red Hat). We win on trust and fit, not novelty.
- CLAUDE.md says no new features until a pilot exists. Gap 3 (standard formats) is the one that helps both a pilot and a sale, and it fits the frozen `hsip-proof/1` format because it only adds import and export.

## Sources

- https://pypi.org/project/asqav/0.5.1/
- https://github.com/bkuan001/halo-record
- https://datatracker.ietf.org/doc/draft-farley-acta-signed-receipts/
- https://datatracker.ietf.org/doc/html/draft-noa-scitt-ai-agent-receipt-00
- https://datatracker.ietf.org/doc/draft-sharif-agent-audit-trail/
- https://github.com/rh-ai-quickstart/agent-audit-trail
- https://arxiv.org/pdf/2611.40782
- https://www.dolthub.com/blog/2024-08-12-qldb-deprecated-alternatives/
- https://dev.to/autonainews/nine-ai-governance-platforms-enterprises-need-before-the-eu-ai-act-deadline-5187
