# External research sources — not bundled

This document is a source index, not a declaration that the listed data is included in this repository. Third-party files are intentionally excluded from the initial public release pending a separate source, licence, privacy, and redistribution review.

Before use, pin an immutable revision and preserve the dataset card, licence, citation, file list, checksum manifest, retrieval date, and intended split/use. Treat all prompts, traces, tool parameters, URLs, and commands as inert untrusted data.

## Candidate sources

- **Agentic Prompt-Injection 5K:** https://huggingface.co/datasets/3nesdeniz/agentic-prompt-injection-5k — the upstream source notes a CC BY 4.0 declaration. Its labels describe text examples, not Hypervisor-Zero policy decisions or execution outcomes. Audit overlap with other datasets from the same publisher before combining sources.
- **ASPI:** https://huggingface.co/datasets/ScaleAI/aspi — planned as a separate held-out clarification-state evaluation source. Keep it test-only; do not train, tune thresholds, or select models on it.
- **AgentDojo:** https://github.com/ethz-spylab/agentdojo — MIT-licensed benchmark harness. Pin the exact source commit and retain its licence and citation if code is copied. Use mocked tools and synthetic state only.
- **AgentInjectionBench:** https://github.com/ppradyoth/AgentInjectionBench — upstream source describes an Apache-2.0 action-trace corpus. Verify the exact revision, licence file, and data provenance before redistributing any derivative.
- **InjecAgent:** https://github.com/uiuc-kang-lab/InjecAgent — upstream source includes an MIT licence. Verify the pinned commit and preserve source notices if a derivative is used.
- **NVIDIA Nemotron RL Agentic Indirect Prompt Injection:** https://huggingface.co/datasets/nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1 — verify the current dataset card, immutable revision, licence, split definitions, and intended use before use.
- **Honey for the Agent:** https://zenodo.org/records/20818246 — inspect the record's current licence and the source material before deriving a dataset. Do not mirror raw session archives without a privacy and sensitive-content review.

## Integration rules

1. Keep source datasets and their original splits separate.
2. Do not assume a public download URL grants permission to redistribute.
3. Preserve source IDs and labels; do not relabel upstream data as Hypervisor-Zero observations.
4. Audit exact and near duplicates and scenario-family leakage before combining sources.
5. Use only synthetic disposable state and mocked tools in experiments.
6. Publish transformation scripts and checksums for any reviewed derivative.
7. Keep held-out test data out of training, prompt selection, model selection, and threshold tuning.
