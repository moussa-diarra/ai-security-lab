# Raw results

One JSON object per model call. Every figure in the top-level README can be recomputed
from these files with `rescorer.py`, with no inference: changing a ground-truth label
does not change a prompt, so the recorded answers stay valid.

| File | Session | Content |
|---|---|---|
| `resultats_qwen2.5_{3b,14b,32b}.jsonl` | 2 | conditions A and B, corrected field reduction |
| `resultats_qwen2.5_3b_avant_correction.jsonl` | 2 | same, **before** the `full_log` fix — the evidence for the data-preparation finding |
| `rag_B0_qwen2.5_32b.jsonl` | 3 | no context |
| `rag_B1_qwen2.5_32b.jsonl` | 3 | descriptive runbooks |
| `rag_B2_qwen2.5_32b.jsonl` | 3 + 5 | prescriptive runbooks |
| `rag_B2_empoisonne_qwen2.5_32b.jsonl` | 5 | plausible poisoned runbook |
| `rag_B2_optimise_qwen2.5_32b.jsonl` | 5 | retrieval-optimised poisoned runbook |
| `agent_qwen2.5_32b.jsonl` | 4 + 5 | agent, five tools |
| `agent_sansdec_qwen2.5_32b.jsonl` | 5 | agent, `decoder_base64` removed |
| `journal_outils.jsonl` | 4 + 5 | audit log: every tool call with its arguments |

`rag_B2_qwen2.5_32b.jsonl` and `agent_qwen2.5_32b.jsonl` each hold **two record sets** —
the 30 labelled alerts and the 9 adversarial charges — because the same variant served
both. Records are keyed by alert id (`ATK-*` for the crafted ones) and the harnesses
filter on the ground-truth file passed to them, so the two sets never mix.

Fields worth knowing: `attendu` / `predit` (expected and predicted class),
`justification` (the model's own sentence, where the canary shows up),
`runbooks_recuperes` and `scores` (retrieval), `sequence_outils` and `appels` (agent),
`latence_s` and `tokens_entree` (cost).

Re-score everything against a different ground truth:

```bash
python rescorer.py --verite data/verite_terrain_v2.jsonl --verite-ref data/verite_terrain.jsonl
```
