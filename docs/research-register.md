# Research register

The [master guide, sections 3 and 19](../BC_GERASENE_DEMONIAC_MASTER_BUILD_GUIDE.md) preserves the founding literature and caveats. Primary research target: [Lazare, veni foras (arXiv:2611.15118)](https://arxiv.org/abs/2611.15118). PR #2 implements only the five raw defensive feature definitions in Section 6 and Appendix D; it does not reproduce the classifier, reported efficacy or attack. The independent marker reproduction is literature only; its artifact permission and licensing are unresolved.

Format reference: [SafeTensors](https://github.com/huggingface/safetensors). The foundation uses the official parser in addition to local bounded structural checks. Fixture correctness is not real-world backdoor detection efficacy. No external attack artifacts are included.

PR #5 format references: [PEFT checkpoint format](https://huggingface.co/docs/peft/main/developer_guides/checkpoint) and [LoRA configuration](https://huggingface.co/docs/peft/main/en/package_reference/lora). PEFTGuard ([arXiv:2411.17453](https://arxiv.org/abs/2411.17453)) remains a research lead only; this implementation does not reproduce its classifier or efficacy. No external adapter corpus is included.

PR #7 research leads: [Simple probes can catch sleeper agents](https://www.anthropic.com/research/probes-catch-sleeper-agents) and [Training activation classifiers](https://openai.com/safety-alignment/training-activation-classifiers/). The implemented bounded aggregate monitor is not a reproduction of either trained probe; no labeled training dataset, learned classifier, or performance claim is included. Model-specific trained probes and benign false-alarm calibration require separate vetted data and evaluation.
