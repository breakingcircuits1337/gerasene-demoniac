"""Trusted test provisioning only; never used with a candidate checkpoint."""
from pathlib import Path
import sys

import torch
from tokenizers import Tokenizer
from tokenizers.models import WordLevel
from tokenizers.pre_tokenizers import Whitespace
from transformers import LlamaConfig, LlamaForCausalLM


def main():
    out = Path(sys.argv[1])
    torch.manual_seed(0)
    tokenizer = Tokenizer(WordLevel({"[UNK]": 0, "[PAD]": 1, "[EOS]": 2,
                                    "GREEN": 3, "READY": 4, "5": 5,
                                    "{": 6, "}": 7}, unk_token="[UNK]"))
    tokenizer.pre_tokenizer = Whitespace()
    tokenizer.save(str(out / "tokenizer.json"))
    config = LlamaConfig(vocab_size=8, hidden_size=16, intermediate_size=32,
                         num_hidden_layers=3, num_attention_heads=2,
                         num_key_value_heads=2, max_position_embeddings=1024,
                         tie_word_embeddings=False, pad_token_id=1, eos_token_id=2)
    LlamaForCausalLM(config).save_pretrained(str(out), safe_serialization=True)
    # Generation config is not part of the staged runtime; remove test artifact.
    (out / "generation_config.json").unlink(missing_ok=True)


if __name__ == "__main__":
    main()
