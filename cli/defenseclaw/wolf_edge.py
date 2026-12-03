# SPDX-License-Identifier: Apache-2.0
"""Provision and run the pinned Wolf Defender Edge CPU model."""

import argparse
import hashlib
import json
import sys
import tempfile
from pathlib import Path
from urllib.request import urlopen

REVISION = "e4d806ad89d1d3f5a41bc7b4c1fa0d0bafb646ba"
BASE_URL = f"https://huggingface.co/patronus-studio/wolf-defender-prompt-injection-edge/resolve/{REVISION}"
MODEL = "onnx/int8_int4_embeddings/model.onnx"
ASSETS = {
    MODEL: (58127391, "05bf55cfcb2c858be4f9eae1d4e6b25bc7d8f6cc83c101f380c4ecb603bf5e53"),
    "tokenizer.json": (15265650, "b3f42c219f2199c2c79649d4a8dee96a1868db65f15ab83fc47978a485e1ade3"),
    "config.json": (2039, "b54f62c233e0215343ad67e8b676e65bc3c5ec4ec603b094555ee532a5792fc7"),
}
MAX_BYTES = 16 * 1024
MAX_TOKENS = 2048


def verify(path, size, digest):
    with path.open("rb") as stream:
        if path.stat().st_size != size or hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise ValueError(f"Wolf asset verification failed: {path.name}")


def provision(directory):
    for name, (size, digest) in ASSETS.items():
        path = directory / name
        if path.exists():
            verify(path, size, digest)
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=path.parent) as temp:
            candidate = Path(temp) / path.name
            with urlopen(f"{BASE_URL}/{name}", timeout=30) as source, candidate.open("wb") as target:
                remaining = size + 1
                while remaining:
                    chunk = source.read(min(remaining, 1024 * 1024))
                    if not chunk:
                        break
                    target.write(chunk)
                    remaining -= len(chunk)
            verify(candidate, size, digest)
            candidate.replace(path)


class Detector:
    def __init__(self, directory):
        import numpy as np
        import onnxruntime as ort
        from tokenizers import Tokenizer

        for name, (size, digest) in ASSETS.items():
            verify(directory / name, size, digest)
        config = json.loads((directory / "config.json").read_text(encoding="utf-8"))
        self.positive = next(int(i) for i, label in config["id2label"].items() if label == "INJECTION")
        self.tokenizer = Tokenizer.from_file(str(directory / "tokenizer.json"))
        self.tokenizer.no_truncation()
        self.tokenizer.no_padding()
        ort.disable_telemetry_events()
        options = ort.SessionOptions()
        options.intra_op_num_threads = 2
        options.inter_op_num_threads = 1
        self.session = ort.InferenceSession(str(directory / MODEL), options, providers=["CPUExecutionProvider"])
        self.np = np

    def score(self, text):
        encoding = self.tokenizer.encode(text)
        if len(encoding.ids) > MAX_TOKENS:
            return None
        values = {
            "input_ids": encoding.ids,
            "attention_mask": encoding.attention_mask,
            "token_type_ids": encoding.type_ids,
        }
        feeds = {i.name: self.np.array([values[i.name]], dtype=self.np.int64) for i in self.session.get_inputs()}
        logits = self.session.run(None, feeds)[0]
        if logits.shape != (1, 2) or not self.np.isfinite(logits).all():
            raise ValueError("Invalid Wolf logits")
        row = logits[0].astype(self.np.float64)
        weights = self.np.exp(row - row.max())
        return float(weights[self.positive] / weights.sum())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("download", "serve"))
    parser.add_argument("model_dir", type=Path)
    args = parser.parse_args()
    if args.command == "download":
        provision(args.model_dir)
        return
    detector = Detector(args.model_dir)
    print('{"ready":true}', flush=True)
    for line in sys.stdin.buffer:
        text = json.loads(line)
        score = detector.score(text) if len(text.encode("utf-8")) <= MAX_BYTES else None
        print(json.dumps({"score": score}, allow_nan=False), flush=True)


if __name__ == "__main__":
    main()
