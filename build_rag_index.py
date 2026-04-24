import json
from pathlib import Path

import faiss
import numpy as np
from sentence_transformers import SentenceTransformer

KNOWLEDGE_DIR = Path("knowledge")
OUT_DIR = Path("rag_store")
MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2"


def read_knowledge_files():
    docs = []
    for path in sorted(KNOWLEDGE_DIR.glob("*.md")):
        text = path.read_text(encoding="utf-8").strip()
        if text:
            docs.append({"id": path.name, "text": text})
    return docs


def main():
    if not KNOWLEDGE_DIR.exists():
        raise FileNotFoundError(f"Missing folder: {KNOWLEDGE_DIR}")

    docs = read_knowledge_files()
    if not docs:
        raise RuntimeError("No .md files found in knowledge/")

    OUT_DIR.mkdir(parents=True, exist_ok=True)

    print("Loading embedding model:", MODEL_NAME)
    model = SentenceTransformer(MODEL_NAME)

    texts = [d["text"] for d in docs]
    print("Embedding docs:", len(texts))
    emb = model.encode(texts, normalize_embeddings=True)

    emb = np.asarray(emb, dtype="float32")
    dim = emb.shape[1]

    print("Building FAISS index. dim =", dim)
    index = faiss.IndexFlatIP(dim)  # cosine similarity because embeddings are normalized
    index.add(emb)

    faiss.write_index(index, str(OUT_DIR / "index.faiss"))
    (OUT_DIR / "docs.json").write_text(json.dumps(docs, ensure_ascii=False, indent=2), encoding="utf-8")

    print("Saved:")
    print(" -", OUT_DIR / "index.faiss")
    print(" -", OUT_DIR / "docs.json")


if __name__ == "__main__":
    main()