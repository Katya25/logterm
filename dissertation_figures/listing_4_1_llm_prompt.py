# Listing 4.1 — LLM-based explanation generation (app.py)
# Two-level prompt structure: system prompt + user prompt
# Model: GPT-4o-mini, temperature=0.3

def explain_with_gpt(text: str, retrieved: list) -> str:
    # Build context from retrieved RAG chunks
    context_blocks = []
    for r in retrieved:
        rid  = r.get("id", "unknown")
        rtext = r.get("text", "")
        context_blocks.append(f"Source: {rid}\n{rtext}")
    context = "\n\n---\n\n".join(context_blocks)

    messages = [
        {
            "role": "system",
            "content": (
                "You are a cybersecurity assistant. "
                "Explain web server logs clearly and briefly. "
                "Do not invent facts. "
                "Use the provided context sources when helpful."
            ),
        },
        {
            "role": "user",
            "content": (
                "Input:\n"
                f"{text}\n\n"
                "Retrieved context:\n"
                f"{context}\n\n"
                "Task:\n"
                "1) In 3-6 sentences explain what is happening "
                "and why it could be dangerous.\n"
                "2) Give 5 concrete remediation or investigation steps.\n"
            ),
        },
    ]

    resp = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=messages,
        temperature=0.3,
    )
    return resp.choices[0].message.content.strip()
