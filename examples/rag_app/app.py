"""SYNTHETIC FIXTURE - a minimal RAG support assistant used to exercise privacy-agent.

Not a real product. It is never executed by the scanner. All data in this
directory is fabricated. Known issues are intentional (see EXPECTED.md).
"""
import logging
import os

import chromadb
from openai import OpenAI

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("assistant")

client = OpenAI(api_key=os.environ.get("OPENAI_API_KEY"))
chroma = chromadb.PersistentClient(path="./chroma-data")
collection = chroma.get_or_create_collection("support_tickets")


def index_ticket(ticket_id, customer_email, ticket_text):
    # Known issue: personal data is indexed and there is no delete or retention path.
    collection.add(ids=[ticket_id], documents=[ticket_text], metadatas=[{"email": customer_email}])


def answer(question, user_email, full_name):
    results = collection.query(query_texts=[question], n_results=3)
    context = "\n".join(results["documents"][0])
    prompt = f"Customer {full_name} ({user_email}) asks: {question}\n\nContext:\n{context}"
    # Known issue: the full prompt, including name and email, is written to logs.
    logger.info("Sending prompt: %s", prompt)
    response = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": prompt}],
        store=False,  # request-level setting only; not evidence of provider zero retention
    )
    return response.choices[0].message.content
