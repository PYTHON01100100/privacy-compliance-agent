"""SYNTHETIC FIXTURE - safe patterns that must not produce the sample app's known issues."""
import logging
from logging.handlers import RotatingFileHandler

import chromadb
from anthropic import Anthropic

from privacy_helpers import redact

handler = RotatingFileHandler("app.log", maxBytes=1_000_000, backupCount=5)
logger = logging.getLogger("safe")
logger.addHandler(handler)

client = Anthropic()
store = chromadb.PersistentClient(path="./data")
collection = store.get_or_create_collection("notes")


def index_note(note_id, user_id, customer_name, note_text):
    collection.add(ids=[note_id], documents=[note_text], metadatas=[{"user_id": user_id, "name": customer_name}])


def ask(question, user_email, model_name):
    safe_question = redact(question)
    logger.info("question received from %s", redact(user_email))
    logger.info("using model %s", model_name)
    return client.messages.create(model=model_name, max_tokens=200,
                                  messages=[{"role": "user", "content": safe_question}])


def delete_user_data(user_id):
    collection.delete(where={"user_id": user_id})


def purge_expired(cutoff):
    collection.delete(where={"created_at": {"$lt": cutoff}})
