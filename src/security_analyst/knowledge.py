"""Agentic RAG із локальними SOC-документами та ChromaDB."""

import json
from pathlib import Path
from typing import Any

from langchain_core.tools import StructuredTool

from .schemas import KnowledgeSearchInput
from .tools import result

DOCUMENT_PATH = Path(__file__).resolve().parents[2] / "knowledge" / "documents.json"


def load_documents(path: Path = DOCUMENT_PATH) -> list[dict[str, str]]:
    return json.loads(path.read_text(encoding="utf-8"))


class KnowledgeBase:
    def __init__(self, path: Path, documents_path: Path = DOCUMENT_PATH):
        self.path = Path(path)
        self.documents_path = Path(documents_path)
        self._collection: Any = None

    def collection(self) -> Any:
        if self._collection is None:
            import chromadb

            documents = load_documents(self.documents_path)
            client = chromadb.PersistentClient(path=str(self.path))
            self._collection = client.get_or_create_collection("security_analyst_knowledge", metadata={"hnsw:space": "cosine"})
            self._collection.upsert(
                ids=[item["id"] for item in documents],
                documents=[item["text"] for item in documents],
                metadatas=[{"topic": item["topic"], "language": "uk"} for item in documents],
            )
        return self._collection

    def search(self, query: str) -> str:
        found = self.collection().query(query_texts=[query], n_results=3, include=["documents", "metadatas", "distances"])
        entries = []
        for doc_id, text, metadata, distance in zip(
            found.get("ids", [[]])[0], found.get("documents", [[]])[0],
            found.get("metadatas", [[]])[0], found.get("distances", [[]])[0],
        ):
            entries.append({"id": doc_id, "text": text, "topic": metadata.get("topic"), "distance": round(float(distance), 4)})
        return result({"query": query, "documents": entries})

    def as_tool(self) -> StructuredTool:
        return StructuredTool.from_function(
            func=self.search, name="search_security_knowledge", args_schema=KnowledgeSearchInput,
            description=("Шукає внутрішні знання про MITRE ATT&CK, OWASP, CVSS, incident response і blocking policy. "
                         "Використовуй самостійно для класифікації та процедур, але не замість operational tools."),
        )