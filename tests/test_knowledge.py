import json

from security_analyst.knowledge import KnowledgeBase, load_documents


def test_knowledge_has_at_least_eight_documents():
    documents = load_documents()
    assert len(documents) >= 8
    assert all(item["id"] and len(item["text"]) > 50 for item in documents)


def test_chroma_search_returns_standard_json(tmp_path):
    response = json.loads(KnowledgeBase(tmp_path / "chroma").search("MITRE сканування портів"))
    assert response["status"] == "success"
    assert len(response["data"]["documents"]) == 3
    assert all(item["id"] for item in response["data"]["documents"])
