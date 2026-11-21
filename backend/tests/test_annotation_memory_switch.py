from types import SimpleNamespace

from backend.routers.modules import annotation_routes as routes


def _config(monkeypatch, enabled):
    monkeypatch.setattr(routes, "get_service_config", lambda name: {"enabled": enabled})


def test_an_edit_starts_memory_by_default(monkeypatch):
    _config(monkeypatch, True)
    assert routes._should_reprocess_memory(SimpleNamespace(memory_excluded=False))


def test_an_edit_starts_no_memory_job_when_extraction_is_off(monkeypatch):
    _config(monkeypatch, False)
    assert not routes._should_reprocess_memory(SimpleNamespace(memory_excluded=False))


def test_an_excluded_conversation_never_starts_memory(monkeypatch):
    _config(monkeypatch, True)
    assert not routes._should_reprocess_memory(SimpleNamespace(memory_excluded=True))
