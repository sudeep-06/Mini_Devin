"""Smoke test: the Streamlit app renders its dashboard in local mode."""

from __future__ import annotations

from pathlib import Path

from streamlit.testing.v1 import AppTest


def test_streamlit_dashboard_renders(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "ui.db"))
    monkeypatch.delenv("MINI_DEVIN_API_URL", raising=False)
    from app.config import get_settings

    get_settings.cache_clear()
    app_path = Path(__file__).resolve().parent.parent / "streamlit_app.py"
    at = AppTest.from_file(str(app_path), default_timeout=30)
    at.run()
    assert not at.exception, [e.value for e in at.exception]
    titles = [t.value for t in at.title]
    assert "Dashboard" in titles

    # Navigate to the PR Analyzer page and check it renders.
    at.sidebar.radio[0].set_value("PR Analyzer").run()
    assert not at.exception, [e.value for e in at.exception]
    titles = [t.value for t in at.title]
    assert "Pull Request Analyzer" in titles
