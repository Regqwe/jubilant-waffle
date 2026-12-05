"""ASGI entrypoint for uvicorn (zeronoise.main:app)."""

from zeronoise.bootstrap import create_app

app = create_app()
