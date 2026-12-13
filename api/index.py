"""Vercel ASGI entrypoint for the backend."""

import sys
from importlib import import_module
from pathlib import Path
from typing import cast

from fastapi import FastAPI

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
app = cast(FastAPI, import_module("app.main").app)
