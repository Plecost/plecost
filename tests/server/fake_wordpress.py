"""Tiny fake WordPress site (Starlette) that plecost recognises, with an optional per-request delay."""
from __future__ import annotations

import asyncio

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, Response
from starlette.routing import Route

HOME = """<!DOCTYPE html><html><head>
<meta name="generator" content="WordPress 6.4.2" />
<link rel="stylesheet" href="/wp-content/themes/twentytwentyfour/style.css?ver=1.0" />
<script src="/wp-content/plugins/akismet/_inc/akismet-frontend.js?ver=5.0"></script>
</head><body>Hello</body></html>"""

README = "=== Akismet ===\nStable tag: 5.0\n"


def make_app(delay: float = 0.0) -> Starlette:
    async def slow() -> None:
        if delay:
            await asyncio.sleep(delay)

    async def home(request: Request) -> Response:
        await slow()
        return Response(HOME, media_type="text/html")

    async def akismet(request: Request) -> Response:
        await slow()
        return PlainTextResponse(README)

    async def wp_json(request: Request) -> Response:
        await slow()
        return JSONResponse({"name": "Fake", "namespaces": ["oembed/1.0", "wp/v2"]})

    async def readme_html(request: Request) -> Response:
        await slow()
        return Response("<html><body><h1>WordPress</h1> Version 6.4.2</body></html>", media_type="text/html")

    async def not_found(request: Request) -> Response:
        await slow()
        return PlainTextResponse("Not found", status_code=404)

    return Starlette(
        routes=[
            Route("/", home),
            Route("/wp-content/plugins/akismet/readme.txt", akismet),
            Route("/wp-json/", wp_json),
            Route("/readme.html", readme_html),
            Route("/{path:path}", not_found),
        ]
    )
