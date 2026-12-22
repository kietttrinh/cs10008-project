"""read_json_body: bounded body, gzip with a cap against zip bombs, media type and encoding (T-040, F3.1).

Owner: SV-Server · Task: T-040
"""

from __future__ import annotations

import gzip
import zlib
from collections.abc import AsyncIterator

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import Response
from ogk_server.api.body import BodyRejected, read_json_body
from ogk_server.api.problems import install_problem_handlers

LIMIT = 1000
JSON = {"Content-Type": "application/json"}


@pytest.fixture
def client() -> httpx.AsyncClient:
    app = FastAPI()
    install_problem_handlers(app)

    @app.post("/echo")
    async def echo(request: Request) -> Response:
        return Response(await read_json_body(request, LIMIT), media_type="application/octet-stream")

    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t.test")


def _code(response: httpx.Response) -> str:
    return str(response.json()["code"])


async def test_f3_1_identity_body_is_returned_as_is(client: httpx.AsyncClient) -> None:
    for headers in (
        JSON,
        {**JSON, "Content-Encoding": "identity"},
        {"Content-Type": "application/json; charset=utf-8"},
    ):
        response = await client.post("/echo", content=b'{"a":1}', headers=headers)
        assert (response.status_code, response.content) == (200, b'{"a":1}')


async def test_f3_1_gzip_body_is_inflated(client: httpx.AsyncClient) -> None:
    response = await client.post(
        "/echo", content=gzip.compress(b'{"a":1}'), headers={**JSON, "Content-Encoding": "gzip"}
    )
    assert (response.status_code, response.content) == (200, b'{"a":1}')


async def test_f3_1_body_at_the_limit_is_accepted(client: httpx.AsyncClient) -> None:
    response = await client.post("/echo", content=b"x" * LIMIT, headers=JSON)
    assert response.status_code == 200


async def test_f3_1_body_over_limit_by_content_length_is_413(client: httpx.AsyncClient) -> None:
    response = await client.post("/echo", content=b"x" * (LIMIT + 1), headers=JSON)
    assert (response.status_code, _code(response)) == (413, "batch_too_large")


async def test_f3_1_body_over_limit_while_streaming_is_413() -> None:
    """No Content-Length (chunked): the server stops counting at limit + 1 and never reads the rest."""
    app = FastAPI()
    install_problem_handlers(app)

    @app.post("/echo")
    async def echo(request: Request) -> Response:
        return Response(await read_json_body(request, LIMIT))

    async def chunks() -> AsyncIterator[bytes]:
        for _ in range(100):
            yield b"x" * 100

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t.test") as client:
        response = await client.post("/echo", content=chunks(), headers=JSON)
    assert (response.status_code, _code(response)) == (413, "batch_too_large")


async def test_f3_1_gzip_bomb_is_413(client: httpx.AsyncClient) -> None:
    bomb = gzip.compress(b"\0" * 500_000)
    assert len(bomb) < LIMIT  # it passes the wire limit, only the inflated size is wrong
    response = await client.post("/echo", content=bomb, headers={**JSON, "Content-Encoding": "gzip"})
    assert (response.status_code, _code(response)) == (413, "batch_too_large")


@pytest.mark.parametrize("encoding", ["br", "deflate", "gzip, gzip", "zstd", "GZIP2"])
async def test_f3_1_unknown_encoding_is_415(client: httpx.AsyncClient, encoding: str) -> None:
    response = await client.post("/echo", content=b"{}", headers={**JSON, "Content-Encoding": encoding})
    assert (response.status_code, _code(response)) == (415, "unsupported_encoding")


@pytest.mark.parametrize("content_type", ["text/plain", "application/xml", "application/jsonx", ""])
async def test_f3_1_other_media_type_is_415(client: httpx.AsyncClient, content_type: str) -> None:
    response = await client.post("/echo", content=b"{}", headers={"Content-Type": content_type})
    assert (response.status_code, _code(response)) == (415, "unsupported_media_type")


async def test_f3_1_missing_content_type_is_415(client: httpx.AsyncClient) -> None:
    request = client.build_request("POST", "/echo", content=b"{}")
    request.headers.pop("content-type", None)
    response = await client.send(request)
    assert (response.status_code, _code(response)) == (415, "unsupported_media_type")


def _broken_streams() -> dict[str, bytes]:
    good = gzip.compress(b'{"a":1}')
    bad_crc = bytearray(good)
    bad_crc[-5] ^= 0xFF  # the CRC32 sits in the 8-byte trailer
    return {
        "truncated": good[:-6],
        "bad_crc": bytes(bad_crc),
        "trailing_bytes": good + b"junk",
        "second_member": good + good,
        "not_gzip": b'{"a":1}',
        "empty": b"",
        "zlib_not_gzip": zlib.compress(b'{"a":1}'),
    }


@pytest.mark.parametrize("name", list(_broken_streams()))
async def test_f3_1_broken_gzip_is_400(client: httpx.AsyncClient, name: str) -> None:
    response = await client.post("/echo", content=_broken_streams()[name], headers={**JSON, "Content-Encoding": "gzip"})
    assert (response.status_code, _code(response)) == (400, "invalid_gzip")


async def test_f3_1_problem_body_never_echoes_the_input(client: httpx.AsyncClient) -> None:
    secret = b"hunter2-secret"
    response = await client.post("/echo", content=secret + b"x" * LIMIT, headers=JSON)
    assert b"hunter2" not in response.content


def test_f3_1_body_rejected_carries_status_and_code() -> None:
    error = BodyRejected(413, "batch_too_large")
    assert (error.status, error.code) == (413, "batch_too_large")


async def test_f3_1_two_content_encoding_headers_are_415(client: httpx.AsyncClient) -> None:
    """``gzip`` on one header line and ``identity`` on another must not slip past as one value."""
    response = await client.post(
        "/echo",
        content=b"{}",
        headers=[(k, v) for k, v in JSON.items()] + [("Content-Encoding", "gzip"), ("Content-Encoding", "identity")],
    )
    assert (response.status_code, _code(response)) == (415, "unsupported_encoding")
