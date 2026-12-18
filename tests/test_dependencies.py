"""Dependency and CVE regression checks.

These tests protect the Starlette Range-header denial-of-service fix
(CVE-2025-62727 / GHSA-7f5h-v6xp-fcq8). They assert the installed version is
patched and exercise both FileResponse (``/``) and StaticFiles (``/static``)
with normal and crafted Range headers.
"""
from __future__ import annotations

import time
from importlib.metadata import version

import pytest
from packaging.version import Version


PATCHED_STARLETTE = Version("0.49.1")
# 2026-12 follow-up: Starlette 0.49.3 still carried later advisories fixed only
# in Starlette 1.x (Host/path URL reconstruction, Windows StaticFiles UNC SSRF,
# urlencoded form limits, non-standard HTTP method dispatch). FastAPI 0.168.x
# permits Starlette 1.x, so the project moved to the patched 1.x line.
PATCHED_1X_STARLETTE = Version("1.3.1")


def test_starlette_is_patched_for_range_header_dos_and_later_advisories() -> None:
    installed = Version(version("starlette"))
    assert installed >= PATCHED_STARLETTE, f"Starlette {installed} is vulnerable to CVE-2025-62727"
    assert installed >= PATCHED_1X_STARLETTE, (
        f"Starlette {installed} is affected by later 2026 advisories fixed in 1.3.1+"
    )


def test_fastapi_starlette_constraint_is_compatible() -> None:
    from importlib.metadata import requires

    from packaging.specifiers import SpecifierSet

    starlette_requirements = [
        item for item in (requires("fastapi") or []) if item.lower().startswith("starlette")
    ]
    assert starlette_requirements, "FastAPI metadata should declare a Starlette constraint"
    spec_text = starlette_requirements[0].split(";", 1)[0].strip()
    spec = SpecifierSet(spec_text[len("starlette"):])
    installed = version("starlette")
    assert installed in spec, f"starlette {installed} does not satisfy FastAPI constraint {spec_text}"


def test_file_response_endpoint_works(client) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "Security Bouncer" in response.text


def test_static_files_endpoint_works(client) -> None:
    response = client.get("/static/style.css")
    assert response.status_code == 200
    assert "text/css" in response.headers["content-type"]
    assert len(response.content) > 1000


def test_normal_range_request_is_supported(client) -> None:
    response = client.get("/static/style.css", headers={"Range": "bytes=0-99"})
    assert response.status_code == 206
    assert len(response.content) == 100
    assert response.headers["content-range"].startswith("bytes 0-99/")


@pytest.mark.parametrize("header", ["bytes=abc", "items=0-10", "bytes=-"])
def test_invalid_range_header_is_handled_safely(client, header: str) -> None:
    response = client.get("/static/style.css", headers={"Range": header})
    assert response.status_code in (200, 400, 416)
    assert response.status_code != 500


def test_crafted_range_header_is_not_quadratic(client) -> None:
    """The CVE-2025-62727 regex-backtracking payload must be cheap.

    The advisory PoC is ``bytes=000...000a-``. On Starlette 0.46.2 a 40k
    character payload took ~6.7s of CPU; 0.49.3 parses it in ~0.0002s. The
    threshold is deliberately generous so the test is not flaky on slow CI
    machines while still catching the multi-second regression.
    """
    payload = "bytes=" + ("0" * 40_000) + "a-"
    started = time.perf_counter()
    response = client.get("/static/style.css", headers={"Range": payload})
    elapsed = time.perf_counter() - started

    assert response.status_code in (200, 206, 400, 416)
    assert response.status_code != 500
    assert elapsed < 1.0, f"Range parsing took {elapsed:.3f}s; possible ReDoS regression"
