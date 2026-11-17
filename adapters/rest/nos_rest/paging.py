"""Pagination: follow `link_header`, `cursor` or `offset` pages with a hard page limit (WP1123)."""

from __future__ import annotations

from typing import Any, Awaitable, Callable

from nos_rest.client import HttpResponse
from nos_rest.mapping import Pagination

MAX_PAGES = 1000


async def fetch_all(
    first_url: str,
    pagination: Pagination,
    fetch: Callable[[str], Awaitable[HttpResponse]],
    items_pointer: str,
) -> list[Any]:
    """Fetch every page starting at `first_url` and return the concatenated items."""
    raise NotImplementedError("WP1123")
