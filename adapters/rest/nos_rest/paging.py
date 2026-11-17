"""Pagination: follow `link_header`, `cursor` or `offset` pages with a hard page limit (WP1123)."""

from __future__ import annotations

import json
import re
from typing import Any, Awaitable, Callable
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from nos_adapter.errors import ValidationFailed
from nos_rest.client import HttpResponse, get_header, origin_of
from nos_rest.mapping import MAX_RESPONSE_BYTES, MAX_RESPONSE_DEPTH, Pagination
from nos_rest.pointer import get_pointer
from nos_rest.templates import exceeds_depth

MAX_PAGES = 1000
MAX_TOTAL_BYTES = 64 * 1024 * 1024

_LINK = re.compile(r"<([^<>]*)>((?:\s*;\s*[^;,<>]+(?:=\"[^\"]*\")?)*)")
_REL = re.compile(r"""rel\s*=\s*(?:"([^"]*)"|([^\s;,"]+))""", re.IGNORECASE)


def _page(response: HttpResponse, pointer: str, budget: list[int]) -> tuple[Any, list[Any]]:
    """Decode one page and return its document and its items; the budget counts all bytes read."""
    if not isinstance(response.body, (bytes, bytearray)) or len(response.body) > MAX_RESPONSE_BYTES:
        raise ValidationFailed(f"a page is larger than {MAX_RESPONSE_BYTES} bytes")
    budget[0] += len(response.body)
    if budget[0] > MAX_TOTAL_BYTES:
        raise ValidationFailed(f"the pages together are larger than {MAX_TOTAL_BYTES} bytes")
    try:
        document = json.loads(bytes(response.body))
    except (ValueError, RecursionError):
        raise ValidationFailed("a page is not valid JSON") from None
    if exceeds_depth(document, MAX_RESPONSE_DEPTH):
        raise ValidationFailed(f"a page is nested more than {MAX_RESPONSE_DEPTH} levels")
    items = get_pointer(document, pointer)
    if not isinstance(items, list):
        raise ValidationFailed("the items of a page are not an array")
    return document, items


def _next_link(headers: dict[str, str]) -> str | None:
    """Return the target of the `rel="next"` link of a `Link` header, if any."""
    value = get_header(headers, "Link")
    if not value:
        return None
    for match in _LINK.finditer(value):
        for rel in _REL.finditer(match.group(2)):
            if "next" in (rel.group(1) or rel.group(2) or "").lower().split():
                return match.group(1).strip()
    return None


def with_query(url: str, params: dict[str, str]) -> str:
    """Return `url` with the query parameters `params` set (an existing parameter of that name is replaced)."""
    parts = urlsplit(url)
    pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k not in params]
    pairs.extend(params.items())
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs), ""))


def _option(options: dict[str, Any], name: str) -> Any:
    value = options.get(name)
    if value is None:
        raise ValidationFailed(f"pagination: the style needs the option {name}")
    return value


async def _by_link(first_url: str, fetch: Callable[[str], Awaitable[HttpResponse]], pointer: str) -> list[Any]:
    origin = origin_of(first_url)
    url, seen, items, budget = first_url, {first_url}, [], [0]
    for count in range(1, MAX_PAGES + 1):
        response = await fetch(url)
        _document, page = _page(response, pointer, budget)
        items.extend(page)
        target = _next_link(response.headers)
        if target is None:
            return items
        if count == MAX_PAGES:
            break
        url = urljoin(url, target)
        if origin_of(url) != origin:
            raise ValidationFailed("the next page is on another origin and is not followed")
        if url in seen:
            raise ValidationFailed("the pages loop back to a page already read")
        seen.add(url)
    raise ValidationFailed(f"more than {MAX_PAGES} pages")


async def _by_cursor(
    first_url: str, options: dict[str, Any], fetch: Callable[[str], Awaitable[HttpResponse]], pointer: str
) -> list[Any]:
    next_pointer, cursor_param = _option(options, "next_pointer"), _option(options, "cursor_param")
    limit_param, page_size = options.get("limit_param"), options.get("page_size")
    base = with_query(first_url, {limit_param: str(page_size)}) if limit_param and page_size else first_url
    url, seen, items, budget = base, set(), [], [0]
    for count in range(1, MAX_PAGES + 1):
        document, page = _page(await fetch(url), pointer, budget)
        items.extend(page)
        try:
            cursor = get_pointer(document, next_pointer)
        except ValidationFailed:
            cursor = None
        if cursor is None or cursor == "":
            return items
        if isinstance(cursor, bool) or not isinstance(cursor, (str, int)):
            raise ValidationFailed("the next cursor is neither text nor a number")
        cursor = str(cursor)
        if cursor in seen:
            raise ValidationFailed("the cursor repeats: the pages loop")
        if count == MAX_PAGES:
            break
        seen.add(cursor)
        url = with_query(base, {cursor_param: cursor})
    raise ValidationFailed(f"more than {MAX_PAGES} pages")


async def _by_offset(
    first_url: str, options: dict[str, Any], fetch: Callable[[str], Awaitable[HttpResponse]], pointer: str
) -> list[Any]:
    offset_param = _option(options, "offset_param")
    limit_param, page_size = options.get("limit_param"), options.get("page_size")
    total_pointer = options.get("total_pointer")
    items, budget, offset = [], [0], 0
    for _count in range(1, MAX_PAGES + 1):
        params = {offset_param: str(offset)}
        if limit_param and page_size:
            params[limit_param] = str(page_size)
        document, page = _page(await fetch(with_query(first_url, params)), pointer, budget)
        items.extend(page)
        offset += len(page)
        if not page or (page_size and len(page) < page_size):
            return items
        if total_pointer:
            try:
                total = get_pointer(document, total_pointer)
            except ValidationFailed:
                total = None
            if isinstance(total, int) and not isinstance(total, bool) and offset >= total:
                return items
    raise ValidationFailed(f"more than {MAX_PAGES} pages")


async def fetch_all(
    first_url: str,
    pagination: Pagination,
    fetch: Callable[[str], Awaitable[HttpResponse]],
    items_pointer: str,
) -> list[Any]:
    """Fetch every page starting at `first_url` and return the concatenated items."""
    options = pagination.options
    pointer = options.get("items_pointer", items_pointer)
    if pagination.style == "link_header":
        return await _by_link(first_url, fetch, pointer)
    if pagination.style == "cursor":
        return await _by_cursor(first_url, options, fetch, pointer)
    if pagination.style == "offset":
        return await _by_offset(first_url, options, fetch, pointer)
    if pagination.style:
        raise ValidationFailed("pagination: unknown style")
    return _page(await fetch(first_url), pointer, [0])[1]
