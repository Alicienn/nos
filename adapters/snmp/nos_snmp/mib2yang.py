"""Convert a MIB into a YANG module plus a `*.map.json` correspondence file (WP1114)."""

from __future__ import annotations


class MibConversionError(Exception):
    """The MIB cannot be converted (the message names the object at fault)."""


def convert_mib(
    mib_path: str, out_yang_dir: str, out_map_path: str, module_name: str | None = None
) -> tuple[str, str]:
    """Convert the MIB file `mib_path`; return the written `(yang_file, map_file)` paths."""
    raise NotImplementedError("WP1114")


def render_yang(mib_name: str, objects: list[dict], notifications: list[dict]) -> str:
    """Render the YANG text for parsed MIB objects and notifications."""
    raise NotImplementedError("WP1114")


def render_map(mib_name: str, yang_module: str, objects: list[dict], notifications: list[dict]) -> dict:
    """Build the `*.map.json` structure (see the contract, format of the SNMP map file)."""
    raise NotImplementedError("WP1114")
