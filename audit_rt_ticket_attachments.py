#!/usr/bin/env python3
"""Download all attachments for one RT4/RT5 ticket into comparison folders."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any

import rt_queue_audit as rt5
import rt_queue_audit_rt44 as rt4
from rt_auth import load_auth


def safe_filename(value: Any, fallback_number: int) -> str:
    """Sanitize a filename or generate a numbered fallback.

    Args:
        value: Filename supplied by RT.
        fallback_number: Number used for a missing filename.

    Returns:
        Safe basename suitable for the output directory.
    """
    """Sanitize an attachment filename and provide a numbered fallback.

    Args:
        value: Filename supplied by RT, possibly empty or path-qualified.
        fallback_number: Number used to form ``file_NNN`` when no name exists.

    Returns:
        A safe single-component filename.
    """
    name = str(value or "").replace("\\", "/").rsplit("/", 1)[-1]
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).strip(" .")
    if not name or name in {".", ".."}:
        return f"file_{fallback_number:03d}"
    if re.match(r"(?i)^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)", name):
        name = "_" + name
    return name


def write_ticket_attachments(
    attachments: list[dict[str, Any]],
    contents: dict[str, bytes],
    destination: Path,
) -> tuple[list[Path], list[str]]:
    """Write available ticket attachments and list IDs with unavailable content.

    Args:
        attachments: Eligible RT attachment metadata records.
        contents: Attachment bytes indexed by ID.
        destination: Side-specific output directory.

    Returns:
        Written paths and attachment IDs that could not be written.
    """
    """Write retrievable attachment bytes into a side-specific output directory.

    Args:
        attachments: RT attachment metadata records to export.
        contents: Map from attachment ID to downloaded bytes.
        destination: Directory in which files are created.

    Returns:
        Paths written and attachment IDs whose content was unavailable.
    """
    destination.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    unavailable: list[str] = []
    used_names: set[str] = set()
    fallback_number = 0

    for attachment in attachments:
        attachment_id = attachment.get("id")
        if attachment_id is None or str(attachment_id) not in contents:
            unavailable.append(str(attachment_id) if attachment_id is not None else "unknown ID")
            continue

        attachment_id = str(attachment["id"])
        raw_name = attachment.get("filename", attachment.get("FileName"))
        if not raw_name:
            fallback_number += 1
        filename = safe_filename(raw_name or f"file_{attachment_id}", fallback_number or 1)
        candidate = filename
        duplicate_number = 2
        while candidate.casefold() in used_names:
            path = Path(filename)
            candidate = f"{path.stem}-{duplicate_number}{path.suffix}"
            duplicate_number += 1
        used_names.add(candidate.casefold())

        output_path = destination / candidate
        output_path.write_bytes(contents[str(attachment_id)])
        written.append(output_path)

    return written, unavailable


def parse_args() -> argparse.Namespace:
    """Parse ticket IDs, auth-file, destination, and network options.

    Returns:
        Parsed CLI arguments for the ticket-wide attachment exporter.
    """
    """Parse command-line options for the ticket attachment exporter.

    Returns:
        Parsed ticket IDs, authentication, output, and connection options.
    """
    parser = argparse.ArgumentParser(
        description="Download every attachment from one ticket on RT4 and RT5."
    )
    parser.add_argument("ticket_id", help="ticket ID, used on both RT systems unless overridden")
    parser.add_argument(
        "--auth-file",
        type=Path,
        default=Path("example-auth.json"),
        help="JSON credentials file (default: example-auth.json)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("."),
        help="parent directory for the ticket-ID output directory (default: current directory)",
    )
    parser.add_argument("--rt4-ticket-id", help="RT4 ticket ID if it differs from ticket_id")
    parser.add_argument("--rt5-ticket-id", help="RT5 ticket ID if it differs from ticket_id")
    parser.add_argument("--timeout", type=int, default=300, help="HTTP timeout in seconds (default: 300)")
    parser.add_argument("-k", "--insecure", action="store_true", help="accept invalid HTTPS certificates")
    parser.add_argument("--debug", action="store_true", help="log request paths and output details")
    return parser.parse_args()


def main() -> int:
    """Download eligible attachments for one ticket from both RT systems.

    Returns:
        Process exit status: zero on success, two for invalid IDs, one on errors.
    """
    """Fetch both tickets' attachments and write side-by-side file trees.

    Returns:
        Process exit status: zero on success, nonzero on validation or RT errors.
    """
    args = parse_args()
    rt4_ticket_id = args.rt4_ticket_id or args.ticket_id
    rt5_ticket_id = args.rt5_ticket_id or args.ticket_id
    if not args.ticket_id.isdigit() or not rt4_ticket_id.isdigit() or not rt5_ticket_id.isdigit():
        print("Error: ticket IDs must be numeric", file=sys.stderr)
        return 2

    try:
        auth4 = load_auth(args.auth_file, "rt4")
        auth5 = load_auth(args.auth_file, "rt5")
        client4 = rt4.RTClient(
            auth4["url"], auth4["name"], auth4["password"], args.timeout, args.insecure, args.debug
        )
        client5 = rt5.RTClient(auth5["url"], auth5["token"], args.timeout, args.insecure, args.debug)

        rt4_contents: dict[str, bytes] = {}
        rt5_contents: dict[str, bytes] = {}
        attachments4 = rt4.ticket_attachments(client4, rt4_ticket_id, rt4_contents)
        attachments5 = rt5.ticket_attachments(client5, rt5_ticket_id, rt5_contents)

        ticket_dir = args.output / str(args.ticket_id)
        left_files, left_unavailable = write_ticket_attachments(
            attachments4, rt4_contents, ticket_dir / "left_content"
        )
        right_files, right_unavailable = write_ticket_attachments(
            attachments5, rt5_contents, ticket_dir / "right_content"
        )

        print(f"RT4: wrote {len(left_files)} attachment(s) to {ticket_dir / 'left_content'}")
        print(f"RT5: wrote {len(right_files)} attachment(s) to {ticket_dir / 'right_content'}")
        for side, unavailable in (("RT4", left_unavailable), ("RT5", right_unavailable)):
            if unavailable:
                print(f"Warning: {side} content unavailable for attachment ID(s): {', '.join(unavailable)}", file=sys.stderr)
        if args.debug:
            print(f"DEBUG RT4 ticket={rt4_ticket_id}, listed={len(attachments4)}, retrieved={len(rt4_contents)}", file=sys.stderr)
            print(f"DEBUG RT5 ticket={rt5_ticket_id}, listed={len(attachments5)}, retrieved={len(rt5_contents)}", file=sys.stderr)
    except (OSError, ValueError, rt4.RTError, rt5.RTError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
