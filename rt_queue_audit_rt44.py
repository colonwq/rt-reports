#!/usr/bin/env python3
"""Audit RT 4.4 tickets using the legacy REST 1.0 interface."""

from __future__ import annotations

import argparse
import getpass
from contextlib import nullcontext
import hashlib
import http.cookiejar
import json
import re
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPSHandler, HTTPCookieProcessor, Request, build_opener
from rt_report_writer import JSONReportWriter
from rt_auth import load_auth, redacted_url
from rt_attachment_rules import (
    is_ignored_attachment_md5,
    is_user_message_transaction,
    select_message_body_content,
)


API_SUFFIX = "/REST/1.0"
FIELD_LINE = re.compile(r"^([^:\r\n]+):(?: ?(.*))?$")


class RTError(Exception):
    """An RT API or response error suitable for displaying to the user."""


class RTClient:
    def __init__(
        self,
        server: str,
        username: str,
        password: str,
        timeout: int,
        insecure: bool,
        debug: bool = False,
    ) -> None:
        """Configure and authenticate an RT REST1.0 client.

        Args:
            server: RT host or base URL.
            username: RT login name.
            password: Plain-text RT password.
            timeout: Request timeout in seconds.
            insecure: Whether to disable HTTPS certificate verification.
            debug: Whether to log request paths and response statuses.
        """
        if "://" not in server:
            server = "https://" + server
        parsed = urlsplit(server.rstrip("/"))
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise RTError("--server must be a hostname or an http(s) URL")
        if parsed.query or parsed.fragment:
            raise RTError("--server must not include a query string or fragment")

        root = parsed.geturl().rstrip("/")
        self.api_base = root if root.lower().endswith(API_SUFFIX.lower()) else root + API_SUFFIX
        self.timeout = timeout
        self.debug = debug
        handlers = [HTTPCookieProcessor(http.cookiejar.CookieJar())]
        if insecure:
            handlers.append(HTTPSHandler(context=ssl._create_unverified_context()))
        self.opener = build_opener(*handlers)
        self.login(username, password)

    def login(self, username: str, password: str) -> None:
        """Start a REST1.0 session using RT's form-based login.

        Args:
            username: RT login name.
            password: Plain-text RT password.
        """
        # REST 1.0 uses an RT session cookie, not HTTP Basic authentication.
        self.log_debug("POST", "", "starting REST 1.0 login; credentials omitted")
        self.request_bytes("", form={"user": username, "pass": password})

    def log_debug(self, method: str, path: str, message: str) -> None:
        """Write a diagnostic line to standard error when debugging is enabled.

        Args:
            method: HTTP method or diagnostic category.
            path: Endpoint or logical resource path.
            message: Diagnostic details to display.
        """
        if self.debug:
            endpoint = "/" + path.lstrip("/")
            print(f"DEBUG {method} {endpoint}: {message}", file=sys.stderr)

    def request_bytes(
        self,
        path: str,
        params: dict[str, str] | None = None,
        form: dict[str, str] | None = None,
    ) -> bytes:
        """Send a REST1.0 request and return its response bytes.

        Args:
            path: Endpoint path relative to the REST1.0 base URL.
            params: Optional URL query parameters.
            form: Optional form fields sent as a POST body.

        Returns:
            Raw response body bytes.

        Raises:
            RTError: If the HTTP request or RT status indicates failure.
        """
        url = self.api_base + "/" + path.lstrip("/")
        if params:
            url += "?" + urlencode(params)
        data = urlencode(form).encode("utf-8") if form is not None else None
        request = Request(
            url,
            data=data,
            headers={"Accept": "text/plain"},
        )
        if data is not None:
            request.add_header("Content-Type", "application/x-www-form-urlencoded")

        self.log_debug(request.get_method(), urlsplit(url).path.removeprefix(self.api_base.split("/REST/")[0]), "requesting")
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                payload = response.read()
                http_status = response.status
        except HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            endpoint = urlsplit(url).path
            self.log_debug(request.get_method(), endpoint, f"HTTP {exc.code}")
            raise RTError(f"RT returned HTTP {exc.code} for {request.get_method()} {endpoint}: {detail}") from None
        except URLError as exc:
            raise RTError(f"Could not connect to RT: {exc.reason}") from None

        first_line = payload.splitlines()[0].decode("ascii", errors="ignore") if payload else ""
        status = re.match(r"^RT/\S+\s+(\d{3})\b", first_line)
        rt_status = f"RT {status.group(1)}" if status else "no RT status line"
        self.log_debug(
            request.get_method(),
            urlsplit(url).path,
            f"HTTP {http_status}, {rt_status}, {len(payload)} response bytes",
        )
        if status and int(status.group(1)) >= 400:
            raise RTError(f"RT returned {first_line}: {payload.decode('utf-8', errors='replace')}")
        return payload

    def get_text(self, path: str, params: dict[str, str] | None = None) -> str:
        """Fetch a REST1.0 endpoint and decode its body as UTF-8 text.

        Args:
            path: Endpoint path relative to the REST1.0 base URL.
            params: Optional URL query parameters.

        Returns:
            Response text decoded with replacement for invalid UTF-8 bytes.
        """
        return self.request_bytes(path, params).decode("utf-8", errors="replace")


def parse_fields(text: str) -> dict[str, str]:
    """Parse REST1.0 key/value output, including indented continuation lines.

    Args:
        text: Text response from an RT REST1.0 endpoint.

    Returns:
        Mapping of field names to combined string values.
    """
    fields: dict[str, str] = {}
    current_key: str | None = None
    for line in text.splitlines():
        if line.startswith("RT/"):
            continue
        if current_key is None and line.lstrip().startswith("#"):
            continue
        match = FIELD_LINE.match(line) if not line.startswith((" ", "\t")) else None
        if match:
            key = match.group(1).strip()
            value = match.group(2) or ""
            if key in fields:
                fields[key] += "\n" + value
            else:
                fields[key] = value
            current_key = key
        elif current_key is not None:
            indent_width = len(current_key) + 2
            leading_spaces = len(line) - len(line.lstrip(" "))
            strip_len = min(indent_width, leading_spaces)
            continuation = line[strip_len:] if strip_len else line
            fields[current_key] += "\n" + continuation
    return fields


def md5_hex(data: bytes) -> str | None:
    """Return the lowercase MD5 hex digest of bytes when available.

    Args:
        data: Bytes to hash.

    Returns:
        32-character lowercase digest, or ``None`` if hashing fails.
    """
    try:
        return hashlib.md5(data).hexdigest()
    except (ValueError, TypeError):
        return None


def ticket_ids(search_response: str) -> list[str]:
    """Extract unique ticket IDs from a REST1.0 ticket search response.

    Args:
        search_response: Text body containing ticket resource references.

    Returns:
        Ticket IDs in their original response order.
    """
    found = re.findall(r"\bticket/(\d+)\b", search_response)
    return list(dict.fromkeys(found))


def attachment_ids(response: str) -> list[str]:
    """Extract unique attachment IDs from legacy attachment-list formats.

    Args:
        response: Text body returned by the REST1.0 ticket attachment endpoint.

    Returns:
        Attachment IDs in their original response order.
    """
    found: list[str] = []
    patterns = (
        r"(?m)^\s*(?:id:\s*)?(?:attachment|attachments)/(\d+)\s*$",
        r"(?m)^\s*id:\s*ticket/\d+/attachments/(\d+)\s*$",
        r"(?m)^\s*(\d+)\s*:\s*[^\r\n]*$",
    )
    for pattern in patterns:
        found.extend(re.findall(pattern, response))
    return list(dict.fromkeys(found))


def history_records(response: str) -> list[dict[str, str]]:
    """Split REST1.0 history output into parsed transaction records.

    Args:
        response: Text body returned by a ticket history endpoint.

    Returns:
        Parsed records that contain a transaction Type field.
    """
    records = re.split(r"(?m)^--\s*$", response)
    return [parse_fields(record) for record in records if "Type:" in record]


def ticket_history(client: RTClient, ticket_id: str) -> list[dict[str, str]]:
    """Retrieve and parse all REST1.0 history transactions for a ticket.

    Args:
        client: Authenticated RT REST1.0 client.
        ticket_id: Ticket ID whose history is requested.

    Returns:
        Parsed transaction dictionaries.
    """
    response = client.get_text(
        "ticket/" + quote(ticket_id, safe="") + "/history",
        {"format": "l"},
    )
    return history_records(response)


def attachment_transaction(
    history: list[dict[str, str]],
    attachment_id: str,
    transaction_id: str | None = None,
    filename: str | None = None,
    client: RTClient | None = None,
) -> dict[str, str] | None:
    """Find the RT4 history transaction that owns an attachment.

    Args:
        history: Parsed ticket history records.
        attachment_id: Attachment ID to resolve.
        transaction_id: Optional TransactionId from attachment details.
        filename: Optional legacy filename containing a transaction ID prefix.
        client: Optional client used to fetch a missing prefixed transaction directly.

    Returns:
        Matching transaction record, or ``None`` when ownership cannot be resolved.
    """
    if transaction_id is not None:
        for item in history:
            match = re.search(r"(\d+)$", str(item.get("id", "")))
            if match and match.group(1) == str(transaction_id):
                return item

    for item in history:
        field_match = re.search(r"\d+", str(item.get("Field", "")))
        if (
            str(item.get("Type", "")).strip().casefold() == "addattachment"
            and field_match
            and field_match.group(0) == str(attachment_id)
        ):
            return item

    filename_match = re.match(r"^\d+:(\d+):(.+)$", str(filename or ""))
    if filename_match:
        filename_transaction_id = filename_match.group(1)
        for item in history:
            history_id = re.search(r"(\d+)$", str(item.get("id", "")))
            if history_id and history_id.group(1) == filename_transaction_id:
                return item
        if client is not None:
            try:
                transaction = parse_fields(
                    client.get_text(
                        "transaction/" + quote(filename_transaction_id, safe=""),
                        {"format": "l"},
                    )
                )
            except RTError:
                transaction = {}
            if transaction.get("Type"):
                transaction["id"] = filename_transaction_id
                return transaction
    return None


def clean_attachment_filename(
    filename: str | None,
    transaction: dict[str, str] | None,
) -> str | None:
    """Normalize a verified RT4 legacy filename prefix without losing its IDs.

    Args:
        filename: Original attachment filename, possibly ``id:txn:name``.
        transaction: Verified parent transaction record.

    Returns:
        Filename with a verified prefix's colons changed to underscores.
    """
    match = re.match(r"^\d+:(\d+):(.+)$", str(filename or ""))
    if not match or transaction is None:
        return filename
    transaction_id_match = re.search(r"(\d+)$", str(transaction.get("id", "")))
    #if transaction_id_match and transaction_id_match.group(1) == match.group(1):
    #    return match.group(0).replace(":", "_")
    return filename


def extract_attachment_bytes(response: bytes) -> bytes:
    """Remove the two REST 1.0 response preamble lines from /content.

    Args:
        response: Complete raw response from the attachment content endpoint.

    Returns:
        Attachment body bytes after the two header lines.

    Raises:
        RTError: If the RT status/header preamble is incomplete or absent.
    """
    if not response.startswith(b"RT/"):
        raise RTError("Attachment content response did not contain an RT status line")
    _, first_sep, remainder = response.partition(b"\n")
    if not first_sep:
        raise RTError("Attachment content response was incomplete")
    _, second_sep, content = remainder.partition(b"\n")
    if not second_sep:
        raise RTError("Attachment content response was incomplete")
    return content

def remove_last_attachment_line(content: bytes) -> bytes:
    """Remove the last line from byte content and strip trailing 0x0A (LF) bytes."""
    if not content:
        return b""

    # Preserve line endings (\n or \r\n) by splitting while keeping line breaks
    lines = content.splitlines(keepends=True)
    if len(lines) <= 1:
        updated = b""
    else:
        updated = b"".join(lines[:-1])

#    # Remove trailing 0x0A (\n) byte(s) from the resulting content
#    #while updated.endswith(b"\x0a"):
#    if updated.endswith(b"\x0a"):
#        print(f"Removing trailing LF from content of length {len(updated)}", file=sys.stderr)
#        updated = updated[:-1]
#
#    # Remove one more byte from the end for attachment size matching
#    if updated:
#        print(f"Removing last byte from content of length {len(updated)}", file=sys.stderr)
#        updated = updated[:-1]

    return updated

def trim_double_lf(content: bytes) -> bytes:
    """Remove the last two bytes if both are 0x0a."""
    if content.endswith(b"\x0a\x0a"):
        return content[:-3]
    if content.endswith(b"\x0a"):
        return content[:-2]
    
    return content

def remove_trailing_newline(response_content):
    """Remove the last byte from response_content if it ends with 0x0a."""
    if response_content and response_content[-1] == 0x0a:
        return response_content[:-1]
    return response_content


def remove_last_attachment_line2(content: bytes) -> bytes:
    """Remove the last line from byte content and return the remaining bytes."""
    if not content:
        return b""

    # Preserve line endings (\n or \r\n) by splitting while keeping line breaks
    lines = content.splitlines(keepends=True)
    if len(lines) <= 1:
        return b""

    return b"".join(lines[:-1])

def resolve_queue(client: RTClient, queue_arg: str) -> tuple[str, str | None]:
    """Resolve a numeric queue ID or retain a queue name for REST1.0 search.

    Args:
        client: Authenticated RT REST1.0 client.
        queue_arg: Queue name or numeric ID from the CLI.

    Returns:
        Resolved queue name and optional numeric ID.

    Raises:
        RTError: If a numeric queue ID cannot be loaded.
    """
    if queue_arg.isdigit():
        fields = parse_fields(client.get_text("queue/" + quote(queue_arg, safe="")))
        name = fields.get("Name")
        if not name:
            raise RTError(f"Could not resolve queue ID {queue_arg!r}")
        return name.strip(), queue_arg
    return queue_arg, None


def list_ticket_ids(client: RTClient, queue_name: str) -> list[str]:
    """Search REST1.0 for ticket IDs in a named queue.

    Args:
        client: Authenticated RT REST1.0 client.
        queue_name: Queue name used in TicketSQL.

    Returns:
        Numeric ticket IDs sorted in ascending order.
    """
    escaped_name = queue_name.replace("\\", "\\\\").replace("'", "\\'")
    response = client.get_text(
        "search/ticket",
        {"query": f"Queue = '{escaped_name}'", "format": "i"},
    )
    return sorted(ticket_ids(response), key=int)


def _is_not_found_or_forbidden(exc: RTError) -> bool:
    """Return ``True`` when an RTError represents HTTP/RT 403 or 404."""
    return bool(re.search(r"\b(?:HTTP|RT)\s+(?:403|404)\b", str(exc)))


def _load_ticket_attachment_details(
    client: RTClient,
    ticket_id: str,
    attachment_details_cache: dict[str, dict[str, str]] | None = None,
) -> dict[str, dict[str, str]]:
    """Fetch and cache REST1.0 attachment detail records for a ticket."""
    cache = attachment_details_cache if attachment_details_cache is not None else {}
    if cache:
        return cache
    ticket_path = "ticket/" + quote(ticket_id, safe="")
    try:
        listing = client.get_text(ticket_path + "/attachments")
    except RTError as exc:
        if _is_not_found_or_forbidden(exc):
            return cache
        raise
    for attachment_id in attachment_ids(listing):
        if attachment_id in cache:
            continue
        try:
            cache[attachment_id] = parse_fields(
                client.get_text(ticket_path + "/attachments/" + quote(attachment_id, safe=""))
            )
        except RTError as exc:
            if not _is_not_found_or_forbidden(exc):
                raise
            client.log_debug(
                "GET",
                f"ticket/{ticket_id}/attachments/{attachment_id}",
                f"failed to retrieve attachment: {exc}",
            )
    return cache


def ticket_attachments(
    client: RTClient,
    ticket_id: str,
    contents: dict[str, bytes] | None = None,
    history: list[dict[str, str]] | None = None,
    attachment_details_cache: dict[str, dict[str, str]] | None = None,
) -> list[dict[str, Any]]:
    """Collect named RT4 attachments and their content metadata/checksums.

    Args:
        client: Authenticated RT REST1.0 client.
        ticket_id: Ticket ID to audit.
        contents: Optional mutable map populated with retrieved bytes by attachment ID.
        history: Optional previously fetched ticket history for transaction resolution.
        attachment_details_cache: Optional mutable cache keyed by attachment ID.

    Returns:
        Named attachment records retained by the shared MD5 exclusions.
    """
    history = history if history is not None else ticket_history(client, ticket_id)

    ticket_path = "ticket/" + quote(ticket_id, safe="")
    listing = client.get_text(ticket_path + "/attachments")
    results: list[dict[str, Any]] = []

    for attachment_id in attachment_ids(listing):
        detail: dict[str, str] = {}
        detail_error: str | None = None
        if attachment_details_cache is not None and attachment_id in attachment_details_cache:
            detail = attachment_details_cache[attachment_id]
        else:
            try:
                detail = parse_fields(
                    client.get_text(ticket_path + "/attachments/" + quote(attachment_id, safe=""))
                )
                if attachment_details_cache is not None:
                    attachment_details_cache[attachment_id] = detail
            except RTError as exc:
                detail_error = str(exc)

        transaction_id = (
            (detail.get("Transaction") or detail.get("TransactionId") or "").strip() or None
        )
        filename = detail.get("Filename")
        transaction = attachment_transaction(history, attachment_id, transaction_id, filename, client)
        if transaction_id is None and transaction is not None:
            transaction_id_match = re.search(r"(\d+)$", str(transaction.get("id", "")))
            transaction_id = transaction_id_match.group(1) if transaction_id_match else None
        if not str(filename or "").strip():
            client.log_debug(
                "DATA",
                f"ticket/{ticket_id}/attachment/{attachment_id}",
                f"skipped unnamed RT4 attachment; transaction_id={transaction_id!r}, filename={filename!r}",
            )
            continue
        #filename = clean_attachment_filename(filename, transaction)

        size_bytes: int | None = None
        checksum: str | None = None
        content_error: str | None = None
        try:
            response = client.request_bytes(
                ticket_path + "/attachments/" + quote(attachment_id, safe="") + "/content"
            )
            response_content = extract_attachment_bytes(response)
            response_checksum = md5_hex(response_content)
            #raw_content = remove_last_attachment_line(response_content)
            raw_content = remove_trailing_newline(response_content)
            size_bytes = len(raw_content)
            checksum = md5_hex(raw_content)
            if is_ignored_attachment_md5(response_checksum) or is_ignored_attachment_md5(checksum):
                client.log_debug(
                    "DATA",
                    f"ticket/{ticket_id}/attachment/{attachment_id}",
                    f"ignored standard system-message attachment with md5={response_checksum} (raw), {checksum} (trimmed)",
                )
                continue
            if contents is not None:
                contents[str(attachment_id)] = raw_content
        except RTError as exc:
            content_error = str(exc)

        length_match = re.search(r"(?im)^Content-Length:\s*(\d+)\s*$", "\n".join(detail.values()))
        if size_bytes is None and length_match:
            size_bytes = int(length_match.group(1))

        results.append({
            "id": attachment_id,
            "filename": filename,
            "content_type": detail.get("ContentType"),
            "created": detail.get("Created"),
            "size_bytes": size_bytes,
            "md5": checksum,
            "error": content_error or detail_error,
        })
        client.log_debug(
            "DATA",
            f"ticket/{ticket_id}/attachment/{attachment_id}",
            f"filename={filename!r}, created={detail.get('Created')!r}, size_bytes={size_bytes}, md5={checksum}, error={content_error or detail_error!r}",
        )
    return results


def ticket_updates(
    client: RTClient,
    ticket_id: str,
    history: list[dict[str, str]] | None = None,
    attachment_details_cache: dict[str, dict[str, str]] | None = None,
) -> tuple[list[dict[str, Any]], str | None]:
    """Collect user-authored RT4 correspondence/comments and content checksums.

    Message bodies are resolved from each transaction's linked inline
    attachment record rather than rendered history text so checksums match
    RT 5.0.10.

    Args:
        client: Authenticated RT REST1.0 client.
        ticket_id: Ticket ID to audit.
        history: Optional previously fetched ticket history.
        attachment_details_cache: Optional per-ticket attachment detail cache.

    Returns:
        Included update records and their aggregate content MD5, if complete.
    """
    history = history if history is not None else ticket_history(client, ticket_id)
    user_entries = [
        fields for fields in history
        if is_user_message_transaction(fields.get("Type", ""), fields.get("Creator"))
    ]

    attachments_by_txn: dict[str, list[dict[str, str]]] = {}
    if user_entries:
        details = _load_ticket_attachment_details(client, ticket_id, attachment_details_cache)
        for attachment_id, detail in sorted(
            details.items(),
            key=lambda item: int(item[0]) if str(item[0]).isdigit() else -1,
        ):
            txn_raw = detail.get("Transaction") or detail.get("TransactionId") or ""
            txn_match = re.search(r"\d+", str(txn_raw))
            if txn_match:
                attachments_by_txn.setdefault(txn_match.group(0), []).append(detail)

    updates: list[dict[str, Any]] = []
    content_by_id: dict[str, bytes] = {}
    complete = True

    for fields in user_entries:
        update_type = fields.get("Type", "")
        update_id_match = re.search(r"\d+", fields.get("id", ""))
        update_id = update_id_match.group(0) if update_id_match else None

        txn_attachments = attachments_by_txn.get(update_id, []) if update_id else []
        parts = [
            (
                att.get("Filename") or att.get("FileName"),
                att.get("ContentType"),
                att["Content"].encode("utf-8") if isinstance(att.get("Content"), str) else None,
            )
            for att in txn_attachments
        ]
        content_bytes = select_message_body_content(parts)
        updates.append({
            "id": update_id,
            "type": update_type,
            "created": fields.get("Created"),
            "content_md5": md5_hex(content_bytes) if content_bytes is not None else None,
            "content_size_bytes": len(content_bytes) if content_bytes is not None else None,
        })
        client.log_debug(
            "DATA",
            f"ticket/{ticket_id}/transaction/{update_id}",
            f"type={update_type!r}, created={fields.get('Created')!r}, content_available={content_bytes is not None}",
        )
        if update_id is None or content_bytes is None:
            complete = False
        else:
            content_by_id[update_id] = content_bytes

    updates.sort(key=lambda update: int(update["id"]) if update["id"] else -1)
    try:
        aggregate = hashlib.md5()
        for update in updates:
            content_bytes = content_by_id.get(update["id"])
            if content_bytes is not None:
                aggregate.update(content_bytes)
        aggregate_md5 = aggregate.hexdigest() if complete else None
    except ValueError:
        aggregate_md5 = None
    return updates, aggregate_md5


def build_report(
    client: RTClient,
    queue_arg: str,
    writer: JSONReportWriter,
    limit: int | None = None,
) -> None:
    """Audit queue tickets and stream each result through the report writer.

    Args:
        client: Authenticated RT REST1.0 client.
        queue_arg: Queue name or ID supplied by the user.
        writer: Incremental JSON report writer.
        limit: Optional maximum total ticket count, including resumed records.
    """
    print(f"Starting queue audit against {client.api_base}", file=sys.stderr)
    print(f"Resolving queue {queue_arg!r}...", file=sys.stderr)
    queue_name, queue_id = resolve_queue(client, queue_arg)
    writer.set_queue({"id": queue_id, "name": queue_name})
    print(f"Using queue {queue_name!r}" + (f" (ID {queue_id})" if queue_id else ""), file=sys.stderr)
    print("Searching for tickets in the queue...", file=sys.stderr)
    ids = list_ticket_ids(client, queue_name)
    print(f"Found {len(ids)} ticket(s)", file=sys.stderr)
    for index, ticket_id in enumerate(ids, start=1):
        if limit is not None and writer.ticket_count >= limit:
            break
        if writer.should_skip_ticket(ticket_id):
            continue
        print(f"Processing ticket {index}/{len(ids)} (ID {ticket_id})...", file=sys.stderr)
        fields = parse_fields(client.get_text(f"ticket/{quote(ticket_id, safe='')}/show"))
        history = ticket_history(client, ticket_id)
        attachment_details_cache: dict[str, dict[str, str]] = {}
        attachments = ticket_attachments(
            client,
            ticket_id,
            history=history,
            attachment_details_cache=attachment_details_cache,
        )
        updates, updates_md5 = ticket_updates(
            client,
            ticket_id,
            history=history,
            attachment_details_cache=attachment_details_cache,
        )
        client.log_debug(
            "DATA",
            f"ticket/{ticket_id}",
            f"created={fields.get('Created')!r}, last_updated={fields.get('LastUpdated')!r}, attachments={len(attachments)}, reply_comment_updates={len(updates)}",
        )
        writer.write_ticket({
            "id": ticket_id,
            "subject": fields.get("Subject"),
            "created": fields.get("Created"),
            "last_updated": fields.get("LastUpdated"),
            "attachment_count": len(attachments),
            "attachments": attachments,
            "reply_comment_count": len(updates),
            "reply_comment_updates": updates,
            "reply_comment_content_md5": updates_md5,
        })

    print(f"Finished processing {writer.ticket_count} ticket(s)", file=sys.stderr)


def parse_args() -> argparse.Namespace:
    """Parse RT4 queue audit command-line arguments.

    Returns:
        Parsed queue, authentication, report, and request options.
    """
    parser = argparse.ArgumentParser(
        description="Report attachments and reply/comment checksums from an RT 4.4.3 queue."
    )
    parser.add_argument("queue", help="RT queue name or numeric ID")
    parser.add_argument("--server", help="RT hostname or base URL, optionally including an installation path")
    parser.add_argument("--username", help="RT username")
    parser.add_argument(
        "--password",
        help="RT password (visible in process listings); omit to enter it securely at the prompt",
    )
    parser.add_argument("--auth-file", type=Path, help="JSON credentials file containing an rt4 object")
    parser.add_argument("--output", type=Path, help="write JSON to this file instead of stdout")
    parser.add_argument("--state-file", type=Path, help="checkpoint path (defaults to OUTPUT.state.json)")
    parser.add_argument("--resume", action="store_true", help="resume from the output and state files")
    parser.add_argument("--timeout", type=int, default=300, help="HTTP connect/read timeout in seconds (default: 300)")
    parser.add_argument("--limit", type=int, help="maximum number of tickets to include in the report")
    parser.add_argument("--debug", action="store_true", help="log REST request paths and response statuses to standard error")
    parser.add_argument(
        "-k", "--insecure", action="store_true",
        help="accept HTTPS certificates without validation (insecure; use only when necessary)",
    )
    return parser.parse_args()


def main() -> int:
    """Run the RT4 queue audit and finalize its JSON report.

    Returns:
        Process exit status: zero on success, one on handled errors.
    """
    args = parse_args()
    try:
        if args.limit is not None and args.limit < 1:
            raise RTError("--limit must be a positive integer")
        auth = load_auth(args.auth_file, "rt4") if args.auth_file else {}
        server = args.server or auth.get("url")
        username = args.username or auth.get("name")
        password = args.password if args.password is not None else auth.get("password")
        if not server or not username:
            raise RTError("provide --auth-file with rt4 credentials, or both --server and --username")
        if password is None:
            password = getpass.getpass("RT password: ")
        if args.debug:
            print(f"DEBUG auth file: {args.auth_file if args.auth_file else '(not used; command-line credentials)'}", file=sys.stderr)
            print(f"DEBUG server: {redacted_url(server)} (source: {'--server' if args.server else '--auth-file'})", file=sys.stderr)
            print(f"DEBUG username: {username!r} (source: {'--username' if args.username else '--auth-file'})", file=sys.stderr)
            print(f"DEBUG password: supplied and redacted (source: {'--password' if args.password is not None else '--auth-file' if auth.get('password') else 'interactive prompt'})", file=sys.stderr)
            print(f"DEBUG queue: {args.queue}; timeout: {args.timeout}s; insecure TLS: {args.insecure}", file=sys.stderr)
            print(f"DEBUG output: {args.output if args.output else 'standard output'}; resume: {args.resume}", file=sys.stderr)
        if args.resume and args.output is None:
            raise RTError("--resume requires --output")
        if args.state_file is not None and args.output is None:
            raise RTError("--state-file requires --output")
        state_path = args.state_file or (Path(str(args.output) + ".state.json") if args.output else None)
        output_context = (
            args.output.open("r+b" if args.resume else "w+b")
            if args.output
            else nullcontext(sys.stdout.buffer)
        )
        with output_context as output_stream:
            root = server if "://" in server else "https://" + server
            root = root.rstrip("/")
            api_base = root if root.lower().endswith(API_SUFFIX.lower()) else root + API_SUFFIX
            notes = {
                "attachment_md5": "MD5 of the REST 1.0 attachment /content body after removing its final line; original binary reconstruction can vary by RT encoding.",
                "ignored_attachments": "Two standard system-message attachments are omitted by MD5.",
                "update_md5": "MD5 of normalized transaction message content (CRLF normalized to LF, trailing blank lines removed; from linked body attachment); aggregate concatenates available contents in transaction ID order with no separators.",
                "unavailable_content": "A null checksum means content was unavailable or MD5 could not be calculated.",
            }
            writer = JSONReportWriter(
                output_stream,
                api_base,
                notes,
                state_path,
                args.output,
                args.resume,
            )
            try:
                print("Connecting and authenticating with RT REST 1.0...", file=sys.stderr)
                client = RTClient(server, username, password, args.timeout, args.insecure, args.debug)
                if urlsplit(client.api_base).scheme != "https":
                    print("Warning: RT credentials are being sent without HTTPS.", file=sys.stderr)
                build_report(client, args.queue, writer, args.limit)
            except BaseException as exc:
                writer.close(f"{type(exc).__name__}: {exc}")
                raise
            else:
                writer.close()
            if args.output:
                print(f"Report written to {args.output}", file=sys.stderr)
            else:
                print("Report written to standard output", file=sys.stderr)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
