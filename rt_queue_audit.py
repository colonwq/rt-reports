#!/usr/bin/env python3
"""Report ticket attachments and reply/comment checksums from RT REST2."""

from __future__ import annotations

import argparse
import base64
from contextlib import nullcontext
import hashlib
import json
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPSHandler, Request, build_opener
from rt_report_writer import JSONReportWriter
from rt_auth import load_auth, redacted_url
from rt_attachment_rules import (
    is_file_upload_attachment,
    is_ignored_attachment_md5,
    is_user_message_transaction,
    normalize_message_content,
    select_message_body_content,
)


API_SUFFIX = "/REST/2.0"
PAGE_SIZE = 100
#UPDATE_TYPES = {"correspond", "comment", "emailrecord"}
UPDATE_TYPES = {"correspond", "comment"}


class RTError(Exception):
    """An RT API or response error suitable for displaying to the user."""


class RTClient:
    def __init__(self, server: str, token: str, timeout: int, insecure: bool, debug: bool = False) -> None:
        """Configure an authenticated RT REST2 client.

        Args:
            server: RT host or base URL.
            token: RT authentication token.
            timeout: Request timeout in seconds.
            insecure: Whether to disable HTTPS certificate verification.
            debug: Whether to log request and audit diagnostics.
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
        self.token = token
        self.timeout = timeout
        self.debug = debug
        handlers = [HTTPSHandler(context=ssl._create_unverified_context())] if insecure else []
        self.opener = build_opener(*handlers)

    def log_debug(self, method: str, path: str, message: str) -> None:
        """Write a diagnostic line to standard error when debugging is enabled.

        Args:
            method: HTTP method or diagnostic category.
            path: Endpoint or logical resource path.
            message: Diagnostic details to display.
        """
        if self.debug:
            print(f"DEBUG {method} {path}: {message}", file=sys.stderr)

    def get_json(self, path: str, params: dict[str, Any] | None = None) -> Any:
        """Fetch and decode a JSON response from an RT REST2 endpoint.

        Args:
            path: Endpoint path relative to the REST2 base URL.
            params: Optional query parameters.

        Returns:
            Decoded JSON response.
        """
        url = self.api_base + "/" + path.lstrip("/")
        if params:
            url += "?" + urlencode(params, doseq=True)
        self.log_debug("GET", urlsplit(url).path, "requesting JSON")
        return self._request_json(url)

    def _request_json(self, url: str) -> Any:
        """Perform an authenticated JSON request to an absolute URL.

        Args:
            url: Absolute endpoint URL.

        Returns:
            Decoded JSON response.

        Raises:
            RTError: If the request fails or the response is invalid JSON.
        """
        request = Request(
            url,
            headers={
                "Accept": "application/json",
                "Authorization": "token " + self.token,
            },
        )
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                payload = response.read()
                status = response.status
        except HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            endpoint = urlsplit(url).path
            self.log_debug(request.get_method(), endpoint, f"HTTP {exc.code} error response")
            hint = (
                " Check that the token is valid, active, unexpired, and that RT or its web server passes the Authorization header through."
                if exc.code == 401
                else ""
            )
            raise RTError(
                f"RT returned HTTP {exc.code} for {request.get_method()} {endpoint}: "
                f"{detail}.{hint}"
            ) from None
        except URLError as exc:
            self.log_debug(request.get_method(), urlsplit(url).path, f"connection error: {exc.reason}")
            raise RTError(f"Could not connect to RT: {exc.reason}") from None

        self.log_debug(request.get_method(), urlsplit(url).path, f"HTTP {status}, {len(payload)} response bytes")

        try:
            return json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RTError(f"RT returned an invalid JSON response: {exc}") from None

    def collection(
        self,
        path: str,
        params: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Collect every page of an RT collection into a list.

        Args:
            path: Collection endpoint path.
            params: Optional query parameters applied to each page.

        Returns:
            Dictionary items returned by the collection.
        """
        return list(self.iter_collection(path, params))

    def iter_collection(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        item_limit: int | None = None,
    ) -> Any:
        """Yield dictionary items from a paginated RT collection.

        Args:
            path: Collection endpoint path.
            params: Optional query parameters applied to each page.
            item_limit: Optional maximum number of items to yield.

        Yields:
            Dictionary items from the collection in server order.
        """
        page = 1
        yielded = 0
        while True:
            page_params = dict(params or {})
            page_size = PAGE_SIZE if item_limit is None else min(PAGE_SIZE, item_limit - yielded)
            if page_size <= 0:
                break
            page_params.update({"page": page, "per_page": page_size})
            result = self.get_json(path, page_params)
            if not isinstance(result, dict) or not isinstance(result.get("items"), list):
                raise RTError(f"Unexpected collection response from {path}")
            page_items = result["items"]
            self.log_debug("GET", path, f"page {page}: received {len(page_items)} item(s)")
            for item in page_items:
                if isinstance(item, dict):
                    yield item
                    yielded += 1
                    if item_limit is not None and yielded >= item_limit:
                        break

            if item_limit is not None and yielded >= item_limit:
                break

            pages = result.get("pages")
            if pages is not None:
                if page >= int(pages):
                    break
            elif len(page_items) < PAGE_SIZE:
                break
            page += 1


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


def value_id(value: Any) -> str | None:
    """Normalize a scalar or RT resource object to its string ID.

    Args:
        value: ID value or object containing an ``id`` field.

    Returns:
        String ID, or ``None`` when the value has no ID.
    """
    if isinstance(value, dict):
        value = value.get("id")
    return str(value) if value is not None else None


def is_status_transaction(transaction_type: Any) -> bool:
    """Check whether an RT transaction changes ticket status.

    Args:
        transaction_type: Transaction type from RT history.

    Returns:
        ``True`` when the type is Status, ignoring case and surrounding spaces.
    """
    return str(transaction_type or "").strip().casefold() == "status"


def load_queue(client: RTClient, queue: str) -> dict[str, Any]:
    """Resolve an RT queue name or ID to its REST2 resource.

    Args:
        client: Authenticated RT REST2 client.
        queue: Queue name or numeric ID.

    Returns:
        Queue resource dictionary.

    Raises:
        RTError: If RT does not return a queue ID.
    """
    encoded_queue = quote(queue, safe="")
    result = client.get_json("queue/" + encoded_queue)
    if not isinstance(result, dict) or not result.get("id"):
        raise RTError(f"Could not resolve queue {queue!r}")
    return result


def ticket_history(client: RTClient, ticket_id: str) -> list[dict[str, Any]]:
    """Retrieve all history transaction summaries for a ticket.

    Args:
        client: Authenticated RT REST2 client.
        ticket_id: Ticket ID whose history is requested.

    Returns:
        History transaction dictionaries.
    """
    return client.collection(f"ticket/{quote(ticket_id, safe='')}/history")

def _is_not_found_or_forbidden(exc: RTError) -> bool:
    """Return ``True`` when an RTError represents HTTP 403 or 404."""
    message = str(exc)
    return "RT returned HTTP 403 " in message or "RT returned HTTP 404 " in message


def decode_attachment_content(content: Any) -> bytes | None:
    """Decode base64 attachment content returned by RT REST2.

    Args:
        content: Raw ``Content`` field from an RT REST2 attachment resource.

    Returns:
        Decoded bytes, or ``None`` if content is missing or invalid base64.
    """
    if not isinstance(content, str):
        return None
    try:
        return base64.b64decode("".join(content.split()), validate=True)
    except (ValueError, TypeError):
        return None


def hyperlink_resource_id(link: dict[str, Any]) -> str | None:
    """Extract a resource ID from an RT REST2 ``_hyperlinks`` item."""
    link_id = value_id(link)
    if link_id:
        return link_id
    url = link.get("_url")
    if not isinstance(url, str) or not url.strip():
        return None
    path = urlsplit(url.strip()).path.rstrip("/")
    resource_id = path.rsplit("/", 1)[-1] if path else ""
    return resource_id or None


def _get_cached_resource(
    client: RTClient,
    resource_type: str,
    resource_id: str,
    cache: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    """Fetch a single RT REST2 resource by type and ID, using an optional cache."""
    if cache is not None and resource_id in cache:
        return cache[resource_id]
    path = f"{resource_type}/{quote(resource_id, safe='')}"
    try:
        resource = client.get_json(path)
        if isinstance(resource, dict):
            if cache is not None:
                cache[resource_id] = resource
            return resource
    except RTError as exc:
        if not _is_not_found_or_forbidden(exc):
            raise
        client.log_debug(
            "GET",
            f"{resource_type}/{resource_id}",
            f"failed to retrieve {resource_type}: {exc}",
        )
    return None


def get_transaction(
    client: RTClient,
    transaction_id: str,
    transaction_cache: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    """Retrieve a single transaction by ID, using an optional per-ticket cache.

    Args:
        client: Authenticated RT REST2 client.
        transaction_id: Transaction ID to fetch.
        transaction_cache: Optional mutable cache keyed by transaction ID.

    Returns:
        Transaction dictionary, or ``None`` if RT returns HTTP 403/404 or non-dict JSON.
    """
    return _get_cached_resource(client, "transaction", transaction_id, transaction_cache)


def get_attachment(
    client: RTClient,
    attachment_id: str,
    attachment_cache: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    """Retrieve a single attachment by ID, using an optional per-ticket cache.

    Args:
        client: Authenticated RT REST2 client.
        attachment_id: Attachment ID to fetch.
        attachment_cache: Optional mutable cache keyed by attachment ID.

    Returns:
        Attachment dictionary, or ``None`` if RT returns HTTP 403/404 or non-dict JSON.
    """
    return _get_cached_resource(client, "attachment", attachment_id, attachment_cache)


def get_attachment_hyperlinks(transaction_entry: dict[str, Any]) -> list[dict[str, Any]]:
    """Return all ``_hyperlinks`` entries where ``ref`` is ``'attachment'``."""
    hyperlinks = transaction_entry.get("_hyperlinks") or []
    return [
        link for link in hyperlinks
        if isinstance(link, dict) and link.get("ref") == "attachment"
    ]


def transaction_message_content(
    client: RTClient,
    transaction_entry: dict[str, Any],
    history_entry: dict[str, Any],
    attachment_cache: dict[str, dict[str, Any]] | None = None,
) -> bytes | None:
    """Resolve message body bytes for a Correspond/Comment transaction.

    In RT5 REST2, transaction resources carry message bodies in linked
    attachment resources (with base64-encoded ``Content``) rather than directly
    on the transaction object.

    Args:
        client: Authenticated RT REST2 client.
        transaction_entry: Full transaction dictionary from ``transaction/{id}``.
        history_entry: Summary dictionary from ``ticket/{id}/history``.
        attachment_cache: Optional per-ticket attachment detail cache.

    Returns:
        Decoded message body bytes, or ``None`` if unavailable.
    """
    direct_content = transaction_entry.get("Content")
    if isinstance(direct_content, str):
        return normalize_message_content(direct_content.encode("utf-8"))

    parts: list[tuple[Any, Any, bytes | None]] = []
    for link in get_attachment_hyperlinks(transaction_entry):
        attachment_id = hyperlink_resource_id(link)
        if not attachment_id:
            continue
        detail = get_attachment(client, attachment_id, attachment_cache)
        if not isinstance(detail, dict):
            continue
        parts.append((
            detail.get("Filename", detail.get("FileName")),
            detail.get("ContentType", detail.get("FileType")),
            decode_attachment_content(detail.get("Content")),
        ))

    selected = select_message_body_content(parts)
    if selected is not None:
        return selected

    history_content = history_entry.get("Content")
    if isinstance(history_content, str):
        return normalize_message_content(history_content.encode("utf-8"))
    return None


def _entry_explicit_type(entry: dict[str, Any]) -> str:
    """Return an explicit RT transaction Type from a history entry, if present."""
    if entry.get("Type"):
        return str(entry["Type"]).strip()
    lower_type = str(entry.get("type") or "").strip()
    if lower_type and lower_type.casefold() != "transaction":
        return lower_type
    return ""


def ticket_updates(
    client: RTClient,
    ticket_id: str,
    history: list[dict[str, Any]] | None = None,
    transaction_cache: dict[str, dict[str, Any]] | None = None,
    attachment_cache: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], str | None]:
    """Collect user-authored correspondence/comments and their content checksums.

    Args:
        client: Authenticated RT REST2 client.
        ticket_id: Ticket ID to audit.
        history: Optional previously fetched ticket history.
        transaction_cache: Optional per-ticket transaction cache.
        attachment_cache: Optional per-ticket attachment detail cache.

    Returns:
        Included update records and their aggregate content MD5, if complete.
    """
    history = history if history is not None else ticket_history(client, ticket_id)
    transaction_cache = transaction_cache if transaction_cache is not None else {}
    attachment_cache = attachment_cache if attachment_cache is not None else {}
    updates: list[dict[str, Any]] = []
    content_by_id: dict[str, bytes] = {}
    all_content_available = True

    for entry in history:
        transaction_id = value_id(entry)
        explicit_type = _entry_explicit_type(entry)
        if explicit_type and (
            is_status_transaction(explicit_type)
            or explicit_type.casefold() not in UPDATE_TYPES
        ):
            continue

        transaction_entry = (
            get_transaction(client, transaction_id, transaction_cache)
            if transaction_id is not None
            else None
        )
        if transaction_entry is None:
            creator = entry.get("Creator", entry.get("creator"))
            if not explicit_type or not is_user_message_transaction(explicit_type, creator):
                continue
            history_content = entry.get("Content")
            content_bytes = (
                normalize_message_content(history_content.encode("utf-8"))
                if isinstance(history_content, str)
                else None
            )
            updates.append({
                "id": transaction_id,
                "type": explicit_type,
                "created": entry.get("Created"),
                "content_md5": md5_hex(content_bytes) if content_bytes is not None else None,
                "content_size_bytes": len(content_bytes) if content_bytes is not None else None,
            })
            if transaction_id is None or content_bytes is None:
                all_content_available = False
            else:
                content_by_id[transaction_id] = content_bytes
            continue

        update_type = str(transaction_entry.get("Type") or explicit_type).strip()
        if is_status_transaction(update_type) or update_type.casefold() not in UPDATE_TYPES:
            continue

        creator = transaction_entry.get(
            "Creator",
            transaction_entry.get("creator", entry.get("Creator", entry.get("creator"))),
        )
        if not is_user_message_transaction(update_type, creator):
            client.log_debug(
                "DATA",
                f"ticket/{ticket_id}/transaction/{transaction_id}",
                f"skipped non-user {update_type!r} transaction",
            )
            continue

        content_bytes = transaction_message_content(
            client,
            transaction_entry,
            entry,
            attachment_cache,
        )
        created = transaction_entry.get("Created", entry.get("Created"))
        updates.append({
            "id": transaction_id,
            "type": update_type,
            "created": created,
            "content_md5": md5_hex(content_bytes) if content_bytes is not None else None,
            "content_size_bytes": len(content_bytes) if content_bytes is not None else None,
        })
        client.log_debug(
            "DATA",
            f"ticket/{ticket_id}/transaction/{transaction_id}",
            f"type={update_type!r}, created={created!r}, content_available={content_bytes is not None}",
        )
        if content_bytes is None:
            all_content_available = False
        else:
            content_by_id[transaction_id] = content_bytes

    updates.sort(key=lambda update: int(update["id"]) if str(update["id"]).isdigit() else -1)

    try:
        aggregate = hashlib.md5()
        for update in updates:
            content_bytes = content_by_id.get(update["id"])
            if content_bytes is not None:
                aggregate.update(content_bytes)
        aggregate_md5 = aggregate.hexdigest() if all_content_available else None
    except ValueError:
        aggregate_md5 = None

    return updates, aggregate_md5

def trim_double_lf(content: bytes | str) -> bytes:
    """Remove the last two bytes if both are 0x0c."""
    """Print the ASCII/byte value (0-255) of the last byte in content."""
    print(f"The type of content is: {type(content).__name__}")
    if isinstance(content, str):
        data = content.encode("ascii")
    elif isinstance(content, (bytes, bytearray, memoryview)):
        data = bytes(content)
    else:
        raise TypeError(f"Expected bytes-like or str, got {type(content).__name__}")

    if not data:
        print("content is empty")
        return

    print(f"Last byte value: {data[-1]}")

    if isinstance(content, str):
        if content.endswith("\n\n"):
            return content[:-3]
        if content.endswith("\n"):
            return content[:-2]
        return content
    
    if content.endswith(b"\x0a\x0a"):
        return content[:-3]
    if content.endswith(b"\x0a"):
        return content[:-2]
    
    return content

def ticket_attachments(
    client: RTClient,
    ticket_id: str,
    contents: dict[str, bytes] | None = None,
    history: list[dict[str, Any]] | None = None,
    transaction_cache: dict[str, dict[str, Any]] | None = None,
    attachment_cache: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Collect named eligible file attachments and their metadata/checksums.

    Args:
        client: Authenticated RT REST2 client.
        ticket_id: Ticket ID to audit.
        contents: Optional mutable map populated with retrieved raw bytes by attachment ID.
        history: Optional previously fetched history for transaction classification.
        transaction_cache: Optional per-ticket transaction cache.
        attachment_cache: Optional per-ticket attachment detail cache.

    Returns:
        Attachment report records retained by the shared filtering rules.
    """
    history = history if history is not None else ticket_history(client, ticket_id)
    transaction_cache = transaction_cache if transaction_cache is not None else {}
    attachment_cache = attachment_cache if attachment_cache is not None else {}
    transactions = {
        str(value_id(entry)): entry
        for entry in history
        if value_id(entry) is not None
    }
    entries = client.collection(f"ticket/{quote(ticket_id, safe='')}/attachments")
    attachments: list[dict[str, Any]] = []
    for entry in entries:
        attachment_id = value_id(entry)
        if attachment_id is not None:
            detail = get_attachment(client, attachment_id, attachment_cache)
            if detail is None:
                continue
        else:
            detail = entry
        filename = detail.get("Filename", detail.get("FileName")) if isinstance(detail, dict) else None
        transaction_id = value_id(detail.get("TransactionId")) if isinstance(detail, dict) else None
        if not str(filename or "").strip():
            client.log_debug(
                "DATA",
                f"ticket/{ticket_id}/attachment/{attachment_id}",
                f"skipped unnamed/message attachment; transaction_id={transaction_id!r}, filename={filename!r}",
            )
            continue

        transaction = transactions.get(transaction_id or "")
        if transaction_id and (
            transaction is None
            or not transaction.get("Creator", transaction.get("creator"))
            or not transaction.get("Type")
        ):
            transaction_detail = get_transaction(client, transaction_id, transaction_cache)
            if isinstance(transaction_detail, dict):
                transaction = {**(transaction or {}), **transaction_detail}
                transactions[transaction_id] = transaction

        if transaction is None or not is_file_upload_attachment(
            transaction.get("Type", transaction.get("type")),
            transaction.get("Creator", transaction.get("creator")),
            filename,
        ):
            client.log_debug(
                "DATA",
                f"ticket/{ticket_id}/attachment/{attachment_id}",
                f"skipped non-upload/message attachment; transaction_id={transaction_id!r}, transaction_type={transaction.get('Type', transaction.get('type')) if transaction else None!r}, filename={filename!r}",
            )
            continue
        response_content = detail.get("Content") if isinstance(detail, dict) else None
        content = trim_double_lf(response_content)
        #content = response_content
        size_bytes: int | None = None
        checksum: str | None = None
        error: str | None = None

        if isinstance(content, str):
            raw_content = decode_attachment_content(content)
            if raw_content is not None:
                size_bytes = len(raw_content)
                checksum = md5_hex(raw_content)
                if is_ignored_attachment_md5(checksum):
                    client.log_debug(
                        "DATA",
                        f"ticket/{ticket_id}/attachment/{attachment_id}",
                        f"ignored standard system-message attachment with md5={checksum}",
                    )
                    continue
                if contents is not None and attachment_id is not None:
                    contents[str(attachment_id)] = raw_content
            else:
                error = "Attachment content was not valid base64"
        else:
            reported_size = detail.get("ContentLength") if isinstance(detail, dict) else None
            if reported_size is not None:
                try:
                    size_bytes = int(reported_size)
                except (TypeError, ValueError):
                    pass
            error = "Attachment content was not available"

        attachments.append({
            "id": attachment_id,
            "filename": filename,
            "content_type": detail.get("ContentType", detail.get("FileType")) if isinstance(detail, dict) else None,
            "created": detail.get("Created") if isinstance(detail, dict) else None,
            "size_bytes": size_bytes,
            "md5": checksum,
            "error": error,
        })
        client.log_debug(
            "DATA",
            f"ticket/{ticket_id}/attachment/{attachment_id}",
            f"filename={attachments[-1]['filename']!r}, created={attachments[-1]['created']!r}, size_bytes={size_bytes}, md5={checksum}, error={error!r}",
        )
    return attachments


def build_report(
    client: RTClient,
    queue_arg: str,
    writer: JSONReportWriter,
    limit: int | None = None,
) -> None:
    """Audit tickets in a queue and stream each result to the report writer.

    Args:
        client: Authenticated RT REST2 client.
        queue_arg: Queue name or ID supplied by the user.
        writer: Incremental JSON report writer.
        limit: Optional maximum total ticket count, including resumed records.
    """
    print(f"Connecting to RT REST2 at {client.api_base}", file=sys.stderr)
    print(f"Resolving queue {queue_arg!r}...", file=sys.stderr)
    queue = load_queue(client, queue_arg)
    queue_id = str(queue["id"])
    writer.set_queue({"id": queue_id, "name": queue.get("Name")})
    print(f"Resolved queue {queue.get('Name', queue_arg)!r} (ID {queue_id})", file=sys.stderr)
    print("Searching for tickets in the queue...", file=sys.stderr)
    remaining_limit = None if limit is None else max(0, limit - writer.ticket_count)
    tickets = (
        client.iter_collection(
            "tickets",
            {
                "query": f"Queue = '{queue_id}'",
                "fields": "Subject,Created,Queue",
                "orderby": "id",
                "order": "ASC",
            },
            item_limit=remaining_limit,
        )
        if remaining_limit is None or remaining_limit > 0
        else ()
    )

    for index, item in enumerate(tickets, start=1):
        if limit is not None and writer.ticket_count >= limit:
            break
        ticket_id = value_id(item)
        if ticket_id is None:
            continue
        if writer.should_skip_ticket(ticket_id):
            continue
        print(f"Processing ticket {index} (ID {ticket_id})...", file=sys.stderr)
        details = client.get_json("ticket/" + quote(ticket_id, safe=""))
        history = ticket_history(client, ticket_id)
        transaction_cache: dict[str, dict[str, Any]] = {}
        attachment_cache: dict[str, dict[str, Any]] = {}
        attachments = ticket_attachments(
            client,
            ticket_id,
            history=history,
            transaction_cache=transaction_cache,
            attachment_cache=attachment_cache,
        )
        updates, updates_md5 = ticket_updates(
            client,
            ticket_id,
            history=history,
            transaction_cache=transaction_cache,
            attachment_cache=attachment_cache,
        )
        client.log_debug(
            "DATA",
            f"ticket/{ticket_id}",
            f"created={details.get('Created', item.get('Created'))!r}, last_updated={details.get('LastUpdated', item.get('LastUpdated'))!r}, attachments={len(attachments)}, reply_comment_updates={len(updates)}",
        )
        writer.write_ticket({
            "id": ticket_id,
            "subject": details.get("Subject", item.get("Subject")),
            "created": details.get("Created", item.get("Created")),
            "last_updated": details.get("LastUpdated", item.get("LastUpdated")),
            "attachment_count": len(attachments),
            "attachments": attachments,
            "reply_comment_count": len(updates),
            "reply_comment_updates": updates,
            "reply_comment_content_md5": updates_md5,
        })

    print(f"Finished processing {writer.ticket_count} ticket(s)", file=sys.stderr)


def parse_args() -> argparse.Namespace:
    """Parse RT5 queue audit command-line arguments.

    Returns:
        Parsed queue, authentication, report, and request options.
    """
    parser = argparse.ArgumentParser(
        description="Report attachments and reply/comment checksums for every ticket in an RT queue."
    )
    parser.add_argument("queue", help="RT queue name or numeric ID")
    parser.add_argument("--server", help="RT hostname or base URL, optionally including an installation path")
    parser.add_argument(
        "--token",
        help="RT authentication token (visible in process listings and shell history)",
    )
    parser.add_argument("--auth-file", type=Path, help="JSON credentials file containing an rt5 object")
    parser.add_argument("--output", type=Path, help="write JSON to this file instead of stdout")
    parser.add_argument("--state-file", type=Path, help="checkpoint path (defaults to OUTPUT.state.json)")
    parser.add_argument("--resume", action="store_true", help="resume from the output and state files")
    parser.add_argument("--timeout", type=int, default=60, help="HTTP timeout in seconds (default: 60)")
    parser.add_argument("--limit", type=int, help="maximum number of tickets to include in the report")
    parser.add_argument(
        "-k", "--insecure", action="store_true",
        help="accept HTTPS certificates without validation (insecure; use only when necessary)",
    )
    parser.add_argument("--debug", action="store_true", help="log auth source, request status, and audit progress to standard error")
    return parser.parse_args()


def main() -> int:
    """Run the RT5 queue audit and finalize its JSON report.

    Returns:
        Process exit status: zero on success, one on handled errors.
    """
    args = parse_args()
    try:
        if args.limit is not None and args.limit < 1:
            raise RTError("--limit must be a positive integer")
        auth = load_auth(args.auth_file, "rt5") if args.auth_file else {}
        server = args.server or auth.get("url")
        token = args.token or auth.get("token")
        if not server or not token:
            raise RTError("provide --auth-file with rt5 credentials, or both --server and --token")
        if args.debug:
            print(f"DEBUG auth file: {args.auth_file if args.auth_file else '(not used; command-line credentials)'}", file=sys.stderr)
            print(f"DEBUG server: {redacted_url(server)} (source: {'--server' if args.server else '--auth-file'})", file=sys.stderr)
            print(f"DEBUG token: supplied and redacted (source: {'--token' if args.token else '--auth-file'})", file=sys.stderr)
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
                "attachment_md5": "MD5 of decoded raw attachment bytes.",
                "ignored_attachments": "Two standard system-message attachments are omitted by MD5.",
                "update_md5": "MD5 of normalized transaction message content (CRLF normalized to LF, trailing blank lines removed; from transaction Content or linked body attachment); aggregate concatenates available contents in transaction ID order with no separators.",
                "unavailable_content": "A null checksum means RT did not return content or MD5 was unavailable.",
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
                client = RTClient(server, token, args.timeout, args.insecure, args.debug)
                if urlsplit(client.api_base).scheme != "https":
                    print("Warning: the RT token is being sent without HTTPS.", file=sys.stderr)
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