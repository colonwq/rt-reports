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
from rt_attachment_rules import is_file_upload_attachment, is_ignored_attachment_md5, is_user_message_transaction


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

def get_transaction(client: RTClient, transaction_id: str) -> dict[str, Any] | None:
    """Retrieve a single transaction by ID.

    Args:
        client: Authenticated RT REST2 client.
        transaction_id: Transaction ID to fetch.

    Returns:
        Transaction dictionary, or ``None`` if not found.
    """
    try:
        transaction = client.get_json("transaction/" + quote(transaction_id, safe=""))
        if isinstance(transaction, dict):
            return transaction
    except RTError as exc:
        client.log_debug(
            "GET",
            f"transaction/{transaction_id}",
            f"failed to retrieve transaction: {exc}",
        )
    return None

def get_attachment_hyperlinks(transaction_entry: dict[str, Any]) -> list[dict[str, Any]]:
    """Return all '_hyperlinks' entries where 'ref' == 'attachment'."""
    hyperlinks = transaction_entry.get("_hyperlinks") or []
    return [
        link for link in hyperlinks
        if isinstance(link, dict) and link.get("ref") == "attachment"
    ]

def ticket_updates(
    client: RTClient,
    ticket_id: str,
    history: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], str | None]:
    """Collect user-authored correspondence/comments and their content checksums.

    Args:
        client: Authenticated RT REST2 client.
        ticket_id: Ticket ID to audit.
        history: Optional previously fetched ticket history.

    Returns:
        Included update records and their aggregate content MD5, if complete.
    """
    history = history if history is not None else ticket_history(client, ticket_id)
    updates: list[dict[str, Any]] = []
    content_by_id: dict[str, bytes] = {}
    all_content_available = True

    for entry in history:
        #print(f"DEBUG: Processing history entry: {entry}")
        update_type = str(entry.get("Type", entry.get("type", "")))
        #print(f"DEBUG: Update type: {update_type}")
        id = str(entry.get("id", entry.get("id", "")))
        #print(f"DEBUG: Update ID: {id}")
        transaction_entry = get_transaction(client, id)
        #print(f"DEBUG: Transaction: {transaction_entry}")
        transaction_type = str(transaction_entry.get("Type", transaction_entry.get("Type", ""))) 
        print(f"DEBUG: Transaction type: {transaction_type}")
        if is_status_transaction(transaction_type):
            continue
        if transaction_type.lower() not in UPDATE_TYPES:
            continue
        else:
            print(f"DEBUG: Transaction: {transaction_entry}")

        transaction_id = value_id(transaction_entry)
        if transaction_id is None:
            updates.append({
                "id": None,
                "type": transaction_type,
                "created": entry.get("Created"),
                "content_md5": None,
                "content_size_bytes": None,
            })
            all_content_available = False
            continue

        attachment_links = get_attachment_hyperlinks(transaction_entry)
        print(f"DEBUG: Attachment links: {attachment_links}")
       
        #attachment_link = "{'_url': 'https://hgsc-kdstest.hgsc.bcm.edu/REST/2.0/attachment/174317', 'ref': 'attachment'}" 
        for attachment_link in attachment_links:
            attachment_url = attachment_link.get("_url")
            # Extract transaction ID from attachment URL and get transaction record
            parts = attachment_url.split('/')
            transaction_id = parts[-1]
            print(f"DEBUG: Extracted transaction ID: {transaction_id}")
            
            # Get transaction record
            transaction_record = get_transaction(client, transaction_id)
            print(f"DEBUG: Transaction record: {transaction_record}")
            
#attachment_url = '{ "id" : "143940",
#      "type" : "transaction",
#      "_url" : "https://hgsc-kdstest.hgsc.bcm.edu/REST/2.0/transaction/143940"
#   },
#   "Subject" : "",
#   "id" : 174317,
##   "Headers" : "MIME-Version: 1.0\nIn-Reply-To: <rt-4.2.2-4102-1483734404-1438.0-0-0@hgsc.bcm.edu>\nX-Mailer: MIME-tools 5.505 (Entity 5.505)\nContent-Disposition: inline\nX-RT-Interface: Web\nReferences: <rt-4.2.2-4102-1483734404-1438.0-0-0@hgsc.bcm.edu>\n <RT-Ticket-5381@hgsc.bcm.edu>\nContent-Type: text/html; charset=\"utf-8\"\nMessage-ID: <rt-4.2.2-5340-1483737739-1252.5381-0-0@hgsc.bcm.edu>\nContent-Transfer-Encoding: binary\nX-RT-Original-Encoding: utf-8\nRT-Send-CC:\nContent-Length: 17",
#   "Created" : "2017-01-06T21:22:19Z",
#   "Content" : "ZGlyZWN0b3kgZGVsZXRlZC4=\n",
#   "_hyperlinks" : [
#      {
#         "ref" : "self",
#         "id" : 174317,
#         "_url" : "https://hgsc-kdstest.hgsc.bcm.edu/REST/2.0/attachment/174317",
#         "type" : "attachment"
#      }
#   ],
#   "Creator" : {
#      "type" : "user",
#      "_url" : "https://hgsc-kdstest.hgsc.bcm.edu/REST/2.0/user/schincke",
#      "id" : "schincke"
#   }
#}'
            
            
        
        transaction = client.get_json("transaction/" + quote(transaction_id, safe=""))
        if isinstance(transaction, dict) and not is_user_message_transaction(
            transaction.get("Type", update_type),
            transaction.get("Creator", entry.get("Creator", entry.get("creator"))),
        ):
            continue
        
        # Try to get content from transaction API first
        content = transaction.get("Content") if isinstance(transaction, dict) else None
        content_bytes = content.encode("utf-8") if isinstance(content, str) else None
        
        # If transaction API didn't provide content, fall back to history entry
        if content_bytes is None:
            content = entry.get("Content")
            content_bytes = content.encode("utf-8") if isinstance(content, str) else None
        
        updates.append({
            "id": transaction_id,
            "type": update_type,
            "created": transaction.get("Created", entry.get("Created")),
            "content_md5": md5_hex(content_bytes) if content_bytes is not None else None,
            "content_size_bytes": len(content_bytes) if content_bytes is not None else None,
        })
        client.log_debug(
            "DATA",
            f"ticket/{ticket_id}/transaction/{transaction_id}",
            f"type={update_type!r}, created={updates[-1]['created']!r}, content_available={content_bytes is not None}",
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


def ticket_attachments(
    client: RTClient,
    ticket_id: str,
    contents: dict[str, bytes] | None = None,
    history: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Collect named eligible file attachments and their metadata/checksums.

    Args:
        client: Authenticated RT REST2 client.
        ticket_id: Ticket ID to audit.
        contents: Optional mutable map populated with retrieved raw bytes by attachment ID.
        history: Optional previously fetched history for transaction classification.

    Returns:
        Attachment report records retained by the shared filtering rules.
    """
    history = history if history is not None else ticket_history(client, ticket_id)
    transactions = {
        str(value_id(entry)): entry
        for entry in history
        if value_id(entry) is not None
    }
    entries = client.collection(f"ticket/{quote(ticket_id, safe='')}/attachments")
    attachments: list[dict[str, Any]] = []
    for entry in entries:
        attachment_id = value_id(entry)
        detail = (
            client.get_json("attachment/" + quote(attachment_id, safe=""))
            if attachment_id is not None
            else entry
        )
        transaction_id = value_id(detail.get("TransactionId")) if isinstance(detail, dict) else None
        transaction = transactions.get(transaction_id or "")
        if transaction is not None and not transaction.get("Creator", transaction.get("creator")):
            transaction_detail = client.get_json("transaction/" + quote(transaction_id or "", safe=""))
            if isinstance(transaction_detail, dict):
                transaction = {**transaction, **transaction_detail}
        filename = detail.get("Filename", detail.get("FileName")) if isinstance(detail, dict) else None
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
        content = detail.get("Content") if isinstance(detail, dict) else None
        size_bytes: int | None = None
        checksum: str | None = None
        error: str | None = None

        if isinstance(content, str):
            try:
                raw_content = base64.b64decode("".join(content.split()), validate=True)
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
            except (ValueError, TypeError):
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
        attachments = ticket_attachments(client, ticket_id, history=history)
        updates, updates_md5 = ticket_updates(client, ticket_id, history)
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
                "update_md5": "MD5 of UTF-8 transaction Content; aggregate concatenates available contents in transaction ID order with no separators.",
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