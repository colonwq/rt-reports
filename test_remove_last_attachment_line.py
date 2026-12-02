#!/usr/bin/env python3
"""Regression tests for trimming the extra final line from RT4 attachments."""

from __future__ import annotations

import unittest

from rt_queue_audit_rt44 import extract_attachment_bytes, remove_last_attachment_line


class RemoveLastAttachmentLineTests(unittest.TestCase):
    """Verify the RT4 attachment trailer line is removed from byte content."""

    def test_removes_last_line_with_lf_ending(self) -> None:
        """Remove the extra final line when the body ends in LF."""
        content = b"attachment data\nextra RT line\n"
        self.assertEqual(remove_last_attachment_line(content), b"attachment data\n")

    def test_removes_last_line_with_crlf_ending(self) -> None:
        """Remove the extra final line when the body uses CRLF endings."""
        content = b"attachment data\r\nextra RT line\r\n"
        self.assertEqual(remove_last_attachment_line(content), b"attachment data\r\n")

    def test_removes_last_line_with_trailing_blank_lines(self) -> None:
        """Remove trailing blank lines and the final non-empty RT line."""
        content = b"attachment data\nextra RT line\n\n"
        self.assertEqual(remove_last_attachment_line(content), b"attachment data\n")

    def test_removes_only_line(self) -> None:
        """Return empty bytes when the body contains only one line."""
        self.assertEqual(remove_last_attachment_line(b"extra RT line\n"), b"")

    def test_removes_unterminated_last_line(self) -> None:
        """Remove the final line even when it has no line terminator."""
        self.assertEqual(remove_last_attachment_line(b"attachment data\nextra RT line"), b"attachment data\n")

    def test_empty_content(self) -> None:
        """Keep empty input empty."""
        self.assertEqual(remove_last_attachment_line(b""), b"")

    def test_rt4_content_response_drops_appended_line(self) -> None:
        """Trim the appended line after removing the REST response preamble."""
        response = (
            b"RT/4.4.3 200 OK\n"
            b"Content-Type: text/plain\n"
            b"real attachment bytes\n"
            b"extra RT line\n"
        )
        extracted = extract_attachment_bytes(response)
        self.assertEqual(remove_last_attachment_line(extracted), b"real attachment bytes\n")


if __name__ == "__main__":
    unittest.main()
