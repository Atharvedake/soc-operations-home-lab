#!/usr/bin/env python3
"""SOC Tier 1 Phishing Email (.eml) Header & IOC Triage Analyzer."""

import email
import hashlib
import re
import sys
from email import policy
from email.utils import parseaddr
from pathlib import Path


def extract_domain(address: str) -> str:
    """Return lowercase domain portion from an email header address."""
    _, addr = parseaddr(address or "")
    return addr.split("@", 1)[1].lower() if "@" in addr else ""


def extract_received_ips(msg: email.message.EmailMessage) -> list[str]:
    """Extract unique IPv4 addresses across Received and X-Originating-IP headers."""
    headers = msg.get_all("Received", []) + msg.get_all("X-Originating-IP", [])
    ips: list[str] = []
    for hdr in headers:
        for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", hdr):
            if ip not in ips:
                ips.append(ip)
    return ips


def extract_urls(msg: email.message.EmailMessage) -> tuple[list[str], list[tuple[str, str]]]:
    """Extract unique HTTP/HTTPS URLs and deceptive anchor href/text mismatches."""
    urls: list[str] = []
    mismatches: list[tuple[str, str]] = []
    for part in msg.walk():
        if part.get_content_maintype() == "text" and not part.get_filename():
            payload = str(part.get_content())
            for url in re.findall(r"https?://[^\s\"'<>]+", payload):
                if url not in urls:
                    urls.append(url)
            for href, text in re.findall(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', payload, re.IGNORECASE | re.DOTALL):
                clean_text = re.sub(r"<[^>]+>", "", text).strip()
                if clean_text.startswith(("http://", "https://")) and clean_text.rstrip("/") != href.rstrip("/"):
                    mismatches.append((clean_text, href))
    return urls, mismatches


def extract_attachments(msg: email.message.EmailMessage) -> list[tuple[str, str, int]]:
    """Return (filename, sha256, size_bytes) for each attachment in the message."""
    results: list[tuple[str, str, int]] = []
    for part in msg.iter_attachments():
        filename = part.get_filename() or "unnamed_attachment"
        data = part.get_payload(decode=True) or b""
        digest = hashlib.sha256(data).hexdigest()
        results.append((filename, digest, len(data)))
    return results


def analyze_eml(eml_path: Path) -> None:
    """Parse an .eml file and print structured SOC triage indicators."""
    with eml_path.open("rb") as f:
        msg = email.message_from_binary_file(f, policy=policy.default)

    from_hdr = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")
    return_path = msg.get("Return-Path", "")
    auth_results = msg.get("Authentication-Results", "Not present")

    print("=" * 70)
    print(f"SOC PHISHING TRIAGE REPORT: {eml_path.name}")
    print("=" * 70)
    print(f"Date        : {msg.get('Date', 'N/A')}")
    print(f"Subject     : {msg.get('Subject', 'N/A')}")
    print(f"From        : {from_hdr}")
    print(f"Reply-To    : {reply_to or 'N/A'}")
    print(f"Return-Path : {return_path or 'N/A'}")
    print(f"To          : {msg.get('To', 'N/A')}")
    print(f"X-Mailer    : {msg.get('X-Mailer', 'N/A')}")

    print("\n--- Authentication Checks ---")
    for proto in ("spf", "dkim", "dmarc"):
        match = re.search(rf"{proto}=([^\s;]+)", auth_results, re.IGNORECASE)
        status = match.group(1) if match else "not_found"
        print(f"  {proto.upper():<5} : {status}")

    print("\n--- Domain Mismatch / Spoofing Signals ---")
    from_dom = extract_domain(from_hdr)
    reply_dom = extract_domain(reply_to)
    ret_dom = extract_domain(return_path)
    if reply_dom and reply_dom != from_dom:
        print(f"  [!] ALERT: From ({from_dom}) != Reply-To ({reply_dom})")
    if ret_dom and ret_dom != from_dom:
        print(f"  [!] ALERT: From ({from_dom}) != Return-Path ({ret_dom})")
    if "0" in from_dom or "1" in from_dom:
        print(f"  [!] ALERT: Potential lookalike/typosquat domain detected: {from_dom}")

    print("\n--- Relay / Originating IPv4 Hops ---")
    for ip in extract_received_ips(msg):
        print(f"  IP : {ip}")

    print("\n--- Extracted URLs & Link Spoofing ---")
    urls, mismatches = extract_urls(msg)
    for url in urls:
        print(f"  URL: {url}")
    for displayed, actual in mismatches:
        print(f"  [!] ALERT: Deceptive link! Displays '{displayed}' -> Redirects to '{actual}'")

    print("\n--- Attachments & SHA256 Hashes ---")
    attachments = extract_attachments(msg)
    if not attachments:
        print("  None")
    for name, sha256, size in attachments:
        print(f"  File: {name} ({size} bytes) | SHA256: {sha256}")
    print("=" * 70)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <path-to-email.eml>")
        sys.exit(1)
    target = Path(sys.argv[1])
    if not target.is_file():
        print(f"Error: File not found: {target}")
        sys.exit(1)
    analyze_eml(target)
