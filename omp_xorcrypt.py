#!/usr/bin/env python3
"""Shellcode XOR encryptor.

Reads raw shellcode bytes from a file, XOR-encrypts them with a key of one or
more bytes, and emits the result in one of three formats: raw bytes, a Python
bytes literal, or a C array. No decryption is performed here; that happens in
the target loader.

This is obfuscation, not encryption. XOR alone does not protect data from an
attacker who can see both the ciphertext and the key.
"""

import argparse
import sys


def parse_key(raw: str) -> bytes:
    """Turn the --key argument into key bytes.

    Rules:
      * "0x" / "0X" prefix  -> hex bytes (e.g. "0x42" -> b"\\x42").
      * otherwise, all hex chars + even length -> hex bytes ("deadbeef").
      * anything else -> the string's UTF-8 bytes ("secret").
    """
    raw = raw.strip()
    if not raw:
        raise ValueError("key must not be empty")

    if raw.startswith(("0x", "0X")):
        raw = raw[2:]
    elif len(raw) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in raw):
        pass  # already a bare hex string
    else:
        return raw.encode("utf-8")

    try:
        key = bytes.fromhex(raw)
    except ValueError as exc:
        raise ValueError(f"invalid hex key: {raw!r}") from exc

    if not key:
        raise ValueError("key must not be empty")
    return key


def xor_encrypt(data: bytes, key: bytes) -> bytes:
    """XOR every byte of data against a repeating key."""
    key_len = len(key)
    return bytes(b ^ key[i % key_len] for i, b in enumerate(data))


def to_python_literal(data: bytes) -> str:
    """Format bytes as a Python bytes literal: buf = b"\\x12\\xa1\\x4f"."""
    hex_str = "".join(f"\\x{b:02x}" for b in data)
    return f'buf = b"{hex_str}"'


def to_c_array(data: bytes) -> str:
    """Format bytes as a C array: unsigned char buf[] = { 0x12, 0xA1 };."""
    body = ", ".join(f"0x{b:02X}" for b in data)
    return f"unsigned char buf[] = {{ {body} }};"


def format_output(data: bytes, fmt: str) -> bytes:
    """Render encrypted bytes in the requested output format."""
    if fmt == "raw":
        return data
    if fmt == "python":
        return (to_python_literal(data) + "\n").encode("utf-8")
    if fmt == "c":
        return (to_c_array(data) + "\n").encode("utf-8")
    raise ValueError(f"unknown format: {fmt!r}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="XOR-encrypt shellcode and emit raw/python/c output."
    )
    parser.add_argument("--in", dest="infile", required=True,
                        help="input file with raw shellcode bytes")
    parser.add_argument("--out", dest="outfile", default=None,
                        help="output file (default: stdout only)")
    parser.add_argument("--key", required=True,
                        help="XOR key: 0x-prefixed hex, bare hex, or string")
    parser.add_argument("--format", dest="fmt", default="c",
                        choices=("raw", "python", "c"),
                        help="output format: raw, python, or c (default: c)")
    args = parser.parse_args()

    try:
        key = parse_key(args.key)
    except ValueError as exc:
        parser.error(str(exc))

    try:
        with open(args.infile, "rb") as fh:
            shellcode = fh.read()
    except OSError as exc:
        parser.error(f"cannot read input file: {exc}")

    if not shellcode:
        parser.error("input file is empty")

    encrypted = xor_encrypt(shellcode, key)
    output = format_output(encrypted, args.fmt)

    if args.outfile:
        try:
            with open(args.outfile, "wb") as fh:
                fh.write(output)
        except OSError as exc:
            parser.error(f"cannot write output file: {exc}")
    else:
        # Raw format goes to the binary stream, text formats to stdout.
        stream = sys.stdout.buffer if args.fmt == "raw" else sys.stdout
        stream.write(output.decode("utf-8") if args.fmt != "raw" else output)

    return 0


if __name__ == "__main__":
    sys.exit(main())
