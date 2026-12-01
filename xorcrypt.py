#!/usr/bin/env python3
"""
Shellcode XOR Encryptor (xorcrypt.py)

Ett CLI-verktyg för att XOR-obfuskera rå binärdata (t.ex. shellcode) med en
1-bytes eller flerbytes nyckel och exportera resultatet som raw bytes,
Python-format eller C-array.
"""

import argparse
import sys
from pathlib import Path


def parse_key(key_str: str) -> bytes:
    """
    Tolkar XOR-nyckeln från antingen hex-format (t.ex. '0x42' eller '0x4142')
    eller en vanlig textsträng (UTF-8).
    """
    if not key_str:
        raise ValueError("Nyckeln får inte vara tom.")

    if key_str.lower().startswith("0x"):
        hex_part = key_str[2:]
        if not hex_part:
            raise ValueError("Ogiltig hex-nyckel: saknar värde efter '0x'.")
        # Fyll ut med inledande nolla om antalet hex-tecken är udda
        if len(hex_part) % 2 != 0:
            hex_part = "0" + hex_part
        try:
            return bytes.fromhex(hex_part)
        except ValueError as exc:
            raise ValueError(f"Ogiltig hex-nyckel '{key_str}': {exc}") from exc

    return key_str.encode("utf-8")


def xor_encrypt(data: bytes, key: bytes) -> bytes:
    """
    XOR-krypterar indata byte för byte med en cyklisk nyckel.
    """
    key_len = len(key)
    return bytes(b ^ key[i % key_len] for i, b in enumerate(data))


def format_c_array(data: bytes, var_name: str = "buf") -> str:
    """
    Formaterar krypterade bytes som en C-array.
    """
    hex_bytes = ", ".join(f"0x{b:02X}" for b in data)
    return f"unsigned char {var_name}[] = {{ {hex_bytes} }};
"


def format_python_array(data: bytes, var_name: str = "buf") -> str:
    """
    Formaterar krypterade bytes som en Python-byte-sträng.
    """
    hex_bytes = "".join(f"\\x{b:02x}" for b in data)
    return f'{var_name} = b"{hex_bytes}"
'


def main() -> int:
    """
    Huvudfunktion som hanterar CLI-argument och styr krypteringsflödet.
    """
    parser = argparse.ArgumentParser(
        description="XOR-kryptera rå shellcode/binärdata till raw, Python- eller C-format."
    )
    parser.add_argument(
        "--in",
        dest="input_file",
        required=True,
        help="Sökväg till inputfil med rå data (t.ex. raw.bin).",
    )
    parser.add_argument(
        "--out",
        dest="output_file",
        required=True,
        help="Sökväg till outputfil där resultatet sparas.",
    )
    parser.add_argument(
        "--key",
        required=True,
        help="XOR-nyckel som hex (t.ex. 0x42, 0xdeadbeef) eller textsträng.",
    )
    parser.add_argument(
        "--format",
        choices=["raw", "python", "c"],
        default="raw",
        help="Output-format: raw, python eller c (standard: raw).",
    )

    args = parser.parse_args()

    input_path = Path(args.input_file)
    output_path = Path(args.output_file)

    if not input_path.is_file():
        print(f"Fel: Inputfilen '{input_path}' hittades inte.", file=sys.stderr)
        return 1

    try:
        key_bytes = parse_key(args.key)
    except ValueError as err:
        print(f"Fel: {err}", file=sys.stderr)
        return 1

    raw_data = input_path.read_bytes()
    encrypted_data = xor_encrypt(raw_data, key_bytes)

    if args.format == "raw":
        output_path.write_bytes(encrypted_data)
        print(f"[+] Sparade {len(encrypted_data)} krypterade bytes (raw) till '{output_path}'.")
    elif args.format == "python":
        formatted = format_python_array(encrypted_data)
        output_path.write_text(formatted, encoding="utf-8")
        print(f"[+] Sparade Python-format till '{output_path}':\n{formatted}")
    elif args.format == "c":
        formatted = format_c_array(encrypted_data)
        output_path.write_text(formatted, encoding="utf-8")
        print(f"[+] Sparade C-array till '{output_path}':\n{formatted}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
