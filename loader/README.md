# WhisperLoadGen

```
- - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -
|                                                                                       |
|  #   # #   # #####  #### ####  ##### ####  #      ###   ###  ####   #### ##### #   #  |
|  #   # #   #   #   #     #   # #     #   # #     #   # #   # #   # #     #     ##  #  |
|  # # # #####   #    #### ####  ####  ####  #     #   # ##### #   # # ### ####  # # #  |
|  # # # #   #   #       # #     #     #  #  #     #   # #   # #   # #   # #     #  ##  |
|  # # # #   # ##### ####  #     ##### #   # #####  ###  #   # ####   #### ##### #   #  |
|                                                                                       |
- - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -

+--------------------------+
| Follow the white rabbit. |
+--------------------------+
```

WhisperLoadGen emits a self-contained Windows x64 shellcode loader written in C.
It takes raw shellcode, encrypts it with AES-256-CBC, and produces a single
`loader.c` source file that decrypts and executes the payload at runtime.

The generated loader resolves every `Nt*`/`Rtl*` API by CRC32B hash instead of
`GetProcAddress`/`GetModuleHandle`, allocates memory as `PAGE_READWRITE` and
flips it to `PAGE_EXECUTE_READ` (RW->RX, never RWX), and optionally
cross-compiles to `loader.exe` with mingw-w64.

This is offensive-security research tooling. Use it only against systems you
own or are authorized to test.

## Features

- AES-256-CBC payload encryption with PKCS#7 padding.
  - Random 256-bit key and 128-bit IV per generation by default.
  - Optional fixed key (`--key`, 64 hex chars) for reproducible loaders.
- CRC32B hash-based API resolution (no `GetProcAddress` / `GetModuleHandle`).
- Indirect syscalls via Hell's Gate + Halo's Gate (default) or direct ntdll
  export calls (`--no-syscalls`).
- Four execution primitives (`--inject`):
  - `self` — self-injection (current process).
  - `crt` — remote injection via `NtCreateThreadEx` (default).
  - `apc` — queue APC on a target thread.
  - `hijack` — thread context hijack.
- Output format (`--format`): `exe` (standalone `loader.exe`, default) or
  `dll` (`loader.dll` with an exported `Run()`, run via
  `rundll32.exe loader.dll,Run`).
- Emits a single self-contained `loader.c` (no external headers, no imported
  crypto symbols).
- Optional cross-compile to `loader.exe` with `x86_64-w64-mingw32-gcc`.
- No-RWX self-checks at generation time (`PAGE_EXECUTE_READWRITE` / `0x40`).

## Requirements

- Python 3.8+
- `cryptography` (see `requirements.txt`)
- Optional: `x86_64-w64-mingw32-gcc` (mingw-w64) for `--compile`

Install dependencies:

```sh
pip install -r requirements.txt
```

## Usage

```sh
python3 whisperloadgen.py <shellcode.bin> [options]
```

Run `python3 whisperloadgen.py --help` to see the full option list and the banner.

### Options

| Option | Default | Description |
|--------|---------|-------------|
| `shellcode` | required | Path to the raw shellcode `.bin` file. |
| `--format` | `exe` | Output format: `exe` (standalone `loader.exe`) or `dll` (`loader.dll`). |
| `-o, --out` | `./out` | Output directory for `loader.c` / `loader.exe` / `loader.dll`. |
| `--inject` | `crt` | Execution primitive: `self`, `crt`, `apc`, `hijack`. |
| `--target` | `explorer.exe` | Target process image name (substring) or decimal PID. Ignored by `--inject self`. |
| `--syscalls` | on | Invoke `Nt*` via indirect syscalls (default). |
| `--no-syscalls` | — | Invoke `Nt*` via direct ntdll export calls. |
| `--key` | random | Fixed AES-256 key as 64 hex chars. |
| `--compile` | on | Cross-compile with `x86_64-w64-mingw32-gcc`. |
| `--no-compile` | — | Emit `loader.c` only. |
| `-v, --verbose` | off | Print hash table and payload size to stderr. |

### Examples

Emit and compile a CRT-injection loader:

```sh
python3 whisperloadgen.py shellcode.bin
```

Source only, self-injection, verbose:

```sh
python3 whisperloadgen.py shellcode.bin --inject self --no-compile -v
```

Remote injection into a specific PID via APC:

```sh
python3 whisperloadgen.py shellcode.bin --inject apc --target 1234
```

Reproducible build with a fixed key:

```sh
python3 whisperloadgen.py shellcode.bin --key 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
```

Build a DLL instead of an executable:

```sh
python3 whisperloadgen.py shellcode.bin --format dll
```

## Output

Running the tool creates:

- `<out>/loader.c` — the generated C loader source.
- `<out>/loader.exe` — the cross-compiled executable (when `--compile` succeeds).
- `<out>/loader.dll` — the cross-compiled DLL (when `--format dll` and `--compile` succeed).

## Notes

- `--inject self` ignores `--target`; the payload runs in the current process.
- `--target` accepts a substring of the process image name (e.g. `explorer`)
  or a decimal PID.
- A fixed `--key` must be exactly 64 hex characters (32 bytes).
- The CRC32B vectors are ground-truth checked against upstream WhisperLoader
  at import time.
