# SBCL executables and cores

`inspect_sbcl_core` / `inspect-sbcl-core` reports whether one local file is a
Common Lisp program built by SBCL (Steel Bank Common Lisp) and reads its core
header. A program made with `save-lisp-and-die :executable t` is the SBCL
runtime with a core image appended; a `.core` file is the core alone. REA does
not execute the file and does not need SBCL.

```bash
rea inspect-sbcl-core /absolute/path/to/program --json
```

The CLI resolves relative paths against the caller's working directory. MCP
requires an absolute filesystem path:

```json
{
  "name": "inspect_sbcl_core",
  "arguments": { "path": "/artifacts/program" }
}
```

## Finding the core

The reader follows the SBCL runtime's own search
(`search_for_embedded_core` in `src/runtime/coreparse.c`):

- `file-start`: the file begins with the core magic word, `SBCL` as a 64-bit
  little-endian word. This is a `.core` file.
- `trailer`: the file ends in a 16-byte trailer, the core's file offset and
  then the core magic. `save-lisp-and-die` writes it after every core. The
  runtime uses it only when the named offset also holds the magic, and so does
  REA; a trailer that fails this check is reported with `valid: false` and the
  verdict is `not-found`.
- `elf-section`: an ELF executable whose core SBCL's `editcore` tool moved
  into a `lisp.core` section.

`verdict.kind` is `core` for a file that starts with the core and `executable`
otherwise. `format` is the runtime's container (`elf`, `pe` or `macho`),
`core` for a core file, or `other`. For a PE runtime, `image_end` is the end of
the image before its overlay, as `inspect_pe_overlay` computes it; the core
starts at or after it. A file without a core, including the bare SBCL runtime,
is `not-found`.

## Core header

The header is the first page of the core. Each entry states its type and
length, and `entries` lists every one with its file offset. The reader decodes:

- `build_id`: the string the runtime compares with its own before loading the
  core. SBCL builds it from the build host, user and time, or from
  `SOURCE_DATE_EPOCH`. Bytes that are not UTF-8 are kept in `build_id_hex`.
- `gc_strategy`: `gencgc` or `mark-region`, from SBCL 2.5.0 and later.
- `runtime_options`: the dynamic-space, control-stack and thread-local sizes
  saved with `:save-runtime-options`, and whether the program still accepts
  memory options on its command line (`:accept-runtime-options`).
- `spaces`: each saved space (`dynamic`, `static`, `read-only`,
  `immobile-text`, `permgen`, and `fixedobj-or-static-code` for ID 4, which is
  static code space on Apple Silicon builds) with its Lisp words, load
  `address`, page count and whether it is compressed.
- `initial_function`: the tagged address of the function the runtime calls
  first, as stored. Naming it needs the heap.
- `page_table`: the number of page-table entries and their bytes.

The core does not state its page size. `page_bytes` is inferred from the page
table, which `save-lisp-and-die` writes last, and the core end named by the
trailer; it is 32 KiB on Linux x86-64 and 64 KiB on Apple Silicon. With it,
each space has a `file_offset`, uncompressed spaces have `file_bytes`, and a
compressed space reports `compression`: `zstd` or `zlib` from the magic at its
data, or `unrecognized`. Compressed data is not decompressed. For a core in an
ELF section, or when the inference fails, offsets are null.

`coverage.header_complete` says whether the header was read to its end entry.
Otherwise `stop_reason` is `no-end-entry` (the header page ended first) or
`malformed-entry` (an entry length below two words).

## Limits

`max_file_bytes` (default 64 MiB, at most 4 GiB) bounds the bytes this reader
reads: the trailer, the header page, compression probes and the runtime's
image headers. The one pass that hashes the file is not counted, and files up
to 4 GiB are admitted. `max_structure_bytes` bounds one ELF or Mach-O header
table, as for other native readers. See
[limits and recovery](../../reference/limits-and-recovery.md#static-reader-read-allowance).

Only 64-bit little-endian cores (x86-64 and ARM64) are decoded. The Lisp heap
is not walked, so functions, symbols, packages and the SBCL version string
inside the core are not recovered. A universal Mach-O runtime is reported as
`other`; its trailer is still read.
