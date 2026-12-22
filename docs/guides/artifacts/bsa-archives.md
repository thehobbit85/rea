# Bethesda BSA archives

`inspect-artifact` and `extract-artifact` read a Bethesda archive (BSA) offline.
The file name does not matter. Recognition needs the bytes `BSA` and a zero,
then format version 103, 104 or 105. The older Morrowind archives and the newer
BA2 format are different formats and stay unrecognized.

## What the root reports

Root `format_metadata` (`kind: "bsa"`) holds the version, the archive and file
flags as stored, the folder and file counts, and what the flags mean for this
version: whether folder and file names are stored, whether each member repeats
its name before its data, and whether members are compressed by default.

## Members

Members are listed as `folder/name`, with backslashes turned into slashes. Each
member's `format_metadata` (`kind: "bsa-entry"`) reports its record index, the
stored folder and name hashes, `data_offset`, `stored_bytes`, `compression` and
the `embedded_name` before its data, if any.

| `compression` | Used by           | Hashes and extraction use |
| ------------- | ----------------- | ------------------------- |
| `none`        | Any version       | The stored bytes          |
| `zlib`        | Versions 103, 104 | The decoded bytes         |
| `lz4-frame`   | Version 105       | The decoded bytes         |

For a compressed member, `declared_size` is the original size stored before its
data and `source_location` covers the compressed bytes.

## Limits

`artifact_limits.bsa.directory_bytes` (default 64 MiB) bounds the folder, file
and name records before they are read. `artifact_limits.bsa.entry_count`
(default 100000) bounds the members and follows the `artifact.member_count`
setting when omitted. Decoded sizes count toward
`artifact_limits.expanded_bytes`.

## Limitations

Coverage is `unknown`, with the cause named, when:

- a member's data is damaged, does not decode to its original size, or lies past
  the end of the file. That member has `hash_status: "unavailable"` and the
  others are still read;
- a name holds bytes outside ASCII. They are read as Windows-1252, but the
  archive does not record its encoding;
- the archive stores no names. Members are then named by their stored hashes.

Stored name hashes and LZ4 frame checksums are not checked, and bytes after the
end of a compressed stream are ignored. Xbox 360 archives, which store
big-endian records, are refused. Textures, meshes, scripts and plugins inside
the archive are not decoded.

## CLI

```sh
rea inspect-artifact ./data.bsa --detail summary --evidence_output bsa-evidence.json --json
rea extract-artifact ./data.bsa --occurrence-id occ_... --json
```

## Verification scope

Synthetic archives cover the three versions, both compressions, embedded and
missing names, damaged members and each limit. LZ4 decoding was also compared
with frames written by the `lz4` command line tool. No game archive was used.
