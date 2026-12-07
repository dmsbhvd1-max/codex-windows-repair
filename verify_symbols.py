#!/usr/bin/env python3
"""Read-only PE/PDB identity checks for the retained repair build.

Formats: Microsoft PE/COFF specification; LLVM PDB/MsfFile.html and
PDB/PdbStream.html. This verifies identity headers, not all debug records.
Caller must separately verify archive digest and source/build provenance.
It does not run any Windows executable or load a DLL.
"""
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import uuid


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_at(handle, offset, size):
    require(0 <= offset and 0 <= size <= 16 * 1024 * 1024, "read budget")
    handle.seek(offset)
    data = handle.read(size)
    require(len(data) == size, "truncated input")
    return data


def u32(data, offset=0):
    return struct.unpack_from("<I", data, offset)[0]


def sha256(path, expected_bytes):
    digest = hashlib.sha256()
    consumed = 0
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(min(1024 * 1024, expected_bytes - consumed + 1)), b""):
            consumed += len(chunk)
            require(consumed <= expected_bytes, "file grew beyond hashing budget")
            digest.update(chunk)
    require(consumed == expected_bytes, "file shortened during hashing")
    return digest.hexdigest()


def pe_identity(path):
    with path.open("rb") as handle:
        dos = read_at(handle, 0, 64)
        require(dos[:2] == b"MZ", "DOS signature")
        pe_offset = u32(dos, 60)
        require(64 <= pe_offset <= 1024 * 1024, "PE header location")
        coff = read_at(handle, pe_offset, 24)
        require(coff[:4] == b"PE\0\0", "PE signature")
        machine, sections = struct.unpack_from("<HH", coff, 4)
        optional_size = struct.unpack_from("<H", coff, 20)[0]
        require(machine == 0x8664 and 0 < sections <= 96, "x64 image required")
        require(168 <= optional_size <= 4096, "optional header size")
        optional = read_at(handle, pe_offset + 24, optional_size)
        require(struct.unpack_from("<H", optional)[0] == 0x20B, "PE32+ required")
        require(u32(optional, 108) > 6, "debug directory missing")
        debug_rva, debug_size = struct.unpack_from("<II", optional, 112 + 6 * 8)
        require(debug_rva > 0 and 0 < debug_size <= 4096 and debug_size % 28 == 0, "debug directory budget")
        table = read_at(handle, pe_offset + 24 + optional_size, sections * 40)
        debug_offset = None
        if debug_rva < u32(optional, 60):
            require(debug_rva + debug_size <= u32(optional, 60), "debug directory outside headers")
            debug_offset = debug_rva
        else:
            for index in range(sections):
                section = table[index * 40:(index + 1) * 40]
                virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from("<IIII", section, 8)
                delta = debug_rva - virtual_address
                if 0 <= delta < max(virtual_size, raw_size):
                    require(delta + debug_size <= raw_size, "debug directory outside raw section")
                    require(debug_offset is None, "ambiguous section mapping")
                    debug_offset = raw_pointer + delta
        require(debug_offset is not None, "unmapped debug directory")
        directory = read_at(handle, debug_offset, debug_size)
        records = []
        for index in range(debug_size // 28):
            entry = directory[index * 28:(index + 1) * 28]
            if u32(entry, 12) != 2:
                continue
            size, pointer = u32(entry, 16), u32(entry, 24)
            require(25 <= size <= 8192, "CodeView record budget")
            record = read_at(handle, pointer, size)
            require(record[:4] == b"RSDS" and b"\0" in record[24:], "PDB70 CodeView record required")
            records.append((record[4:20], u32(record, 20)))
        require(len(records) == 1, "exactly one CodeView PDB identity required")
        return records[0]


def pdb_identity(path):
    with path.open("rb") as handle:
        header = read_at(handle, 0, 56)
        require(header[:32] == b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0", "MSF7 signature")
        block_size, free_map, blocks, directory_size, _, map_block = struct.unpack_from("<6I", header, 32)
        require(block_size in (512, 1024, 2048, 4096), "MSF block size")
        require(free_map in (1, 2) and blocks * block_size == path.stat().st_size, "MSF bounds")
        require(8 <= directory_size <= 16 * 1024 * 1024 and map_block < blocks, "MSF directory budget")
        directory_blocks = (directory_size + block_size - 1) // block_size
        require(directory_blocks * 4 <= block_size, "unsupported multi-block directory map")
        mapping = read_at(handle, map_block * block_size, directory_blocks * 4)
        block_numbers = struct.unpack("<" + "I" * directory_blocks, mapping)
        require(all(number < blocks for number in block_numbers), "directory block bounds")
        directory = b"".join(read_at(handle, number * block_size, block_size) for number in block_numbers)[:directory_size]
        streams = u32(directory)
        require(2 <= streams <= 100000 and 4 + 4 * streams <= len(directory), "stream count bounds")
        sizes = struct.unpack_from("<" + "I" * streams, directory, 4)
        cursor = 4 + 4 * streams
        first_blocks = 0 if sizes[0] == 0xFFFFFFFF else (sizes[0] + block_size - 1) // block_size
        cursor += 4 * first_blocks
        require(28 <= sizes[1] <= 16 * 1024 * 1024 and cursor + 4 <= len(directory), "PDB stream bounds")
        info_blocks = (sizes[1] + block_size - 1) // block_size
        require(cursor + 4 * info_blocks <= len(directory), "complete PDB block-list bounds")
        info_numbers = struct.unpack_from("<" + "I" * info_blocks, directory, cursor)
        require(all(number < blocks for number in info_numbers), "PDB stream block bounds")
        info_block = info_numbers[0]
        info = read_at(handle, info_block * block_size, 28)
        require(u32(info) == 20000404, "unsupported PDB stream version")
        return info[12:28], u32(info, 8)


def main():
    helpers_only = len(sys.argv) == 3 and sys.argv[1] == "--helpers"
    require(len(sys.argv) == 2 or helpers_only, "usage: verify_symbols.py [--helpers] ARTIFACT_ROOT")
    root = Path(sys.argv[-1]).resolve()
    receipt_path = root / ("helper-build-receipt.json" if helpers_only else "build-receipt.json")
    require(receipt_path.is_file() and not receipt_path.is_symlink(), "regular receipt required")
    with receipt_path.open("rb") as handle:
        receipt_bytes = handle.read(65537)
    require(len(receipt_bytes) <= 65536, "receipt byte budget")
    receipt = json.loads(receipt_bytes.decode("utf-8-sig"))
    names = ("codex", "codex-code-mode-host", "codex-responses-api-proxy", "codex-windows-sandbox-setup", "codex-windows-sandbox-service", "codex-command-runner", "codex-app-server")
    if helpers_only:
        names = ("codex-windows-sandbox-setup", "codex-command-runner")
    file_count = 2 * len(names)
    expected_names = {name + suffix for name in names for suffix in (".exe", ".pdb")}
    files = receipt["files"]
    require(len(files) == file_count and {item["name"] for item in files} == expected_names, "binary manifest allowlist")
    actual_names = set()
    with os.scandir(root / "binaries") as entries:
        for index, entry in enumerate(entries):
            require(index < file_count, "binary directory entry budget")
            actual_names.add(entry.name)
    require(actual_names == expected_names, "actual binary allowlist")
    require(all(type(item["bytes"]) is int and 0 < item["bytes"] <= 4 * 1024**3 for item in files), "per-file hashing budget")
    require(sum(item["bytes"] for item in files) <= 8 * 1024**3, "aggregate hashing budget")
    for item in files:
        path = root / "binaries" / item["name"]
        require(path.is_file() and not path.is_symlink(), "regular binary file required")
        require(path.stat().st_size == item["bytes"], "binary length mismatch")
        require(sha256(path, item["bytes"]) == item["sha256"], "binary hash mismatch")
    identities = []
    for name in names:
        pe = pe_identity(root / "binaries" / (name + ".exe"))
        pdb = pdb_identity(root / "binaries" / (name + ".pdb"))
        require(pe == pdb and pe[0] != bytes(16), "executable/PDB identity mismatch")
        identities.append({"name": name, "machine": "AMD64", "guid": str(uuid.UUID(bytes_le=pe[0])), "age": pe[1], "pdb_matches": True})
    print(json.dumps({"status": "HASHES_AND_PE_PDB_IDENTITIES_VERIFIED", "manifest_scope": "helpers" if helpers_only else "full", "files_verified": file_count, "pairs": identities, "executable_run": False, "installation_qualified": False}, indent=2))


if __name__ == "__main__":
    main()
