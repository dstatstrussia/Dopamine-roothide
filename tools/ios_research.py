#!/usr/bin/env python3
"""
ios_research.py — offline helper for iOS jailbreak research.

It inspects a public IPSW (or an already decompressed kernelcache) and
produces a structured report: Mach-O layout, symbol offsets, mitigation
indicators, string cross-references and an honest support assessment.

This tool does NOT generate exploits, does not patch kernel memory and does
not talk to a device. Use it only with firmware you are authorized to study
(your own device / public Apple IPSWs) and follow the responsible-disclosure
rules described in docs/JAILBREAK_RESEARCH_METHODOLOGY.md.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import re
import struct
import sys
import zipfile
from pathlib import Path
from typing import Any

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF

LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x02
LC_UUID = 0x1B

CPU_TYPE_ARM64 = 0x0100000C

# Symbols that matter when mapping a jailbreak chain onto a new build.
INTERESTING_SYMBOLS = [
    "_proc_find", "_proc_self", "_proc_ucred", "_proc_pid", "_proc_listpids",
    "_task_for_pid", "_task_name_for_pid", "_task_self", "_task_get",
    "_vm_map_find", "_vm_map_lookup", "_vm_map_enter", "_vm_map_remove",
    "_vm_map_wire", "_vm_deallocate", "_vm_allocate",
    "_copyin", "_copyout", "_kalloc_type", "_kfree_type", "_zalloc",
    "_csops", "_csops_internal", "_cs_validate_page", "_ubc_cs_blob_get",
    "_pmap_enter", "_pmap_remove", "_phystokv", "_kvtophys", "_ml_phys_read",
    "_ml_phys_write", "_pmap_set_prot", "_pmap_protect_options",
    "_IORegistryEntryCreateCFProperty", "_IOSurfaceCreate", "_IOSurfaceGetBaseAddress",
    "_amfi_check_policy", "_file_mprotect", "_vn_kqfilter", "_perfmon_dev_open",
    "_sysctl_handle_long", "_nvram", "_developer_mode_enabled",
    "_txm_developer_mode_storage", "_nchashtbl", "_nchashmask",
]

MITIGATION_PATTERNS = {
    "pac": [b"__ptrauth", b"ptrauth", b"PAUTH", b"arm64e"],
    "sptm": [b"SPTM", b"sptm", b"com.apple.sptm", b"__sptm"],
    "txm": [b"TXM", b"txm", b"com.apple.txm", b"__txm"],
    "ppl": [b"PPL", b"ppl", b"AppleMobileFileIntegrity", b"amfi"],
    "dyld_shared_cache": [b"dyld_shared_cache", b"DYLD_SHARED_CACHE"],
}


class ResearchError(Exception):
    """Expected, user-facing error."""


def _u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def _u64(data: bytes, off: int) -> int:
    return struct.unpack_from("<Q", data, off)[0]


def _hex(value: int) -> str:
    return f"0x{value:016x}"


def pick_arch(data: bytes, arch: str | None) -> bytes:
    """Return the Mach-O slice for the requested architecture."""
    if len(data) < 8:
        raise ResearchError("Input too small to be a Mach-O / fat binary")
    magic = _u32(data, 0)

    if magic not in (FAT_MAGIC, FAT_MAGIC_64):
        if magic != MH_MAGIC_64:
            raise ResearchError(f"Unsupported magic 0x{magic:08x} (expected MH_MAGIC_64 or FAT)")
        return data

    is64 = magic == FAT_MAGIC_64
    nfat = struct.unpack_from(">I", data, 4)[0]
    entries: list[tuple[int, int, int, int]] = []
    pos = 8
    for _ in range(nfat):
        if is64:
            cputype, cpusubtype, offset, size, _align, _reserved = struct.unpack_from(
                ">iiQQII", data, pos
            )
            pos += 32
        else:
            cputype, cpusubtype, offset, size, _align = struct.unpack_from(
                ">iiIII", data, pos
            )
            pos += 20
        entries.append((cputype, cpusubtype, offset, size))

    arm = [e for e in entries if e[0] == CPU_TYPE_ARM64]
    if not arm:
        raise ResearchError("No arm64 slice found in fat binary")
    if arch == "arm64e":
        chosen = max(arm, key=lambda e: e[1])
    elif arch == "arm64":
        chosen = min(arm, key=lambda e: e[1])
    else:
        chosen = arm[0]
    offset, size = chosen[2], chosen[3]
    return data[offset:offset + size]


def parse_macho(data: bytes) -> dict[str, Any]:
    """Parse the fields we need from a 64-bit Mach-O kernelcache."""
    magic = _u32(data, 0)
    if magic != MH_MAGIC_64:
        raise ResearchError(f"Not a 64-bit Mach-O (magic 0x{magic:08x}) after arch selection")

    (_magic, cputype, cpusubtype, filetype, ncmds, _sizeofcmds,
     _flags, _reserved) = struct.unpack_from("<iiIIIIII", data, 0)

    segments: list[dict[str, Any]] = []
    sections: list[dict[str, Any]] = []
    symbols: list[dict[str, Any]] = []
    uuid: str | None = None

    pos = 32
    for _ in range(ncmds):
        if pos + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmdsize < 8 or pos + cmdsize > len(data):
            break

        if cmd == LC_SEGMENT_64 and cmdsize >= 72:
            segname = data[pos + 8:pos + 24].split(b"\x00")[0].decode("utf-8", "replace")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, pos + 24)
            _maxprot, initprot, nsects, _segflags = struct.unpack_from("<iiII", data, pos + 56)
            segments.append({
                "name": segname,
                "vmaddr": vmaddr,
                "vmsize": vmsize,
                "fileoff": fileoff,
                "filesize": filesize,
                "initprot": initprot,
            })
            sect_pos = pos + 72
            for _i in range(nsects):
                if sect_pos + 80 > pos + cmdsize:
                    break
                sectname = data[sect_pos:sect_pos + 16].split(b"\x00")[0].decode("utf-8", "replace")
                segname_s = data[sect_pos + 16:sect_pos + 32].split(b"\x00")[0].decode("utf-8", "replace")
                addr, size = struct.unpack_from("<QQ", data, sect_pos + 32)
                offset = _u32(data, sect_pos + 48)
                flags = _u32(data, sect_pos + 64)
                sections.append({
                    "name": sectname,
                    "segment": segname_s,
                    "addr": addr,
                    "size": size,
                    "offset": offset,
                    "flags": flags,
                })
                sect_pos += 80

        elif cmd == LC_SYMTAB and cmdsize >= 24:
            symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", data, pos + 8)
            if symoff + nsyms * 16 <= len(data) and stroff + strsize <= len(data):
                for i in range(nsyms):
                    strx = _u32(data, symoff + i * 16)
                    n_type = data[symoff + i * 16 + 4]
                    value = _u64(data, symoff + i * 16 + 8)
                    if strx >= strsize:
                        continue
                    raw = data[stroff + strx:stroff + strsize].split(b"\x00")[0]
                    try:
                        name = raw.decode("utf-8")
                    except UnicodeDecodeError:
                        continue
                    if not name or (n_type & 0x0E) != 0x0E:
                        continue  # only N_SECT definitions; skip undefined/debug entries
                    symbols.append({"name": name, "value": value})

        elif cmd == LC_UUID and cmdsize >= 24:
            uuid = data[pos + 8:pos + 24].hex()

        pos += cmdsize

    text = next((s for s in segments if s["name"] == "__TEXT"), None)
    static_base = text["vmaddr"] if text else min(
        (s["vmaddr"] for s in segments), default=0
    )
    return {
        "cputype": cputype,
        "cpusubtype": cpusubtype,
        "filetype": filetype,
        "uuid": uuid,
        "staticBase": static_base,
        "segments": segments,
        "sections": sections,
        "symbols": symbols,
    }


def fileoff_to_vmaddr(macho: dict[str, Any], fileoff: int) -> int | None:
    for seg in macho["segments"]:
        if seg["fileoff"] <= fileoff < seg["fileoff"] + max(seg["filesize"], 1):
            return seg["vmaddr"] + (fileoff - seg["fileoff"])
    return None


def kernel_version_string(data: bytes) -> str | None:
    for pattern in (b"Darwin Kernel Version", b"xnu-"):
        idx = data.find(pattern)
        if idx != -1:
            end = data.find(b"\x00", idx)
            raw = data[idx:end if end != -1 else idx + 256]
            return raw.decode("utf-8", "replace").strip()
    return None


def mitigation_indicators(data: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, patterns in MITIGATION_PATTERNS.items():
        hits = []
        for pattern in patterns:
            idx = data.find(pattern)
            if idx != -1:
                hits.append(pattern.decode("ascii", "replace"))
        out[name] = {"detected": bool(hits), "evidence": hits}
    return out


def interesting_symbols(macho: dict[str, Any]) -> list[dict[str, Any]]:
    base = macho["staticBase"]
    found = []
    for sym in macho["symbols"]:
        name = sym["name"]
        if any(name == candidate or name.endswith(candidate) for candidate in INTERESTING_SYMBOLS):
            found.append({
                "name": name,
                "address": _hex(sym["value"]),
                "offset": _hex(sym["value"] - base),
                "confidence": "symbol-table",
            })
    return found


def find_xrefs(macho: dict[str, Any], data: bytes, needle: bytes, limit: int = 50) -> dict[str, Any]:
    """Heuristic ADRP+ADD xref scanner. Results are candidates, not facts."""
    idx = data.find(needle)
    if idx == -1:
        return {"needle": needle.decode("utf-8", "replace"), "found": False, "candidates": []}
    target = fileoff_to_vmaddr(macho, idx)
    if target is None:
        return {"needle": needle.decode("utf-8", "replace"), "found": True,
                "note": "string not mapped to a segment", "candidates": []}

    results: list[dict[str, Any]] = []
    for sec in macho["sections"]:
        if sec["segment"] != "__TEXT" or sec["size"] < 8:
            continue
        start, end = sec["offset"], sec["offset"] + sec["size"]
        if end > len(data):
            end = len(data)
        for i in range(start, end - 8, 4):
            word = _u32(data, i)
            if (word & 0x9F000000) != 0x90000000:  # ADRP
                continue
            immlo = (word >> 29) & 0x3
            immhi = (word >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= 1 << 21
            pc = sec["addr"] + (i - start)
            page = (pc & ~0xFFF) + (imm << 12)
            for step in range(1, 6):
                at = i + 4 * step
                if at + 4 > end:
                    break
                w2 = _u32(data, at)
                if (w2 & 0xFF000000) == 0x91000000:  # ADD immediate, 64-bit
                    imm12 = (w2 >> 10) & 0xFFF
                    register = w2 & 0x1F
                    if page + imm12 == target:
                        results.append({
                            "fileOffset": _hex(i),
                            "virtualAddress": _hex(pc),
                            "instruction": "ADRP+ADD",
                            "register": f"x{register}",
                        })
                        break
                if (w2 & 0x9F000000) == 0x90000000:
                    break
            if len(results) >= limit:
                break
        if len(results) >= limit:
            break

    return {
        "needle": needle.decode("utf-8", "replace"),
        "found": True,
        "stringVirtualAddress": _hex(target),
        "note": "heuristic candidates — verify each one manually before using it",
        "candidates": results,
    }


def parse_version(version: str | None) -> tuple[int, int, int] | None:
    if not version:
        return None
    match = re.search(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?", version)
    if not match:
        return None
    return tuple(int(match.group(i) or 0) for i in (1, 2, 3))  # type: ignore[return-value]


def assess_support(version: str | None, build: str | None) -> dict[str, Any]:
    """Reflect Dopamine's declared ranges; never invent a newer range."""
    parsed = parse_version(version)
    result: dict[str, Any] = {
        "version": version,
        "build": build,
        "declaredRanges": {
            "arm64e_A12_A13_PPL": ["15.0", "18.7.1"],
            "arm64e_A12_A13_PPL_extra": ["26.0", "26.0.1"],
            "arm64e_SPTM": ["17.0", "17.3.1"],
            "arm64": ["15.0", "18.7.1"],
        },
        "supported": False,
        "publicExploitChain": False,
        "notes": [],
    }
    if parsed is None:
        result["notes"].append("Version unknown — run with --version to get an assessment")
        return result

    major, minor, patch = parsed
    if 15 <= major <= 18:
        supported = not (major == 18 and (minor > 7 or (minor == 7 and patch > 1)))
    elif major == 26:
        supported = minor == 0 and patch <= 1
    else:
        supported = False

    result["supported"] = supported
    if major >= 27:
        result["notes"].append(
            "iOS 27.x: no public jailbreak exploit chain exists. "
            "Calif.io demonstrated an untethered 27.0.1 jailbreak at Hexacon 2026 "
            "but released neither the tool nor bug details."
        )
        result["notes"].append(
            "Experimental mode in this tree only unlocks the UI for diagnostics; "
            "it does not add an exploit."
        )
    if not supported and major < 27:
        result["notes"].append("Outside Dopamine's declared support range.")
    return result


def load_kernelcache(ipsw: str | None, kernelcache: str | None, out_dir: Path,
                     notes: list[str]) -> bytes | None:
    if kernelcache:
        path = Path(kernelcache).expanduser().resolve()
        if not path.is_file():
            raise ResearchError(f"kernelcache not found: {path}")
        return path.read_bytes()

    if not ipsw:
        raise ResearchError("Provide --ipsw or --kernelcache")

    ipsw_path = Path(ipsw).expanduser().resolve()
    if not ipsw_path.is_file():
        raise ResearchError(f"IPSW not found: {ipsw_path}")
    out_dir.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(ipsw_path) as archive:
        candidates = [n for n in archive.namelist() if "kernelcache" in n.lower()]
        if not candidates:
            notes.append("IPSW contains no kernelcache entry")
            return None
        name = sorted(candidates)[0]
        payload = archive.read(name)
        notes.append(f"Extracted firmware entry: {name}")

    extracted = out_dir / Path(name).name
    extracted.write_bytes(payload)

    if payload[:4] == b"IM4P":
        extracted_payload = out_dir / (Path(name).name + ".payload")
        extracted_payload.write_bytes(payload)
        notes.append(
            "Kernelcache is IM4P-wrapped. Saved the payload to "
            f"{extracted_payload}; decompress it with an external tool "
            "(e.g. ipsw / pyimg4 + LZFSE) and re-run with --kernelcache."
        )
        return None

    notes.append(f"Saved firmware kernelcache to {extracted}")
    return payload


def build_report(args: argparse.Namespace) -> dict[str, Any]:
    notes: list[str] = []
    out_dir = Path(args.out).expanduser().resolve() if args.out else Path.cwd() / "ios-research-output"
    raw = load_kernelcache(args.ipsw, args.kernelcache, out_dir, notes)

    report: dict[str, Any] = {
        "generatedAt": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "tool": "ios_research.py",
        "input": args.ipsw or args.kernelcache,
        "device": args.device,
        "osVersion": args.version,
        "build": args.build,
        "chip": args.chip,
        "notes": notes,
    }

    if raw is None:
        report["status"] = "incomplete"
        report["support"] = assess_support(args.version, args.build)
        return report

    try:
        macho_data = pick_arch(raw, args.arch)
        macho = parse_macho(macho_data)
    except ResearchError as exc:
        report["status"] = "incomplete"
        report["notes"].append(str(exc))
        report["support"] = assess_support(args.version, args.build)
        return report

    report["status"] = "ok"
    report["arch"] = {
        "cputype": _hex(macho["cputype"]),
        "cpusubtype": _hex(macho["cpusubtype"]),
        "name": "arm64e" if macho["cputype"] == CPU_TYPE_ARM64 else "other",
    }
    report["filetype"] = macho["filetype"]
    report["uuid"] = macho["uuid"]
    report["staticBase"] = _hex(macho["staticBase"])
    report["kernelVersion"] = kernel_version_string(macho_data)
    report["segments"] = [
        {
            "name": s["name"],
            "vmaddr": _hex(s["vmaddr"]),
            "vmsize": _hex(s["vmsize"]),
            "fileoff": _hex(s["fileoff"]),
            "filesize": _hex(s["filesize"]),
            "initprot": s["initprot"],
        }
        for s in macho["segments"]
    ]
    report["symbolCount"] = len(macho["symbols"])
    report["interestingSymbols"] = interesting_symbols(macho)
    report["mitigations"] = mitigation_indicators(macho_data)
    report["support"] = assess_support(args.version, args.build)

    if args.xrefs:
        xrefs = []
        for needle in args.xrefs:
            xrefs.append(find_xrefs(macho, macho_data, needle.encode("utf-8")))
        report["xrefs"] = xrefs

    if not report["interestingSymbols"]:
        report["notes"].append(
            "No symbol table entries matched. Stripped kernelcaches require "
            "XPF-style pattern scanning; see docs/JAILBREAK_RESEARCH_METHODOLOGY.md. "
            "Candidate offsets are never fabricated by this tool."
        )

    # Persist the parsed slice for later `compare` runs.
    out_dir.mkdir(parents=True, exist_ok=True)
    cache_path = out_dir / "kernelcache.selected"
    cache_path.write_bytes(macho_data)
    report["selectedSlice"] = str(cache_path)
    return report


def render_markdown(report: dict[str, Any]) -> str:
    lines = ["# iOS research report", ""]
    lines.append(f"- Generated: `{report.get('generatedAt', '')}`")
    lines.append(f"- Input: `{report.get('input', '')}`")
    lines.append(f"- Device: `{report.get('device') or 'unknown'}`")
    lines.append(f"- iOS: `{report.get('osVersion') or 'unknown'}` (build `{report.get('build') or 'unknown'}`)")
    lines.append(f"- Status: **{report.get('status', 'unknown')}**")
    lines.append("")

    if report.get("kernelVersion"):
        lines += ["## Kernel", "", f"`{report['kernelVersion']}`", ""]
    if report.get("staticBase"):
        lines += ["## Layout", "", f"- staticBase: `{report['staticBase']}`", f"- UUID: `{report.get('uuid')}`", ""]

    segments = report.get("segments") or []
    if segments:
        lines += ["| Segment | vmaddr | vmsize | fileoff | initprot |",
                  "|---|---|---|---|---|"]
        for s in segments:
            lines.append(f"| {s['name']} | {s['vmaddr']} | {s['vmsize']} | {s['fileoff']} | {s['initprot']} |")
        lines.append("")

    symbols = report.get("interestingSymbols") or []
    lines += ["## Interesting symbols", ""]
    if symbols:
        lines += ["| Symbol | Address | Offset from staticBase | Confidence |",
                  "|---|---|---|---|"]
        for sym in symbols:
            lines.append(f"| {sym['name']} | {sym['address']} | {sym['offset']} | {sym['confidence']} |")
    else:
        lines.append("No symbol-table matches. Manual XPF/pattern work is required.")
    lines.append("")

    mitigations = report.get("mitigations") or {}
    if mitigations:
        lines += ["## Mitigation indicators", ""]
        for name, info in mitigations.items():
            evidence = ", ".join(info.get("evidence") or []) or "-"
            lines.append(f"- **{name}**: {'detected' if info.get('detected') else 'not detected'} ({evidence})")
        lines.append("")

    support = report.get("support") or {}
    if support:
        lines += ["## Support assessment", "",
                  f"- Supported by current Dopamine: **{support.get('supported')}**",
                  f"- Public exploit chain: **{support.get('publicExploitChain')}**"]
        for note in support.get("notes") or []:
            lines.append(f"- {note}")
        lines.append("")

    xrefs = report.get("xrefs") or []
    if xrefs:
        lines += ["## String xrefs (heuristic)", ""]
        for xref in xrefs:
            lines.append(f"- `{xref['needle']}` — found: {xref.get('found')}, candidates: {len(xref.get('candidates') or [])}")
            lines.append(f"  - {xref.get('note', '')}")
        lines.append("")

    notes = report.get("notes") or []
    if notes:
        lines += ["## Notes", ""]
        for note in notes:
            lines.append(f"- {note}")
        lines.append("")

    lines += ["---", "",
              "Research data only. No exploit code is generated or executed. "
              "Verify every offset manually on your own device."]
    return "\n".join(lines) + "\n"


def cmd_compare(base_path: str, new_path: str) -> int:
    try:
        base = json.loads(Path(base_path).read_text())
        new = json.loads(Path(new_path).read_text())
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    def index(report: dict[str, Any]) -> dict[str, str]:
        return {s["name"]: s["offset"] for s in report.get("interestingSymbols") or []}

    old_symbols, new_symbols = index(base), index(new)
    print("# Offset diff")
    print()
    print(f"- Base: `{base.get('osVersion')}` / `{base.get('build')}` (staticBase `{base.get('staticBase')}`)")
    print(f"- New:  `{new.get('osVersion')}` / `{new.get('build')}` (staticBase `{new.get('staticBase')}`)")
    print()
    print("| Symbol | Base | New | Change |")
    print("|---|---|---|---|")
    for name in sorted(set(old_symbols) | set(new_symbols)):
        before = old_symbols.get(name, "-")
        after = new_symbols.get(name, "-")
        change = "same" if before == after else "CHANGED" if before != "-" and after != "-" else "added/removed"
        print(f"| {name} | {before} | {after} | {change} |")
    print()
    print("Changed offsets must be re-verified before any adaptation. See docs/JAILBREAK_RESEARCH_METHODOLOGY.md")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Offline iOS kernelcache research helper (no exploits generated)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    inspect = sub.add_parser("inspect", help="inspect an IPSW or kernelcache")
    source = inspect.add_mutually_exclusive_group(required=True)
    source.add_argument("--ipsw", help="public IPSW zip")
    source.add_argument("--kernelcache", help="decompressed Mach-O kernelcache")
    inspect.add_argument("--version", help="iOS version, e.g. 27.3")
    inspect.add_argument("--build", help="build number, e.g. 24C5049f")
    inspect.add_argument("--device", help="device model")
    inspect.add_argument("--chip", help=" SoC name")
    inspect.add_argument("--arch", choices=["arm64e", "arm64"], help="fat slice to select")
    inspect.add_argument("--xrefs", nargs="*", default=[], help="strings to find ADRP+ADD xrefs for")
    inspect.add_argument("--out", help="output directory for JSON/Markdown and extracted data")
    inspect.add_argument("--json-only", action="store_true", help="do not write Markdown")

    compare = sub.add_parser("compare", help="compare two inspect reports")
    compare.add_argument("base")
    compare.add_argument("new")

    status = sub.add_parser("status", help="print support assessment for a version")
    status.add_argument("--version", required=True)
    status.add_argument("--build")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "compare":
        return cmd_compare(args.base, args.new)

    if args.command == "status":
        assessment = assess_support(args.version, args.build)
        print(json.dumps(assessment, indent=2, ensure_ascii=False))
        return 0

    try:
        report = build_report(args)
    except (ResearchError, zipfile.BadZipFile, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    out_dir = Path(args.out).expanduser().resolve() if args.out else Path.cwd() / "ios-research-output"
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "report.json"
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    print(f"Wrote {json_path}")

    if not args.json_only:
        md_path = out_dir / "report.md"
        md_path.write_text(render_markdown(report))
        print(f"Wrote {md_path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
