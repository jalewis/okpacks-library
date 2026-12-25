#!/usr/bin/env python3
"""Hold every `doc-summary` cockpit box to the lanes that write the documents it shows.

A `doc-summary` box renders the newest page matching `dir`/`glob`. With `section:` it shows that
heading's body; when the page has none of the listed headings the cockpit falls back to a raw
excerpt marked "Summary section unavailable". Nothing connected the box to the lanes, so the
fallback was the only signal, and it showed up in the cockpit weeks after the drift:

- okpack-threat-actors' weekly box asked for `Themes at a glance`, a heading only
  okpack-threat-landscape's weekly prompt requires. Its own weekly lane never wrote it, so the
  box only rendered cleanly when the OTHER pack's brief happened to be newest.
- Both packs' weekly lanes wrote `briefings/weekly-<date>.md`. In the composed okpack-cti vault
  they shared one box (alternating formats) and, on a shared date, one page.
- Its daily box asked for `Summary`, which the daily-brief prompt never requires.

Three rules, per pack and per bundle (a bundle's host boxes against every member's lanes):

  R1  every lane writing into a `section:` box's dir/glob must require one of its headings as a
      Markdown heading in its prompt (case-insensitive, as the cockpit matches it);
  R2  every `doc-summary` box has at least one writing lane (otherwise the card stays empty);
  R3  no two distinct lanes write the same path template (they overwrite each other's page, and
      one box shows two formats).

A prompt that never names its write path cannot be checked by R1 and does not count for R2.
Usage: check_doc_summary.py <dir>... where <dir> is a pack, a deployment (schema.yaml + crons/),
or a library `packs/` directory. Exit 1 on any finding.
"""
from __future__ import annotations

import fnmatch
import json
import pathlib
import re
import sys

import yaml

_PLACEHOLDER = re.compile(r"<[^<>\s]+>")
_SAMPLE_DATE = "2026-01-05"


def _prompt_text(value) -> str | None:
    """An engine-template prompt is a string or an object carrying `prompt` (cron_pack_split)."""
    if isinstance(value, dict):
        value = value.get("prompt")
    return value if isinstance(value, str) else None


def load_lanes(root: pathlib.Path, *, templates: bool = True) -> dict[str, str]:
    """Lane name -> prompt, from the pack's domain crons and (optionally) its engine-template
    prompt overrides."""
    lanes: dict[str, str] = {}
    domain = root / "crons" / "domain-crons.json"
    if domain.is_file():
        doc = json.loads(domain.read_text(encoding="utf-8"))
        jobs = doc.get("jobs", []) if isinstance(doc, dict) else doc
        for job in jobs:
            if isinstance(job, dict) and job.get("name") and isinstance(job.get("prompt"), str):
                lanes[str(job["name"])] = job["prompt"]
    template = root / "crons" / "engine-template-prompts.json"
    if templates and template.is_file():
        for name, value in json.loads(template.read_text(encoding="utf-8")).items():
            prompt = _prompt_text(value)
            if prompt is not None:
                lanes[str(name)] = prompt
    return lanes


def doc_summary_boxes(node, where: str = "cockpit"):
    """Yield (location, box) for every doc-summary box anywhere under the cockpit config."""
    if isinstance(node, dict):
        if node.get("view") == "doc-summary":
            yield where, node
            return
        for key, value in node.items():
            yield from doc_summary_boxes(value, f"{where}.{key}")
    elif isinstance(node, list):
        for i, value in enumerate(node):
            yield from doc_summary_boxes(value, f"{where}[{i}]")


def load_boxes(root: pathlib.Path) -> list[tuple[str, dict]]:
    schema = root / "schema.yaml"
    if not schema.is_file():
        return []
    doc = yaml.safe_load(schema.read_text(encoding="utf-8")) or {}
    return list(doc_summary_boxes(doc.get("cockpit") or {}))


def write_paths(prompt: str, namespace: str) -> set[str]:
    """Path templates under `namespace` that a prompt names, e.g. briefings/weekly-<YYYY-MM-DD>.md."""
    rx = re.compile(r"(?<![\w/.-])" + re.escape(namespace) + r"/[^\s\"'`()\[\]]+?\.md")
    return set(rx.findall(prompt))


def box_matches(box: dict, template: str) -> bool:
    """Would a page written at `template` be a candidate for this box (cockpit _latest_doc)?"""
    directory = str(box.get("dir") or "").strip("/")
    pattern = str(box.get("glob") or "*.md")
    if not pattern.endswith(".md"):
        pattern += ".md"
    if not directory or not template.startswith(directory + "/"):
        return False
    name = _PLACEHOLDER.sub(_SAMPLE_DATE, template).rsplit("/", 1)[-1]
    return fnmatch.fnmatchcase(name, pattern)


def requires_heading(prompt: str, heading: str) -> bool:
    return re.search(r"#{1,6}[ \t]+" + re.escape(heading.strip()) + r"(?![\w])",
                     prompt, re.IGNORECASE) is not None


def check(label: str, boxes: list[tuple[str, dict]], lanes: dict[str, str]) -> list[str]:
    findings: list[str] = []
    for where, box in boxes:
        directory = str(box.get("dir") or "").strip("/")
        writers = {lane: prompt for lane, prompt in lanes.items()
                   if any(box_matches(box, p) for p in write_paths(prompt, directory))}
        title = box.get("title") or where
        if not writers:
            findings.append(f"{label}: box {title!r} ({where}) has no lane writing "
                            f"{directory}/{box.get('glob')} — the card can never fill")
            continue
        section = box.get("section")
        headings = [h for h in (section if isinstance(section, list) else [section])
                    if str(h or "").strip()]
        if not headings:
            continue
        for lane, prompt in sorted(writers.items()):
            if not any(requires_heading(prompt, str(h)) for h in headings):
                findings.append(
                    f"{label}: lane {lane!r} writes into box {title!r} but its prompt requires "
                    f"none of {headings} as a heading — the box falls back to "
                    "'Summary section unavailable'")
    # Only the namespaces a box shows: elsewhere a named path is as likely a read (HOT.md) as a write.
    shown = {str(box.get("dir") or "").strip("/") for _where, box in boxes} - {""}
    by_template: dict[str, set[str]] = {}
    for lane, prompt in lanes.items():
        for namespace in shown:
            for template in write_paths(prompt, namespace):
                by_template.setdefault(_PLACEHOLDER.sub("<>", template), set()).add(lane)
    for template, writers in sorted(by_template.items()):
        if len(writers) > 1:
            findings.append(f"{label}: lanes {sorted(writers)} all write {template} — they "
                            "overwrite each other's page; give each lane its own filename")
    return findings


def pack_kind(root: pathlib.Path) -> dict:
    meta = root / "pack.yaml"
    return (yaml.safe_load(meta.read_text(encoding="utf-8")) or {}) if meta.is_file() else {}


def check_target(root: pathlib.Path, library: pathlib.Path | None = None) -> list[str]:
    """A pack or deployment on its own; a bundle as its host's boxes over every member's lanes."""
    meta = pack_kind(root)
    bundle = meta.get("bundle") if meta.get("kind") == "bundle" else None
    if not bundle:
        return check(root.name, load_boxes(root), load_lanes(root))
    # install-domain composes every member's domain lanes onto the host; an engine-template lane
    # carries ONE prompt and the host's wins (coinstall preflight), so members only fill gaps.
    base = library or root.parent
    host = base / str(bundle.get("host"))
    lanes = load_lanes(host)
    for member in bundle.get("compose") or []:
        lanes.update(load_lanes(base / str(member), templates=False))
        for name, prompt in load_lanes(base / str(member)).items():
            lanes.setdefault(name, prompt)
    return check(root.name, load_boxes(host), lanes)


def targets(path: pathlib.Path) -> list[pathlib.Path]:
    if (path / "schema.yaml").is_file() or (path / "pack.yaml").is_file():
        return [path]
    return sorted(p for p in path.iterdir() if (p / "pack.yaml").is_file())


def main(argv: list[str]) -> int:
    if not argv:
        print("usage: check_doc_summary.py <pack | deployment | packs/>...")
        return 2
    findings: list[str] = []
    checked = 0
    for arg in argv:
        for root in targets(pathlib.Path(arg)):
            checked += 1
            findings.extend(check_target(root))
    if not checked:
        print("check_doc_summary: no pack or deployment found — UNDETECTABLE, not a pass")
        return 1
    for finding in findings:
        print(f"  ✗ {finding}")
    print(f"check_doc_summary: {checked} target(s), {len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
