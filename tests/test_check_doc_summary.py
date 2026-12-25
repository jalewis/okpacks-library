"""`scripts/check_doc_summary.py` — a cockpit summary box must match the lanes that fill it.

The defect this guards: okcti's "Weekly brief" box rendered "Summary section unavailable" for the
2026-11-30 brief. okpack-threat-actors' weekly lane wrote numbered `## 1.` items and no summary
heading, its box asked for `Themes at a glance` (a heading only okpack-threat-landscape's weekly
prompt requires), and both lanes wrote `briefings/weekly-<date>.md` into one composed vault.
Each fixture below reproduces one of those shapes in miniature.
"""
from __future__ import annotations

import importlib.util
import json
import pathlib

import yaml

REPO = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "check_doc_summary.py"

LANDSCAPE = ('Write the brief to "briefings/weekly-<YYYY-MM-DD>.md". Immediately below the H1, '
             "add a `## Themes at a glance` section of 3-5 terse bullets.")
ACTORS_OLD = ('file_read on wiki/HOT.md. Then write the brief to path "briefings/weekly-<YYYY-MM-DD>.md" '
              "covering the 4-6 most significant developments, each 2-3 sentences.")
ACTORS_NEW = ACTORS_OLD.replace("briefings/weekly-", "briefings/threat-actors-weekly-")


def load_module():
    spec = importlib.util.spec_from_file_location("check_doc_summary", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


M = load_module()


def box(glob: str, section=None, **extra) -> dict:
    out = {"title": f"Box {glob}", "view": "doc-summary", "dir": "briefings", "glob": glob, **extra}
    if section is not None:
        out["section"] = section
    return out


def make_pack(root: pathlib.Path, boxes: list[dict], domain: dict[str, str] | None = None,
              templates: dict | None = None, meta: dict | None = None,
              wrap_jobs: bool = False) -> pathlib.Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "schema.yaml").write_text(yaml.safe_dump(
        {"cockpit": {"tab_defs": {"overview": {"boxes": boxes}}}}), encoding="utf-8")
    (root / "crons").mkdir(exist_ok=True)
    jobs = [{"name": n, "prompt": p} for n, p in (domain or {}).items()]
    (root / "crons" / "domain-crons.json").write_text(
        json.dumps({"jobs": jobs} if wrap_jobs else jobs), encoding="utf-8")
    if templates is not None:
        (root / "crons" / "engine-template-prompts.json").write_text(
            json.dumps(templates), encoding="utf-8")
    if meta is not None:
        (root / "pack.yaml").write_text(yaml.safe_dump(meta), encoding="utf-8")
    return root


# --- R1: a section box needs every writer to require one of its headings --------------------

def test_lane_without_the_box_heading_is_reported(tmp_path):
    """The 2026-11-30 shape: numbered developments, no summary heading, box asks for one."""
    pack = make_pack(tmp_path / "p", [box("weekly-*", "Themes at a glance")], {"weekly": ACTORS_OLD})
    findings = M.check_target(pack)
    assert len(findings) == 1
    assert "'weekly'" in findings[0] and "Summary section unavailable" in findings[0]


def test_lane_requiring_any_listed_heading_passes_case_insensitively(tmp_path):
    prompt = LANDSCAPE.replace("Themes at a glance", "THEMES AT A GLANCE")
    pack = make_pack(tmp_path / "p", [box("weekly-*", ["Executive summary", "Themes at a glance"])],
                     {"weekly": prompt})
    assert M.check_target(pack) == []


def test_heading_must_be_whole_not_a_prefix(tmp_path):
    prompt = 'Write "briefings/weekly-<date>.md" with a ## Summary of changes section.'
    pack = make_pack(tmp_path / "p", [box("weekly-*", "Summary")], {"weekly": prompt})
    assert M.check_target(pack) == []
    prompt = 'Write "briefings/weekly-<date>.md" with a ## Summarys section.'
    pack = make_pack(tmp_path / "q", [box("weekly-*", "Summary")], {"weekly": prompt})
    assert len(M.check_target(pack)) == 1


def test_blank_section_is_treated_as_no_section(tmp_path):
    pack = make_pack(tmp_path / "p", [box("weekly-*", ["", "  "])], {"weekly": ACTORS_OLD})
    assert M.check_target(pack) == []


# --- R2: every box has a writer ---------------------------------------------------------------

def test_box_nobody_writes_is_reported(tmp_path):
    pack = make_pack(tmp_path / "p", [box("threat-actors-weekly-*", max_sections=2)],
                     {"weekly": ACTORS_OLD})
    findings = M.check_target(pack)
    assert len(findings) == 1 and "can never fill" in findings[0]


def test_renamed_lane_fills_its_own_box(tmp_path):
    pack = make_pack(tmp_path / "p", [box("threat-actors-weekly-*", max_sections=2)],
                     {"weekly": ACTORS_NEW})
    assert M.check_target(pack) == []


def test_glob_with_md_suffix_and_nested_boxes(tmp_path):
    nested = {"row": [box("daily-*.md", max_sections=2)]}
    pack = make_pack(tmp_path / "p", [nested], templates={"daily-brief": {
        "prompt": "create_entity to briefings/daily-<YYYY-MM-DD>.md"}})
    assert M.check_target(pack) == []


# --- R3: no shared filename -----------------------------------------------------------------

def test_two_lanes_writing_one_template_are_reported(tmp_path):
    pack = make_pack(tmp_path / "p", [box("weekly-*", "Themes at a glance")],
                     {"a": LANDSCAPE, "b": LANDSCAPE.replace("YYYY-MM-DD", "date")})
    findings = M.check_target(pack)
    assert len(findings) == 1 and "['a', 'b']" in findings[0] and "weekly-<>.md" in findings[0]


def test_shared_read_outside_box_namespaces_is_not_a_collision(tmp_path):
    """Both prompts name wiki/HOT.md; that is a read, and HOT.md is outside every box dir."""
    pack = make_pack(tmp_path / "p", [box("weekly-*", "Themes at a glance"),
                                      box("threat-actors-weekly-*")],
                     {"landscape": "file_read wiki/HOT.md. " + LANDSCAPE, "actors": ACTORS_NEW},
                     wrap_jobs=True)
    assert M.check_target(pack) == []


# --- bundles ----------------------------------------------------------------------------------

def _bundle(tmp_path, host_boxes, host_domain, member_domain, host_tpl=None, member_tpl=None):
    lib = tmp_path / "packs"
    make_pack(lib / "host", host_boxes, host_domain, host_tpl, {"name": "host"})
    make_pack(lib / "member", [], member_domain, member_tpl, {"name": "member"})
    bundle = lib / "bundle"
    bundle.mkdir()
    (bundle / "pack.yaml").write_text(yaml.safe_dump(
        {"name": "bundle", "kind": "bundle", "bundle": {"host": "host", "compose": ["member"]}}),
        encoding="utf-8")
    return lib, bundle


def test_bundle_reports_collision_across_members(tmp_path):
    """The composed okpack-cti shape: host and guest weekly lanes share one filename."""
    lib, bundle = _bundle(tmp_path, [box("weekly-*", "Themes at a glance")],
                          {"actors-weekly": ACTORS_OLD}, {"landscape-weekly": LANDSCAPE})
    findings = M.check_target(bundle)
    assert any("actors-weekly" in f and "Summary section unavailable" in f for f in findings)
    assert any("['actors-weekly', 'landscape-weekly']" in f for f in findings)
    assert M.main([str(lib)]) == 1


def test_bundle_after_the_split_is_clean(tmp_path):
    lib, bundle = _bundle(tmp_path, [box("threat-actors-weekly-*", max_sections=2)],
                          {"actors-weekly": ACTORS_NEW}, {"landscape-weekly": LANDSCAPE})
    assert M.check_target(bundle) == []
    assert M.main([str(lib)]) == 0


def test_host_box_only_a_guest_fills_is_empty_standalone(tmp_path):
    """A host pack also deploys alone, so its own boxes must be filled by its own lanes: a box
    for the guest's brief belongs in the composed deployment's schema, not the host pack's."""
    lib, bundle = _bundle(tmp_path, [box("weekly-*", "Themes at a glance"),
                                     box("threat-actors-weekly-*", max_sections=2)],
                          {"actors-weekly": ACTORS_NEW}, {"landscape-weekly": LANDSCAPE})
    assert M.check_target(bundle) == []
    findings = M.check_target(lib / "host")
    assert len(findings) == 1 and "can never fill" in findings[0]


def test_bundle_host_engine_template_prompt_wins(tmp_path):
    """install-domain keeps ONE engine-template prompt and the host's wins; a member's prompt
    for the same lane must not replace it, but does fill a lane the host never drives."""
    host_tpl = {"daily-brief": "create_entity to briefings/daily-<YYYY-MM-DD>.md"}
    member_tpl = {"daily-brief": "create_entity to briefings/<YYYY-MM-DD>.md",
                  "weekly-tpl": "write briefings/digest-<YYYY-MM-DD>.md"}
    _lib, bundle = _bundle(tmp_path, [box("daily-*", max_sections=2), box("digest-*")],
                           {}, {}, host_tpl, member_tpl)
    assert M.check_target(bundle) == []


# --- loading and the CLI ----------------------------------------------------------------------

def test_loaders_tolerate_missing_and_odd_inputs(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    assert M.load_boxes(empty) == [] and M.load_lanes(empty) == {} and M.pack_kind(empty) == {}
    (empty / "schema.yaml").write_text("", encoding="utf-8")
    assert M.load_boxes(empty) == []
    pack = make_pack(tmp_path / "p", [], {"x": "p"}, templates={"t": {"prompt_file": "f.md"}, "u": 3})
    (pack / "crons" / "domain-crons.json").write_text(
        json.dumps([{"name": "no-prompt"}, "junk", {"name": "ok", "prompt": "p"}]), encoding="utf-8")
    assert M.load_lanes(pack) == {"ok": "p"}
    assert M.box_matches({"glob": "weekly-*"}, "briefings/weekly-<date>.md") is False


def test_cli_usage_and_undetectable(tmp_path, capsys):
    assert M.main([]) == 2
    assert M.main([str(tmp_path)]) == 1
    assert "UNDETECTABLE" in capsys.readouterr().out


def test_cli_reports_findings_for_a_deployment(tmp_path, capsys):
    """A deployment dir (schema.yaml + crons/, no pack.yaml) is checked as one target."""
    dep = make_pack(tmp_path / "dep", [box("weekly-*", ["Themes at a glance", "Executive summary"])],
                    {"actors": ACTORS_OLD, "landscape": LANDSCAPE})
    assert M.main([str(dep)]) == 1
    out = capsys.readouterr().out
    assert "2 finding(s)" in out and "'actors'" in out


def test_library_packs_pass():
    """Acceptance on the real library: every shipped box matches the lanes that fill it."""
    assert M.main([str(REPO / "packs")]) == 0
