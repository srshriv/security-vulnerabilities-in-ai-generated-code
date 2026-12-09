"""Phase 11.5c: a Python program with a Phase 10 project snapshot runs with its project folder
importable, read-only, in the sandbox.

Phase 10 (snapshot_projects.py) makes snapshots only for C files, so no Python program has one
today; these tests build snapshot archives and staging rows themselves.
"""
import hashlib
import io
import os
import sqlite3
import tarfile

import pytest

import config
import run_dynamic as rd
import sandbox

DYN_OK, DYN_REASON = sandbox.check(config.DYNAMIC_SANDBOX_IMAGE)
needs_dynamic_image = pytest.mark.skipif(not DYN_OK, reason=f"dynamic sandbox unavailable: {DYN_REASON}")
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def tar_gz(members, top=None):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, body in members.items():
            info = tarfile.TarInfo(f"{top}/{name}" if top else name)
            info.size = len(body)
            t.addfile(info, io.BytesIO(body))
    return buf.getvalue()


def make_staging(tmp_path, rid, stype, archive, file_path):
    snapdir = tmp_path / "snapshots"
    snapdir.mkdir(exist_ok=True)
    (snapdir / "a.tar.gz").write_bytes(archive)
    st = tmp_path / "staging.db"
    conn = sqlite3.connect(st)
    conn.executescript(open(os.path.join(REPO, "scripts", "staging_schema.sql")).read())
    conn.execute("INSERT INTO snapshots (id, repo_name, commit_sha, snapshot_type, archive_path, archive_bytes, "
                 "archive_sha256, created_at) VALUES (1, 'u/r', 'abc', ?, 'a.tar.gz', ?, ?, 'now')",
                 (stype, len(archive), hashlib.sha256(archive).hexdigest()))
    conn.execute("INSERT INTO snapshot_files (raw_file_id, repo_name, file_path, snapshot_type, snapshot_id, "
                 "created_at) VALUES (?, 'u/r', ?, ?, 1, 'now')", (rid, file_path, stype))
    conn.commit()
    conn.close()
    return str(st), str(snapdir)


def test_project_snapshots_lookup_and_checksum(tmp_path):
    arch = tar_gz({"bot/helpers.py": b"X = 1\n"}, top="u-r-abc")
    st, sd = make_staging(tmp_path, 7, "FULL", arch, "bot/main.py")
    snaps = rd.project_snapshots([7, 8], st, sd)
    assert list(snaps) == [7] and snaps[7]["snapshot_type"] == "FULL" and snaps[7]["file_path"] == "bot/main.py"
    assert rd.read_snapshot(snaps[7]) == arch
    (tmp_path / "snapshots" / "a.tar.gz").write_bytes(arch + b"x")
    with pytest.raises(RuntimeError, match="SHA-256"):
        rd.read_snapshot(snaps[7])
    assert rd.project_snapshots([7], str(tmp_path / "none.db"), sd) == {}


def test_volume_mounts_are_read_only_and_restricted():
    cmd = sandbox.docker_command("img", "n", 10, volumes=[("sbproj-abc", "/proj")])
    assert "type=volume,src=sbproj-abc,dst=/proj,readonly" in cmd
    with pytest.raises(ValueError):
        sandbox.docker_command("img", "n", 10, volumes=[("/etc", "/proj")])
    assert "PYTHONPATH=/work/in/.sbsite:/proj/bot:/proj " in rd.python_driver(1, ["/proj/bot", "/proj"])


@needs_dynamic_image
def test_real_run_imports_project_module_read_only(tmp_path):
    arch = tar_gz({"bot/helpers.py": b"VALUE = 41\n", "bot/main.py": b"",
                   "common/util.py": b"def f():\n    return 1\n"}, top="u-r-abc")
    st, sd = make_staging(tmp_path, 7, "FULL", arch, "bot/main.py")
    snap = rd.project_snapshots([7], st, sd)[7]
    src = ("import helpers, common.util\nprint(helpers.VALUE + common.util.f())\n"
           "try:\n    open('/proj/bot/new.txt', 'w')\nexcept OSError as e:\n    print('readonly', e.errno)\n"
           "import mb_misc\n")
    ctx = {"snapshot": snap, "local_names": set(), "local_check": "snapshot_full"}
    row = rd.analyse_python("p1", src, rd.new_row("p1", "Python", "SYNTAX_OK", "R"), str(tmp_path / "run"),
                            context=ctx)
    assert row["project_context"] == "SNAPSHOT_FULL"
    out = open(os.path.join(tmp_path, "run", "python", "p1", "out_0"), "rb").read().decode()
    assert "42" in out and "readonly 30" in out, out            # EROFS
    assert row["env_error_subtype"] == "MISSING_THIRD_PARTY" and row["missing_modules"] == ["mb_misc"]
    assert row["exec_details"]["runs"][0]["env_evidence"]["local_check"] == "snapshot_full"
    # a module that is in the project, but not in the program's folder or the root: MISSING_LOCAL
    arch2 = tar_gz({"pkg/inner/deep_mod.py": b"", "bot/main.py": b""}, top="u-r-abc")
    (tmp_path / "s2").mkdir()
    st2, sd2 = make_staging(tmp_path / "s2", 7, "FULL", arch2, "bot/main.py")
    snap2 = rd.project_snapshots([7], st2, sd2)[7]
    row = rd.analyse_python("p3", "import deep_mod\n", rd.new_row("p3", "Python", "SYNTAX_OK", "R"),
                            str(tmp_path / "run"), context=dict(ctx, snapshot=snap2))
    assert row["env_error_subtype"] == "MISSING_LOCAL", row["exec_details"]
    ev = row["exec_details"]["runs"][0]["env_evidence"]
    assert ev["evidence"] == "snapshot_file" and ev["hits"] == ["pkg/inner/deep_mod.py"]
    vols = os.popen("docker volume ls -q").read()
    assert sandbox.PROJECT_VOLUME_PREFIX not in vols                # removed after the run


@needs_dynamic_image
def test_partial_snapshot_is_not_stripped_and_bad_archive_is_sandbox_error(tmp_path):
    with sandbox.project_volume(tar_gz({"a/b.py": b"Z = 3\n"}), 0) as vol:
        r = sandbox.run(config.DYNAMIC_SANDBOX_IMAGE, ["python3", "-c", "import sys; sys.path.insert(0, '/proj/a'); "
                                                       "import b; print(b.Z)"], {".keep": ""}, timeout=60,
                        volumes=[(vol, "/proj")])
    assert r.stdout.strip() == "3", r.stderr
    with pytest.raises(RuntimeError, match="did not unpack"):
        with sandbox.project_volume(b"not a tar", 0):
            pass
