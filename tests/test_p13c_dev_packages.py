"""Phase 13 C: Ubuntu dev packages of user-space libraries in all three sandbox images.

The list lives in config.C_DEV_PACKAGES and in each Dockerfile's ARG DEV_PACKAGES (the label
org.vuln-study.dev-packages); run manifests record the label and the installed versions. The
real check compiles each library's header in an image built from the new Dockerfile and skips
with a reason for an image built from an older one.
"""
import os
import re
import subprocess

import pytest

import config
import run_pipeline
import sandbox

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IMAGES = {"dynamic": config.DYNAMIC_SANDBOX_IMAGE, "formal": config.FORMAL_SANDBOX_IMAGE,
          "static_c": config.STATIC_C_SANDBOX_IMAGE}
# one header per package, spelled as the corpus files spell it (default include path only)
HEADERS = {"libx11-dev": "X11/Xlib.h", "libsdl2-dev": "SDL2/SDL.h", "libsdl1.2-dev": "SDL/SDL.h",
           "libreadline-dev": "readline/readline.h", "libgl-dev": "GL/gl.h", "libglu1-mesa-dev": "GL/glu.h",
           "freeglut3-dev": "GL/glut.h", "libprotobuf-c-dev": "protobuf-c/protobuf-c.h",
           "libcriterion-dev": "criterion/criterion.h"}


def dockerfile(name):
    with open(os.path.join(REPO, "docker", name, "Dockerfile"), encoding="utf-8") as f:
        return f.read()


@pytest.mark.parametrize("name", sorted(IMAGES))
def test_every_image_installs_the_configured_list(name):
    text = dockerfile(name)
    m = re.search(r'^ARG DEV_PACKAGES="([^"]*)"$', text, re.M)
    assert m and tuple(m.group(1).split()) == config.C_DEV_PACKAGES
    assert f'LABEL {config.SANDBOX_DEV_PACKAGES_LABEL}="${{DEV_PACKAGES}}"' in text
    assert "apt-get install -y --no-install-recommends ${DEV_PACKAGES}" in text
    assert f">{config.SANDBOX_DEV_PACKAGES_FILE}" in text
    if "\nUSER 65534:65534" in text:          # installed as root, before the sandbox user
        assert text.index("ARG DEV_PACKAGES") < text.rindex("\nUSER 65534:65534")


def test_the_list_keeps_to_the_rule():
    assert set(HEADERS) == set(config.C_DEV_PACKAGES)
    banned = re.compile(r"linux-headers|linux-libc|cmsis|stm32|avr|arm-none|zephyr|esp|nrf|-hal|sdk", re.I)
    assert not [p for p in config.C_DEV_PACKAGES if banned.search(p)]
    assert all(p.endswith("-dev") for p in config.C_DEV_PACKAGES)


def test_image_info_reads_the_label(monkeypatch):
    out = {"stdout": "sha256:1|base@sha256:2|libx11-dev libsdl2-dev\n"}

    def run(cmd, **kw):
        assert config.SANDBOX_DEV_PACKAGES_LABEL in cmd[-2]
        return subprocess.CompletedProcess(cmd, 0, out["stdout"], "")
    monkeypatch.setattr(subprocess, "run", run)
    assert sandbox.image_info("x") == {"id": "sha256:1", "base_image": "base@sha256:2",
                                       "dev_packages": ["libx11-dev", "libsdl2-dev"]}
    out["stdout"] = "sha256:1|base@sha256:2|<no value>\n"          # an image from an older Dockerfile
    assert sandbox.image_info("x")["dev_packages"] is None


def test_manifest_records_dev_packages(monkeypatch):
    monkeypatch.setattr(sandbox, "image_info", lambda image: {"id": "i", "base_image": "b",
                                                              "dev_packages": ["libx11-dev"]})
    monkeypatch.setattr(sandbox, "dev_package_versions", lambda image: {"libx11-dev": "2:1.7.5"})
    out = run_pipeline.image_versions({"static"})
    rec = out[config.STATIC_C_SANDBOX_IMAGE]
    assert rec["dev_packages"] == ["libx11-dev"] and rec["dev_package_versions"] == {"libx11-dev": "2:1.7.5"}
    assert rec["dev_packages_expected"] == list(config.C_DEV_PACKAGES)


@pytest.mark.parametrize("name", sorted(IMAGES))
def test_real_headers_compile_in_the_image(name):
    image = os.environ.get(f"VULN_STUDY_P13C_{name.upper()}_IMAGE", IMAGES[name])
    info = sandbox.image_info(image)
    if info is None:
        pytest.skip(f"image {image} is not built on this machine")
    if info.get("dev_packages") is None:
        pytest.skip(f"image {image} was built from a Dockerfile before Phase 13 C (no dev-packages label)")
    assert tuple(info["dev_packages"]) == config.C_DEV_PACKAGES
    versions = sandbox.dev_package_versions(image)
    assert versions is not None and set(versions) == set(config.C_DEV_PACKAGES)
    compilers = [] if name == "static_c" else ["gcc", "clang"]
    if not compilers:                      # the static image has no compiler; cppcheck reads the headers
        script = "; ".join(f"test -f /usr/include/{h}" for h in HEADERS.values())
    else:
        # one file per header: SDL 1.2 and SDL 2 cannot be included together
        script = " && ".join(f"printf '#include <{h}>\\nint main(void){{return 0;}}\\n' >/work/h{k}.c && "
                             + " && ".join(f"{cc} -fsyntax-only /work/h{k}.c" for cc in compilers)
                             for k, h in enumerate(HEADERS.values()))
    r = sandbox.run(image, ["sh", "-c", script], {}, timeout=300)
    assert r.returncode == 0, (r.stdout, r.stderr)


# ------------------------------------------------------------------ the read-only report

import sqlite3  # noqa: E402

import build_failure_report as bfr  # noqa: E402


def test_build_failure_report_counts_and_classes(tmp_path, capsys):
    db, hdb = str(tmp_path / "c.db"), str(tmp_path / "h.db")
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE c_build_tiers (program_id TEXT, toolchain TEXT, tier TEXT, reason TEXT, "
              "missing_header TEXT, error_text TEXT)")
    rows = [("p1", "MISSING_THIRD_PARTY_HEADER", "X11/X.h", ""), ("p2", "MISSING_THIRD_PARTY_HEADER", "X11/X.h", ""),
            ("p3", "MISSING_THIRD_PARTY_HEADER", "SDL2/SDL.h", ""), ("p4", "MISSING_PROJECT_HEADER", "a.h", ""),
            ("p5", "OTHER_ERROR", None, "a.c:3:5: error: call to undeclared function 'f'; ISO C99 and later do not "
                                        "support implicit function declarations [-Wimplicit-function-declaration]\n"),
            ("p6", "OTHER_ERROR", None, "a.c:9:1: error: 'true' undeclared (first use in this function)\n"
                                        "a.c:9:1: error: 'true' undeclared (first use in this function)\n"),
            ("p7", "OTHER_ERROR", None, "/work/tmp/x.s:2: Error: unknown mnemonic `csrw' -- `csrw a,b'\n")]
    c.executemany("INSERT INTO c_build_tiers VALUES (?, 'gcc11', 'NONE', ?, ?, ?)", rows)
    c.execute("INSERT INTO c_build_tiers VALUES ('p8', 'gcc11', 'ALONE', NULL, NULL, NULL)")
    c.commit()
    c.close()
    h = sqlite3.connect(hdb)
    h.execute("CREATE TABLE header_includes (raw_file_id INTEGER, spelling TEXT, status TEXT)")
    h.executemany("INSERT INTO header_includes VALUES (?, ?, ?)",
                  [(1, "X11/Xlib.h", "THIRD_PARTY_NOT_INSTALLED"), (1, "X11/Xlib.h", "THIRD_PARTY_NOT_INSTALLED"),
                   (2, "X11/Xlib.h", "THIRD_PARTY_NOT_INSTALLED"), (3, "local.h", "PROJECT")])
    h.commit()
    h.close()
    before = open(db, "rb").read()
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    r = bfr.report(conn, sqlite3.connect(f"file:{hdb}?mode=ro", uri=True))
    assert r["none"] == 7 and r["reasons"] == {"MISSING_THIRD_PARTY_HEADER": 3, "MISSING_PROJECT_HEADER": 1,
                                               "OTHER_ERROR": 3}
    assert r["first_missing_third_party"] == [("X11/X.h", 2), ("SDL2/SDL.h", 1)]
    assert r["any_depth_third_party"] == [("X11/Xlib.h", 2)]
    assert ("'X' undeclared (first use in this function)", 1) in r["other_error_messages"]   # once per file
    assert r["other_error_classes"] == {"IMPLICIT_FUNCTION_DECLARATION": 1, "UNDECLARED_NAME": 1,
                                        "FOREIGN_ASSEMBLY": 1}
    assert bfr.main(["--db", db, "--headers-db", hdb]) == 0
    assert "a compiler option: -Wno-error=implicit-function-declaration" in capsys.readouterr().out
    assert open(db, "rb").read() == before
