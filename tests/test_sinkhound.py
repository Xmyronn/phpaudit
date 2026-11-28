"""Offline tests: no API key needed. Run with `python tests/test_sinkhound.py` or `pytest`."""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import sinkhound as pa  # noqa: E402

FILES = {
    "view.php": (
        "<?php\n"
        "require_once 'db.php';\n"
        "$id = $_GET['id'];\n"
        '$res = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id);\n'
        'echo "<h1>Hello " . $_GET[\'name\'] . "</h1>";\n'
    ),
    "safe.php": (
        "<?php\n"
        "$id = (int)$_GET['id'];\n"
        '$stmt = $conn->prepare("SELECT * FROM t WHERE id = ?");\n'
        "echo htmlspecialchars($_GET['q']);\n"
    ),
    "admin/page.php": (
        "<?php\n"
        'include $_GET[\'page\'] . ".php";\n'
        "$o = unserialize($_COOKIE['data']);\n"
    ),
    # header-controlled SQLi (X-Forwarded-For concatenated into a query)
    "cart.php": (
        "<?php\n"
        "$ip = isset($_SERVER['HTTP_X_FORWARDED_FOR']) ? $_SERVER['HTTP_X_FORWARDED_FOR'] : $_SERVER['REMOTE_ADDR'];\n"
        "$data = \"where c.client_ip = '\".$ip.\"' \";\n"
        '$get = $conn->query("SELECT * FROM cart c " . $data);\n'
    ),
    "vendor/x/ignored.php": '<?php eval($_POST["x"]);\n',
}


def make_repo() -> Path:
    root = Path(tempfile.mkdtemp())
    for rel, body in FILES.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body)
    return root


GOOD = dict(
    file="view.php", line=4, vuln_class="sqli", severity="critical", confidence="high",
    title="SQLi", source="GET id", data_flow="view.php:3->4",
    evidence='$res = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id);',
    auth_required="none", verification_steps="id=1 OR 1=1",
)


def test_prescan_ranks_and_skips_vendor():
    root = make_repo()
    scan = pa.prescan_repo(root, False, None)
    files = [s["file"] for s in scan]
    assert "vendor/x/ignored.php" not in files
    assert "admin/page.php" in files[:2]
    assert pa.prescan_repo(root, True, None) != scan  # --include-vendor changes the result


def test_prescan_flags_header_sqli():
    root = make_repo()
    cart = next(s for s in pa.prescan_repo(root, False, None) if s["file"] == "cart.php")
    assert cart["has_direct_source"]
    assert any(h["class"] == "sqli" and h["line"] == 4 for h in cart["hits"])


def test_only_filter():
    root = make_repo()
    scan = pa.prescan_repo(root, False, "admin/*")
    assert [s["file"] for s in scan] == ["admin/page.php"]


def test_sandbox_blocks_escape():
    repo = pa.Repo(make_repo())
    for bad in ["../../etc/passwd", "/etc/passwd", "admin/../../x"]:
        try:
            repo.resolve(bad)
        except ValueError:
            continue
        raise AssertionError(f"escape allowed: {bad}")


def test_tools():
    repo = pa.Repo(make_repo())
    assert "mysqli_query" in repo.read_file("view.php")
    assert "mysqli_query" in repo.grep_code(r"mysqli_query")
    assert repo.grep_code("(").startswith("Error: invalid regex")
    assert repo.read_file("view.php", 99).startswith("Error")
    assert "(no matches)" in repo.find_definition("nope")


def test_validation():
    repo = pa.Repo(make_repo())
    assert pa.validate_finding(repo, GOOD)[0]
    assert not pa.validate_finding(repo, dict(GOOD, evidence="made_up($x);"))[0]
    assert not pa.validate_finding(repo, dict(GOOD, line=999))[0]
    assert not pa.validate_finding(repo, dict(GOOD, file="../x.php"))[0]
    assert not pa.validate_finding(repo, dict(GOOD, vuln_class="nope"))[0]
    assert pa.validate_finding(repo, dict(GOOD, evidence="    4| " + GOOD["evidence"]))[0]


def test_symlink_cannot_leak_outside_files():
    outside = Path(tempfile.mkdtemp()) / "secret.txt"
    outside.write_text("TOPSECRET_TOKEN_12345\n")
    root = make_repo()
    (root / "leak.php").symlink_to(outside)
    repo = pa.Repo(root)
    assert "TOPSECRET" not in repo.grep_code("TOPSECRET")
    assert "leak.php" not in repo.list_files()
    assert "leak.php" not in [s["file"] for s in pa.prescan_repo(root, False, None)]
    try:
        repo.read_file("leak.php")
        raise AssertionError("read_file followed a symlink outside the repo")
    except ValueError:
        pass


class _B:
    def __init__(self, **k):
        self.__dict__.update(k)


def _tu(i, name, **inp):
    return _B(type="tool_use", id=f"t{i}", name=name, input=inp)


class _FakeClient:
    """Scripted model: reads, submits a hallucinated finding (rejected), a real one, a duplicate, finishes."""

    def __init__(self):
        self.messages = self
        self.n = {}
        self.script = {
            "view.php": [
                [_tu(1, "read_file", path="view.php")],
                [_tu(2, "report_finding", **dict(GOOD, evidence="made_up_function($x);"))],
                [_tu(3, "report_finding", **GOOD)],
                [_tu(4, "report_finding", **GOOD)],
                [_tu(5, "nonexistent_tool")],
                [_tu(6, "finish", summary="done")],
            ],
        }

    def create(self, **kw):
        head = kw["messages"][0]["content"].split("\n")[0]
        f = next((k for k in ["view.php", "admin/page.php", "safe.php", "cart.php"] if k in head), "?")
        n = self.n.get(f, 0)
        self.n[f] = n + 1
        steps = self.script.get(f, [[_B(type="text", text="nothing")]])
        content = steps[min(n, len(steps) - 1)]
        if f == "view.php" and n == 2:
            last = kw["messages"][-1]["content"][0]
            assert last["is_error"] and last["content"].startswith("REJECTED")
        tool = any(b.type == "tool_use" for b in content)
        return _B(content=content, stop_reason="tool_use" if tool else "end_turn",
                  usage=_B(input_tokens=100, output_tokens=10))


def test_full_loop_with_fake_model():
    root = make_repo()
    out = tempfile.mkdtemp()
    assert pa.main([str(root), "--out", out, "--min-score", "1"], client=_FakeClient()) == 0
    rep = json.load(open(f"{out}/audit_report.json"))
    assert len(rep["findings"]) == 1
    assert rep["meta"]["rejected_submissions"] == 1
    assert "view.php:4" in open(f"{out}/audit_report.md").read()


def test_dry_run_needs_no_key():
    root = make_repo()
    out = tempfile.mkdtemp()
    assert pa.main([str(root), "--out", out, "--dry-run"]) == 0
    assert (Path(out) / "audit_report.md").exists()


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print("ok  ", t.__name__)
    print(f"{len(tests)} tests passed")
