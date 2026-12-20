"""Laboratory fixtures for the research engine: vulnerable and clean pairs."""
from pathlib import Path

from apex.research.runner import run_research

LAB = Path(__file__).resolve().parents[1] / "apex" / "lab" / "fixtures" / "research"


def _candidates(path):
    return run_research([str(path)], advisories=[])


def test_vulnerable_lab_fixtures_are_detected():
    run = _candidates(LAB / "vuln")
    assert not run.errors
    assert len(run.candidates) == 5
    langs = {c.to_dict()["hypothesis"]["language"] for c in run.candidates}
    assert {"python", "javascript", "php"} <= langs
    contexts = {c.to_dict()["hypothesis"]["context"] for c in run.candidates}
    assert {"sql", "exec", "html"} <= contexts
    for c in run.candidates:
        d = c.to_dict()
        assert d["rule_id"].startswith("RES-")
        assert d["outcome"] == "potential_security_weakness"
        assert d["verified"] is False


def test_clean_lab_fixtures_produce_no_candidates():
    assert _candidates(LAB / "clean").candidates == []


def test_parameterized_python_query_is_not_a_candidate(tmp_path):
    (tmp_path / "safe.py").write_text(
        "from flask import request\n"
        "def lookup(db):\n"
        "    term = request.args.get('q')\n"
        "    return db.execute('SELECT * FROM t WHERE name = ?', (term,))\n"
    )
    assert _candidates(tmp_path).candidates == []


def test_interpolated_python_query_is_a_candidate(tmp_path):
    (tmp_path / "unsafe.py").write_text(
        "from flask import request\n"
        "def lookup(db):\n"
        "    term = request.args.get('q')\n"
        "    return db.execute(f'SELECT * FROM t WHERE name = {term}')\n"
    )
    cands = _candidates(tmp_path).candidates
    assert len(cands) == 1
    assert cands[0].to_dict()["hypothesis"]["context"] == "sql"


def test_research_cli_reports_candidates():
    from typer.testing import CliRunner
    from apex.cli import app as cli_app

    result = CliRunner().invoke(cli_app, ["research", str(LAB / "vuln")])
    assert result.exit_code == 0, result.output
    assert "research candidates" in result.output
    assert "confirmed vulnerabilities" in result.output


def test_inline_js_route_callback_is_analyzed(tmp_path):
    (tmp_path / "app.js").write_text(
        "const app = require('express')();\n"
        "app.get('/run', (req, res) => {\n"
        "  const command = req.query.cmd;\n"
        "  exec('convert ' + command);\n"
        "});\n"
    )
    cands = _candidates(tmp_path).candidates
    assert len(cands) == 1
    assert cands[0].to_dict()["hypothesis"]["context"] == "exec"


def test_parameterized_javascript_query_is_not_a_candidate(tmp_path):
    (tmp_path / "app.js").write_text(
        "function lookup(req, res, db) {\n"
        "  const term = req.query.q;\n"
        "  db.query('SELECT * FROM t WHERE name = ?', [term]);\n"
        "}\n"
    )
    assert _candidates(tmp_path).candidates == []


def test_interpolated_javascript_query_is_a_candidate(tmp_path):
    (tmp_path / "app.js").write_text(
        "function lookup(req, res, db) {\n"
        "  const term = req.query.q;\n"
        "  db.query(`SELECT * FROM t WHERE name = '${term}'`);\n"
        "}\n"
    )
    cands = _candidates(tmp_path).candidates
    assert len(cands) == 1
    assert cands[0].to_dict()["hypothesis"]["context"] == "sql"


def test_subprocess_list_arguments_are_not_command_execution(tmp_path):
    path = tmp_path / "run.py"
    path.write_text(
        "import subprocess\n"
        "from flask import request\n"
        "def run():\n"
        "    name = request.args.get('name')\n"
        "    subprocess.run(['ls', name])\n"
    )
    assert _candidates(tmp_path).candidates == []
    path.write_text(
        "import subprocess\n"
        "from flask import request\n"
        "def run():\n"
        "    name = request.args.get('name')\n"
        "    subprocess.run(['sh', '-c', name])\n"
    )
    cands = _candidates(tmp_path).candidates
    assert len(cands) == 1
    assert cands[0].to_dict()["hypothesis"]["context"] == "exec"
