#!/usr/bin/env python3
"""Package a completed live run without API keys or unrelated files."""
import argparse
import json
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("run_directory", type=Path)
parser.add_argument("--output", type=Path, default=ROOT / "submission_final.zip")
args = parser.parse_args()
run = args.run_directory.resolve()
try:
    result = json.loads((run / "results.json").read_text(encoding="utf-8"))
    from osint_platform import TOOLS
    from free_osint import FREE_TOOLS
    rows = result.get("results", [])
    expected_tools = set(FREE_TOOLS) if result.get('mode') == 'free' else set(TOOLS)
    all_tools_present = {r.get("tool") for r in rows} == expected_tools
    all_rows_ok = bool(rows) and all(r.get("status") == "OK" for r in rows)
    completed = (result.get('mode') == 'free' and result.get('data_collection_complete')) or (result.get('mode') == 'live' and result.get('api_requirement_met'))
    if not completed or not all_tools_present or not all_rows_ok:
        parser.error("Run is incomplete or synthetic. All five configured sources must return live results first.")
    files = [ROOT / name for name in ("osint_platform.py", "free_osint.py", "expanded_osint.py", "demo_fixtures.py", "prepare_submission.py",
             "README.txt", "API_KEYS_GUIDE.html", "PROJECT_REPORT.txt", ".env.example", "RUN_WINDOWS.bat")]
    files += list((ROOT / "tests").glob("test_*.py"))
    files += [run / name for name in ("comparison.xlsx", "results.json", "report.html")]
    if (run / 'report.txt').is_file():files.append(run / 'report.txt')
    if (run / 'extension_results.json').is_file():files.append(run / 'extension_results.json')
    if (ROOT / 'SOURCES.html').is_file():files.append(ROOT / 'SOURCES.html')
    for path in files:
        if not path.is_file():
            parser.error(f"Missing required file: {path.name}")
    # Defend against accidentally replacing a source or evidence file.
    output = args.output.resolve()
    if output in [p.resolve() for p in files] or output.suffix.lower() != ".zip":
        parser.error("Choose a new .zip output path.")
    # A second secret check covers any manually modified evidence.
    from osint_platform import load_keys, redact
    keys = load_keys(ROOT / ".env")
    normalized = json.dumps(result, ensure_ascii=False, sort_keys=True)
    sanitized = json.dumps(redact(result, keys.values()), ensure_ascii=False, sort_keys=True)
    if normalized != sanitized:
        parser.error("Evidence contains credentials. Regenerate it with osint_platform.py.")
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in files:
            if path.parent == run:
                relative = Path("results") / path.name
            else:
                relative = path.relative_to(ROOT)
            archive.write(path, "OSINT_Task_1/" + relative.as_posix())
    print(f"Created {output}. The .env file was excluded.")
except (OSError, ValueError) as exc:
    parser.error(str(exc))
