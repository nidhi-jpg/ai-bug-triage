# ai-bug-triage

[![CI](https://github.com/nidhi-jpg/ai-bug-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/nidhi-jpg/ai-bug-triage/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.10%E2%80%933.13-3776AB) ![Claude API](https://img.shields.io/badge/LLM-Claude%20API-d97757)

Sorts incoming bug reports by **severity**, **component** and **security impact** using the Claude API, so the
most dangerous bugs reach a maintainer first. It's built for the job of a distro package maintainer
deciding which bugs to fix first.

```
$ python triage.py sample_bugs.json
TODO: paste the output of your first live run here
```

## Why not just keywords?
`--offline` runs a keyword baseline. On the sample data it ranks the **LDAP auth bypass as LOW**, because the
report never uses the word "bypass":

```
$ python triage.py sample_bugs.json --offline
CRITICAL #106   rsync        rsync: files truncated when destination disk fills during --inplace
HIGH     #101   cjson        cjson: segfault in cJSON_InsertItemInArray with NULL item [SECURITY]
LOW      #102   docs         docs: typo in cjson README example
LOW      #103   httpd        httpd: mod_auth accepts empty password when LDAP is unreachable
LOW      #104   logrotate    logrotate: rotated files lose group permissions
LOW      #105   unknown      URGENT!!! installer progress bar shows 101%
```
The model reads what the bug *does*. It should also ignore the shouting in #105.

## Design
- **Structured output by forced tool use.** Each request sets `tool_choice` to a `record_triage` tool with a JSON
  schema (`severity` enum, `component`, `is_security`, `rationale`). Answers come back schema-valid, with no
  free-text parsing.
- **A rubric in the system prompt** defines critical, high, medium and low in concrete terms (RCE or data loss,
  memory-safety bug reachable from input, and so on) and says to judge by technical content, not tone.
- **Defensive handling.** An out-of-range severity falls back to `medium`. An API error on one report falls back
  to the offline baseline for that report, so a batch never dies halfway.
- **Sorting.** Results are ordered by severity, then security impact, then id.
- **Cost.** It defaults to a small, fast model. Override with `--model` or `CLAUDE_MODEL`.

## Usage
```bash
pip install -r requirements.txt
export ANTHROPIC_API_KEY=...
python triage.py sample_bugs.json                       # table
python triage.py bugs.csv --format csv -o triaged.csv   # CSV in, CSV out
python triage.py bugs.json --format json                # JSON for other tools
python triage.py sample_bugs.json --offline             # no API key needed
```
Input is a JSON list or CSV with `id`, `title`, `body` (or `description`).

## Tests
```bash
pytest -q
```
The tests use a fake client, so CI needs no API key. They check that the tool call is forced, that responses are
parsed and clamped, the baseline rules, the sort order, and the CLI behaviour.

---
Part of a DevOps portfolio. See also [cjson-cve-backport](https://github.com/nidhi-jpg/cjson-cve-backport)
(sample bug #101 is the CVE fixed there) and [logcount](https://github.com/nidhi-jpg/logcount).
