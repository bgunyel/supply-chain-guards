"""Known defects the test suite must catch, one at a time.

Each is (id, file under src/supply_chain_guards/, exact text, replacement).
`scripts/mutate.py` plants each one in a copy of the package, runs the suite,
and fails if the suite still passes. The text must occur exactly once in its
file, so a mutant whose code has moved fails loudly instead of testing
nothing.

Add a row with every fix: the defect the fix removes is the first mutant.
"""

MUTANTS = [
    # --- the verdict ---
    ("unknown-severity-passes", "guarddog_cached.py",
     "        return True\n    return RISK_SEVERITIES.index",
     "        return False\n    return RISK_SEVERITIES.index"),
    ("blocking-threshold-medium", "guarddog_cached.py",
     'BLOCKING_SEVERITY = "high"', 'BLOCKING_SEVERITY = "medium"'),
    ("errors-ignored", "guarddog_cached.py",
     "    if unrun:\n        return INCOMPLETE, unrun",
     "    if False:\n        return INCOMPLETE, unrun"),
    ("risk-name-waiver-ignored", "guarddog_cached.py",
     '        if not ({risk_label(risk), str(risk.get("name") or "")} & waived)',
     "        if not ({risk_label(risk)} & waived)"),
    ("waiver-any-version", "guarddog_cached.py",
     'def waiver_key(name: str, version: str) -> str:\n'
     '    """Waivers deliberately omit the GuardDog version — see module docstring."""\n'
     '    return f"{name}=={version}"',
     'def waiver_key(name: str, version: str) -> str:\n    return name'),

    # --- reading a report ---
    ("missing-errors-is-empty", "guarddog_cached.py",
     "    if not isinstance(report.get(ERRORS_KEY), dict):\n        return _unreadable",
     "    report.setdefault(ERRORS_KEY, {})\n"
     "    if not isinstance(report.get(ERRORS_KEY), dict):\n        return _unreadable"),
    ("missing-risks-is-empty", "guarddog_cached.py",
     '        if not errors:\n            return _unreadable(\n                f"{RISKS_KEY!r}',
     '        if False:\n            return _unreadable(\n                f"{RISKS_KEY!r}'),
    ("exit-code-ignored", "guarddog_cached.py",
     "    if proc.returncode != 0:", "    if False:"),
    ("no-timeout", "guarddog_cached.py",
     "            capture_output=True, text=True, timeout=timeout,\n        )\n    except",
     "            capture_output=True, text=True,\n        )\n    except"),
    ("retry-accepted-on-failure", "guarddog_cached.py",
     '            if not retried["errors"]:', "            if True:"),
    ("report-for-failed-scan", "guarddog_cached.py",
     '    if guarddog_version is not None and not entry["errors"] and report is not None:',
     "    if guarddog_version is not None and report is not None:"),
    ("lowercase-dropped", "guarddog_cached.py",
     "pairs.append((m.group(1).lower(), m.group(2)))",
     "pairs.append((m.group(1), m.group(2)))"),

    # --- the cache and the reports ---
    ("incomplete-cached", "guarddog_cached.py",
     '                if not entry["errors"]:\n                    entries[key] = entry',
     "                if True:\n                    entries[key] = entry"),
    ("no-merge-on-save", "guarddog_cached.py",
     '        for key, entry in load_cache()["entries"].items():\n'
     '            cache["entries"].setdefault(key, entry)',
     "        pass"),
    ("schema-not-checked", "guarddog_cached.py",
     '    if not isinstance(data, dict) or data.get("schema") != CACHE_SCHEMA:\n'
     "        return _empty_cache()",
     "    if not isinstance(data, dict):\n        return _empty_cache()"),
    ("path-not-sanitised", "guarddog_cached.py",
     '    safe = _UNSAFE_IN_FILENAME.sub("_", key)', "    safe = key"),
    ("no-disambiguator", "guarddog_cached.py",
     "    if safe != key:\n        # The", "    if False:\n        # The"),

    # --- the sweep's exit codes ---
    ("unfinished-outranks-failure", "guarddog_cached.py",
     '    if problems:\n        print("\\nNot passed:")',
     '    if problems and not skipped:\n        print("\\nNot passed:")'),
    ("budget-ignored", "guarddog_cached.py",
     "budget is not None and time.monotonic() - started >= budget:",
     "budget is not None and False:"),

    # --- the review ledger ---
    ("ledger-key-from-filename", "guarddog_review.py",
     '            unreadable.append((path, f"no {REPORT_PROVENANCE_KEY}.cache_key"))\n'
     "            continue",
     "            key = path.stem"),
    ("digest-ignores-matches", "guarddog_review.py",
     '            "matched": matched,', '            "matched": [],'),
    ("note-not-required", "guarddog_review.py",
     "    if not note.strip():", "    if False:"),
    ("pending-ignores-digest", "guarddog_review.py",
     'record.get("digest") == report.digest:', "True:"),
    ("blocking-not-first", "guarddog_review.py",
     "    return sorted(out, key=lambda r: (not r.blocking, r.key))",
     "    return sorted(out, key=lambda r: r.key)"),

    # --- the commands ---
    ("lock-not-required", "cli.py",
     "    if not LOCK.is_file():", "    if False:"),
    ("export-not-frozen", "cli.py",
     '"uv", "export", "--frozen", "--no-hashes"', '"uv", "export", "--no-hashes"'),
    ("requirements-in-the-repository", "cli.py",
     'tempfile.TemporaryDirectory(prefix="supply-chain-guards-")',
     'tempfile.TemporaryDirectory(prefix="supply-chain-guards-", dir=".")'),
    ("budget-not-passed-on", "cli.py",
     "        if budget is not None:\n", "        if False:\n"),
    ("verify-ignores-audit", "cli.py",
     "    status = osv()\n    if status != 0:\n        return status\n    return scan(args)",
     "    osv()\n    return scan(args)"),
    ("backup-overwritten", "cli.py",
     "    if BACKUP.exists():\n        say(", "    if False:\n        say("),
    ("lock-not-restored", "cli.py",
     "    finally:\n        if BACKUP.exists():", "    finally:\n        if False:"),
    ("adopted-past-osv", "cli.py",
     "    if osv() != 0:\n        say(\"\", \"✗ Candidate fails OSV",
     "    if osv() and False:\n        say(\"\", \"✗ Candidate fails OSV"),
    ("adopted-past-guarddog", "cli.py",
     "    if status != 0:\n        say(\"\", \"✗ Candidate fails GuardDog",
     "    if False:\n        say(\"\", \"✗ Candidate fails GuardDog"),
    ("adopted-when-unfinished", "cli.py",
     "    if status == guarddog_cached.EXIT_UNFINISHED:\n        say(\"\", \"⏱ Time budget reached before the candidate",
     "    if status == guarddog_cached.EXIT_UNFINISHED:\n        status = 0\n    if False:\n        say(\"\", \"⏱ Time budget reached before the candidate"),
    ("sigterm-not-handled", "cli.py",
     "    previous = signal.signal(signal.SIGTERM, _terminated)",
     "    previous = signal.getsignal(signal.SIGTERM)"),
    ("quarantine-one-day", "cli.py",
     "QUARANTINE = timedelta(days=7)", "QUARANTINE = timedelta(days=1)"),
]

MUTANTS += [
    # --- scan --changed-since ---
    ("changed-since-ignored", "cli.py",
     "        if changed_since is not None and keep_changed(requirements, changed_since) == 0:",
     "        if False:"),
    ("changed-since-names-not-canonical", "cli.py",
     "    changed = [(n, v) for n, v in pins if (canonicalize_name(n), v) not in before]",
     "    changed = [(n, v) for n, v in pins if (n, v) not in before]"),
    ("changed-since-version-ignored", "cli.py",
     "    changed = [(n, v) for n, v in pins if (canonicalize_name(n), v) not in before]",
     "    names = {n for n, _ in before}\n"
     "    changed = [(n, v) for n, v in pins if canonicalize_name(n) not in names]"),
    ("changed-since-unknown-ref-scans-all", "cli.py",
     "        say(f\"✗ {ref} is not a commit here, so what changed since it is unknown.\")\n"
     "        raise Stop(2)",
     "        return None"),
    ("changed-since-unreadable-lock-scans-all", "cli.py",
     "        say(f\"✗ {LOCK} at {ref} cannot be read ({exc}).\")\n        raise Stop(2)",
     "        return None"),
]
