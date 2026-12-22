"""Known defects the test suite must catch, one at a time.

Each is (id, file under src/supply_chain_guards/, exact text, replacement).
`scripts/mutate.py` plants each one in a copy of the package, runs the suite,
and fails if the suite still passes. The text must occur exactly once in its
file, so a mutant whose code has moved fails loudly instead of testing
nothing. Every module must still import with the replacement in place, and the
tests must run and fail on it: a row that only stops them running is no catch.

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
     "    problem = _refused_risks(report)\n    if problem:\n",
     "    problem = _refused_risks(report)\n    if problem and (errors or RISKS_KEY in report):\n"),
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
     '            cache["entries"].setdefault(key, entry)\n',
     '        for key, entry in cache["entries"].items():\n'),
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

MUTANTS += [
    # --- the verdict, and which waiver applies ---
    ("score-label-blocks", "guarddog_cached.py",
     "    if blocking:\n        return BLOCKED, blocking",
     '    if blocking or (entry.get("risk_score") or {}).get("label") == "high_risk":\n'
     "        return BLOCKED, blocking"),
    ("score-label-blocks-a-clean-package", "guarddog_cached.py",
     "    return CLEAN, []",
     '    if (entry.get("risk_score") or {}).get("label") == "high_risk":\n'
     "        return BLOCKED, []\n    return CLEAN, []"),
    ("waiver-for-pypis-spelling", "guarddog_cached.py",
     "            waived = waived_rules(accepted, name, version)\n",
     "            waived = (waived_rules(accepted, name, version)\n"
     "                      | waived_rules(accepted, name, canonicalize_version(version)))\n"),

    # --- the version check ---
    ("version-check-no-timeout", "guarddog_cached.py",
     "check=True,\n        timeout=timeout,\n", "check=True,\n"),
    ("version-check-no-timeout-by-default", "guarddog_cached.py",
     "timeout: float | None = VERSION_TIMEOUT_SECONDS", "timeout: float | None = None"),
    ("version-check-exit-ignored", "guarddog_cached.py",
     "text=True, check=True,", "text=True, check=False,"),

    # --- writing the cache ---
    ("cache-rewritten-in-place", "guarddog_cached.py",
     "        os.replace(tmp, path)\n",
     "        path.write_text(tmp.read_text())\n        tmp.unlink()\n"),
    ("failed-write-leaves-temp-file", "guarddog_cached.py",
     "        tmp.unlink(missing_ok=True)\n        raise", "        raise"),
    ("interrupted-write-leaves-temp-file", "guarddog_cached.py",
     "    except BaseException:\n        tmp.unlink", "    except OSError:\n        tmp.unlink"),
    ("cache-lock-not-taken", "guarddog_cached.py",
     "        fcntl.flock(handle, fcntl.LOCK_EX)\n", ""),
    ("cache-lock-shared", "guarddog_cached.py",
     "fcntl.flock(handle, fcntl.LOCK_EX)", "fcntl.flock(handle, fcntl.LOCK_SH)"),
    ("cache-read-outside-the-lock", "guarddog_cached.py",
     '    with _cache_lock():\n        for key, entry in load_cache()["entries"].items():',
     '    on_disk = load_cache()["entries"]\n'
     "    with _cache_lock():\n        for key, entry in on_disk.items():"),
    ("cache-replaced-outside-the-lock", "guarddog_cached.py",
     "        _write_json_atomically(cache_path(), cache)",
     "    _write_json_atomically(cache_path(), cache)"),
    ("cache-lock-released-before-the-replace", "guarddog_cached.py",
     "        _write_json_atomically(cache_path(), cache)",
     "    with _cache_lock():\n        _write_json_atomically(cache_path(), cache)"),
    ("not-saved-after-each-scan", "guarddog_cached.py",
     "                    entries[key] = entry\n                    save_cache(cache)\n",
     "                    entries[key] = entry\n"),
    ("unstorable-report-fails-the-scan", "guarddog_cached.py",
     '    except OSError as exc:\n        print(f"  · could not store',
     '    except OSError as exc:\n        raise\n        print(f"  · could not store'),

    # --- what the sweep evaluates and says ---
    ("budget-stops-the-sweep", "guarddog_cached.py",
     '— time budget reached", flush=True)\n                continue',
     '— time budget reached", flush=True)\n                break'),
    ("missing-report-named", "guarddog_cached.py",
     "            if report.exists():", "            if True:"),
    ("respelling-not-announced", "guarddog_cached.py",
     '                print(f"  · PyPI has this release as {alternative}; scanned that",\n'
     "                      flush=True)\n", ""),
    ("only-last-failure-listed", "guarddog_cached.py",
     "        for label, verdict, rules, report in problems:",
     "        for label, verdict, rules, report in problems[-1:]:"),
    ("one-failure-listed-per-verdict", "guarddog_cached.py",
     "        for label, verdict, rules, report in problems:",
     "        for label, verdict, rules, report in {p[1]: p for p in problems}.values():"),
    ("score-not-shown", "guarddog_cached.py",
     '    if score.get("label") and', '    if False and'),
]

MUTANTS += [
    # --- severities, and what one waiver covers ---
    ("absent-severity-is-low", "guarddog_cached.py",
     'severity_blocks(risk.get("severity"))', 'severity_blocks(risk.get("severity", "low"))'),
    ("malformed-severity-crashes", "guarddog_cached.py",
     "    if severity not in RISK_SEVERITIES:", "    if severity not in set(RISK_SEVERITIES):"),
    ("one-waiver-clears-every-risk", "guarddog_cached.py",
     "    blocking = sorted({",
     "    if len(live) < len(risks):\n        live = []\n    blocking = sorted({"),
    ("one-waiver-clears-every-error", "guarddog_cached.py",
     '    unrun = sorted(set(entry["errors"]) - waived)',
     '    unrun = sorted(set(entry["errors"]) - waived)\n'
     '    if set(entry["errors"]) & waived:\n        unrun = []'),

    # --- what the cache may hold ---
    ("schema-3-read-as-current", "guarddog_cached.py", "CACHE_SCHEMA = 4", "CACHE_SCHEMA = 3"),
    ("cached-under-pypis-spelling", "guarddog_cached.py",
     "                    entries[key] = entry\n",
     '                    entries[entry_key(name, entry.get("scanned_version", version),\n'
     "                                      guarddog_version)] = entry\n"),

    # --- what an entry and a report keep ---
    ("entry-loses-risk-name", "guarddog_cached.py",
     '"name", "category", "severity"', '"category", "severity"'),
    ("entry-loses-category", "guarddog_cached.py",
     '"name", "category", "severity"', '"name", "severity"'),
    ("entry-loses-tactics", "guarddog_cached.py",
     '"mitre_tactics", "threat_rule",', '"threat_rule",'),
    ("entry-loses-description", "guarddog_cached.py",
     '"threat_description", "threat_location", "file_path"', '"threat_location", "file_path"'),
    ("entry-loses-location", "guarddog_cached.py",
     '"threat_description", "threat_location", "file_path"', '"threat_description", "file_path"'),
    ("entry-loses-file-path", "guarddog_cached.py",
     '"threat_description", "threat_location", "file_path"',
     '"threat_description", "threat_location"'),
    ("report-reads-the-clock-again", "guarddog_cached.py",
     '        "scanned_at": scanned_at,\n    }\n',
     '        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),\n    }\n'),
    ("report-loses-package", "guarddog_cached.py",
     '        "package": name,\n        "version": version,\n', '        "version": version,\n'),
    ("report-names-pypis-spelling", "guarddog_cached.py",
     '        "package": name,\n        "version": version,\n',
     '        "package": name,\n        "version": scanned_version or version,\n'),
    ("report-loses-guarddog-version", "guarddog_cached.py",
     '        "guarddog_version": guarddog_version,\n        "cache_key"', '        "cache_key"'),

    # --- the sweep's limits ---
    ("any-budget-is-spent", "guarddog_cached.py",
     "time.monotonic() - started >= budget:", "True:"),
    ("a-budget-never-finishes", "guarddog_cached.py",
     '    if skipped:\n        print(f"\\n⏱', '    if budget is not None:\n        print(f"\\n⏱'),
    ("scan-cut-short", "guarddog_cached.py",
     "text=True, timeout=timeout,\n        )\n    except",
     "text=True, timeout=timeout and timeout / 1000,\n        )\n    except"),
    ("scan-no-timeout-by-default", "guarddog_cached.py",
     '"--scan-timeout", type=float, default=SCAN_TIMEOUT_SECONDS',
     '"--scan-timeout", type=float, default=None'),

    # --- what the sweep says ---
    ("stops-at-the-first-failure", "guarddog_cached.py",
     "                                 report_path(name, version, guarddog_version)))\n",
     "                                 report_path(name, version, guarddog_version)))\n"
     "                break\n"),
    ("verdicts-not-counted", "guarddog_cached.py", "            tally[verdict] += 1\n", ""),
    ("cached-not-counted", "guarddog_cached.py", "                cached += 1\n", ""),
    ("findings-not-shown", "guarddog_cached.py",
     '    for risk in sorted(entry["risks"],', "    for risk in sorted([],"),
    ("cached-findings-not-shown", "guarddog_cached.py",
     '                print(f"[cached] {label}", flush=True)\n',
     '                print(f"[cached] {label}", flush=True)\n'
     "                if verdict_for(entry, waived)[0] == ADVISORY:\n"
     "                    tally[ADVISORY] += 1\n                    continue\n"),
    ("error-message-not-shown", "guarddog_cached.py",
     "lines.append(f\"      {rule}: {errors.get(rule, 'no message recorded')}\")", "pass"),

    # --- the review ledger ---
    ("ledger-key-always-from-filename", "guarddog_review.py",
     "Report(path, str(key), report)", "Report(path, path.stem, report)"),
    ("only-first-match-reviewed", "guarddog_review.py",
     "            for m in (matches.get(rule) or [])", "            for m in (matches.get(rule) or [])[:1]"),
    ("ledger-loses-findings", "guarddog_review.py",
     '        "findings": describe(report.subject),\n', '        "findings": [],\n'),
    ("ledger-keeps-only-the-first-finding", "guarddog_review.py",
     '"findings": describe(report.subject),', '"findings": describe(report.subject)[:1],'),
    ("ledger-loses-review-date", "guarddog_review.py",
     '        "reviewed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),\n', ""),
]

MUTANTS += [
    # --- one item where there can be several: what decides the verdict ---
    ("entry-keeps-only-the-first-risk", "guarddog_cached.py",
     "for risk in risks if isinstance(risk, dict)\n        ],",
     "for risk in risks[:1] if isinstance(risk, dict)\n        ],"),
    ("entry-keeps-only-the-last-risk", "guarddog_cached.py",
     "for risk in risks if isinstance(risk, dict)\n        ],",
     "for risk in risks[-1:] if isinstance(risk, dict)\n        ],"),
    ("only-the-first-live-risk-judged", "guarddog_cached.py",
     "risk_label(risk) for risk in live if severity_blocks",
     "risk_label(risk) for risk in live[:1] if severity_blocks"),
    ("only-the-last-live-risk-judged", "guarddog_cached.py",
     "risk_label(risk) for risk in live if severity_blocks",
     "risk_label(risk) for risk in live[-1:] if severity_blocks"),
    ("every-risk-has-to-block", "guarddog_cached.py",
     "    if blocking:\n",
     '    if blocking and all(severity_blocks(risk.get("severity")) for risk in live):\n'),
    ("a-rules-first-severity-wins", "guarddog_cached.py",
     "    # A waiver names either the threat rule",
     "    risks = list({risk_label(risk): risk for risk in reversed(risks)}.values())\n"
     "    # A waiver names either the threat rule"),
    ("a-rules-last-severity-wins", "guarddog_cached.py",
     "    # A waiver names either the threat rule",
     "    risks = list({risk_label(risk): risk for risk in risks}.values())\n"
     "    # A waiver names either the threat rule"),
    ("only-the-first-error-kept", "guarddog_cached.py",
     "errors = dict(report[ERRORS_KEY])", "errors = dict(list(report[ERRORS_KEY].items())[:1])"),
    ("only-the-last-error-kept", "guarddog_cached.py",
     "errors = dict(report[ERRORS_KEY])", "errors = dict(list(report[ERRORS_KEY].items())[-1:])"),
    ("an-error-drops-the-risks", "guarddog_cached.py",
     "    if proc.returncode != 0:", "    if errors:\n        risks = []\n    if proc.returncode != 0:"),
    ("a-waived-error-ends-the-verdict", "guarddog_cached.py",
     "    if unrun:\n        return INCOMPLETE, unrun\n",
     "    if unrun:\n        return INCOMPLETE, unrun\n"
     '    if entry.get("errors"):\n        return CLEAN, []\n'),
    ("waiver-carries-to-the-next-package", "guarddog_cached.py",
     "            waived = waived_rules(accepted, name, version)\n",
     "            waived = (waived_rules(accepted, name, version)\n"
     "                      | (waived if cached + scanned else set()))\n"),
    ("only-the-first-waiver-read", "guarddog_cached.py",
     'accepted["accepted"].get(waiver_key(name, version))',
     'dict(list(accepted["accepted"].items())[:1]).get(waiver_key(name, version))'),
    ("only-a-waivers-first-rule-counts", "guarddog_cached.py",
     "return set(rules) if", "return set(rules[:1]) if"),
    ("one-version-per-name", "guarddog_cached.py",
     "    return pairs\n", "    return list(dict(pairs).items())\n"),
    ("changed-since-scans-only-the-first-change", "cli.py",
     'for n, v in changed))\n', 'for n, v in changed[:1]))\n'),

    # --- one item where there can be several: what is kept and said ---
    ("save-merges-only-the-first-entry", "guarddog_cached.py",
     'in load_cache()["entries"].items():', 'in list(load_cache()["entries"].items())[:1]:'),
    ("only-the-first-blocking-rule-named", "guarddog_cached.py",
     "return BLOCKED, blocking", "return BLOCKED, blocking[:1]"),
    ("only-the-first-unrun-rule-named", "guarddog_cached.py",
     "return INCOMPLETE, unrun", "return INCOMPLETE, unrun[:1]"),
    ("only-the-first-error-shown", "guarddog_cached.py",
     "        for rule in rules:\n", "        for rule in rules[:1]:\n"),
    ("only-the-first-risk-shown", "guarddog_cached.py",
     'str(r.get("threat_location") or ""))):', 'str(r.get("threat_location") or "")))[:1]:'),
    ("review-judged-on-its-first-finding", "guarddog_review.py",
     'any(severity_blocks(finding["severity"]) for finding in subject)',
     'any(severity_blocks(finding["severity"]) for finding in subject[:1])'),
    ("decision-recorded-on-the-first-report", "guarddog_review.py",
     "        entry = record_review(ledger, match[0],",
     "        entry = record_review(ledger, reports[0],"),
    ("ledger-keeps-only-the-latest-decision", "guarddog_review.py",
     '    ledger["reviewed"][report.key] = entry\n', '    ledger["reviewed"] = {report.key: entry}\n'),

    # --- the main path but not the other one: the retry ---
    ("retry-no-timeout", "guarddog_cached.py",
     "_scan_once(name, alternative, timeout)", "_scan_once(name, alternative, None)"),
    ("retry-ignores-the-given-timeout", "guarddog_cached.py",
     "_scan_once(name, alternative, timeout)", "_scan_once(name, alternative)"),
    ("retry-limited-when-told-to-wait", "guarddog_cached.py",
     "_scan_once(name, alternative, timeout)",
     "_scan_once(name, alternative, timeout or SCAN_TIMEOUT_SECONDS)"),
    ("only-the-first-package-has-a-timeout", "guarddog_cached.py",
     "scan_package(name, version, guarddog_version, scan_timeout)",
     "scan_package(name, version, guarddog_version,\n"
     "                                     scan_timeout if scanned == 1 else None)"),
    ("retry-exit-code-ignored", "guarddog_cached.py",
     '            if not retried["errors"]:',
     '            retried["errors"].pop("guarddog-cached", None)\n'
     '            if not retried["errors"]:'),

    # --- the main path but not the other one: cached entries, other files, commands ---
    ("cached-entry-judged-on-its-first-risk", "guarddog_cached.py",
     "            if entry is not None:\n                cached += 1\n",
     "            if entry is not None:\n"
     '                entry = {**entry, "risks": (entry.get("risks") or [])[:1]}\n'
     "                cached += 1\n"),
    ("waived-risks-not-cached", "guarddog_cached.py",
     "                    entries[key] = entry\n",
     '                    entry["risks"] = [r for r in entry["risks"] if risk_label(r) not in waived]\n'
     "                    entries[key] = entry\n"),
    ("report-rewritten-in-place", "guarddog_cached.py",
     "        _write_json_atomically(path, stored)",
     "        path.parent.mkdir(parents=True, exist_ok=True)\n"
     "        path.write_text(json.dumps(stored))"),
    ("ledger-rewritten-in-place", "guarddog_review.py",
     "    _write_json_atomically(reviewed_path(), ledger)",
     "    reviewed_path().parent.mkdir(parents=True, exist_ok=True)\n"
     "    reviewed_path().write_text(json.dumps(ledger))"),
    ("verify-ignores-the-scan", "cli.py",
     "        return status\n    return scan(args)", "        return status\n    scan(args)\n    return 0"),
    ("verify-drops-the-scan-timeout", "cli.py",
     "        return status\n    return scan(args)",
     "        return status\n    args.scan_timeout = None\n    return scan(args)"),
    ("verify-drops-the-budget", "cli.py",
     "        return status\n    return scan(args)",
     "        return status\n    args.time_budget = None\n    return scan(args)"),
    ("upgrade-safe-drops-the-scan-timeout", "cli.py",
     "    status = guarddog_sweep(args.time_budget, args.scan_timeout)\n",
     "    status = guarddog_sweep(args.time_budget, None)\n"),
    ("scan-timeout-of-zero-not-passed-on", "cli.py",
     "        if scan_timeout is not None:", "        if scan_timeout:"),
]

MUTANTS += [
    # --- the right source: which lock, which stream, which directory ---
    ("changed-since-reads-the-working-lock", "cli.py",
     "text=True, check=True).stdout\n    try:",
     "text=True, check=True).stdout\n    text = LOCK.read_text()\n    try:"),
    ("changed-since-reads-the-lock-at-head", "cli.py",
     '["git", "show", f"{ref}:./{LOCK}"]', '["git", "show", f"HEAD:./{LOCK}"]'),
    ("changed-since-looks-for-a-lock-at-head", "cli.py",
     '"cat-file", "-e", f"{ref}:./{LOCK}"', '"cat-file", "-e", f"HEAD:./{LOCK}"'),
    ("changed-since-reads-the-lock-at-the-top", "cli.py",
     '"show", f"{ref}:./{LOCK}"', '"show", f"{ref}:{LOCK}"'),
    ("osv-reads-the-lock-from-before", "cli.py",
     'f"--lockfile={LOCK}"', 'f"--lockfile={BACKUP if BACKUP.exists() else LOCK}"'),
    ("guarddog-reads-the-lock-from-before", "cli.py",
     "    status = guarddog_sweep(args.time_budget, args.scan_timeout)\n",
     "    new = LOCK.read_bytes()\n    shutil.copy2(BACKUP, LOCK)\n"
     "    status = guarddog_sweep(args.time_budget, args.scan_timeout)\n"
     "    LOCK.write_bytes(new)\n"),
    ("waivers-read-from-the-repository", "guarddog_cached.py",
     'Path.home() / ".cache"', 'Path.cwd() / ".cache"'),
    ("version-read-from-stderr", "guarddog_cached.py",
     "out.stdout.strip()", "(out.stderr or out.stdout).strip()"),
    ("report-read-from-stderr", "guarddog_cached.py",
     "json.loads(proc.stdout)", "json.loads(proc.stderr or proc.stdout)"),

    # --- every way to fail: only exit 1 noticed ---
    ("audit-fails-only-on-1", "cli.py",
     '    need("osv-scanner")\n    need_lock()\n    return osv()\n',
     '    need("osv-scanner")\n    need_lock()\n    return int(osv() == 1)\n'),
    ("verify-stops-only-on-osv-1", "cli.py",
     "    status = osv()\n    if status != 0:", "    status = osv()\n    if status == 1:"),
    ("candidate-fails-only-on-osv-1", "cli.py", "    if osv() != 0:\n", "    if osv() == 1:\n"),
    ("candidate-fails-only-on-guarddog-1", "cli.py",
     '    if status != 0:\n        say("", "✗ Candidate fails GuardDog',
     '    if status == 1:\n        say("", "✗ Candidate fails GuardDog'),
    ("scan-fails-only-on-1", "cli.py",
     "        unfinished_note()\n    return status\n",
     "        unfinished_note()\n    return status if status in (1, 75) else 0\n"),
    ("interrupted-scan-passes", "cli.py",
     "        unfinished_note()\n    return status\n",
     "        unfinished_note()\n    return 0 if status == 130 else status\n"),
    ("guarddog-fails-only-on-1", "guarddog_cached.py",
     "if proc.returncode != 0:", "if proc.returncode == 1:"),
    ("version-check-fails-only-on-1", "guarddog_cached.py",
     "text=True, check=True,\n        timeout=timeout,\n    )\n",
     "text=True,\n        timeout=timeout,\n    )\n"
     "    if out.returncode == 1:\n        out.check_returncode()\n"),
    ("resolution-fails-only-on-1", "cli.py",
     'run("uv", "lock", "--upgrade") != 0', 'run("uv", "lock", "--upgrade") == 1'),
    ("sync-fails-only-on-1", "cli.py",
     'if run("uv", "sync", "--all-groups") != 0', 'if run("uv", "sync", "--all-groups") == 1'),
    ("export-fails-only-on-2", "cli.py",
     '"-o", str(requirements), quiet=True) != 0', '"-o", str(requirements), quiet=True) == 2'),
    ("ref-unknown-only-on-1", "cli.py",
     'f"{ref}^{{commit}}", quiet=True) != 0', 'f"{ref}^{{commit}}", quiet=True) == 1'),

    # --- every way to fail: a tool killed by a signal, a negative exit ---
    ("verify-passes-a-killed-osv", "cli.py",
     "    status = osv()\n    if status != 0:", "    status = osv()\n    if status > 0:"),
    ("candidate-passes-a-killed-osv", "cli.py", "    if osv() != 0:\n", "    if osv() > 0:\n"),
    ("killed-guarddog-passes", "guarddog_cached.py",
     "if proc.returncode != 0:", "if proc.returncode > 0:"),
    ("killed-version-check-passes", "guarddog_cached.py",
     "text=True, check=True,\n        timeout=timeout,\n    )\n",
     "text=True,\n        timeout=timeout,\n    )\n"
     "    if out.returncode > 0:\n        out.check_returncode()\n"),
    ("killed-resolution-passes", "cli.py",
     'run("uv", "lock", "--upgrade") != 0', 'run("uv", "lock", "--upgrade") > 0'),
    ("killed-export-passes", "cli.py",
     '"-o", str(requirements), quiet=True) != 0', '"-o", str(requirements), quiet=True) > 0'),
    ("killed-sync-passes", "cli.py",
     'if run("uv", "sync", "--all-groups") != 0', 'if run("uv", "sync", "--all-groups") > 0'),

    # --- an exit status that never leaves the process ---
    ("command-drops-its-exit", "cli.py",
     "    sys.exit(main(sys.argv[1:]))", "    main(sys.argv[1:])"),
    ("review-command-drops-its-exit", "guarddog_review.py",
     "    sys.exit(main(sys.argv))", "    main(sys.argv)"),
    ("upgrade-ignores-uvs-exit", "cli.py",
     '    return run("uv", "sync", "--all-groups", "--upgrade", "--exclude-newer", cutoff)',
     '    run("uv", "sync", "--all-groups", "--upgrade", "--exclude-newer", cutoff)\n    return 0'),
]

MUTANTS += [
    # --- a report whose risks cannot be judged ---
    ("odd-risk-dropped-from-a-report", "guarddog_cached.py",
     "    problem = _refused_risks(report)\n    if problem:\n",
     "    problem = _refused_risks(report)\n"
     '    if problem and "holds" not in problem:\n'),
    ("only-the-first-risk-checked", "guarddog_cached.py",
     "isinstance(risk, dict) for risk in risks)", "isinstance(risk, dict) for risk in risks[:1])"),
    ("risks-not-checked-beside-errors", "guarddog_cached.py",
     "    problem = _refused_risks(report)\n    if problem:\n",
     "    problem = _refused_risks(report)\n    if problem and not errors:\n"),
    ("missing-risks-beside-results-and-errors-pass", "guarddog_cached.py",
     "    problem = _refused_risks(report)\n    if problem:\n",
     "    problem = _refused_risks(report)\n    if problem and (RISKS_KEY in report or not errors):\n"),
    ("bad-risks-without-results-pass", "guarddog_cached.py",
     "RESULTS_KEY not in report and RISKS_KEY not in report", "RESULTS_KEY not in report"),
    ("failed-download-called-unreadable", "guarddog_cached.py",
     "    if _download_failed(report):\n        return None\n", ""),
    ("refusal-replaces-guarddogs-errors", "guarddog_cached.py",
     'errors.setdefault("guarddog-cached", _refusal(problem))',
     'errors = {"guarddog-cached": _refusal(problem)}'),
    ("refusal-drops-the-readable-risks", "guarddog_cached.py",
     "    if not isinstance(risks, list):\n        risks = []", "    if problem:\n        risks = []"),
    ("middle-risk-not-checked", "guarddog_cached.py",
     "isinstance(risk, dict) for risk in risks)",
     "isinstance(risk, dict) for risk in risks[:1] + risks[-1:])"),
    ("exit-code-replaces-the-refusal", "guarddog_cached.py",
     'errors.setdefault("guarddog-cached", f"guarddog exited {proc.returncode}")',
     'errors["guarddog-cached"] = f"guarddog exited {proc.returncode}"'),
    ("incomplete-hides-the-readable-risks", "guarddog_cached.py",
     '    if problem:\n        return "\\n".join(lines)',
     '    if verdict == INCOMPLETE:\n        return "\\n".join(lines)'),
    ("empty-risk-dropped", "guarddog_cached.py",
     "for risk in risks if isinstance(risk, dict)\n        ],",
     "for risk in risks if isinstance(risk, dict) and risk\n        ],"),

    # --- what a second attempt may change ---
    ("failed-retry-forgotten", "guarddog_cached.py",
     "            elif retried_report is None or not _download_failed(retried_report):\n"
     "                entry = _with_failed_retry(entry, retried, alternative)\n", ""),
    ("unreadable-retry-forgotten", "guarddog_cached.py",
     "            elif retried_report is None or not _download_failed(retried_report):",
     "            elif retried_report and not _download_failed(retried_report):"),
    ("only-a-refused-retry-kept", "guarddog_cached.py",
     "            elif retried_report is None or not _download_failed(retried_report):",
     "            elif retried_report is None or _refused_risks(retried_report):"),
    ("retry-that-finds-nothing-reported", "guarddog_cached.py",
     "            elif retried_report is None or not _download_failed(retried_report):",
     "            else:"),
    ("retry-replaces-the-first-attempt", "guarddog_cached.py",
     "                entry = _with_failed_retry(entry, retried, alternative)",
     "                entry = retried"),
    ("retry-loses-its-risks", "guarddog_cached.py",
     "[risk for risk in retried[\"risks\"] if risk not in first[\"risks\"]]", "[]"),
    ("first-attempt-loses-its-risks", "guarddog_cached.py",
     "    risks = first[\"risks\"] + [risk", "    risks = [risk"),
    ("risk-shown-by-both-attempts-listed-twice", "guarddog_cached.py",
     " if risk not in first[\"risks\"]]", "]"),
    ("retry-of-the-same-rule-not-explained", "guarddog_cached.py",
     "        elif errors[rule] != message:", "        elif False:"),
    ("same-error-explained-twice", "guarddog_cached.py",
     "        elif errors[rule] != message:", "        else:"),
    ("refused-report-asked-for-again", "guarddog_cached.py",
     '    if entry["errors"] and not _refused_risks(report or {}):', '    if entry["errors"]:'),

    # --- a cache entry that cannot be judged ---
    ("damaged-entry-not-rescanned", "guarddog_cached.py",
     "            if entry_problem(entry):\n", "            if False:\n"),
    ("damaged-entry-not-replaced", "guarddog_cached.py",
     "                    entries[key] = entry\n",
     "                    entries.setdefault(key, entry)\n"),
    ("damaged-entry-overwrites-a-good-one", "guarddog_cached.py",
     '            if entry_problem(cache["entries"][key]) and', "            if False and"),
    ("only-missing-risks-give-way-to-a-good-entry", "guarddog_cached.py",
     '            if entry_problem(cache["entries"][key]) and',
     '            if "missing" in (entry_problem(cache["entries"][key]) or "") and'),
    ("good-entry-gives-way-to-a-damaged-one", "guarddog_cached.py",
     '            if entry_problem(cache["entries"][key]) and not entry_problem(entry):',
     "            if True:"),
    ("damaged-entry-scanned-past-the-budget", "guarddog_cached.py",
     "            if entry is None and budget is not None",
     "            if key not in entries and budget is not None"),
    ("entry-that-is-not-an-object-crashes", "guarddog_cached.py",
     '    if not isinstance(entry, dict):\n        return "it is not an object"\n', ""),
    ("entry-without-errors-passes", "guarddog_cached.py",
     '        return f"{ERRORS_KEY!r} is missing or not an object"\n',
     '        entry["errors"] = {}\n'),
    ("entry-without-readable-risks-passes", "guarddog_cached.py",
     "    return risks_problem(entry)\n",
     '    entry["risks"] = [r for r in entry.get("risks") or [] if isinstance(r, dict)]\n'
     "    return None\n"),
    ("waiver-clears-a-damaged-entry", "guarddog_cached.py",
     "    if entry_problem(entry):\n        return INCOMPLETE",
     '    if "guarddog-cached" in waived:\n        return CLEAN, []\n'
     "    if entry_problem(entry):\n        return INCOMPLETE"),
    ("damaged-entry-hides-its-errors", "guarddog_cached.py",
     'sorted(set(_entry_errors(entry)) - waived | {"guarddog-cached"})', '["guarddog-cached"]'),
    ("damage-not-explained", "guarddog_cached.py",
     '            errors["guarddog-cached"] = f"unusable cache entry — {problem}"', "            pass"),
    ("damaged-entry-crashes-the-output", "guarddog_cached.py",
     '    if problem:\n        return "\\n".join(lines)', '    if False:\n        return "\\n".join(lines)'),
    ("rule-without-a-message-crashes-the-output", "guarddog_cached.py",
     "errors.get(rule, 'no message recorded')", "errors[rule]"),

    # --- a stored report whose risks cannot be judged ---
    ("review-drops-an-odd-report", "guarddog_review.py",
     "            unreadable.append((path, problem))\n            continue\n", "            continue\n"),
    ("review-reads-odd-risks", "guarddog_review.py",
     "        if problem:\n",
     '        if problem:\n            report["risks"] = [r for r in report.get("risks") or []\n'
     "                               if isinstance(r, dict)]\n        if False:\n"),
]

MUTANTS += [
    # --- the heading over each failing package, and the skipped packages ---
    ("blocked-heading-not-shown", "guarddog_cached.py",
     """lines.append(f"  ✗ BLOCKED — {label} matched {', '.join(rules)}")""", "pass"),
    ("blocked-heading-names-one-rule", "guarddog_cached.py",
     """{label} matched {', '.join(rules)}")""", """{label} matched {rules[0]}")"""),
    ("incomplete-heading-loses-its-mark", "guarddog_cached.py",
     'f"  ⚠ INCOMPLETE — {label}', 'f"  INCOMPLETE — {label}'),
    ("skipped-packages-not-named", "guarddog_cached.py",
     '            print(f"  {label}")\n', "            pass\n"),
    ("only-the-first-skipped-package-named", "guarddog_cached.py",
     "for label in skipped[:10]:", "for label in skipped[:1]:"),
    ("unnamed-skipped-packages-not-counted", "guarddog_cached.py",
     """            print(f"  … and {len(skipped) - 10} more")\n""", "            pass\n"),
    ("unnamed-skipped-packages-miscounted", "guarddog_cached.py",
     "{len(skipped) - 10} more", "{len(skipped)} more"),
    ("more-announced-when-none-are-left", "guarddog_cached.py",
     "if len(skipped) > 10:", "if len(skipped) >= 10:"),
]

MUTANTS += [
    # --- the matched code of every failing package ---
    ("only-the-first-failure-points-at-its-report", "guarddog_cached.py",
     "            if report.exists():",
     "            if report.exists() and label == problems[0][0]:"),
    ("only-the-last-failure-points-at-its-report", "guarddog_cached.py",
     "            if report.exists():",
     "            if report.exists() and label == problems[-1][0]:"),
]

MUTANTS += [
    # --- what GuardDog said when its output is not JSON ---
    ("unparseable-output-loses-guarddogs-message", "guarddog_cached.py",
     "{detail[-1] if detail else '(no output)'}", "{'' if detail else '(no output)'}"),
    ("unparseable-output-message-not-read-from-stderr", "guarddog_cached.py",
     '(proc.stderr or proc.stdout or "")', '(proc.stdout or "")'),
    ("unparseable-output-message-not-read-from-stdout", "guarddog_cached.py",
     '(proc.stderr or proc.stdout or "")', '(proc.stderr or "")'),
    ("unparseable-output-shows-the-first-line", "guarddog_cached.py",
     "{detail[-1] if detail", "{detail[0] if detail"),
]

MUTANTS += [
    # --- everything guarddog-review has to show ---
    ("only-the-first-unreadable-report-listed", "guarddog_review.py",
     "        for path, why in unreadable:", "        for path, why in unreadable[:1]:"),
    ("only-the-first-pending-report-listed", "guarddog_review.py",
     "key=lambda r: (not r.blocking, r.key)):\n", "key=lambda r: (not r.blocking, r.key))[:1]:\n"),
    ("only-the-first-matched-text-shown", "guarddog_review.py",
     "for m in finding['matched'])}", "for m in finding['matched'][:1])}"),
    ("only-the-first-finding-shown-for-review", "guarddog_review.py",
     "for line in describe(report.subject))", "for line in describe(report.subject)[:1])"),
]

MUTANTS += [
    # --- where the temporary file is, and who waits for the lock ---
    ("temp-file-outside-the-cache-directory", "guarddog_cached.py",
     "tempfile.mkstemp(dir=path.parent, ", "tempfile.mkstemp("),
    ("cache-lock-does-not-wait", "guarddog_cached.py",
     "fcntl.flock(handle, fcntl.LOCK_EX)", "fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)"),
]

MUTANTS += [
    # --- a line, or the reason on it, not there at all ---
    ("incomplete-heading-not-shown", "guarddog_cached.py",
     'lines.append(f"  ⚠ INCOMPLETE — {label} was not fully checked:")', "pass"),
    ("unreadable-reason-not-shown", "guarddog_review.py",
     'print(f"    {path.name}: {why}")', 'print(f"    {path.name}")'),
]

MUTANTS += [
    # --- every kind of failing, skipped or unreadable thing, not only one kind ---
    ("incomplete-package-not-pointed-at-its-report", "guarddog_cached.py",
     "            if report.exists():",
     "            if report.exists() and verdict == BLOCKED:"),
    ("cached-package-not-pointed-at-its-report", "guarddog_cached.py",
     "            if report.exists():",
     "            if report.exists() and not cached:"),
    ("blocked-package-pointed-at-a-missing-report", "guarddog_cached.py",
     "            if report.exists():",
     "            if report.exists() or verdict == BLOCKED:"),
    ("heading-only-over-the-first-of-each-verdict", "guarddog_cached.py",
     "            if detail:\n",
     "            if detail and not any(v == verdict for _, v, _, _ in problems):\n"),
    ("skipped-names-taken-from-every-pin", "guarddog_cached.py",
     "for label in skipped[:10]:", 'for label in [f"{n}=={v}" for n, v in pairs][:10]:'),
    ("unreadable-reports-not-listed-with-all", "guarddog_review.py",
     "    if unreadable:\n", "    if unreadable and not args.all:\n"),
    ("matched-text-shown-for-the-first-finding-only", "guarddog_review.py",
     'if finding["matched"] else "")', 'if finding["matched"] and not lines else "")'),
    ("matched-text-of-an-unlocated-finding-not-shown", "guarddog_review.py",
     'if finding["matched"] else "")', 'if finding["matched"] and where else "")'),
    ("report-with-only-low-findings-not-listed", "guarddog_review.py",
     "for report in sorted(shown, ",
     'for report in sorted([r for r in shown if any(f["severity"] != "low" for f in r.subject)], '),
]
