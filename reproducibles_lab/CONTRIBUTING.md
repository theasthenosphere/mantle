# Adding a reproducible experiment

External code, ports, fixtures, and oracles follow the repository's
[license review and original-author permission process](../CONTRIBUTING.md#external-repository-contributions)
before inclusion. Record the approved scope in the manifest provenance.

Use `python3 lab.py new <stable-id> --title ... --category ...`. A module owns its files, inputs and oracle. No registry changes are needed. Keep prior pins and failures; add a new module for a different historical property, or introduce a versioned comparison instead of silently overwriting evidence.

For a runnable manifest (schema 1), fill:

- id, title, category, claim and limits: a narrow falsifiable claim and what is not demonstrated.
- mantle: exact 40-digit public git commit, 64-digit compiler seed SHA-256, relative seed path.
- dependencies: executable names. Optional python_packages lists import names; optional inputs maps names to pinned external dependency descriptions, supplied as `--input name=path`.
- expected: precise expected outcome; expected_checks: **exact** positive number of observations in its own explicit unit. Record negative bounds separately, not as capabilities.
- provenance: source/oracle license and origin, pinned upstream commit, fixture generation, historical evidence fingerprint.
- status: draft until the runner is validated; runnable only with reviewed source and tested entry point.

The module's `run.py` receives `--mantle <clean checkout> --work <new scratch directory> --receipt <JSON path>`. Named extra inputs are passed through `MANTLE_LAB_INPUT_<UPPERCASE_NAME>`. Write generated source, data, executables and logs only in scratch. Do not modify checkouts or use hidden credentials. Check exit status, oracle values, case count, and documented expected-negative behavior. On success write JSON `{"status":"pass","checks":N,...}` with N equal to expected_checks; on mismatch exit nonzero and give detail. A matching expected rejection is a reproducible finding, not a positive feature.

The standard runner validates the public commit and seed hash, rejects dirty checkouts, detects missing dependencies, bounds execution time, and refuses absent or wrong-sized receipts. It does not sandbox arbitrary untrusted modules or certify their oracle; reviewers must inspect code and provenance before running. Default timeout 600 seconds, override for larger modules. For CI, test `python3 -m unittest discover -s tests -v`, `python3 lab.py validate`, and selected small actual run modules. For a new contribution, add exact result data and re-generate the catalog with `python3 lab.py render > CATALOG.md`. Keep large raw logs, private file references and original archive inventories outside public Git.

To install the two exact external compiler toolchains used in this lab, use official Go and Rust distribution sources and verify archive hashes given in the relevant module manifests. The fzf module builds pinned source and checks the Unicode table hash; its Go dependencies are checked by go.sum. No auto-download of models or private content.

Use `--record` on any successful `lab.py run` to append a compact result in `results/<module-id>/` automatically. This records the pinned compiler, declared observation unit and receipt fingerprint (not raw stdout). The separately requested `--receipt` file holds the detailed raw result; review it before sharing. `python3 lab.py results` discovers every recorded result without editing the ledger.
