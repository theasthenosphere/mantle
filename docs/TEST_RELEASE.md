# Experimental Mantle tester release

Use reviewable PRs for changes, then choose a full commit SHA of green main.
Do not package a moving branch name or an uncommitted local tree. The packager
uses the exact Git tree at the selected commit and retains the original
license, notices, language specification and reproducible labs.

## Maintainer build
On Linux x86-64 with Git, Python 3.11 and tar, from a checkout containing the
reviewed commit:

```sh
COMMIT=$(git rev-parse HEAD)
python3 tools/package_test_release.py --commit "$COMMIT" --output-dir ./test-release-out
python3 tools/test_package_test_release.py
```

The new directory contains a deterministic `mantle-test-<commit>-linux-x86_64.tar.gz`
and a separately distributable `SHA256SUMS`. The archive contains the precise
tracked source tree under `source/`, a pinned executable Anvil seed, two
relocatable launchers, trusted Sigil samples, `RELEASE.json`, a file checksum
manifest and a smoke test. User worktree changes and Git metadata are excluded.
No third-party source is imported by the packager. The released archive is
content-addressed by its checksum; it is not a signature or proof of the
publisher's identity. Preserve the upstream release's license files.

## Tester walkthrough
Download both release assets from the project's official release, place them
together, check the expected archive checksum, and extract into a new directory:

```sh
sha256sum -c SHA256SUMS
tar -xzf mantle-test-<commit>-linux-x86_64.tar.gz
cd mantle-test-<commit>-linux-x86_64
python3 smoke_test.py
./anvil examples/hello.sigil -o hello
./hello
```

No installation, root privileges, LLVM, GCC, assembler or linker are required
to run these trusted native examples. Python 3.11+ and Linux x86-64 are
required. WSL2 may work but is not independently validated by this smoke test.
Do not execute untrusted programs; the compiler driver is not a sandbox.
For deeper testing, see `source/README.md` and `source/reproducibles_lab/README.md`.

## First release checklist
- [ ] Select a reviewed, green, fixed commit; independent test receipts match it.
- [ ] Generate the archive, verify checksum, and run the clean extraction smoke test.
- [ ] Independently run release-contract, inventory, proof, and any claim-specific
      corpus/lab gates that are needed for the release; disclose incomplete gates.
- [ ] Inspect release archive and third-party notices. Confirm no private artifacts,
      installer side effects, unrelated experimental weights, or local changes.
- [ ] Create a GitHub tag at that exact commit, mark the release as a prerelease,
      attach the archive and SHA256SUMS, publish only with owner approval.
- [ ] Verify downloads and checksums from the public release.

Suggested release wording: **Mantle experimental Linux x86-64 test preview**.
This is a self-hosted native ELF compiler for trusted programs, not a production
security guarantee, complete OS, or universal binary lifting system. Bare-metal,
inference, cryptographic primitives and MOM experiments retain the documented
bounds and independent test-receipt distinctions. No claim of GPU speed or
arbitrary Linux/Windows application compatibility should be made from the
packaging smoke test.

## Publishing a preview draft

The **Mantle preview release** GitHub Actions workflow is manually dispatched
from `main`. First create a reviewed tag named like `v0.1.0-preview.1` on a
commit reachable from `main`. Select the tag in the workflow and optionally
enable **Create a draft prerelease**. The workflow runs inventory, proof and
packaging checks, builds from the pinned tag, verifies the archive and runs
the extracted smoke test. The resulting Actions artifact is available even
when draft creation is disabled. Draft creation checks that the tag still
resolves to the verified commit. It never publishes the draft automatically.
Review the assets and release notes before publishing. A checksum checks
integrity and does not authenticate the publisher.

## Install and test a downloaded preview

Download the archive and `SHA256SUMS` from the same release into a new
directory. On Linux x86-64 with Python 3.11 or newer, run the following there.

```sh
set -e
sha256sum -c SHA256SUMS
mkdir mantle-preview
tar -xzf mantle-test-*-linux-x86_64.tar.gz -C mantle-preview
cd mantle-preview/mantle-test-*-linux-x86_64
python3 smoke_test.py
./anvil examples/hello.sigil -o hello
./hello
```

The last command should print `Hello, Mantle!`. The launchers run from the
extracted directory and require no system installation. To use them from
another project, invoke the absolute path to `anvil` or `mantle-build`.
Use trusted source and artifacts only. The bundle does not provide Windows
or macOS native execution.

## Release promotion checklist

The preview workflow produces `VERIFY.json` alongside the archive and
`SHA256SUMS`. The receipt identifies the exact source commit, archive digest,
target and extracted smoke result. It is an unsigned test receipt. Verify the
publisher and checksum through a trusted channel before running a bundle.

Before proposing an official release:

- Select a version and exact green main commit. Confirm both CI systems and
  review the source, license notices, bundled seed provenance and known limits.
- Build the bundle from the reviewed tag and retain the checksum and receipt.
  Test a clean download and install on a separate supported Linux x86-64 host.
- Check the install instructions with a fresh directory and Python 3.11 or
  newer. Test both the single-file and module launchers.
- Decide the supported targets and stability promises explicitly. The current
  bundle is experimental Linux x86-64. It does not provide a stable ABI,
  general OS support or a security guarantee.
- Obtain owner approval for the version, release notes and publication.
  The current workflow creates drafts of preview prereleases only.

The release verifier can replay the bundle check locally:

```sh
python3 tools/verify_test_release.py --bundle-dir /path/to/assets \
  --commit FULL_COMMIT_SHA --receipt /path/to/new-VERIFY.json
```

This runs the extracted smoke test. Use only trusted bundles. The receipt
path must not already exist.

After the language checks pass on a push to `main`, GitHub Actions also builds
and smoke-tests the exact main commit on its hosted Linux runner. The
`mantle-main-linux-x86_64-<commit>` Actions artifact contains the archive,
`SHA256SUMS` and `VERIFY.json`. Download it from the successful Language
checks run for that commit. Actions artifacts may require sign-in and expire
after seven days. They are development previews, with no release tag or
official support commitment.

To download an Actions artifact with GitHub CLI, set `RUN_ID` to the successful
run ID and `SHA` to its full main commit SHA. Use a new, empty download
directory; the following commands intentionally fail if `mantle-assets`
already exists. Then run

```sh
mkdir mantle-assets && \
gh run download "$RUN_ID" --repo theasthenosphere/mantle \
  --name "mantle-main-linux-x86_64-$SHA" --dir mantle-assets && \
cd mantle-assets && \
sha256sum -c SHA256SUMS
```

The CLI extracts the Actions ZIP. Continue with the installation steps above
from this directory.
