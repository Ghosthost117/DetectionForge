# Upgrade from 0.3.0 to 0.3.1

Use a clean working tree. Review changes rather than replacing an entire repository blindly; preserve your own rules, IDs, profiles and Git history.

1. In your existing checkout, commit or back up your own changes, then preserve the old engine on a branch:
   ```bash
   git branch archive/legacy-engine-v0.3.0
   ```
   If that branch already exists, check that it points at the intended previous version; do not force overwrite it.
2. Extract the release ZIP outside your checkout and copy the contents of its `DetectionForge` directory into your checkout, including hidden `.github` and `.gitignore` files. Merge any customized `forge.yml`, `.gitignore`, workflows and detections instead of replacing them. Never copy over `.git`. The release does not contain credentials or actual tenant configuration.
3. An overlay does not delete obsolete files. Remove only the original engine files:
   ```bash
   git rm --ignore-unmatch detectionforge/engine.py tests/test_engine.py fixtures/cases.json rules/df-001.json rules/df-002.json rules/df-003.json rules/df-004.json docs/design.md docs/kql-reference.md docs/legacy-engine.md docs/verification.md
   ```
4. Run the local verification from the repository root:
   ```bash
   python -m pip install .
   forge --version
   forge demo
   python -m unittest discover -s tests -t . -v
   ```
   The unmodified release has 16 starter rules, 112 compiled scenarios and 63 passing unit tests. The legacy engine's tests are no longer included; the archive branch retains them. `python -m detectionforge` now uses the Microsoft CLI.
5. Inspect `git status` and the diff. Verify `.github/workflows/ci.yml` and `.github/workflows/deploy.yml` are both present. Commit and push the reviewed changes, wait for the CI matrix to succeed, and create the v0.3.1 release/tag. Push the archive branch if you want it retained on the remote.

This is a preview release. Do not enable live deployment or publish customer rule content from a public portfolio repository. Use a private lab and the [acceptance checklist](docs/lab-validation.md).
