# Codex Windows capture repair qualification

This repository retains an experimental output-retention repair and its reproducible Windows qualification inputs. The source baseline is [openai/codex at 740e5af33c71225640e0c1c1555c514c2c93ab74](https://github.com/openai/codex/tree/740e5af33c71225640e0c1c1555c514c2c93ab74), using its pinned Rust 1.95.0 toolchain.

`capture.patch` bounds retained stdout/stderr prefixes while preserving draining and the existing full-buffer APIs. `release-lock.patch` reconciles 161 local workspace package versions; external dependency entries and dependency lists remain unchanged. Builds retain `--locked`.

The build workflow verifies source/toolchain inputs, reuses three hash-bound passing capture tests, saves two early helper executable/symbol pairs, and then builds the complete seven-pair package with a version smoke check. The separate backend workflow pins the verified early helper receipt and executable hashes for two lifecycle regressions and twelve finite capture cases on a disposable Windows runner. Build and test outcomes are recorded in their Actions runs; workflow presence alone is not a passing result.

`verify_symbols.py` performs offline manifest hash, AMD64 PE and corresponding PDB GUID/age checks with bounded reads. The optional `--helpers` mode checks only the two early helper pairs. Archive digest and source/build provenance must be checked separately.

Build outputs are unsigned experimental candidates. Source review, a successful build and hosted tests do not certify desktop-package compatibility, original-host execution, installation or historical crash resolution. These workflows do not install or activate the repair on a user's computer.

Upstream source licensing is retained in `UPSTREAM-LICENSE`; qualification artifacts also include it.
