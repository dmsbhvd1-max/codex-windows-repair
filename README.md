# Codex Windows capture repair qualification

This repository retains an experimental output-retention repair and its reproducible Windows qualification inputs. The source baseline is [openai/codex at 740e5af33c71225640e0c1c1555c514c2c93ab74](https://github.com/openai/codex/tree/740e5af33c71225640e0c1c1555c514c2c93ab74), using its pinned Rust 1.95.0 toolchain.

`capture.patch` bounds retained stdout/stderr prefixes while preserving draining and the existing full-buffer APIs. `release-lock.patch` reconciles 161 local workspace package versions; external dependency entries and dependency lists remain unchanged. Builds retain `--locked`.

The build workflow records source/toolchain checks, three focused capture tests, seven executable/symbol pairs and a version smoke check. The separate backend workflow reuses verified helpers for two lifecycle regressions and twelve finite capture cases on a disposable Windows runner. Its draft artifact pins must be replaced with verified build values before qualification can proceed.

`verify_symbols.py` performs offline manifest hash, AMD64 PE and corresponding PDB GUID/age checks with bounded reads. Archive digest and source/build provenance must be checked separately.

Build outputs are unsigned experimental candidates. Source review, a successful build and hosted tests do not certify desktop-package compatibility, original-host execution, installation or historical crash resolution. These workflows do not install or activate the repair on a user's computer.

Upstream source licensing is retained in `UPSTREAM-LICENSE`; qualification artifacts also include it.
