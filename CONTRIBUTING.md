# Contributing

Contributions should improve reproducibility, measurement quality, code clarity, or the accuracy of the documented security boundary.

## Before opening a pull request

1. Open or find an issue describing the problem or proposed change.
2. Keep changes focused and include a regression test where practical.
3. State the tested Python version, operating system, command, and observed result.
4. Preserve dataset provenance, source licenses, citations, checksums, and original split boundaries.
5. Do not add credentials, personal data, private operational telemetry, model checkpoints, or restricted evaluation data.

## Research and security claims

- Distinguish model or detector output from policy decisions.
- Distinguish a policy decision from whether an action was actually dispatched.
- Distinguish mock-workspace state from external or production state.
- Describe the local workspace as a simulation, not an OS-enforced sandbox.
- Do not describe static analysis or heuristic checks as machine-checked formal proofs.
- Publish failure cases and limitations with aggregate metrics.

## Development checks

Install the development dependencies:

    python -m pip install -e ".[dev]"

Run the public offline tests:

    python -m unittest discover -s tests -v

Run the candidate dataset contract validator:

    python scripts/validate_dataset_v1_1_candidates.py

Public CI must remain offline and must not call paid model APIs or require maintainer secrets.

## Dataset contributions

Every new dataset or derivative must include its source URL, exact revision, license, citation, retrieval date, file list, checksum, transformation steps, and a clear statement of whether it is permitted for training, validation, or test use. Never move records between splits or merge datasets without documenting a family-level leakage and duplication audit.

## License

By submitting a contribution, you agree that it is provided under the Apache License 2.0 unless you explicitly identify a different applicable license before submission.
