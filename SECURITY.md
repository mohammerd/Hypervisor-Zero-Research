# Security policy and safe use

## Scope

This repository is an early-stage research prototype. It is not a production hypervisor, secure sandbox, endpoint security product, or certified agent-control system.

The local filesystem-copy engine is a test simulation. It does not provide kernel-enforced isolation or safely contain arbitrary hostile code. The pre-dispatch broker is limited to an in-memory mock workspace. The optional SDK decorator executes its wrapped callback in the caller's process after a heuristic verdict; it does not sandbox that callback. Do not connect these components to real accounts, production systems, external tools, sensitive files, credentials, or customer data.

## Reporting a vulnerability

Do not publish exploitable details, credentials, personal information, or sensitive logs in a public issue or pull request.

Use GitHub's private vulnerability reporting feature for this repository when it is enabled. If that feature is unavailable, contact the repository owner through a private GitHub channel before disclosing details publicly.

Reports should include the affected commit, a minimal reproduction using synthetic data, the expected security boundary, and the observed behavior. Do not test against systems or accounts you do not own or have explicit permission to assess.

## Research result handling

A detector verdict, quarantine decision, hash, synthetic test, or passing CI run is not proof of external containment. Report the execution backend, threat model, state-verification method, and known limitations. Keep private keys, operator credentials, unpublished telemetry, and private evaluation material out of this repository.

## Supported disclosure

We welcome responsible reports about code that is present in this public repository. Hosted services and operational systems that are not included here are out of scope for this repository's public security policy.
