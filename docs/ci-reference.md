# CI reference model

A deterministic in-memory reference for distinct builder/verifier/approver/deployer identities and scope-bound release grants. Caller-provided identity and evidence are trusted inputs, not proof of authentication. No signing, durable replay store, distributed fencing, or deployment implementation. A production authority must be independently administered and fail closed.

Run `cargo test --locked --offline`. No external dependencies. Rust 1.70+ is the intended minimum; local execution has not been verified. AI-assisted contribution.
