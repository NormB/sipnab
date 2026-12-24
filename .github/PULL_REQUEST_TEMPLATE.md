<!-- Thanks for contributing to sipnab! Keep this concise. -->

## Summary

<!-- What does this change and why? -->

## Related issues

<!-- e.g. Closes #123 -->

## Type of change

- [ ] Bug fix
- [ ] New feature
- [ ] Refactor / internal
- [ ] Documentation
- [ ] CI / build / tooling

## Checklist

- [ ] Tests added or updated, including one that fails without this change (and `cargo test` passes locally)
- [ ] `cargo clippy` is clean (CI builds with `-Dwarnings`)
- [ ] `scripts/check-rustfmt.sh --fix` applied
- [ ] Docs / README / website updated if behavior or flags changed
- [ ] `CHANGELOG.md` has an entry under `## [Unreleased]` for a user-visible change
- [ ] Security impact considered against the trust boundaries in [threat-model.md](../docs/threat-model.md)
- [ ] No secrets, private hostnames, addresses or home paths in the diff
- [ ] The change follows the [AI policy](https://github.com/NormB/sipnab/blob/main/AI_POLICY.md)
- [ ] Any new analysis claim is honest and backed by the implementation (cite the RFC/ITU standard where relevant)
- [ ] **Who reads this, and is that where it's written?** If the change adds a
      caveat, a limit or a disclosure, check it lands where its consumer looks —
      an MCP tool description rather than a code comment, a JSON field rather
      than a stderr warning, an assertion at the layer the invariant can break.
      See [invariants.md](../docs/internals/invariants.md#who-reads-this).
