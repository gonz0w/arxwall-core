# Advisory suite standards pilot

Owning issue: https://github.com/gonz0w/arxwall-console/issues/33

The owner authorized the shared Suite-Standards foundation on 2026-10-18.
`.suite-standards.json` pins the exact foundation commit and SHA-256 of the
[BSD Classic token reference](bsd-classic-v1.json). The reference records existing
Arxwall values and the shared Horvium stylesheet lineage; it changes no runtime
asset, dependency, workflow, native gate or browser acceptance.

The canonical private [standards source](https://github.com/gonz0w/suite-standards/tree/edab16a1d0334373aa365c037d81dd74eb59396b)
is published. Use a separately obtained checkout at the exact manifest revision
under `~/DEV/Suite-Standards`, then inspect adopted bytes with:

```sh
python3 ~/DEV/Suite-Standards/tools/suite.py adoption .suite-standards.json --root .
```

This is advisory drift inspection, not independent execution attestation or merge
authority. Existing AGENTS, CONTRIBUTING, security and milestone requirements stay
effective. Browser/accessibility acceptance remains owned by issue #17.

Obtain the immutable pinned standards revision through the reviewed source
acquisition process; compare its HEAD with the manifest before invoking the
inspector. Do not fetch a moving branch during checks.
Rollback removes the manifest and this reference directory, with no product-data
migration or runtime effect.
