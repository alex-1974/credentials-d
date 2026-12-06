# Action manifest review — 2026-12-06

Scope: exact pinned action.yml manifests; not a full source audit, npm advisory review or download integrity verification.

| Action manifest | Runtime | Nested action |
| --- | --- | --- |
| [actions/checkout @ 3d3c42e5aac5ba805825da76410c181273ba90b1](https://github.com/actions/checkout/blob/3d3c42e5aac5ba805825da76410c181273ba90b1/action.yml) | node24 | None declared |
| [dlang-community/setup-dlang @ 5d239e99bc553874d9362e7e6aeeac9454b6789f](https://github.com/dlang-community/setup-dlang/blob/5d239e99bc553874d9362e7e6aeeac9454b6789f/action.yml) | node24 | None declared |
| [actions/upload-artifact @ ea165f8d65b6e75b540449e92b4886f43607fa02](https://github.com/actions/upload-artifact/blob/ea165f8d65b6e75b540449e92b4886f43607fa02/action.yml) | node20 | None declared |
| [actions/download-artifact @ d3f86a106a0bac45b974a628896c90dbdf5c8093](https://github.com/actions/download-artifact/blob/d3f86a106a0bac45b974a628896c90dbdf5c8093/action.yml) | node20 | None declared |
| [actions/upload-pages-artifact @ 7b1f4a764d45c48632c6b24a0339c27f5614fb0b](https://github.com/actions/upload-pages-artifact/blob/7b1f4a764d45c48632c6b24a0339c27f5614fb0b/action.yml) | composite | actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 |
| [actions/configure-pages @ 983d7736d9b0ae728b81ab479565c72886d7745b](https://github.com/actions/configure-pages/blob/983d7736d9b0ae728b81ab479565c72886d7745b/action.yml) | node20 | None declared |
| [actions/deploy-pages @ d6db90164ac5ed86f2b6aed7e0febac5b3c0c03e](https://github.com/actions/deploy-pages/blob/d6db90164ac5ed86f2b6aed7e0febac5b3c0c03e/action.yml) | node20 | None declared |

All seven manifests were retrieved at the exact pinned commits. The only nested uses reference is already pinned to the same upload-artifact commit as the repository workflows. The composite also invokes runner tar/gtar and shell tools. JavaScript actions invoke bundled dist code; pinning does not independently verify its npm dependency provenance. Node runtime, runner images, downloaded compilers and package mirrors remain trust boundaries. Review upstream lockfiles, distribution integrity checks and applicable advisories before release; do not infer vulnerability clearance from this manifest review. Node20 migration must be separately qualified, not silently substituted in this change.
