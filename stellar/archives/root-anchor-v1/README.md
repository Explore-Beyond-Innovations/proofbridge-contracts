# root-anchor v1 (retired)

The notary: signed peer-chain roots that the escrows' evidence doors read. Retired with the
two-clock design, where each chain ends an order on its own clock and no door reads the other chain.
Not a workspace member, so it is not built or tested.

- `src/`: the contract as it last shipped.
- `core/cross_contract_v1.rs`: the `proofbridge-core` helpers only it and the evidence doors used.
- `tests/integration_retired_v1.rs`: the integration tests and helpers removed with it.
