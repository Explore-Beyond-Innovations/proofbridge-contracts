# registrar v1 (retired)

The home-chain half of registration by proof: it appended a `REGISTERED` leaf that the peer chain's
key registry consumed through the notary (`register_by_proof`). Retired with the notary.
Not a workspace member, so it is not built or tested.

- `src/`: the contract as it last shipped.
- `core/registration_subject_v1.rs`: the `proofbridge-core` helper only it and the registry used.
