# dispute-manager v1 (retired)

The dispute module that judged a trade: the arbiter ruled a forfeit or a refund, an answer door let
the other party respond, a review period followed a ruling, and forfeited bonds went to a fee pool.
Retired when a dispute became an extension of the refund request: the arbiter now only answers yes
(a fixed extension in which the co-signed unlock works again) or no, and no ruling moves money.
Not a workspace member, so it is not built or tested.

- `src/`: the contract and its unit tests as they last shipped.
- `core/dispute_v1.rs`: the `proofbridge-core` dispute rules it used (outcomes, forfeits, the
  review period).
