# Extra hardening after the scans

Three small points came out of the Slither and Scout investigations that were safe as they stood but could be
tighter. This page is the plan for them. It is written before the code.

## In plain terms

None of these is a way to take funds or block someone. Each is a place where a contract accepted input it had
no reason to accept, or relied on its caller behaving well. Two can be tightened with a few lines. The third
cannot be tightened inside the contract without changing how bonds are paid, so it is described here and left
for a decision.

## 1. The deposit tree's proof check caps its list (Stellar)

`verify_inclusion` on `merkle-manager` is a read-only view. It takes a list of sibling hashes from the caller
and has no limit on its length. A list of thousands of entries is refused in the end, but only after the
contract has walked all of it, and the cost of that walk grows with the square of the list.

The change: refuse a sibling list longer than 125 entries before doing any work, with the message
`MMR: too many siblings`. The tallest mountain the tree can hold has 2^125 leaves, and a proof under it has
125 siblings. A test builds that proof and checks it still verifies.

Nothing on the money path calls this view, so this is about cost and tidiness. The EVM twin of this check
lives in the `solidity-mmr` library, which is a separate upstream project and is not changed here.

## 2. The objection fund refuses an order with extra entries (Stellar)

The objection fund takes an order as a map and passes it to the escrow. The escrow reads the 17 fields it
knows and ignores anything else in the map. The tests show extra entries change nothing: the escrow hashes
only its own fields, and the fund approves one exact call. Still, there is no reason to accept them.

The change: `object_ad` and `object_order` refuse a map that does not have exactly 17 entries, with the
existing `BadParams` error, before anything is spent or recorded.

The number 17 is the field count of `OrderParams` on both escrows. A test compares it with the real structs,
so adding a field to an order without updating the fund fails a test instead of breaking objections quietly.

## 3. Who pays a dispute bond (EVM): described, not changed

On EVM the dispute manager takes the bond from an address the escrow names. It is safe because only a
registered escrow can call it and both escrows always name their own caller. Four tests cover this. The
manager itself cannot check it: it sees the escrow as its caller, and has no way to learn who called the
escrow.

On Stellar this is already enforced by the platform. The dispute manager asks the payer to authorise the call
directly (`filer.require_auth()`), so no escrow could name someone else.

Making the EVM manager enforce it would mean changing the flow: the escrow would take the bond from its
caller and hand it on, so users would approve the escrow instead of the manager, and the bond would rest in
the escrow for a moment. That touches the web app, the relayer and the agent account policy. It is a design
change, not hardening, and is left for a decision.

## Tests

Each change gets a test that fails before it, passes after it, and fails again when the change is broken by
hand. The existing tests that recorded the old behaviour are changed to expect the refusal.

## Checklist

- [x] 1: sibling list capped
- [x] 2: order map must have exactly 17 entries
- [ ] 3: decision recorded (the reasoning is in the Slither report's limits; the decision is open)
- [x] Reports updated

## As built

| Change                               | Test that fails without it                                                                                                                 |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------ |
| Sibling cap in `merkle-manager`      | `scout_mm8_a_sibling_list_over_the_cap_is_refused_by_name`, `scout_mm8_the_cap_is_125_and_the_longest_real_proof_verifies`                 |
| Exact order size in `objection-fund` | `scout_of2_a_map_that_is_not_exactly_an_order_is_refused`, and the integration test `test_fund_refuses_a_map_that_is_not_exactly_an_order` |

Each row was checked by removing the change and watching the named test fail. With both changes in place the
`merkle-manager` tests (46), the `objection-fund` tests (49) and the integration suite (346) pass.
