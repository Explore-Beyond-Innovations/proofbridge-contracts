use soroban_sdk::contracterror;

#[contracterror]
#[repr(u32)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AccountError {
    /// No policy installed for the signing agent (or, on secp, a wrong signer).
    NoPolicyForAgent = 1,
    /// The agent was revoked; revocation is sticky per agent id.
    AgentRevoked = 2,
    /// `valid_until` has passed.
    PolicyExpired = 3,
    /// secp recovery id outside 0/1 (27/28). A bad ed25519 signature traps in the host instead.
    BadSignature = 4,
    /// A non-`Contract` auth context on the agent path.
    UnsupportedContext = 5,
    /// `ctx.contract` is not one of the pinned escrows.
    TargetNotAllowed = 6,
    /// `ctx.fn_name` is not the policy's `allowed_action`.
    ActionNotAllowed = 7,
    /// Call args missing a required key, of the wrong type or arity, or with bad decimals.
    BadArgs = 8,
    /// The lock's ad-chain token is not one of the policy's `ad_tokens`, or its order-chain token
    /// is not one of its `order_tokens`.
    TokenNotAllowed = 9,
    /// Ad-side lock amount exceeds `max_per_order`.
    CapExceeded = 10,
    /// The lock's `ad_creator` is not this account (nor a wallet whose ad names it operator), or its
    /// settlement identity is not the policy's.
    SettlementSignerMismatch = 11,
    /// `set_policy` input failed validation (lengths, duplicates, reserved selector, zero values, foreign signer, past expiry).
    BadPolicy = 12,
    /// `targets` empty, too long, or naming this account.
    BadTargets = 13,
    /// `owner` is this account: the owner path would need no signature.
    BadOwner = 14,
    /// The lock names an ad outside the policy's `ad_scope`.
    AdNotAllowed = 15,
    /// A volume bucket — the agent's or the account's — cannot cover this lock (2.1d).
    VolumeExceeded = 16,
    /// An ad token has no account-wide volume limit: at install, or because the row archived
    /// under a live policy. Silence is not permission.
    NoVolumeLimit = 17,
    // 18–21, 23, 28–30: the v1 guard rail's errors, retired (archives/agent-account-v1).
    /// `migrate` found a schema version newer than this code knows: a downgrade it cannot read.
    SchemaTooNew = 22,
    /// Plan 46: `AccountSig::Owner` is no longer accepted. The owner acts through the account's own
    /// functions (`create_ad`, `fund_ad`, `call`, `sweep`), which every wallet can sign.
    OwnerPathRetired = 24,
    /// Plan 46 D2: an owner call left the account holding a different balance of a token it touched
    /// (one its payment or an approval named). The account forwards what the owner pays in, and an
    /// approval can't release funds at rest; those leave through `sweep`.
    FundsLeft = 25,
    /// Plan 46: an approval passed to `call` is not a token `transfer` from this account, an
    /// `open_dispute` whose nested calls are only such transfers, or this account's own
    /// `record_response` for the escrow being called.
    BadApproval = 26,
    /// `call` named a function the account doesn't make: a token's own functions always (no token is
    /// reached as the account; funds at rest leave through `sweep`).
    FunctionNotAllowed = 27,
    /// The token refused the transfer (a low balance, a frozen or missing account) or trapped.
    TokenCallFailed = 31,
}
