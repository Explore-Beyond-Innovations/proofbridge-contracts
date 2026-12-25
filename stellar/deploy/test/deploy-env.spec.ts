import { test } from "node:test";
import assert from "node:assert/strict";
import { LOCAL_STELLAR_CHAIN_ID, namedOutsideLocal, requireDeployEnv, requireStellarChainId, assertStellarChainIdForEnv } from "../src/deploy-env.js";
import { DEFAULT_STELLAR_CHAIN_ID } from "../src/index.js";

test("the package's DEFAULT_STELLAR_CHAIN_ID is the local chain id, one number under two names", () => {
  assert.equal(DEFAULT_STELLAR_CHAIN_ID, LOCAL_STELLAR_CHAIN_ID);
  assert.equal(DEFAULT_STELLAR_CHAIN_ID, 1000001n);
});

// C-23: an unset DEPLOY_ENV used to mean local and gave a real network the local defaults.
test("DEPLOY_ENV is required, and only local, testnet or mainnet", () => {
  assert.throws(() => requireDeployEnv(undefined, {}), /DEPLOY_ENV is unset/);
  assert.throws(() => requireDeployEnv(undefined, { DEPLOY_ENV: "" }), /DEPLOY_ENV is unset/);
  assert.throws(() => requireDeployEnv(undefined, { DEPLOY_ENV: "staging" }), /not one of/);
  assert.equal(requireDeployEnv(undefined, { DEPLOY_ENV: "testnet" }), "testnet");
  assert.equal(requireDeployEnv("local", {}), "local", "the option wins over the environment");
});

// C-24: the dispute roles default to the deployer on local only.
test("a deployer-defaulted role must be named outside local", () => {
  assert.equal(namedOutsideLocal("DISPUTE_ARBITER", "local", "0xdeployer", {}), "0xdeployer");
  assert.throws(() => namedOutsideLocal("DISPUTE_ARBITER", "testnet", "0xdeployer", {}), /DISPUTE_ARBITER is unset for DEPLOY_ENV=testnet/);
  assert.equal(namedOutsideLocal("DISPUTE_ARBITER", "testnet", "0xdeployer", { DISPUTE_ARBITER: "0xarbiter" }), "0xarbiter");
});

// C-2: the Stellar chain id is signed into every registration and order; a wrong default fails
// every signature, and only at verification.
import { requireStellarChainId, stellarChainIdOrLocal } from "../src/deploy-env.js";

test("the Stellar chain id is explicit outside local", () => {
  assert.equal(requireStellarChainId(undefined, "local", {}), 1000001n);
  assert.throws(() => requireStellarChainId(undefined, "testnet", {}), /STELLAR_CHAIN_ID is unset for DEPLOY_ENV=testnet/);
  assert.equal(requireStellarChainId(undefined, "testnet", { STELLAR_CHAIN_ID: "1000002" }), 1000002n);
  // A-7: the option still wins over the environment, but it is tied to the env like the variable.
  assert.equal(requireStellarChainId(1000002n, "testnet", { STELLAR_CHAIN_ID: "1000001" }), 1000002n, "the option wins");
  assert.throws(() => requireStellarChainId(7n, "testnet", {}), /DEPLOY_ENV=testnet uses STELLAR_CHAIN_ID 1000002/);
  assert.throws(() => requireStellarChainId(undefined, "testnet", { STELLAR_CHAIN_ID: "0x1" }), /not a decimal id/);
});

test("commands that only find a manifest honour STELLAR_CHAIN_ID too", () => {
  assert.equal(stellarChainIdOrLocal(undefined, { STELLAR_CHAIN_ID: "1000002" }), 1000002n);
  assert.equal(stellarChainIdOrLocal(undefined, {}), 1000001n);
});

// A-7: the synthetic chain id is tied to the environment.
test("STELLAR_CHAIN_ID must match DEPLOY_ENV", () => {
  assert.equal(requireStellarChainId(undefined, "local", {}), 1000001n);
  assert.throws(() => requireStellarChainId(undefined, "local", { STELLAR_CHAIN_ID: "1000002" }), /DEPLOY_ENV=local uses STELLAR_CHAIN_ID 1000001/);
  assert.equal(requireStellarChainId(undefined, "testnet", { STELLAR_CHAIN_ID: "1000002" }), 1000002n);
  assert.throws(() => requireStellarChainId(undefined, "testnet", { STELLAR_CHAIN_ID: "1000001" }), /DEPLOY_ENV=testnet uses STELLAR_CHAIN_ID 1000002/);
  assert.throws(() => requireStellarChainId(undefined, "mainnet", { STELLAR_CHAIN_ID: "1000002" }), /cannot use the local or testnet/);
  assert.equal(requireStellarChainId(undefined, "mainnet", { STELLAR_CHAIN_ID: "1000003" }), 1000003n);
  assert.throws(() => assertStellarChainIdForEnv(1000001n, "testnet"), /testnet/);
});
