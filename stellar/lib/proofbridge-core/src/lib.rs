//! Shared utilities for ProofBridge Stellar/Soroban contracts
//!
//! This crate contains common code used by both the AdManager and OrderPortal
//! contracts, including EIP-712 hashing, token operations, authentication
//! helpers, cross-contract client definitions, and shared types.

#![no_std]

extern crate alloc;

pub mod ad_id;
pub mod auth;
pub mod cross_contract;
pub mod decimal_scaling;
pub mod dispute;
pub mod eip712;
pub mod escrow_events;
pub mod escrow_ops;
pub mod escrow_storage;
pub mod fees;
pub mod genesis;
pub mod rate_limit;
pub mod secp;
pub mod timelock;
pub mod timing;
pub mod token;
pub mod ttl;
pub mod types;

#[cfg(test)]
mod fees_bonds_test;
#[cfg(test)]
mod parity_math_test;
#[cfg(test)]
mod route_pause_test;
#[cfg(test)]
mod scout_test;
#[cfg(test)]
mod test;
#[cfg(test)]
mod timelock_test;
