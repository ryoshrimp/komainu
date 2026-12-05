//! Attestation-Based Client Authentication (draft-ietf-oauth-attestation-based-client-auth).

mod auth;
mod challenge;
mod config;
mod jwt;
mod status;

pub use auth::{
    ATTEST_JWT_CLIENT_AUTH, ATTEST_JWT_CLIENT_AUTH_DPOP, CLIENT_ATTESTATION_CHALLENGE_HEADER,
    CLIENT_ATTESTATION_HEADER, CLIENT_ATTESTATION_POP_HEADER, WalletAttestationAuth,
};
pub use challenge::{
    AttestationChallengeConfig, AttestationChallenges, ChallengeConfigError, ChallengeSecret,
    InvalidChallengeSecret,
};
pub use config::{WalletAttestationConfig, WalletAttestationConfigError};
