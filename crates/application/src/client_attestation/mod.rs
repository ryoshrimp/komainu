//! Attestation-Based Client Authentication (draft-ietf-oauth-attestation-based-client-auth).

mod challenge;

pub use challenge::{
    AttestationChallengeConfig, AttestationChallenges, ChallengeConfigError, ChallengeSecret,
    InvalidChallengeSecret,
};
