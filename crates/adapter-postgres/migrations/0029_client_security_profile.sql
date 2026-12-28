-- #40: FAPI mode. NULL: no profile.
ALTER TABLE clients
    ADD COLUMN security_profile text
        CHECK (security_profile IS NULL OR security_profile IN ('fapi2'));
