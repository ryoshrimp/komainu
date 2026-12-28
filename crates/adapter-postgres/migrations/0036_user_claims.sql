CREATE TABLE user_claims (
    subject text PRIMARY KEY CHECK (octet_length(subject) BETWEEN 1 AND 255),
    claims jsonb NOT NULL,
    updated_at timestamptz NOT NULL
);
