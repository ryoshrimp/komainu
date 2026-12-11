-- #41: RFC 9101 §10.5.
ALTER TABLE clients
    ADD COLUMN require_signed_request_object boolean NOT NULL DEFAULT false;
