-- #41: JARM. Whether the response to the client is a signed JWT.
ALTER TABLE authorization_requests
    ADD COLUMN signed_response boolean NOT NULL DEFAULT false;
ALTER TABLE deferred_authorization_errors
    ADD COLUMN signed_response boolean NOT NULL DEFAULT false;
