ALTER TABLE clients ADD COLUMN introspection_resources text[] NOT NULL DEFAULT '{}';
ALTER TABLE authorization_requests ADD COLUMN resources text[] NOT NULL DEFAULT '{}';
ALTER TABLE authorization_codes ADD COLUMN resources text[] NOT NULL DEFAULT '{}';
ALTER TABLE consents ADD COLUMN resources text[] NOT NULL DEFAULT '{}';
ALTER TABLE grants ADD COLUMN resources text[] NOT NULL DEFAULT '{}';
ALTER TABLE access_tokens ADD COLUMN audiences text[] NOT NULL DEFAULT '{}';
-- F-18: 既存のグラントは登録した全 audience 向けだった
UPDATE grants g SET resources = c.access_token_audiences FROM clients c WHERE g.client_id = c.id;
-- 未使用の認可コードと処理中の認可要求も、従来は全 audience 向けとして扱われた
UPDATE authorization_codes a SET resources = c.access_token_audiences FROM clients c WHERE a.client_id = c.id;
UPDATE authorization_requests r SET resources = c.access_token_audiences FROM clients c WHERE r.client_id = c.id;
