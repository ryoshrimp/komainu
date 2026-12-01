# Security checklists

One checklist per specification that komainu supports. Each one lists the requirements of the
specification, says whether komainu meets them, and links every gap to an issue.

| Specification | Checklist | Side | Open gaps |
|---|---|---|---|
| RFC 6749, OAuth 2.0 | [rfc6749.md](rfc6749.md) | Authorization server | #134 |
| RFC 6750, Bearer Token Usage | [rfc6750.md](rfc6750.md) | Resource server | — |
| RFC 7009, Token Revocation | [rfc7009.md](rfc7009.md) | Authorization server | — |
| RFC 7521 and RFC 7523, JWT assertions | [rfc7523.md](rfc7523.md) | Authorization server | #135, #136 |
| RFC 7591, Dynamic Client Registration | [rfc7591.md](rfc7591.md) | Authorization server | #130, #131, #132, #133 |
| RFC 7592, Registration Management | [rfc7592.md](rfc7592.md) | Authorization server | #78 |
| RFC 7636, PKCE | [rfc7636.md](rfc7636.md) | Authorization server | — |
| RFC 7662, Token Introspection | [rfc7662.md](rfc7662.md) | Authorization server | #67 |
| RFC 8252, OAuth 2.0 for Native Apps | [rfc8252.md](rfc8252.md) | Authorization server | — |
| RFC 8414, Authorization Server Metadata | [rfc8414.md](rfc8414.md) | Authorization server | — |
| RFC 8707, Resource Indicators | [rfc8707.md](rfc8707.md) | Authorization server | — |
| RFC 9068, JWT Profile for Access Tokens | [rfc9068.md](rfc9068.md) | Authorization server | — |
| RFC 9207, Issuer Identification | [rfc9207.md](rfc9207.md) | Authorization server | — |
| RFC 9700, Security Best Current Practice | [rfc9700.md](rfc9700.md) | Authorization server | #2, #32, #40 |
| RFC 9701, JWT Response for Token Introspection | [rfc9701.md](rfc9701.md) | Authorization server | #67 |
| RFC 9728, Protected Resource Metadata | [rfc9728.md](rfc9728.md) | Resource server | #32 |
| RFC 10017, OAuth 2.0 for Browser-Based Applications | [rfc10017.md](rfc10017.md) | Authorization server | #2 |
| OAuth Client ID Metadata Document (draft-ietf-oauth-client-id-metadata-document-03) | [client-id-metadata-document.md](client-id-metadata-document.md) | Authorization server | #80, #89, #90, #126, #127, #128, #129 |
| MCP authorization (version 2026-07-28) | [mcp-authorization.md](mcp-authorization.md) | Authorization server and resource server | #104, #105, #127 |

Not covered: the JOSE specifications (RFC 7515 to RFC 7519) and the JWT BCP (RFC 8725), which
`komainu-jose` builds on. Issue #137 tracks a checklist for them.
