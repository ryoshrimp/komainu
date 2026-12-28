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
| RFC 7800, Proof-of-Possession Key Semantics for JWTs | [rfc7800.md](rfc7800.md) | Resource server | — |
| RFC 8252, OAuth 2.0 for Native Apps | [rfc8252.md](rfc8252.md) | Authorization server | — |
| RFC 8414, Authorization Server Metadata | [rfc8414.md](rfc8414.md) | Authorization server | — |
| RFC 8628, Device Authorization Grant | [rfc8628.md](rfc8628.md) | Authorization server | none filed yet |
| RFC 8705, OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens | [rfc8705.md](rfc8705.md) | Authorization server | — |
| RFC 8707, Resource Indicators | [rfc8707.md](rfc8707.md) | Authorization server | — |
| RFC 8949, CBOR | [rfc8949.md](rfc8949.md) | Library (`komainu-cose`) | — |
| RFC 9052 and RFC 9053, COSE | [rfc9052.md](rfc9052.md) | Library (`komainu-cose`) | — |
| RFC 9068, JWT Profile for Access Tokens | [rfc9068.md](rfc9068.md) | Authorization server | — |
| RFC 9101, JWT-Secured Authorization Request (JAR) | [rfc9101.md](rfc9101.md) | Authorization server | — |
| RFC 9126, Pushed Authorization Requests | [rfc9126.md](rfc9126.md) | Authorization server | — |
| RFC 9207, Issuer Identification | [rfc9207.md](rfc9207.md) | Authorization server | — |
| RFC 9278, JWK Thumbprint URI | [rfc9278.md](rfc9278.md) | Library (`komainu-jose`) | — |
| RFC 9396, Rich Authorization Requests | [rfc9396.md](rfc9396.md) | Authorization server | #171, #172 |
| RFC 9421, HTTP Message Signatures (with RFC 9530 Content-Digest and FAPI 2.0 Http Signatures) | [rfc9421.md](rfc9421.md) | Resource server | — |
| RFC 9449, DPoP | [rfc9449.md](rfc9449.md) | Authorization server and resource server | — |
| RFC 9700, Security Best Current Practice | [rfc9700.md](rfc9700.md) | Authorization server | #2 |
| RFC 9701, JWT Response for Token Introspection | [rfc9701.md](rfc9701.md) | Authorization server and resource server | #67 |
| RFC 9728, Protected Resource Metadata | [rfc9728.md](rfc9728.md) | Resource server | — |
| RFC 9901, SD-JWT | [rfc9901.md](rfc9901.md) | Issuer | — |
| SD-JWT VC (draft-ietf-oauth-sd-jwt-vc-28) | [sd-jwt-vc.md](sd-jwt-vc.md) | Issuer | — |
| Token Status List (draft-ietf-oauth-status-list-21) | [status-list.md](status-list.md) | Issuer | — |
| RFC 10017, OAuth 2.0 for Browser-Based Applications | [rfc10017.md](rfc10017.md) | Authorization server | #2 |
| RFC 10027, Cross-Device Flows (BCP 247) | [rfc10027.md](rfc10027.md) | Authorization server | none filed yet |
| OAuth Client ID Metadata Document (draft-ietf-oauth-client-id-metadata-document-03) | [client-id-metadata-document.md](client-id-metadata-document.md) | Authorization server | #80, #89, #90, #126, #127, #128, #129 |
| MCP authorization (version 2026-07-28) | [mcp-authorization.md](mcp-authorization.md) | Authorization server and resource server | #104, #105, #127 |
| Attestation-Based Client Authentication (draft-ietf-oauth-attestation-based-client-auth-12) and HAIP 1.0 §4.4.1 | [wallet-attestation.md](wallet-attestation.md) | Authorization server | #205, #206 |
| OpenID for Verifiable Credential Issuance 1.0 | [oid4vci.md](oid4vci.md) | Credential issuer | #247, #248, #249 |
| OpenID4VC High Assurance Interoperability Profile 1.0 (HAIP) | [haip.md](haip.md) | Credential issuer and authorization server | #203 |
| JWT Secured Authorization Response Mode (JARM) | [jarm.md](jarm.md) | Authorization server | — |
| FAPI 2.0 Security Profile | [fapi2-security-profile.md](fapi2-security-profile.md) | Authorization server | #137 |
| FAPI 2.0 Message Signing | [fapi2-message-signing.md](fapi2-message-signing.md) | Authorization server (and §5.5.2 of the resource server) | #137 |
| ISO/IEC 18013-5, mdoc (issuer side) | [iso18013-5.md](iso18013-5.md) | Issuer | — |

Not covered: the JOSE specifications (RFC 7515 to RFC 7519) and the JWT BCP (RFC 8725), which
`komainu-jose` builds on. Issue #137 tracks a checklist for them.

## How a checklist is written

**File and heading.** A checklist for an RFC is `rfc<number>.md` (lower case, number only) and its
first heading is `# RFC <number> checklist`. RFC 7521 and RFC 7523 share `rfc7523.md`, and its
introduction says it covers both. Other specifications take a descriptive name, such as
`mcp-authorization.md` with `# MCP Authorization checklist`.

**Layout.** In this order:

1. The heading.
2. An introduction: a link to the specification with its full name in italics, one sentence on what
   it defines, and a sentence saying that the page lists the requirements that concern an
   **authorization server** (or a resource server, or an **Issuer**, for a checklist on that side)
   and whether komainu meets them.
3. A bulleted list: `Checked on` (the date, and "against the code at the commit that adds this
   file"), `Keep it current` (a pull request that adds or changes a security feature updates the
   matching row in the same pull request), `Design notes` (paths such as
   `../design/<dir>/README.md`), and `See also` (related checklists, written as ``the [RFC 9700
   checklist](rfc9700.md)``). After a review (see below), the `Checked on` bullet ends with a
   sentence that names the statuses whose rows were re-checked on that date, for example "The rows
   marked Gap and Not implemented, and all links, were re-checked on 2026-12-01."
4. The definition of `Status`: one bullet for each value the file uses.
5. The table `| Section | Requirement | Status | Notes |`.
6. Optionally `## Notes`, with a `### <topic>` subsection for an explanation that does not fit in
   a cell, and `## Using it` after it when the page needs a pointer to a guide. Another `##`
   section (`Upgrading`, `Known gaps`) may follow, and a checklist that covers both sides may
   split the table by side (`mcp-authorization.md`).

**Columns.**

- `Section`: the section of the specification, such as `§3.1.2`, or `§3.1.2, §4.1.3` for
  several. A section of another specification names it, such as `RFC 7521 §5.2`. A requirement
  without a section number has `—`. The MCP checklist names the page and the section of the MCP
  specification, such as `Authorization, Token Handling`.
- `Requirement`: the keyword first, then a summary in English: `MUST: ...`, `SHOULD NOT: ...`.
  A parameter is written as `` `token` (REQUIRED) ``.
- `Status`: one of the values below.
- `Notes`: what meets the requirement (a function, a type, a configuration key, a CLI option, the
  response status and error code) and where komainu is stricter or looser than the specification.
  The code is linked by file, and a new link has no line number. A row that overlaps a row of
  the RFC 9700 checklist starts `Notes` with `See §x of the [RFC 9700 checklist](rfc9700.md).`
  and takes its `Status` from that row. A row that does not overlap but is related ends `Notes`
  with `See also §x of the [RFC 9700 checklist](rfc9700.md).`

**Which requirements are listed.**

- Every requirement on the side the checklist covers (the authorization server, the resource
  server, or the Issuer) that uses a BCP 14 keyword (MUST, SHOULD, MAY and their variants).
- A requirement on a side the checklist does not cover (a client, or the other server) is listed as
  `Not applicable` only when komainu enforces it or it bears on komainu's behavior. The others share
  one row at the end of the table: `Client and resource server requirements not listed above`.
- A checklist for the Issuer side of a specification that has other sides (SD-JWT has a Holder and a
  Verifier) puts the requirements of the other sides in one row at the end of the table:
  `Holder and Verifier requirements not listed above`.
- The requirements of a feature that komainu does not have (the implicit grant, the password
  grant) share one `Not applicable` row for each feature.

**Status.** A row uses one of these values, and a checklist defines only the ones it uses.

| Value | Meaning |
|---|---|
| `Met` | komainu does it. `Notes` points to the code, to a design document or to another checklist. |
| `Met when configured` | komainu does it only when the operator sets the option named in `Notes`. |
| `Partially met` | komainu does part of it. `Notes` says which part. For a MUST or SHOULD, it ends with `The rest is tracked by #n.` |
| `Gap (#n)` | komainu does not do it. Issue #n tracks it. |
| `Not implemented` | komainu does not do it, and no issue tracks it. The requirement is optional (MAY or OPTIONAL). A MUST or SHOULD that komainu leaves out on purpose also has this value, and `Notes` starts with `Not followed on purpose: <reason> (#n, closed).` |
| `Not applicable` | The requirement is for a client, a resource server, an operator or the application that calls a library crate, or for a feature komainu does not have. |

**Gaps and issues.**

- Every `Gap (#n)` and every MUST or SHOULD that is only partly met has an issue. One issue holds
  one gap. Rows with the same cause share the issue and each names its number.
- Look for an existing issue before opening one (`gh issue list --state all --search "<keyword>"`).
  Use an open issue when there is one. An issue closed as not planned makes the row `Not
  implemented`, with the reason in `Notes`. An issue closed as a duplicate sends you to the
  original.
- A new issue has a title that says what to do and the section in parentheses
  (`認可エンドポイントで未知のパラメーターを無視する（RFC 6749 §3.1）`), or, when the first step
  is to decide whether komainu should meet the requirement, `〜かを決める（RFC 7009 §2.1
  SHOULD）`. Its body has the sections 背景 (the row, the present behavior, the requirement with
  its keyword), やること (a checkbox for the fix and one for the checklist row) and 参考 (the
  checklist, the code, the specification). Issues are written in Japanese. For a gap found in the
  MCP checklist, the body also quotes the requirement from the specification (with its URL) and
  proposes a fix. The label is `bug` for a MUST gap, `enhancement` for a SHOULD gap and
  `question` for a decision.
- Milestones: a gap issue is opened without a milestone, and a maintainer sets one later. A gap
  found in the MCP checklist goes to M1 when it breaks a MUST of MCP or stops an MCP client from
  working, and to M4 otherwise.

### Compliance tables for a profile

A profile that narrows other specifications (HAIP, for example) has a compliance table. It is
written like any checklist above, with these differences.

- **Overlap.** A row that another checklist already covers starts `Notes` with
  this sentence: `See <section> of the [<name> checklist](<file>.md).` When that checklist has several rows for
  the section, the reference adds a short summary of the requirement:
  `See <section> (<summary>) of the [<name> checklist](<file>.md).` The `Status` follows the
  keyword of the profile. When the profile uses the same keyword as the other checklist, the row has
  the same `Status`. When the profile makes the keyword stronger (a MAY that the profile turns into
  a MUST), the profile's keyword decides, so a row can be `Gap (#n)` here and `Not implemented`
  there. With several other rows, the row takes the weakest `Status` among them. From strongest to
  weakest, the order is `Met`, `Met when configured`, `Partially met`, `Gap`. If the other row is
  `Not implemented` or `Not applicable`, its `Status` is not copied: the row is judged from the
  keyword and the code.
- **Section.** The section of the profile. The specification that the profile refers to is named in
  `Requirement` or `Notes`. The `Requirement` of a scenario without a keyword starts `Scenario (no
  keyword):`. The requirements of the sides that the table does not cover (in HAIP, OpenID4VP and
  the Wallet and Verifier requirements) share one row at the end with `—` as the section, and
  `Notes` names what it leaves out.
- **Other parties.** A requirement whose subject is a Wallet, a key storage provider, an operator or
  the ecosystem is kept only when komainu enforces it or it bears on komainu's behavior. Such a row
  is `Not applicable`, and `Notes` says what komainu does (accepts it or refuses it). This rule comes
  before the rule that copies the `Status` of another checklist. When komainu does not refuse a
  requirement that it could refuse, the row stays `Not applicable`, an issue (label `question`)
  decides whether komainu should refuse it, and `Notes` ends with `Whether komainu should refuse it
  is tracked by #n.`
- **Status.** A requirement that the operator can meet with a setting (requiring client
  authentication, granting a `scope`, requiring PAR) is `Met when configured` when the profile asks
  the Issuer to require it, even if the row it refers to is `Met`, and `Notes` names the
  configuration key or the CLI option. A requirement that komainu meets as a library, and that
  `komainu-server` does not offer, is `Met`, and `Notes` says so. A conditional MUST that komainu
  has no feature for (signed Credential Issuer Metadata) is `Gap (#n)`, not `Not applicable`,
  because the ecosystem can satisfy the condition. A row is `Met` only on evidence: a function, a
  type, a configuration key or a test, or a row of another checklist. What cannot be checked is
  `Partially met`, and `Notes` says what is not checked. When the row it refers to is `Gap (#n)` and
  #n is open, the row uses #n. When #n is closed, a new issue is opened, and the other row is not
  changed.
- **Notes.** After the table, `## Notes` has a `###` subsection for each thing that does not fit in
  a cell: the versions of the specifications that the profile pins and the versions komainu follows
  (with the rows that the difference affects, or a sentence saying that none was found), a scenario
  that has no normative mechanism (and the test that shows komainu does it), and the parts of
  another profile that the profile refers to and that this table covers through other checklists.
  The conformance results are only supporting evidence: the page names the modules that pass and
  links to the conformance record for the known failures and skips. The record does not say which
  draft the suite checks against, so it is not evidence that the versions match.
- **Gaps.** One gap, one issue. The tracking issue of the profile is not the number of a `Gap`; the
  body of a new issue ends with `- トラッキング: #<tracking issue>`.
- **FAPI 2.0 tables.** The FAPI 2.0 tables follow these rules in addition.
  - *Numbers.* `Section` joins the section and the position of the item, in the form of the
    conformance module names: `§5.3.2.1-8`, `§5.4.1-1.2`, and `§5.4.3-3` for step 3 of the example.
    A note follows the items of its section (`§5.3.2.2 Note 3`; `§5.4.1 NOTE` in the Message
    Signing table), and one without a keyword starts `Note (no keyword):`. An item with two
    requirements is one row that states both. A condition goes first: `MUST (if DPoP is used): ...`.
  - *Keywords.* `shall` is written `MUST`, `shall not` `MUST NOT`, `should` `SHOULD`, `may` `MAY`.
  - *Per client.* komainu applies the profile to a client (`security_profile = "fapi2"`), not to
    the server. A requirement that a client attribute or a server setting meets is `Met when
    configured`, and `Notes` names them.
  - *Limits.* When the default meets the specification but the operator can set a value that does
    not (the lifetime of an authorization code or of a `request_uri`, the `iat` window of a DPoP
    proof), the row is `Met when configured`. `Notes` says what to set, and that
    `security_profile = "fapi2"` holds the value within the profile's range for that client.
  - *Tests.* `Notes` names the tests, and they come before `The rest is tracked by`. A row that
    refers to another checklist still names the tests that check its requirement, so that the reader
    need not open the other one. Three kinds of row name no test: `Not applicable`, a row that points
    to a whole table (§5 of Message Signing), and a row that is met because komainu does not have the
    feature (§6.1 of Message Signing).
  - *HAIP.* The rows that HAIP takes are set by `### HAIP` of the Security Profile table. It leaves
    out the rows that HAIP replaces (client authentication, clause 1 of §5.4.1) and the rows about
    OpenID Connect.
  - *Message Signing.* A row for the authorization server that points to a JAR, JARM or RFC 9701
    row looks only at the rows that it names, and does not copy the `Status` of the other rows of the
    same section. (The §5.5.2 rows are for `komainu-resource-server` and do not follow this.)

**Decisions.**

- A gap is not fixed in the change that writes the table. It gets an issue, as in the
  [Decisions](#decisions) of the review below.
- FAPI 2.0 Security Profile has its own table ([fapi2-security-profile.md](fapi2-security-profile.md)),
  and the HAIP table refers to the rows of that table that HAIP takes. FAPI 2.0 Message Signing has
  its own table too ([fapi2-message-signing.md](fapi2-message-signing.md)), and the FAPI sections of
  `rfc9101.md`, `jarm.md` and `rfc9701.md` only link to it.
- OpenID4VP, and the requirements of a Wallet and of a Verifier, are one row at the end.
- komainu follows the newer drafts of SD-JWT VC and Token Status List, not the drafts that HAIP
  pins. The rows are judged against komainu's versions, and the differences are in `## Notes`.
- A scenario without a normative mechanism (Combined Issuance) gets no new feature. A test that
  shows that komainu does it is enough, and one row records it.

## Reviewing the checklists

Review a checklist when a feature that it covers is added or changed, and at the end of each
milestone.

1. For every `Gap (#n)`, look at the issue (`gh issue view n --json state,stateReason`).
   - Open and still not met: keep the row.
   - Met by now: change the row to `Met`, write the evidence in `Notes` and comment on the issue.
     Leave closing it to a person.
   - Closed, and met: change the row to `Met`.
   - Closed as not planned: change the row to `Not implemented`, and start `Notes` with
     `Not followed on purpose: <the conclusion of the issue> (#n, closed).`
   - Closed as a duplicate: use the original issue and decide again.
2. For every `Partially met`, `Not implemented` and `Met when configured` row, check that the
   function, option and behavior that `Notes` names are still in the code. A MUST or SHOULD row that
   is `Not implemented` or `Partially met` and has no issue gets an issue, and the row becomes `Gap
   (#n)` or ends with `The rest is tracked by #n.` A `Not implemented` row that has a closed
   not-planned issue (`Not followed on purpose`) is the exception and needs none. A `Partially met`
   row for a MAY needs none either.
3. For every row, check that each function, type and constant that `Notes` names is still in the
   linked file (or in `crates/` when the row links none), and grep for anything that was moved or
   renamed. A link text that carries a line number (`[client.rs:1154]`) must still point at the
   item the number meant, so fix the number when it has moved.
4. Run the link check from the repository root:

   ```
   python3 -I scripts/check_md_links.py docs/security/*.md
   ```

   It builds anchors the way GitHub does, as an approximation (lower case, no backticks, no
   punctuation other than `_` and `-`, spaces to `-`, `-1` and `-2` for repeated headings). It exits
   with 0 and prints nothing when every relative link points to an existing file and every `#anchor`
   matches a heading of that file. Otherwise it prints `<file>:<line>: missing <target>` or
   `<file>:<line>: no anchor <target>` and exits with 1. It skips links inside code blocks and
   inline code. It does not check external URLs, `file.rs:NNN` line numbers, the names in `Notes`,
   setext headings, HTML `id` attributes, reference-style links (`[x]: path`), `](<...>)` links and
   percent-encoded paths, and the checklists use none of these.
5. After the review, add the re-checked sentence to the `Checked on` bullet (and update the date).
   When a `Gap (#n)` or a `The rest is tracked by #n.` changes, update the `Open gaps` column of the
   table above. If a row uses a status that the `Status` list of the file does not define, add the
   value to the list.
6. Add a row to the table above when a new checklist is added, and a `Not covered` note when a
   specification is left out.

### Decisions

- The checklists are not reorganized when they are reviewed. The columns, the sections and the
  order of the rows stay, and a review changes the rows, the `Checked on` bullet and the `Status`
  list. The wording of the `Status` definitions is not made uniform either.
- `Not implemented` keeps its definition ("no issue tracks it, and the requirement is optional")
  even though a MUST or SHOULD that is left out on purpose also uses it. The `Not followed on
  purpose` sentence in `Notes` explains those rows, so the definition does not need to change.
- A gap found while a checklist is written or reviewed gets an issue and nothing more. The fix
  is not part of the review.
- The link check is not part of CI. Running it is part of the review above. An external link
  checker (lychee, markdown-link-check) would add a dependency, and a script that uses only the
  standard library is enough.
- The checklists are in English only and are not translated, because they are for users.
- A checklist for each of RFC 7515 to RFC 7519 and RFC 8725 (JOSE and the JWT BCP) is not written
  as part of the review. Issue #137 tracks it.
