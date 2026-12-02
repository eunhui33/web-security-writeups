# [JWT] JWT authentication bypass via flawed signature verification

> Difficulty: Apprentice
> Tags: BSCP, PortSwigger, JWT, Apprentice

## Overview
A session mechanism built on JWTs where the server *does* verify the signature but decides *how* to verify it from the token's own `alg` header. By setting `alg` to `none`, a client tells the server the token is unsigned, so the server skips signature verification entirely — the classic `alg:none` attack. With verification disabled, the attacker rewrites `sub` to reach the admin panel at `/admin` and delete arbitrary users.

## Vulnerability
A JWT is `header.payload.signature`, each part base64url-encoded. Verifying the signature is what binds the payload to a key the server controls. The flaw here is that the server trusts the attacker-supplied `alg` header to choose the verification method: when `alg` is `none`, it treats the token as unsigned and performs no verification at all. Two changes are required, and they do different jobs:

- `alg` → `none` turns the integrity check **off** (nothing will reject a tampered token).
- `sub` → `administrator` changes **who** the session is trusted as.

`alg:none` alone does not grant admin — it only removes the guard. The identity still comes from `sub`, so both must change.

## Exploitation
1. Log in as `wiener:peter`. The `session` cookie issued on login is a JWT.
   ![screenshot: session cookie holding the JWT after login](img/jwt-authentication-bypass-via-flawed-signature-verification-01.png)

2. Send `GET /admin` as `wiener`. It is rejected:
   ```
   HTTP/2 401 Unauthorized
   ...
   Admin interface only available if logged in as an administrator
   ```
   ![screenshot: /admin restricted to administrator](img/jwt-authentication-bypass-via-flawed-signature-verification-02.png)

3. Decode the header (first segment) and payload (middle segment). The header carries the algorithm; the payload carries the identity.
   ```json
   // header
   {"kid":"ac4e2331-2d59-4cae-ae0d-9ecd2f070ffb","alg":"RS256"}
   // payload
   {"iss":"portswigger","exp":1796192451,"sub":"wiener"}
   ```
   ![screenshot: decoded header (alg:RS256) and payload (sub:wiener)](img/jwt-authentication-bypass-via-flawed-signature-verification-03.png)

4. Make two changes and empty the signature:
   - header `alg`: `RS256` → `none` (keep `kid` or replace the whole header with `{"alg":"none"}` — either works)
   - payload `sub`: `wiener` → `administrator`
   - Clear the signature but **keep the trailing dot**, so the token stays `header.payload.` (three segments).
   ```
   header : {"alg":"none"}
   payload: {"iss":"portswigger","exp":1796192451,"sub":"administrator"}

   // final token (note the trailing dot)
   eyJhbGciOiJub25lIn0.eyJpc3MiOiJwb3J0c3dpZ2dlciIsImV4cCI6MTc5NjE5MjQ1MSwic3ViIjoiYWRtaW5pc3RyYXRvciJ9.
   ```
   ![screenshot: token tampered to alg:none + sub:administrator, signature emptied with trailing dot kept](img/jwt-authentication-bypass-via-flawed-signature-verification-04.png)

5. Replay `GET /admin` with the tampered token. With no signature to check, `alg:none` lets it through and the admin panel returns `200`.
   ![screenshot: admin panel returned 200 with the unsigned token](img/jwt-authentication-bypass-via-flawed-signature-verification-05.png)

6. Use the delete link exposed in the panel to remove carlos, sending it with the same token. The lab is solved.
   ```http
   GET /admin/delete?username=carlos HTTP/2
   Host: <lab-id>.web-security-academy.net
   Cookie: session=eyJhbGciOiJub25lIn0.eyJpc3MiOiJwb3J0c3dpZ2dlciIsImV4cCI6MTc5NjE5MjQ1MSwic3ViIjoiYWRtaW5pc3RyYXRvciJ9.
   ```
   ![screenshot: carlos delete request, lab marked solved](img/jwt-authentication-bypass-via-flawed-signature-verification-06.png)

## Notes (pitfalls hit while solving)
- **`alg:none` alone is not enough — `sub` must change too.** Disabling the signature check does not make you admin; the server still reads `sub`. Leave `sub` as `wiener` and `/admin` stays `401`. Think of `alg:none` as telling the guard "don't check the hologram" and `sub` as the name on the ID card — the guard still reads the name.
- **The trailing dot keeps vanishing — the most common failure here.** Even with an empty signature the token must be `header.payload.` (three segments, two dots). Re-encoding in Burp's Decoder and pasting tends to drop the empty third segment, leaving `header.payload` (one dot) → rejected. Type the final `.` into the cookie by hand.
- **`sub` typo — `administrator`, not `admininstrator`.** It is `admin` + `i` + `strator`. A one-letter slip during re-encoding yields "no such account" → `401`. Decode and verify character by character.
- **`sub` is an account name, not the URL path.** The admin account is `administrator`; `/admin` is just the URL. `sub:"admin"` keeps returning `401`. The 401 text hints it: "...as an **administrator**".
- **Don't send the untouched original token by mistake.** If the header is still `RS256` and `sub` still `wiener`, that's the original and `401` is expected — not a decoder bug. Decode both segments before sending.
- **The lab host subdomain changes** when the instance is recreated; stale Repeater tabs point at a dead host and return empty responses. Rebuild tabs against the current host.
- **base64url ≠ standard base64** (no `=` padding, `-`/`_` for `+`/`/`). A JWT Editor extension automates the `alg:none` attack and keeps the trailing dot, avoiding most of these traps.

## Key takeaway
When a server lets the client-supplied `alg` header decide whether and how the signature is verified, an attacker can set `alg:none` to switch verification off and have an unsigned, fully attacker-controlled token accepted. Always test `alg:none` (and case variants like `None`/`nOnE`) with an emptied signature, and mutate identity claims such as `sub` and `role` alongside it. The fix is to pin the accepted algorithms server-side (allowlist) and reject `none`.
