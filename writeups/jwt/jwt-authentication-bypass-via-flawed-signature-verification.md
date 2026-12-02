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

2. Inspect the issued `session` JWT — it is `header.payload.signature`.
   ![screenshot: the issued session JWT value](img/jwt-authentication-bypass-via-flawed-signature-verification-02.png)

3. Decode the header (first segment) and payload (middle segment). The header carries the algorithm; the payload carries the identity.
   ```json
   // header
   {"kid":"ac4e2331-2d59-4cae-ae0d-9ecd2f070ffb","alg":"RS256"}
   // payload
   {"iss":"portswigger","exp":1796192451,"sub":"wiener"}
   ```
   ![screenshot: decoded header (alg:RS256) and payload (sub:wiener)](img/jwt-authentication-bypass-via-flawed-signature-verification-03.png)

4. First, change the payload `sub` from `wiener` to `administrator` and re-encode it as base64url.
   ```json
   {"iss":"portswigger","exp":1796192451,"sub":"administrator"}
   ```
   ![screenshot: sub changed to administrator and re-encoded](img/jwt-authentication-bypass-via-flawed-signature-verification-04.png)

5. Send `/admin` with only `sub` changed — it is **still 401**. This server verifies the signature, so tampering with the payload no longer matches the original `RS256` signature and the token is rejected. We need a way past signature verification.
   ```
   HTTP/2 401 Unauthorized
   Admin interface only available if logged in as an administrator
   ```
   ![screenshot: token with only sub changed → 401](img/jwt-authentication-bypass-via-flawed-signature-verification-05.png)

6. So change the header `alg` from `RS256` to `none`. Now the server treats the token as unsigned and skips verification. Empty the signature but **keep the trailing dot**, so the token stays `header.payload.` (three segments).
   ```
   header : {"alg":"none"}
   payload: {"iss":"portswigger","exp":1796192451,"sub":"administrator"}

   // final token (note the trailing dot)
   eyJhbGciOiJub25lIn0.eyJpc3MiOiJwb3J0c3dpZ2dlciIsImV4cCI6MTc5NjE5MjQ1MSwic3ViIjoiYWRtaW5pc3RyYXRvciJ9.
   ```
   ![screenshot: alg also changed to none and re-encoded](img/jwt-authentication-bypass-via-flawed-signature-verification-06.png)

7. Replay `/admin` with both `alg` and `sub` tampered. With verification skipped, the admin panel returns `200`.
   ![screenshot: alg+sub tampered → 200, admin panel](img/jwt-authentication-bypass-via-flawed-signature-verification-07.png)

8. Use the delete link exposed in the panel (`/admin/delete?username=carlos`) with the same token. It redirects with `302`.
   ```http
   GET /admin/delete?username=carlos HTTP/2
   Host: <lab-id>.web-security-academy.net
   Cookie: session=eyJhbGciOiJub25lIn0.eyJpc3MiOiJwb3J0c3dpZ2dlciIsImV4cCI6MTc5NjE5MjQ1MSwic3ViIjoiYWRtaW5pc3RyYXRvciJ9.
   ```
   ![screenshot: carlos delete request → 302](img/jwt-authentication-bypass-via-flawed-signature-verification-08.png)

9. The lab is marked **Solved**.
   ![screenshot: lab solved](img/jwt-authentication-bypass-via-flawed-signature-verification-09.png)

## Notes (pitfalls hit while solving)
- **`alg:none` alone is not enough — `sub` must change too.** Disabling the signature check does not make you admin; the server still reads `sub`. Leave `sub` as `wiener` and `/admin` stays `401`.
  - `alg:none` = integrity check **off** (is this token tampered? not checked)
  - `sub:administrator` = **identity** change (whose session is this?)
  - Analogy: `alg:none` tells the guard "don't check the hologram," while `sub` is the name on the ID card. Switch the check off and the name still reads `wiener` → denied. The name field must also become `administrator`.
- **The trailing dot keeps vanishing — the most common failure here.** Even with an empty signature the token must be `header.payload.` (three segments, two dots). Re-encoding in Burp's Decoder and pasting tends to drop the empty third segment, leaving `header.payload` (one dot) → rejected. Type the final `.` into the cookie by hand.
- **`sub` is an account name, not the URL path.** The admin account is `administrator`; `/admin` is just the URL. `sub:"admin"` keeps returning `401`. The 401 text hints it: "...as an **administrator**".
- **base64url ≠ standard base64** (no `=` padding, `-`/`_` for `+`/`/`). A JWT Editor extension automates the `alg:none` attack and keeps the trailing dot, avoiding most of these traps.

## Key takeaway
When a server lets the client-supplied `alg` header decide whether and how the signature is verified, an attacker can set `alg:none` to switch verification off and have an unsigned, fully attacker-controlled token accepted. Always test `alg:none` (and case variants like `None`/`nOnE`) with an emptied signature, and mutate identity claims such as `sub` and `role` alongside it. The fix is to pin the accepted algorithms server-side (allowlist) and reject `none`.
