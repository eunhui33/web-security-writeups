# [JWT] JWT authentication bypass via flawed signature verification

> Difficulty: Apprentice
> Tags: BSCP, PortSwigger, JWT, Apprentice

## Overview
A JWT session where the server verifies the signature but lets the token's own `alg` header decide *how*. Setting `alg` to `none` disables verification (the `alg:none` attack); the `sub` claim can then be rewritten to `administrator` to reach `/admin` and delete users.

## Vulnerability
A JWT is `header.payload.signature` (base64url). The server trusts the client-supplied `alg` header to choose the verification method, so `alg:none` makes it accept the token as unsigned and skip verification entirely. Two independent changes are required: `alg` → `none` turns the integrity check off, and `sub` → `administrator` changes the identity the session is trusted as. **Impact:** full authentication bypass and privilege escalation to admin from any low-privileged account.

## Exploitation
1. Log in as `wiener:peter`; the `session` cookie is a JWT. Decode it — header `alg` is `RS256`, payload `sub` is `wiener`.
   ![screenshot: decoded header (alg:RS256) and payload (sub:wiener)](img/jwt-authentication-bypass-via-flawed-signature-verification-03.png)

2. Change `sub` to `administrator` only and replay `/admin` — still `401`. The server verifies the `RS256` signature, which no longer matches the tampered payload.
   ![screenshot: only sub changed → 401](img/jwt-authentication-bypass-via-flawed-signature-verification-05.png)

3. Also set header `alg` to `none` and empty the signature, keeping the trailing dot (`header.payload.`):
   ```
   eyJhbGciOiJub25lIn0.eyJpc3MiOiJwb3J0c3dpZ2dlciIsImV4cCI6MTc5NjE5MjQ1MSwic3ViIjoiYWRtaW5pc3RyYXRvciJ9.
   ```
   ![screenshot: alg also set to none](img/jwt-authentication-bypass-via-flawed-signature-verification-06.png)

4. Replay `/admin` with both changes → `200`, admin panel. Request `/admin/delete?username=carlos` with the same token → `302`. The lab is solved.
   ![screenshot: both tampered → 200 admin panel](img/jwt-authentication-bypass-via-flawed-signature-verification-07.png)
   ![screenshot: carlos deleted, lab solved](img/jwt-authentication-bypass-via-flawed-signature-verification-09.png)

## Key takeaway
When the client-supplied `alg` header decides whether the signature is verified, `alg:none` switches verification off and an unsigned, attacker-controlled token is accepted. Test `alg:none` (and case variants like `None`/`nOnE`) with an emptied signature, and mutate identity claims such as `sub` and `role`. Fix: pin the accepted algorithms server-side (allowlist) and reject `none`.
