# [JWT] JWT authentication bypass via unverified signature

> Difficulty: Apprentice
> Tags: BSCP, PortSwigger, JWT, Apprentice

## Overview
A JWT session where the server never verifies the token signature. Any client can rewrite its own claims — escalating from a low-privileged user to `administrator`, reaching the admin panel at `/admin`, and deleting arbitrary users.

## Vulnerability
A JWT is `header.payload.signature` (base64url). The signature is the only thing binding the payload to a server-controlled key; here it is never checked, so the `sub` claim — the identity the session is trusted as — is fully attacker-controlled. Changing `sub` from `wiener` to `administrator` is enough to be treated as admin. **Impact:** authentication bypass and privilege escalation from any account.

## Exploitation
1. Log in as `wiener:peter`; the `session` cookie is a JWT. Decode the payload — `sub` is `wiener`.
   ![screenshot: decoded session JWT payload showing sub=wiener](img/jwt-authentication-bypass-via-unverified-signature-03.png)

2. Change `sub` to `administrator` and re-encode the payload only, leaving the header and signature untouched — no re-signing is needed because the signature is never checked.
   ![screenshot: payload re-encoded with sub=administrator](img/jwt-authentication-bypass-via-unverified-signature-04.png)

3. Replay `/admin` with the tampered token → `200`, admin panel. Request `/admin/delete?username=carlos` with the same token → the lab is solved.
   ![screenshot: admin panel returned 200 with the tampered session](img/jwt-authentication-bypass-via-unverified-signature-05.png)
   ![screenshot: carlos delete request, lab marked solved](img/jwt-authentication-bypass-via-unverified-signature-06.png)

## Key takeaway
If a server does not verify a JWT's signature, the token is nothing more than unsigned, client-controlled claims — tampering with `sub` / role claims yields immediate privilege escalation. On any JWT endpoint, test signature verification first, then mutate identity and authorization claims such as `sub`, `role`, or `isAdmin`.
