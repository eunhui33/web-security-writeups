# [JWT] JWT authentication bypass via unverified signature

> Difficulty: Apprentice
> Tags: BSCP, PortSwigger, JWT, Apprentice

## Overview
A session mechanism built on JWTs where the server never verifies the token signature. Because the signature is not checked, any client can rewrite its own session claims — escalating from a low-privileged user to `administrator`, reaching the admin panel at `/admin`, and deleting arbitrary users.

## Vulnerability
A JWT is `header.payload.signature`, each part base64url-encoded. The signature is the only thing binding the payload to a key the server controls; verifying it on every request is what stops a client from rewriting its own claims. Here the server accepts any token regardless of whether the signature matches the payload, so the `sub` claim — the identity the session is trusted as — is fully attacker-controlled. Changing `sub` from `wiener` to `administrator` is enough to be treated as an admin.

## Exploitation
1. Log in as `wiener:peter`. The `session` cookie issued on login is a JWT.
   ![screenshot: session cookie holding the JWT after login](img/jwt-authentication-bypass-via-unverified-signature-01.png)

2. Send `GET /admin` as `wiener`. The request is rejected:
   ```
   HTTP/2 401 Unauthorized
   ...
   Admin interface only available if logged in as an administrator
   ```
   ![screenshot: /admin restricted to administrator](img/jwt-authentication-bypass-via-unverified-signature-02.png)

3. Decode the payload (middle segment). The `sub` claim holds the current identity.
   ```json
   {"iss":"portswigger","exp":1796176969,"sub":"wiener"}
   ```
   ![screenshot: decoded session JWT payload showing sub=wiener](img/jwt-authentication-bypass-via-unverified-signature-03.png)

4. Change `sub` to `administrator`, re-encode the payload as base64url, and leave the header and signature untouched — the server does not verify the signature, so there is no need to re-sign.
   ```json
   {"iss":"portswigger","exp":1796176969,"sub":"administrator"}
   ```
   ![screenshot: payload re-encoded after changing sub to administrator](img/jwt-authentication-bypass-via-unverified-signature-04.png)

5. Replay `GET /admin` with the tampered token. Despite the signature no longer matching the payload, the admin panel returns `200`.
   ![screenshot: admin panel returned 200 with the tampered session](img/jwt-authentication-bypass-via-unverified-signature-05.png)

6. Use the delete link exposed in the panel to remove carlos, sending it with the same tampered token. The lab is solved.
   ```http
   GET /admin/delete?username=carlos HTTP/1.1
   Host: <lab-id>.web-security-academy.net
   Cookie: session=<JWT with sub changed to administrator>
   ```
   ![screenshot: carlos delete request, lab marked solved](img/jwt-authentication-bypass-via-unverified-signature-06.png)

## Notes
- `sub` is an account name, not the URL path. The admin account is `administrator` (hinted by the 401 text), not `admin` — the `/admin` path is unrelated to the username.
- Tamper only the payload segment; keep the header and signature as the original base64. Re-encoding the header breaks the token and the server returns `400`.
- JWTs use base64url: no `=` padding, `-`/`_` instead of `+`/`/`. A standard base64 encoder adds `=`, and Burp's "Smart decode" also decodes the header — both corrupt the token. Use a JWT tool, or edit the payload segment in place.

## Key takeaway
If a server does not verify a JWT's signature, the token is nothing more than unsigned, client-controlled claims — tampering with `sub` / role claims yields immediate privilege escalation. Whenever an endpoint relies on a JWT, test signature verification first, then try mutating identity and authorization claims such as `sub`, `role`, or `isAdmin`.
