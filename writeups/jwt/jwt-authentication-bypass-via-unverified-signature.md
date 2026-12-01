# [JWT] JWT authentication bypass via unverified signature

> Difficulty: Apprentice
> Tags: BSCP, PortSwigger, JWT, Apprentice

## Overview
A JWT-based session mechanism where the server fails to verify the token's signature. Because the signature is never checked, the payload can be tampered with freely, letting a low-privileged user escalate to administrator and reach the admin panel at `/admin`.

## Vulnerability
A JWT is made of `header.payload.signature`. The signature is what binds the payload to a key the server controls — verifying it on every request is the only thing that stops a client from rewriting its own claims. Here the server accepts any token regardless of whether the signature matches the payload, so the `sub` claim (the identity the session is trusted as) is fully attacker-controlled. Changing `sub` from `wiener` to `administrator` is enough to be treated as an admin.

## Exploitation
1. Log in as `wiener:peter`. The session cookie issued on login is a JWT.
   ![screenshot: session cookie holding the JWT after login](img/jwt-authentication-bypass-via-unverified-signature-01.png)

2. Send `GET /my-account` to Burp Repeater and change the path to `/admin`. The response states the panel is restricted to the `administrator` user.
   ![screenshot: /admin restricted to administrator](img/jwt-authentication-bypass-via-unverified-signature-02.png)

3. Decode the JWT with the JWT Editor extension (or the Inspector). The payload's `sub` claim holds the current username.
   ```json
   {
     "iss": "portswigger",
     "sub": "wiener",
     "exp": 1700000000
   }
   ```

4. Change `"sub": "wiener"` to `"sub": "administrator"` and leave the signature untouched — the server does not verify it, so there is no need to re-sign.
   ```json
   {
     "iss": "portswigger",
     "sub": "administrator",
     "exp": 1700000000
   }
   ```
   ![screenshot: payload edited so sub is administrator](img/jwt-authentication-bypass-via-unverified-signature-03.png)

5. Replay `GET /admin` with the modified token. Despite the signature no longer matching the payload, the admin panel is returned.
   ![screenshot: admin panel reached with the tampered token](img/jwt-authentication-bypass-via-unverified-signature-04.png)

6. Use the delete link exposed in the panel to remove carlos, sending it with the same tampered token. The lab is solved.
   ```http
   GET /admin/delete?username=carlos HTTP/1.1
   Host: <lab-id>.web-security-academy.net
   Cookie: session=<JWT with sub changed to administrator>
   ```
   ![screenshot: carlos deleted, lab marked solved](img/jwt-authentication-bypass-via-unverified-signature-05.png)

## Key takeaway
If a server does not verify a JWT's signature, the token is nothing more than unsigned, client-controlled claims — tampering with `sub` / role claims yields immediate privilege escalation. Whenever an endpoint relies on a JWT, test signature verification first, then try mutating identity and authorization claims such as `sub`, `role`, or `isAdmin`.
