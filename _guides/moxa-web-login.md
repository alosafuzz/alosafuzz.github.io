---
title: "A Researcher's Guide to the Moxa Web-UI Challenge-Obfuscated Login"
protocols: ["Moxa Web Login"]
vendor: ["moxa"]
vendor_group: "Moxa"
sector: ["cross"]
transport: ["http"]
project: icsscanner
status: published
---
*Part of the alosafuzz ICS protocol-guide series -- written for fuzzing and
vulnerability researchers. Defensive posture: this documents a login scheme and
why its client-side obfuscation is not a security control, so defenders can
assess exposure and researchers can build detection. It contains no weaponized
exploit or DoS code.*

---

## 1. What it is & where it runs

Many Moxa embedded devices -- MGate protocol gateways, NPort 6000 serial
servers, MiiNePort embedded modules, CSM-400, and relatives -- ship a web UI
whose login page runs a JavaScript "obfuscation" step on the credential before
it is POSTed. The intent appears to be to avoid sending the password as plain
text in the form body. The effect is cosmetic: the transform is reversible with
data the server itself hands the client, so it provides no confidentiality.

This guide documents the scheme and, more usefully, explains precisely why it is
not a security control. Understanding that is what lets a defender judge the real
exposure of a fielded Moxa web UI, and it is why the practical mitigations are
transport encryption and credential rotation, not the login JavaScript.

There are two variants in the field, and they do not share a hash, so do not
assume one from the presence of the other:

- **Variant A (SetSHA256), newer.** Form `account_password_form`; the challenge
  is hashed with SHA-256; both the account and the password are obfuscated and
  POSTed as `account` and `password`. Confirmed in MGate MB3180 v2.7.
- **Variant B (SetPass / MD5), older ("NP6000" library).** The challenge is
  hashed with MD5; only the password is obfuscated, into a hidden `MD5Password`
  field, and the username is sent in plain text. Confirmed in NPort 6000 v1.21,
  MiiNePort E3 v1.2, and CSM-400 v1.2 (the username field is `Username` on NPort
  6000 and MiiNePort, `Account` on CSM-400).

NPort 5000 / IA5000 use a different password-only MD5+XOR scheme and are not part
of this library; keep them separate.

## 2. The login flow

The exchange is three HTTP steps:

1. **GET the login page.** The server substitutes two per-load hidden fields into
   the form: a `FakeChallenge` value and a CSRF token input (server-named). The
   challenge changes each load.
2. **Client-side transform.** The page loads a helper library
   (`loginframe.html`, containing the SHA-256 / ASCII / XOR routines) and runs
   the transform over the credential fields, then submits the form.
3. **POST** the obfuscated fields plus the verbatim `FakeChallenge` and the CSRF
   token back to the form action (`/`). On failure the device re-serves the login
   form (the `account_password_form` / `${NOTIFY_MSG}` error area); on success it
   serves the main menu or a redirect.

The session cookie from the GET is carried into the POST.

## 3. The transform (firmware-verified)

The obfuscation core is identical across both variants; only the hash function
and which fields are transformed differ.

```
md     = HASH_hex(FakeChallenge)        # SHA-256 (variant A) or MD5 (variant B),
                                        #   lowercase hex of the ASCII challenge string
p      = credential.encode().hex()      # the field's bytes as lowercase hex
out[i] = hexdigit( nibble(p[i]) XOR nibble(md[i % len(md)]) )   for each hex char i of p
```

Worked shape: for `admin`, `p = 61646d696e`; `md` is the hash of the challenge
string the server just sent; `out` is the nibble-wise XOR of the two hex
strings. In variant A both `account` and `password` are transformed this way; in
variant B only the password is, and the username goes in the clear.
`admin` / `moxa` is Moxa's documented default credential (and its own SDK and
manual sample).

## 4. Why this is not a security control

Every input to the transform is available to a passive observer, so the scheme
adds no confidentiality over the transport it runs on:

- **The challenge is sent in clear text**, both when the server emits it on the
  GET and when the client echoes it verbatim in the POST. So `md = HASH(challenge)`
  is computable by anyone who sees the traffic.
- **XOR with a known keystream is reversible.** Given `out` and `md`, recovering
  `p` (and therefore the credential) is the same XOR. There is no secret.
- **The hash is not a password hash.** It is computed over the public challenge,
  not over the password, so it is not doing the work a server-side password hash
  would. It is a keystream, not a one-way protection.

The security of the login therefore rests entirely on the transport. Over plain
HTTP the credential is effectively in the clear (a cleartext-transmission
exposure, CWE-319 class). Over HTTPS the TLS layer -- not the JavaScript --
provides the confidentiality. The correct reading for a defender: treat the
obfuscation as absent, and assess the device as though the credential is sent in
whatever protection the transport provides.

## 5. Known vulnerabilities & bug classes

- **Default credential (`admin` / `moxa`).** Widely documented by Moxa and
  present across the family. A 2026 report covering several Moxa default
  credentials was closed won't-fix as user-changeable documented defaults, so
  the exposure is real but the remediation is operational: change the
  credential.
- **Client-side obfuscation presented as a login protection.** The SHA-256 /
  MD5 step can be mistaken, including by operators, for meaningful login
  security. It is not; see section 4.
- **Cleartext exposure without TLS (CWE-319).** On devices reachable over plain
  HTTP, the credential is recoverable from a single captured login.

## 6. Building a detection / test

This is an HTTP form-login scheme, not a binary wire grammar, so the useful tool
is a detection probe rather than a fuzzer. The icsScanner executor
`moxa_web_login_default_creds.py` demonstrates the mechanics in a defensive,
read-only-until-authenticated posture:

- GET the login page and parse out `FakeChallenge` and **all** hidden inputs,
  which carries the CSRF token without hardcoding its name.
- Compute the transform (SHA-256 or MD5 variant) over the candidate credential.
- POST, carrying the GET's session cookie.
- Decide the outcome from firmware-confirmed signals: the failure case re-serves
  the login form (`account_password_form` / `NOTIFY_MSG`), which is a reliable
  `failure_indicator`. The success marker (redirect vs 200-with-menu) is
  server-runtime and should be confirmed per product against a live unit or one
  capture before being trusted, rather than hardcoded.

Because this performs an authentication attempt, it is an active check: run it
only against systems you are authorised to test, and with explicit per-product
success criteria.

## 7. Spec references & sources

- Firmware images, read directly: MGate MB3180 v2.7 (variant A), NPort 6000
  v1.21, MiiNePort E3 v1.2, CSM-400 v1.2 (variant B). `Login.html` /
  `loginframe.html` carry the unencrypted JavaScript transform.
- Moxa product documentation for the `admin` / `moxa` default credential.

## 8. Related devices to verify before relying on this

The scheme appears across MGate 5000, MiiNePort, NPort 6000, and related CCG-1500
/ CSM-400 / OnCell / RNAS-1200 / VPort web logins, but membership is not
guaranteed -- verify each product shares `account_password_form` / `SetSHA256`
(or the MD5 `SetPass` variant) against its own firmware before assuming the
algorithm. A shared challenge string does not prove a shared transform; that
lesson is why the two variants above are tracked separately.

## 9. Open questions / under-explored surface

- **MX-ROS JSON-login devices** (for example parts of the MDS-MRX line) use a
  different, JSON-based login and are not covered here.
- **Per-product success markers** are server-runtime and unconfirmed for most
  family members.
- **Packed firmware** (for example MGate 5000 images at high entropy) could not
  be read to confirm the transform, so those remain assumed rather than verified.
- **The NPort 5000 / IA5000 password-only MD5+XOR scheme** is a separate login
  and deserves its own write-up.
