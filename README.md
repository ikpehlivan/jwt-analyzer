<p align="center">
  <img src="assets/logo.png" width="400" alt="JWT Analyzer">
</p>

<h1 align="center">JWT Analyzer</h1>

<p align="center">
Take a JSON Web Token apart, find the usual ways it breaks, and get back a
forged token you can actually throw at the server.
</p>

<p align="center">
<img alt="python" src="https://img.shields.io/badge/python-3.8%2B-blue">
<img alt="deps" src="https://img.shields.io/badge/core-stdlib%20only-success">
<img alt="tests" src="https://img.shields.io/badge/tests-17%20passing-success">
<img alt="license" src="https://img.shields.io/badge/license-MIT-lightgrey">
</p>

---

The decoding, the HMAC brute force, the `alg=none`/`kid`/`jku` checks and the
token forging all run on a stock Python install. The only thing that needs an
extra package is verifying an RSA/EC signature against a public key; for that,
install `cryptography`. Without it those couple of checks just say they were
skipped.

## Usage

```
python3 jwt_analyzer.py <token>
```

Pass the token as an argument or pipe it in on stdin.

```
# try a list of secrets against an HS* token
python3 jwt_analyzer.py <token> -w wordlists/common_secrets.txt

# test the RS256 -> HS256 confusion with the server's public key
python3 jwt_analyzer.py <token> -p server_pub.pem

# get something to send
python3 jwt_analyzer.py <token> --forge-none
python3 jwt_analyzer.py <token> --forge-secret hunter2

# JSON, for scripting
python3 jwt_analyzer.py <token> --json
```

It exits non-zero when something high or critical turns up, which is handy in a
pipeline.

## What it checks

- **alg=none** - header claims the token is unsigned. If the backend honours it,
  every claim is yours. `--forge-none` builds the token to prove it.
- **weak HMAC secret** - brute forces HS256/384/512 against a wordlist. A hit
  lets you re-sign as anyone with `--forge-secret`.
- **RS -> HS confusion** - if the service verifies with a public key but can be
  tricked into treating it as an HMAC secret, you sign your own tokens with a
  value you already have. `-p` builds the forgery; with `cryptography` installed
  it also confirms the key really matches the token.
- **kid tricks** - a `kid` that looks like a file path (`../../`) or carries
  quotes / SQL. The lookup behind it is often injectable.
- **jku / x5u / jwk** - headers that make the verifier fetch or trust a key you
  control. SSRF at best, outright forgery at worst.
- **claims** - missing `exp`, already expired, `nbf`/`iat` that don't line up.

## The confusion check, honestly

You can't prove algorithm confusion from the token alone - it depends on what
the server's verification code does. So the tool hands you the forged token and
tells you whether the public key matches; confirming it means sending the token
and seeing if you get in.

## wordlists/

`common_secrets.txt` is a short starter list. For real work point `-w` at
rockyou or a JWT-specific list.

Use it only on tokens you're allowed to test.
