# hash-id

What kind of hash is this? Paste it in, get ranked candidates and the matching **hashcat mode** and **john format**.

```
$ hash-id '$2b$12$KIXQJ0Vb0cG6rBUZ5tQ1uOq6j2uIvJ8k8m1fM9yV0bqQKJx6Gc1Hm' 8846F7EAEE8FB117AD06BDD830B7586C

$2b$12$KIXQJ0Vb0cG6rBUZ5tQ1uOq6j2uIvJ8k8m1fM9yV0bqQKJx6Gc1Hm
  bcrypt                        hashcat -m 3200     john --format=bcrypt

8846F7EAEE8FB117AD06BDD830B7586C
  ntlm                          hashcat -m 1000     john --format=nt  ← most likely
  md5                           hashcat -m 0        john --format=raw-md5
  md4                           hashcat -m 900      john --format=raw-md4
  lm                            hashcat -m 3000     john --format=lm
```

- **40+ formats**: bcrypt, argon2, scrypt, yescrypt, sha512crypt (Linux shadow), md5crypt, apr1, phpass (WordPress), Django and Werkzeug PBKDF2, Drupal, MySQL, MSSQL, Postgres, LDAP SSHA, Cisco 8/9, NetNTLMv2, raw MD5/SHA-x and more.
- **Ranked**: a bare 32-char hex string could be several things; commoner formats come first, and uppercase dumps are bumped towards NTLM like `secretsdump` output.
- **Not-actually-a-hash detection**: JWTs, UUIDs, and base64 that decodes to readable text are flagged, which saves a lot of wasted cracking time.

```bash
pip install git+https://github.com/alonized/hash-id
hash-id <hash> [<hash> ...]
cat hashes.txt | hash-id --json
```

Standard library only.

MIT
