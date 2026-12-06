# OpenSSH composite ML-DSA interoperability fixture

These files are copied byte-for-byte from OpenSSH portable commit
`ad8bbb13034a59bc04c2f68c4717ca782dbc7cc0`, which added upstream regression
coverage for `ssh-mldsa87-p384`.

OpenSSH signs `This is a test, this is only a test` in the `unittest` SSHSIG
domain. The Attesto test parses the SSH public-key and SSHSIG containers,
reconstructs the SSHSIG signed data, converts the SSH ECDSA `mpint` pair to the
canonical DER ECDSA encoding used by RFC 10073, and passes the unchanged ML-DSA
signature, ML-DSA public key, and P-384 point to Attesto's RFC 10073 verifier.

This checks the shared `COMPSIG-MLDSA87-ECDSA-P384-SHA512` primitive across two
independent implementations. It does not imply that SSH and X.509 serialized
keys or signatures are interchangeable. Component key material must not be
reused across the protocols.

The upstream private key is intentionally not included. `manifest.json` pins
the signed inputs, source commit, and SHA-256 digest of every copied file.
