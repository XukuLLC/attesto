# RFC 10073 X.509 fixtures

This directory contains the 18 self-signed Composite ML-DSA certificates
from RFC 10073 Appendix E and one generated Composite ML-DSA-65/Ed25519
CA path with a classical P-256 leaf. The latter exercises Attesto's complete
caller-visible path while preserving ordinary JWK output for the leaf.

## Provenance

`test/support/fetch_rfc10073_fixtures.exs` downloads `testvectors.json` from
commit `f0627ab` of `lamps-wg/draft-composite-sigs`, verifies the source file's
SHA-256 digest, and extracts only the DER certificates. It also generates the
integration root and leaf from dedicated, deterministic fixture-only seeds
that are not reused from an official vector. `manifest.json` records the
source URL, commit, source digest, filenames, and certificate digests. The
integration path uses deterministic ML-DSA and Ed25519 signing plus a
fixed public leaf key and fixed 2025-01-01 through 2099-12-31 validity, so
regenerations are byte-for-byte stable.
`SHA256SUMS` pins every checked-in DER file.

To regenerate into an empty directory:

```console
output="$(mktemp -d)"
MIX_ENV=test mix run test/support/fetch_rfc10073_fixtures.exs -- "$output"
(cd "$output" && shasum -a 256 -c SHA256SUMS)
```

The script requires `curl`, OpenSSL with ML-DSA and `pkeyutl` context-string
and deterministic-signing support, and the OTP/crypto versions required by
Attesto's ML-DSA support.

## License

The pinned source repository states:

> Copyright (c) 2022 IETF Trust and the persons identified as the document
> authors. All rights reserved.
>
> This document is subject to BCP 78 and the IETF Trust's Legal Provisions
> Relating to IETF Documents (https://trustee.ietf.org/license-info) in effect
> on the date of publication of this document. Code Components extracted from
> this document must include Simplified BSD License text as described in
> Section 4.e of the Trust Legal Provisions and are provided without warranty
> as described in the Simplified BSD License.

The applicable Simplified BSD License text is:

> Copyright (c) 2022 IETF Trust and the persons identified as authors of the
> code. All rights reserved.
>
> Redistribution and use in source and binary forms, with or without
> modification, are permitted provided that the following conditions are met:
>
> - Redistributions of source code must retain the above copyright notice,
>   this list of conditions and the following disclaimer.
> - Redistributions in binary form must reproduce the above copyright notice,
>   this list of conditions and the following disclaimer in the documentation
>   and/or other materials provided with the distribution.
> - Neither the name of Internet Society, IETF or IETF Trust, nor the names of
>   specific contributors, may be used to endorse or promote products derived
>   from this software without specific prior written permission.
>
> THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
> AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
> IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
> ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
> LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
> CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
> SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
> INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
> CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
> ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
> POSSIBILITY OF SUCH DAMAGE.
