"""Extract the JOSE examples that test/fixtures/jose_composite_mldsa/jose-vectors.json holds.

Reads the plain-text Internet-Draft and writes the fixture:

    python3 -I extract_jose_composite_vectors.py DRAFT.txt OUTPUT.json

DRAFT.txt is draft-ietf-jose-pq-composite-sigs-07.txt, as published at
https://www.ietf.org/archive/id/. Appendix A.1 holds one example per JOSE
algorithm: the component private keys, the AKP JWK, a compact JWS, and the
raw to-be-signed bytes, message representative, composite public key and
composite signature. The examples are JSON with RFC 8792 single-backslash
line wrapping; page breaks are removed before unwrapping.

Test-support only. Rerun it when the implemented draft revision changes and
update test/fixtures/jose_composite_mldsa/manifest.json with the new checksums.
"""

import json
import re
import sys


def appendix_lines(path):
    lines = open(path, encoding="utf-8").read().split("\n")
    starts = [i for i, line in enumerate(lines) if line.startswith("A.1.  JOSE")]
    ends = [i for i, line in enumerate(lines) if line.startswith("A.2.  COSE")]
    # The table of contents lists both headings first; the appendix is the last pair.
    start, end = starts[-1], ends[-1]
    body = []
    for line in lines[start + 1 : end]:
        line = line.replace("\f", "")
        if re.search(r"\[Page \d+\]\s*$", line) or line.startswith("Internet-Draft "):
            continue
        if line.strip() == "" or "NOTE: '\\' line wrapping" in line:
            continue
        body.append(line)
    return body


def unwrap(lines):
    # RFC 8792 Section 7: a line ending in a backslash continues on the next
    # line, whose leading whitespace is not part of the content.
    out, buf, continued = [], "", False
    for line in lines:
        text = line.lstrip() if continued else line
        if text.endswith("\\"):
            buf += text[:-1]
            continued = True
        else:
            out.append(buf + text)
            buf, continued = "", False
    return "\n".join(out)


def objects(text):
    found, depth, current = [], 0, ""
    for ch in text:
        if ch == "{":
            depth += 1
        if depth > 0:
            current += ch
        if ch == "}":
            depth -= 1
            if depth == 0:
                found.append(json.loads(current))
                current = ""
    return found


def main(draft, output):
    examples = objects(unwrap(appendix_lines(draft)))
    with open(output, "w", encoding="utf-8") as handle:
        json.dump(examples, handle, indent=2, sort_keys=True)
        handle.write("\n")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
