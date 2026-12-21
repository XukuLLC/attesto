"""Extract the KEM test vectors that test/fixtures/hpke_pq/kem-vectors.json holds.

Reads the plain-text Internet-Drafts and writes the fixture:

    python3 extract_hpke_pq_vectors.py DRAFTS_DIR OUTPUT.json

DRAFTS_DIR contains draft-ietf-hpke-pq-05.txt and
draft-irtf-cfrg-concrete-hybrid-kems-03.txt, as published at
https://www.ietf.org/archive/id/. From the first it keeps the Appendix A
sections whose KEM is one of the five that draft-ietf-jose-hpke-pq-pqt-02
uses; from the second, the first two vectors of each hybrid KEM.

Test-support only. Rerun it when the implemented draft revisions change and
update test/fixtures/hpke_pq/manifest.json with the new checksum.
"""

import json, re, sys

def strip_pages(path):
    out = []
    for line in open(path, encoding="utf-8"):
        line = line.rstrip("\n").replace("\f", "")
        if re.search(r"\[Page \d+\]\s*$", line) or line.startswith("Internet-Draft "):
            continue
        out.append(line)
    return out

KV = re.compile(r"^\s+([A-Za-z_][A-Za-z_ ]*?)\s*[:=]\s*([0-9a-f]*)\s*$")
CONT = re.compile(r"^\s+([0-9a-f]+)\s*$")

def blocks(lines):
    """Yield (key, hexvalue) pairs in order."""
    key, val = None, None
    for line in lines:
        m = KV.match(line)
        if m:
            if key is not None:
                yield key, val
            key, val = m.group(1), m.group(2)
            continue
        c = CONT.match(line)
        if c and key is not None:
            val += c.group(1)
            continue
        if line.strip() == "":
            continue
        if key is not None:
            yield key, val
            key, val = None, None
    if key is not None:
        yield key, val

def hpke_pq(path):
    lines = strip_pages(path)
    start = max(i for i, l in enumerate(lines) if l.startswith("Appendix A.  Test Vectors"))
    end = next(i for i, l in enumerate(lines) if i > start and l.startswith("Authors' Addresses"))
    body = lines[start:end]
    sections, cur = [], None
    for line in body:
        m = re.match(r"^A\.(\d+)\.  (.+)$", line)
        if m:
            cur = {"section": "A." + m.group(1), "title": m.group(2), "lines": []}
            sections.append(cur)
        elif cur is not None:
            cur["lines"].append(line)
    out = []
    for s in sections:
        kv = list(blocks(s["lines"]))
        d, encs, cur_enc = {}, [], None
        for k, v in kv:
            if k == "sequence number":
                cur_enc = {"seq": int(v)}
                encs.append(cur_enc)
            elif cur_enc is not None and k in ("pt", "aad", "nonce", "ct"):
                cur_enc[k] = v
            elif cur_enc is None:
                d[k] = v
            else:
                break
        entry = {"section": s["section"], "title": s["title"]}
        for k in ("mode", "kem_id", "kdf_id", "aead_id"):
            entry[k] = int(d[k])
        for k in ("info", "ikmR", "pkRm", "skRm", "enc", "shared_secret", "key", "base_nonce", "exporter_secret"):
            entry[k] = d[k]
        entry["encryptions"] = [e for e in encs if e["seq"] in (0, 1)]
        out.append(entry)
    return out

def concrete(path, per_kem=2):
    lines = strip_pages(path)
    start = max(i for i, l in enumerate(lines) if l.startswith("Appendix A.  Test Vectors"))
    end = next(i for i, l in enumerate(lines) if i > start and l.startswith("Acknowledgments"))
    body = lines[start:end]
    out, cur = [], None
    for line in body:
        m = re.match(r"^A\.(\d+)\.  (\S+)$", line)
        if m:
            cur = {"section": "A." + m.group(1), "kem": m.group(2), "lines": []}
            out.append(cur)
        elif cur is not None:
            cur["lines"].append(line)
    res = []
    for s in out:
        vectors, v = [], None
        for k, val in blocks(s["lines"]):
            if k == "seed":
                v = {"seed": val}
                vectors.append(v)
            elif v is not None:
                v[k] = val
        res.append({"section": s["section"], "kem": s["kem"], "count_in_draft": len(vectors), "vectors": vectors[:per_kem]})
    return res

D = sys.argv[1]
fixture = {
    "source": {
        "hpke": "draft-ietf-hpke-pq-05, Appendix A (KEMs used by draft-ietf-jose-hpke-pq-pqt-02)",
        "hybrid_kem": "draft-irtf-cfrg-concrete-hybrid-kems-03, Appendix A (first two vectors per KEM)"
    },
    "hpke": [e for e in hpke_pq(D + "/draft-ietf-hpke-pq-05.txt") if e["kem_id"] in (0x41, 0x42, 0x50, 0x51, 0x647A)],
    "hybrid_kem": concrete(D + "/draft-irtf-cfrg-concrete-hybrid-kems-03.txt"),
}
json.dump(fixture, open(sys.argv[2], "w"), indent=1)
for e in fixture["hpke"]:
    print(e["section"], e["title"], "| kem", hex(e["kem_id"]), "kdf", hex(e["kdf_id"]), "aead", e["aead_id"], "| ikmR", len(e["ikmR"])//2, "skRm", len(e["skRm"])//2, "pkRm", len(e["pkRm"])//2, "enc", len(e["enc"])//2, "ss", len(e["shared_secret"])//2, "key", len(e["key"])//2, "nonce", len(e["base_nonce"])//2, "exp", len(e["exporter_secret"])//2, "encs", [(x["seq"], len(x["pt"])//2, len(x["ct"])//2) for x in e["encryptions"]])
for k in fixture["hybrid_kem"]:
    print(k["section"], k["kem"], "vectors in draft:", k["count_in_draft"], "| keys", sorted(k["vectors"][0].keys()), {kk: len(vv)//2 for kk, vv in k["vectors"][0].items()})
