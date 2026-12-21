// Independent implementation for the experimental HPKE JWE interoperability
// test (test/attesto/jwe_hpke_interop_test.exs). Test-support only.
//
// Implements the compact serialization of draft-ietf-jose-hpke-pq-pqt-02 on
// the `hpke` package, the library that produced the draft's Appendix A.
// Needs Node.js 24.7 or later for ML-KEM in WebCrypto.
//
// Reads one JSON request from the file named by the first argument and writes
// one JSON response on stdout:
//   {"operation": "generate", "alg"}                         -> {"jwk"}
//   {"operation": "encrypt", "jwk", "header", "plaintext"}   -> {"compact"}
//   {"operation": "decrypt", "jwk", "compact"}               -> {"plaintext", "header"}
// `plaintext` is base64url.

import {
  AEAD_AES_256_GCM,
  CipherSuite,
  KDF_SHAKE256,
  KEM_ML_KEM_1024,
  KEM_ML_KEM_768,
  KEM_MLKEM1024_P384,
  KEM_MLKEM768_P256,
  KEM_MLKEM768_X25519,
} from "hpke";
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";

const kems = {
  "HPKE-8": KEM_MLKEM768_P256,
  "HPKE-9": KEM_MLKEM768_X25519,
  "HPKE-10": KEM_MLKEM1024_P384,
  "HPKE-12": KEM_ML_KEM_768,
  "HPKE-13": KEM_ML_KEM_1024,
};
const contentEncryption = {
  A128GCM: { cipher: "aes-128-gcm", keyBytes: 16 },
  A256GCM: { cipher: "aes-256-gcm", keyBytes: 32 },
};

const ascii = new TextEncoder();
const decode = (value) => new Uint8Array(Buffer.from(value, "base64url"));
const encode = (bytes) => Buffer.from(bytes).toString("base64url");
const keyEncryption = (alg) => alg.endsWith("-KE");

function suiteFor(alg) {
  const kem = kems[alg.replace(/-KE$/, "")];
  if (!kem) throw new Error(`unknown alg ${alg}`);
  return new CipherSuite(kem, KDF_SHAKE256, AEAD_AES_256_GCM);
}

// draft-ietf-jose-hpke-encrypt-22 Section 6.1, empty recipient_extra_info.
function recipientStructure(enc) {
  return new Uint8Array([...ascii.encode("JOSE-HPKE rcpt"), 0xff, ...ascii.encode(enc), 0xff]);
}

async function generate({ alg }) {
  const suite = suiteFor(alg);
  const pair = await suite.GenerateKeyPair(true);
  return {
    jwk: {
      kty: "AKP",
      alg,
      pub: encode(await suite.SerializePublicKey(pair.publicKey)),
      priv: encode(await suite.SerializePrivateKey(pair.privateKey)),
    },
  };
}

async function encrypt({ jwk, header, plaintext }) {
  const suite = suiteFor(header.alg);
  const publicKey = await suite.DeserializePublicKey(decode(jwk.pub));
  const message = decode(plaintext);

  if (!keyEncryption(header.alg)) {
    const protectedHeader = encode(ascii.encode(JSON.stringify(header)));
    const { encapsulatedSecret, ciphertext } = await suite.Seal(publicKey, message, {
      aad: ascii.encode(protectedHeader),
    });
    return { compact: [protectedHeader, encode(encapsulatedSecret), "", encode(ciphertext), ""].join(".") };
  }

  const { cipher, keyBytes } = contentEncryption[header.enc];
  const cek = randomBytes(keyBytes);
  const { encapsulatedSecret, ciphertext: encryptedKey } = await suite.Seal(publicKey, cek, {
    info: recipientStructure(header.enc),
  });
  const protectedHeader = encode(ascii.encode(JSON.stringify({ ...header, ek: encode(encapsulatedSecret) })));
  const iv = randomBytes(12);
  const content = createCipheriv(cipher, cek, iv);
  content.setAAD(ascii.encode(protectedHeader));
  const ciphertext = Buffer.concat([content.update(message), content.final()]);
  return {
    compact: [protectedHeader, encode(encryptedKey), encode(iv), encode(ciphertext), encode(content.getAuthTag())].join("."),
  };
}

async function decrypt({ jwk, compact }) {
  const [protectedHeader, encryptedKey, iv, ciphertext, tag] = compact.split(".");
  const header = JSON.parse(Buffer.from(protectedHeader, "base64url").toString("utf8"));
  if (header.alg !== jwk.alg) throw new Error("key and header alg differ");
  const suite = suiteFor(header.alg);
  const privateKey = await suite.DeserializePrivateKey(decode(jwk.priv), false);

  if (!keyEncryption(header.alg)) {
    if (iv !== "" || tag !== "" || "enc" in header) throw new Error("not an Integrated Encryption JWE");
    const plaintext = await suite.Open(privateKey, decode(encryptedKey), decode(ciphertext), {
      aad: ascii.encode(protectedHeader),
    });
    return { plaintext: encode(plaintext), header };
  }

  const { cipher } = contentEncryption[header.enc];
  const cek = await suite.Open(privateKey, decode(header.ek), decode(encryptedKey), {
    info: recipientStructure(header.enc),
  });
  const content = createDecipheriv(cipher, cek, decode(iv));
  content.setAAD(ascii.encode(protectedHeader));
  content.setAuthTag(decode(tag));
  const plaintext = Buffer.concat([content.update(decode(ciphertext)), content.final()]);
  return { plaintext: encode(plaintext), header };
}

const request = JSON.parse(readFileSync(process.argv[2], "utf8"));
const operation = { generate, encrypt, decrypt }[request.operation];
if (!operation) throw new Error(`unknown operation ${request.operation}`);
process.stdout.write(JSON.stringify(await operation(request)));
