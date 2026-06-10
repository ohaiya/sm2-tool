import {
  base64ToBytes,
  base64ToHex,
  base64UrlEncode,
  bytesToBase64,
  bytesToHex,
  hexToBase64,
  hexToBytes,
  normalizeHex
} from "./codec.js";
import {
  decodePkcs8PrivateKeyDer,
  decodeSm2PublicKeyDer,
  encodePkcs8PrivateKeyDer,
  encodeSm2PublicKeyDer
} from "./der.js";

const CIPHER_MODE = 1;

export function generateKeyPair() {
  const keyPair = window.sm2.generateKeyPairHex();
  return {
    publicKeyHex: keyPair.publicKey,
    publicKeyBase64: hexToBase64(keyPair.publicKey),
    privateKeyHex: keyPair.privateKey,
    privateKeyBase64: hexToBase64(keyPair.privateKey)
  };
}

export function encryptMessage(message, publicKeyHex) {
  const publicKey = normalizePublicKey(publicKeyHex);
  const cipherHex = window.sm2.doEncrypt(message, publicKey, CIPHER_MODE);
  return {
    cipherHex,
    cipherBase64: hexToBase64(cipherHex)
  };
}

export function decryptMessage(cipherText, privateKeyHex, inputType = "hex") {
  const cipherHex = inputType === "base64" ? base64ToHex(cipherText) : normalizeHex(cipherText);
  const privateKey = normalizePrivateKey(privateKeyHex);
  return window.sm2.doDecrypt(cipherHex, privateKey, CIPHER_MODE);
}

export function publicKeyDerToHex(derBase64) {
  return bytesToHex(decodeSm2PublicKeyDer(base64ToBytes(derBase64)));
}

export function publicKeyHexToDer(publicKeyHex) {
  const der = encodeSm2PublicKeyDer(hexToBytes(normalizePublicKey(publicKeyHex)));
  return {
    derHex: bytesToHex(der),
    derBase64: bytesToBase64(der)
  };
}

export function privateKeyPkcs8ToHex(pkcs8Base64) {
  const parsed = decodePkcs8PrivateKeyDer(base64ToBytes(pkcs8Base64));
  return {
    privateKeyHex: bytesToHex(parsed.privateKey),
    privateKeyBase64: bytesToBase64(parsed.privateKey),
    publicKeyHex: parsed.publicKey ? bytesToHex(parsed.publicKey) : "",
    publicKeyBase64: parsed.publicKey ? bytesToBase64(parsed.publicKey) : ""
  };
}

export function privateKeyHexToPkcs8(privateKeyHex, publicKeyHex) {
  const der = encodePkcs8PrivateKeyDer(
    hexToBytes(normalizePrivateKey(privateKeyHex)),
    hexToBytes(normalizePublicKey(publicKeyHex))
  );
  return {
    pkcs8Hex: bytesToHex(der),
    pkcs8Base64: bytesToBase64(der)
  };
}

export function publicKeyDerToJwk(derBase64) {
  const publicKey = decodeSm2PublicKeyDer(base64ToBytes(derBase64));
  const { x, y } = splitPublicKey(publicKey);
  return {
    kty: "EC",
    crv: "SM2",
    x: base64UrlEncode(x),
    y: base64UrlEncode(y)
  };
}

export function privateKeyPkcs8ToJwk(pkcs8Base64) {
  const parsed = decodePkcs8PrivateKeyDer(base64ToBytes(pkcs8Base64));
  const jwk = {
    kty: "EC",
    crv: "SM2",
    d: base64UrlEncode(parsed.privateKey)
  };
  if (parsed.publicKey) {
    const { x, y } = splitPublicKey(parsed.publicKey);
    jwk.x = base64UrlEncode(x);
    jwk.y = base64UrlEncode(y);
  }
  return jwk;
}

function normalizePrivateKey(privateKeyHex) {
  const privateKey = normalizeHex(privateKeyHex);
  if (privateKey.length !== 64) {
    throw new Error("SM2 私钥必须是 32 字节 Hex");
  }
  return privateKey;
}

function normalizePublicKey(publicKeyHex) {
  const publicKey = normalizeHex(publicKeyHex);
  if (publicKey.length !== 130 || !publicKey.startsWith("04")) {
    throw new Error("SM2 公钥必须是 04 开头的 65 字节 Hex");
  }
  return publicKey;
}

function splitPublicKey(publicKeyBytes) {
  if (publicKeyBytes.length !== 65 || publicKeyBytes[0] !== 0x04) {
    throw new Error("SM2 公钥格式不正确");
  }
  return {
    x: publicKeyBytes.slice(1, 33),
    y: publicKeyBytes.slice(33, 65)
  };
}
