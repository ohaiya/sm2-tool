export function bytesToHex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function hexToBytes(hex) {
  const cleanHex = normalizeHex(hex);
  if (cleanHex.length % 2 !== 0) {
    throw new Error("Hex 长度必须为偶数");
  }
  const bytes = new Uint8Array(cleanHex.length / 2);
  for (let i = 0; i < cleanHex.length; i += 2) {
    bytes[i / 2] = Number.parseInt(cleanHex.slice(i, i + 2), 16);
  }
  return bytes;
}

export function base64ToBytes(base64) {
  const clean = normalizeBase64(base64);
  const binary = atob(clean);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

export function bytesToBase64(bytes) {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

export function base64ToHex(base64) {
  return bytesToHex(base64ToBytes(base64));
}

export function hexToBase64(hex) {
  return bytesToBase64(hexToBytes(hex));
}

export function base64UrlEncode(bytes) {
  return bytesToBase64(bytes).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

export function normalizeHex(hex) {
  const cleanHex = String(hex || "").replace(/\s+/g, "").toLowerCase();
  if (!cleanHex) {
    throw new Error("请输入 Hex 内容");
  }
  if (!/^[0-9a-f]+$/i.test(cleanHex)) {
    throw new Error("Hex 内容包含非法字符");
  }
  return cleanHex;
}

export function normalizeBase64(base64) {
  const clean = String(base64 || "").replace(/\s+/g, "");
  if (!clean) {
    throw new Error("请输入 Base64 内容");
  }
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) {
    throw new Error("Base64 内容格式不正确");
  }
  return clean;
}

export function concatBytes(...parts) {
  const length = parts.reduce((sum, part) => sum + part.length, 0);
  const output = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}
