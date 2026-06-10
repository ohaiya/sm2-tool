import { concatBytes } from "./codec.js";

const EC_PUBLIC_KEY_OID = [1, 2, 840, 10045, 2, 1];
const SM2_OID = [1, 2, 156, 10197, 1, 301];

export function encodeSm2PublicKeyDer(publicKeyBytes) {
  return sequence(
    sequence(objectIdentifier(EC_PUBLIC_KEY_OID), objectIdentifier(SM2_OID)),
    bitString(publicKeyBytes)
  );
}

export function decodeSm2PublicKeyDer(derBytes) {
  const reader = new DerReader(derBytes);
  const root = reader.read(0x30);
  const algorithm = root.read(0x30);
  algorithm.read(0x06);
  algorithm.read(0x06);
  algorithm.assertDone();
  const publicKey = root.readBitString();
  root.assertDone();
  reader.assertDone();
  return publicKey;
}

export function encodePkcs8PrivateKeyDer(privateKeyBytes, publicKeyBytes) {
  const ecPrivateKey = sequence(
    integer(1),
    octetString(privateKeyBytes),
    explicit(0, objectIdentifier(SM2_OID)),
    explicit(1, bitString(publicKeyBytes))
  );

  return sequence(
    integer(0),
    sequence(objectIdentifier(EC_PUBLIC_KEY_OID), objectIdentifier(SM2_OID)),
    octetString(ecPrivateKey)
  );
}

export function decodePkcs8PrivateKeyDer(derBytes) {
  const reader = new DerReader(derBytes);
  const root = reader.read(0x30);
  root.readInteger();
  const algorithm = root.read(0x30);
  algorithm.read(0x06);
  algorithm.read(0x06);
  algorithm.assertDone();

  const ecPrivateKeyReader = new DerReader(root.readOctetString());
  const ecPrivateKey = ecPrivateKeyReader.read(0x30);
  ecPrivateKey.readInteger();
  const privateKey = ecPrivateKey.readOctetString();
  let publicKey = null;

  while (!ecPrivateKey.done()) {
    const tag = ecPrivateKey.peekTag();
    if (tag === 0xa0) {
      ecPrivateKey.read(0xa0);
    } else if (tag === 0xa1) {
      const publicKeyReader = ecPrivateKey.read(0xa1);
      publicKey = publicKeyReader.readBitString();
      publicKeyReader.assertDone();
    } else {
      throw new Error("PKCS#8 私钥包含不支持的字段");
    }
  }

  ecPrivateKeyReader.assertDone();
  root.assertDone();
  reader.assertDone();
  return { privateKey, publicKey };
}

class DerReader {
  constructor(bytes) {
    this.bytes = bytes;
    this.offset = 0;
  }

  done() {
    return this.offset === this.bytes.length;
  }

  peekTag() {
    return this.bytes[this.offset];
  }

  assertDone() {
    if (!this.done()) {
      throw new Error("DER 数据存在未解析内容");
    }
  }

  read(expectedTag) {
    const tag = this.bytes[this.offset++];
    if (tag !== expectedTag) {
      throw new Error(`DER 标签不匹配，期望 0x${expectedTag.toString(16)}`);
    }
    const length = this.readLength();
    const end = this.offset + length;
    if (end > this.bytes.length) {
      throw new Error("DER 长度超出数据范围");
    }
    const value = this.bytes.slice(this.offset, end);
    this.offset = end;
    return new DerReader(value);
  }

  readInteger() {
    return this.read(0x02).bytes;
  }

  readOctetString() {
    return this.read(0x04).bytes;
  }

  readBitString() {
    const value = this.read(0x03).bytes;
    if (value[0] !== 0) {
      throw new Error("仅支持无未使用位的 BIT STRING");
    }
    return value.slice(1);
  }

  readLength() {
    const first = this.bytes[this.offset++];
    if (first < 0x80) {
      return first;
    }
    const count = first & 0x7f;
    if (count === 0 || count > 4) {
      throw new Error("不支持的 DER 长度编码");
    }
    let length = 0;
    for (let i = 0; i < count; i += 1) {
      length = (length << 8) | this.bytes[this.offset++];
    }
    return length;
  }
}

function wrap(tag, value) {
  return concatBytes(new Uint8Array([tag]), encodeLength(value.length), value);
}

function sequence(...values) {
  return wrap(0x30, concatBytes(...values));
}

function integer(value) {
  return wrap(0x02, new Uint8Array([value]));
}

function octetString(value) {
  return wrap(0x04, value);
}

function bitString(value) {
  return wrap(0x03, concatBytes(new Uint8Array([0]), value));
}

function explicit(index, value) {
  return wrap(0xa0 + index, value);
}

function objectIdentifier(parts) {
  const [first, second, ...rest] = parts;
  const body = [first * 40 + second];
  for (const part of rest) {
    body.push(...encodeBase128(part));
  }
  return wrap(0x06, new Uint8Array(body));
}

function encodeLength(length) {
  if (length < 0x80) {
    return new Uint8Array([length]);
  }
  const bytes = [];
  let value = length;
  while (value > 0) {
    bytes.unshift(value & 0xff);
    value >>= 8;
  }
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

function encodeBase128(value) {
  const bytes = [value & 0x7f];
  value >>= 7;
  while (value > 0) {
    bytes.unshift((value & 0x7f) | 0x80);
    value >>= 7;
  }
  return bytes;
}
