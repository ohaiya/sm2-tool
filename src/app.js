import {
  decryptMessage,
  encryptMessage,
  generateKeyPair,
  privateKeyHexToPkcs8,
  privateKeyPkcs8ToHex,
  privateKeyPkcs8ToJwk,
  publicKeyDerToHex,
  publicKeyDerToJwk,
  publicKeyHexToDer
} from "./crypto/sm2-service.js";

const $ = (id) => document.getElementById(id);
let latestKeys = null;

document.querySelectorAll(".nav-item").forEach((button) => {
  button.addEventListener("click", () => {
    document.querySelectorAll(".nav-item").forEach((item) => item.classList.remove("active"));
    document.querySelectorAll(".panel").forEach((panel) => panel.classList.remove("active"));
    button.classList.add("active");
    $(button.dataset.panel).classList.add("active");
  });
});

$("generateKeys").addEventListener("click", () => runTask("密钥已生成", () => {
  latestKeys = generateKeyPair();
  setValues({
    keyPublicHex: latestKeys.publicKeyHex,
    keyPrivateHex: latestKeys.privateKeyHex,
    keyPublicBase64: latestKeys.publicKeyBase64,
    keyPrivateBase64: latestKeys.privateKeyBase64
  });
}));

$("fillCipherKeys").addEventListener("click", () => runTask("已填入生成密钥", () => {
  ensureKeys();
  setValues({
    cipherPublicKey: latestKeys.publicKeyHex,
    cipherPrivateKey: latestKeys.privateKeyHex
  });
}));

$("encryptBtn").addEventListener("click", () => runTask("加密完成", () => {
  const result = encryptMessage($("plainText").value, $("cipherPublicKey").value);
  setValues({
    cipherHex: result.cipherHex,
    cipherBase64: result.cipherBase64
  });
}));

$("decryptBtn").addEventListener("click", () => runTask("解密完成", () => {
  const inputType = $("cipherHex").value.trim() ? "hex" : "base64";
  const cipherText = inputType === "hex" ? $("cipherHex").value : $("cipherBase64").value;
  $("decryptResult").value = decryptMessage(cipherText, $("cipherPrivateKey").value, inputType);
}));

$("fillPublicKey").addEventListener("click", () => runTask("已填入公钥", () => {
  ensureKeys();
  $("publicDerHex").value = latestKeys.publicKeyHex;
}));

$("publicToDerBtn").addEventListener("click", () => runTask("公钥 DER 已生成", () => {
  const result = publicKeyHexToDer($("publicDerHex").value);
  setValues({
    publicDerBase64: result.derBase64,
    publicDerHexOut: result.derHex
  });
}));

$("derToPublicBtn").addEventListener("click", () => runTask("公钥已提取", () => {
  $("publicDerHex").value = publicKeyDerToHex($("publicDerBase64").value);
}));

$("fillPrivatePair").addEventListener("click", () => runTask("已填入密钥对", () => {
  ensureKeys();
  setValues({
    pkcs8PrivateHex: latestKeys.privateKeyHex,
    pkcs8PublicHex: latestKeys.publicKeyHex
  });
}));

$("privateToPkcs8Btn").addEventListener("click", () => runTask("PKCS#8 已生成", () => {
  const result = privateKeyHexToPkcs8($("pkcs8PrivateHex").value, $("pkcs8PublicHex").value);
  setValues({
    pkcs8Base64: result.pkcs8Base64,
    pkcs8Hex: result.pkcs8Hex
  });
}));

$("pkcs8ToPrivateBtn").addEventListener("click", () => runTask("私钥已提取", () => {
  const result = privateKeyPkcs8ToHex($("pkcs8Base64").value);
  setValues({
    pkcs8PrivateHex: result.privateKeyHex,
    pkcs8PublicHex: result.publicKeyHex,
    extractedPrivateBase64: result.privateKeyBase64,
    extractedPublicBase64: result.publicKeyBase64
  });
}));

$("fillJwkInputs").addEventListener("click", () => runTask("已填入 JWK 输入", () => {
  $("jwkPublicDer").value = $("publicDerBase64").value;
  $("jwkPkcs8").value = $("pkcs8Base64").value;
}));

$("publicJwkBtn").addEventListener("click", () => runTask("公钥 JWK 已生成", () => {
  $("jwkOutput").value = JSON.stringify(publicKeyDerToJwk($("jwkPublicDer").value), null, 2);
}));

$("privateJwkBtn").addEventListener("click", () => runTask("私钥 JWK 已生成", () => {
  $("jwkOutput").value = JSON.stringify(privateKeyPkcs8ToJwk($("jwkPkcs8").value), null, 2);
}));

$("generateKeys").click();

function setValues(values) {
  Object.entries(values).forEach(([id, value]) => {
    $(id).value = value || "";
  });
}

function ensureKeys() {
  if (!latestKeys) {
    latestKeys = generateKeyPair();
  }
}

function runTask(successMessage, task) {
  try {
    task();
    showToast(successMessage);
  } catch (error) {
    showToast(error.message || String(error), true);
  }
}

function showToast(message, isError = false) {
  const toast = $("toast");
  toast.textContent = message;
  toast.classList.toggle("error", isError);
  toast.classList.add("show");
  window.clearTimeout(showToast.timer);
  showToast.timer = window.setTimeout(() => {
    toast.classList.remove("show");
  }, 2400);
}
