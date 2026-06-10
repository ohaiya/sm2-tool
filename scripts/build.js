const fs = require("fs");
const path = require("path");

const root = path.resolve(__dirname, "..");
const src = path.join(root, "src");
const dist = path.join(root, "dist");

fs.rmSync(dist, { recursive: true, force: true });
fs.mkdirSync(dist, { recursive: true });
copyDir(path.join(src, "vendor"), path.join(dist, "vendor"));
fs.copyFileSync(path.join(src, "styles.css"), path.join(dist, "styles.css"));

const html = fs
  .readFileSync(path.join(src, "index.html"), "utf8")
  .replace('<script type="module" src="./app.js"></script>', '<script src="./app.bundle.js"></script>');

fs.writeFileSync(path.join(dist, "index.html"), html);
fs.writeFileSync(path.join(dist, "app.bundle.js"), buildBundle());

console.log(`Built ${path.relative(process.cwd(), path.join(dist, "index.html"))}`);

function copyDir(from, to) {
  fs.mkdirSync(to, { recursive: true });
  for (const entry of fs.readdirSync(from, { withFileTypes: true })) {
    const source = path.join(from, entry.name);
    const target = path.join(to, entry.name);
    if (entry.isDirectory()) {
      copyDir(source, target);
    } else {
      fs.copyFileSync(source, target);
    }
  }
}

function buildBundle() {
  const files = [
    "crypto/codec.js",
    "crypto/der.js",
    "crypto/sm2-service.js",
    "app.js"
  ];

  const body = files
    .map((file) => {
      const code = fs.readFileSync(path.join(src, file), "utf8");
      return code
        .replace(/^import[\s\S]*?from\s+["'][^"']+["'];\n/gm, "")
        .replace(/^export\s+/gm, "");
    })
    .join("\n\n");

  return `(() => {\n"use strict";\n${body}\n})();\n`;
}
