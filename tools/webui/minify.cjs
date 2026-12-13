const fs = require('node:fs/promises');
const path = require('node:path');
const { minify } = require('terser');

async function main() {
  const root = path.resolve(process.argv[2] || 'webroot');
  const index = await fs.readFile(path.join(root, 'index.html'), 'utf8');
  const scripts = Array.from(index.matchAll(/<script src="([^"]+\.js)">/g), match => match[1]);
  const deferred = new Set(['hyalite.js', 'js/vector_v6.js', 'js/settings_panel.js']);
  let initialBytes = 0;
  for (const name of scripts) {
    const file = path.join(root, name);
    const source = await fs.readFile(file, 'utf8');
    // Each file remains a classic script. Preserve globals shared across files.
    const { code } = await minify(source, {
      toplevel: false,
      compress: { passes: 2 },
      format: { comments: /^!/ },
    });
    const output = code + '\n';
    if (!deferred.has(name)) initialBytes += Buffer.byteLength(output);
    await fs.writeFile(file, output);
  }
  console.log(`Default HTTP page JavaScript: ${initialBytes} bytes`);
  if (initialBytes > 700000) throw new Error('Default HTTP page JavaScript exceeds 700 KB');
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
