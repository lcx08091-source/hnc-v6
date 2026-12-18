#!/usr/bin/env node
// node tools/ui_mock/review_gallery.js <capture_review.py output> <gallery.html>
// Use capture_review.py --section before for the old build, --section all for
// the new one, with the same --freeze-time and output directory for both.
// Older four-theme galleries use before/{devices,apps,vector,stats,settings}.png.
// capture_pair.py supplies matched layouts, settings and wall photos.
// An optional screens/ directory supplies Liquid Glass comparison pairs.
// The portable copy uses WebP. Preserve original PNGs separately to inspect dispersion.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const {execFileSync} = require('node:child_process');
const root = process.argv[2], output = process.argv[3];
if (!root || !output) throw Error('需要截图目录和输出文件');
const source = Object.create(null);
for (const group of ['before','pages','recipes','wallpapers','controls','screens','dual','focus']) {
  if (!fs.existsSync(path.join(root,group))) continue;
  for (const file of fs.readdirSync(path.join(root,group)).sort()) {
    if (!/^[a-z0-9-]+\.png$/.test(file)) continue;
    const image = execFileSync('convert',[path.join(root,group,file),'-quality','92','webp:-'],{maxBuffer:8000000});
    source[group+'/'+file] = 'data:image/webp;base64,' + image.toString('base64');
  }
}
const html = fs.readFileSync(path.join(__dirname, 'review_gallery.html'),'utf8');
fs.writeFileSync(output,html.replace('const source = {};', 'const source = ' + JSON.stringify(source) + ';'));
console.log(output, Object.keys(source).length + ' screenshots');
