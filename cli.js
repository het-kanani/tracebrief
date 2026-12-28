#!/usr/bin/env node
'use strict';
const fs = require('node:fs');
const tb = require('./src/core');
const [action, file, ...extra] = process.argv.slice(2);
try {
  if (action === 'sample' && !file) {
    console.log(JSON.stringify(tb.validate(require('./src/sample')), null, 2));
  } else if (['validate','report'].includes(action) && file && !extra.length) {
    const info = fs.statSync(file);
    if (!info.isFile() || info.size > tb.maxBytes) throw Error('Expected a file up to 2 MiB.');
    const data = tb.parse(fs.readFileSync(file, 'utf8'));
    if (action === 'report') process.stdout.write(tb.markdown(data));
    else console.log('Valid workspace · ' + data.findings.length + ' findings');
  } else {
    console.error('Usage: node cli.js sample | validate file.json | report file.json');
    process.exitCode = 2;
  }
} catch (err) {
  console.error(err instanceof SyntaxError ? 'Invalid JSON.' : err.message);
  process.exitCode = 1;
}
