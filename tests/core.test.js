'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const {spawnSync} = require('node:child_process');
const path = require('node:path');
const tb = require('../src/core');
const sample = require('../src/sample');
const make = () => structuredClone(sample);
const full = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';

test('CVSS 3.1 reference cases, including FIRST example 4', () => {
  assert.deepEqual(tb.score(full),{base:9.8,level:'Critical'});
  assert.deepEqual(tb.score('CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N'),{base:3.1,level:'Low'});
  assert.equal(tb.score('CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N').base,5.4);
  assert.equal(tb.score('CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H').base,9.1);
  assert.equal(tb.score(full.replace('S:U','S:C')).base,10);
  assert.equal(tb.score('CVSS:3.1/S:U/A:H/I:H/C:H/PR:N/AV:N/UI:N/AC:L').base,9.8);
});

test('all 2,592 base metric combinations stay bounded with correct zero impact', () => {
  let n = 0;
  for (const av of 'NALP') for (const ac of 'LH') for (const pr of 'NLH')
  for (const ui of 'NR') for (const s of 'UC') for (const c of 'NLH')
  for (const i of 'NLH') for (const a of 'NLH') {
    const {base,level} = tb.score(`CVSS:3.1/AV:${av}/AC:${ac}/PR:${pr}/UI:${ui}/S:${s}/C:${c}/I:${i}/A:${a}`);
    assert.ok(base >= 0 && base <= 10 && Number.isInteger(base*10));
    assert.equal(base === 0,c+i+a === 'NNN');
    assert.equal(level === 'None',base === 0);
    n++;
  }
  assert.equal(n,2592);
});

test('missing, repeated, unsupported or inherited metrics are rejected', () => {
  for (const v of [full.slice(0,-4),full + '/E:F',full.replace('AV:N','UI:N'),
    full.replace('3.1','4.0'),full.replace('AC:L','AC:X'),full.replace('C:H','C:H:H'),
    full.replace('PR:N','__proto__:L')]) assert.throws(()=>tb.score(v));
});

test('active issues take precedence over verified fixes and dismissed items', () => {
  const {all,active,fixed,counts} = tb.overview(tb.parse(JSON.stringify(sample)));
  assert.deepEqual(all.map(f => f.id),['TB-002','TB-001','TB-003','TB-005','TB-007','TB-004','TB-006']);
  assert.equal(active.length,4);
  assert.equal(fixed.length,2);
  assert.deepEqual(counts,[0,1,2,1,0]);
});

test('reopening preserves previous observations and uses the latest status', () => {
  const data = make();
  const f = data.findings[6];
  f.history.push({date:'2026-06-05',status:'Open',note:'Regression recorded.'});
  assert.equal(tb.status(f),'Open');
  assert.equal(tb.overview(data).active.length,5);
  assert.match(tb.markdown(data),/Anonymous access is denied[\s\S]*Regression recorded/);
});

test('invalid workspaces and forged score fields are rejected', () => {
  for (const change of [
    d=>d.version=2, d=>d.name=' ', d=>d.name='\u202e', d=>d.scope='x\ny',
    d=>d.findings.push(d.findings[0]), d=>d.findings[0].base=10,
    d=>d.findings[0].cwe='abc', d=>d.findings[0].vector=[full],
    d=>d.findings[6].history.reverse(), d=>d.findings[6].history[0].status='Closed',
    d=>d.findings[6].history[0].date='2026-02-31', d=>d.findings[6].history[0].note=''
  ]) {
    const data = make();
    change(data);
    assert.throws(()=>tb.validate(data));
  }
  assert.throws(()=>tb.parse(' '.repeat(tb.maxBytes+1)),/2 MiB/);
  assert.throws(()=>tb.parse('{'));
});

test('reports match the published example and exclude false positives', () => {
  const report = tb.markdown(sample);
  assert.equal(report,readFileSync(path.join(__dirname,'../docs/sample-report.md'),'utf8'));
  assert.doesNotMatch(report,/TB-006|public component/i);
  const empty = make();
  empty.findings = [];
  assert.match(tb.markdown(empty),/0 active · 0 verified fixed/);
});

test('markup is escaped and hostile evidence cannot terminate a code fence', () => {
  const data = make();
  data.name = '<img src=x> [link](file)';
  data.findings[0].evidence = 'one\n```\n# fake heading\n````';
  const md = tb.markdown(data);
  assert.ok(md.startsWith('# \\<img src\\=x\\> \\[link\\](file)'));
  assert.ok(md.includes('`````text\none\n```\n# fake heading\n````\n`````'));
});

test('CLI produces a usable demo and returns nonzero on errors', () => {
  const run = (...args) => spawnSync(process.execPath,[path.join(__dirname,'../cli.js'),...args],{encoding:'utf8'});
  assert.deepEqual(tb.parse(run('sample').stdout),sample);
  assert.equal(run('validate',__filename).status,1);
  assert.equal(run('report').status,2);
});
