'use strict';

// Shared by the browser and Node CLI. No DOM, storage or network access.
const Tracebrief = (() => {
  const metrics = {
    AV: {N: .85, A: .62, L: .55, P: .2},
    AC: {L: .77, H: .44},
    PR: {N: .85, L: .62, H: .27},
    UI: {N: .85, R: .62},
    S: {U: 0, C: 1},
    C: {N: 0, L: .22, H: .56},
    I: {N: 0, L: .22, H: .56},
    A: {N: 0, L: .22, H: .56}
  };
  const levels = ['Critical', 'High', 'Medium', 'Low', 'None'];
  const states = ['Open', 'In review', 'Fixed', 'False positive'];
  const maxBytes = 2 * 1024 * 1024;
  function check(condition, message) {
    if (!condition) throw new Error(message);
  }

  // FIRST CVSS v3.1, sections 7.1, 7.4 and Appendix A.
  function score(vector) {
    const [version, ...parts] = String(vector).trim().split('/');
    check(version === 'CVSS:3.1' && parts.length === 8, 'Enter a complete CVSS:3.1 base vector.');
    const values = Object.create(null);
    for (const part of parts) {
      const [key, value, ...extra] = part.split(':');
      check(Object.hasOwn(metrics, key) && Object.hasOwn(metrics[key], value)
        && !extra.length && !Object.hasOwn(values, key), 'Invalid or repeated metric in CVSS vector.');
      values[key] = value;
    }
    const weight = k => metrics[k][values[k]];
    const changed = values.S === 'C';
    const pr = changed ? {N:.85, L:.68, H:.5}[values.PR] : weight('PR');
    const iss = 1 - (1 - weight('C')) * (1 - weight('I')) * (1 - weight('A'));
    const impact = changed ? 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 : 6.42 * iss;
    const exploitability = 8.22 * weight('AV') * weight('AC') * pr * weight('UI');
    const raw = impact <= 0 ? 0 : Math.min(10, (changed ? 1.08 : 1) * (impact + exploitability));
    const base = Math.ceil(Math.round(raw * 100000) / 10000) / 10;
    const level = base >= 9 ? 'Critical' : base >= 7 ? 'High' : base >= 4 ? 'Medium' : base ? 'Low' : 'None';
    return {base, level};
  }

  function shape(value, keys, label) {
    check(value && typeof value === 'object' && !Array.isArray(value)
      && Object.keys(value).length === keys.length && keys.every(k => Object.hasOwn(value, k)),
      'Unexpected or missing fields in ' + label + '.');
  }
  function field(value, label, max = 4000) {
    check(typeof value === 'string' && value.trim() && value.length <= max
      && !/[\x00-\x09\x0b-\x1f\x7f\u202a-\u202e\u2066-\u2069]/u.test(value)
      && (max > 200 || !value.includes('\n')),
      label + ' must be plain text, 1–' + max + ' characters.');
  }
  function validate(data) {
    shape(data, ['version','name','scope','summary','findings'], 'engagement');
    check(data.version === 1, 'Unsupported workspace version.');
    field(data.name, 'Name', 100);
    field(data.scope, 'Scope', 200);
    field(data.summary, 'Executive summary');
    check(Array.isArray(data.findings) && data.findings.length <= 500, 'Expected up to 500 findings.');
    const seen = new Set();
    for (const f of data.findings) {
      shape(f, ['id','title','asset','cwe','vector','evidence','impact','fix','history'], 'finding');
      check(typeof f.id === 'string' && /^TB-[0-9]{3,6}$/.test(f.id) && !seen.has(f.id), 'Invalid or duplicate finding ID.');
      seen.add(f.id);
      field(f.title, 'Title', 150);
      field(f.asset, 'Asset', 200);
      check(typeof f.cwe === 'string' && /^CWE-[1-9]\d{0,5}$/.test(f.cwe), 'Use a CWE identifier such as CWE-200.');
      field(f.vector, 'Vector', 100);
      score(f.vector);
      for (const key of ['impact','evidence','fix']) field(f[key], key);
      check(Array.isArray(f.history) && f.history.length <= 200, 'Expected up to 200 review entries.');
      let previous = '';
      for (const event of f.history) {
        shape(event, ['date','status','note'], 'review');
        const date = new Date(String(event.date) + 'T00:00:00Z');
        check(typeof event.date === 'string' && /^\d{4}-\d\d-\d\d$/.test(event.date)
          && Number.isFinite(+date) && date.toISOString().slice(0,10) === event.date
          && event.date >= previous, 'Use valid review dates in chronological order.');
        previous = event.date;
        check(states.includes(event.status), 'Unknown review status.');
        field(event.note, 'Review evidence');
      }
    }
    check(new TextEncoder().encode(JSON.stringify(data)).length <= maxBytes, 'Workspace exceeds 2 MiB.');
    return data;
  }
  function parse(text) {
    check(new TextEncoder().encode(text).length <= maxBytes, 'File exceeds 2 MiB.');
    return validate(JSON.parse(text));
  }
  function status(f) { return f.history.at(-1)?.status ?? 'Open'; }
  function ranked(data) {
    const group = {'Open':0,'In review':0,'Fixed':1,'False positive':2};
    return data.findings.map(f => ({...f, ...score(f.vector), status:status(f)}))
      .sort((a,b) => group[a.status] - group[b.status] || b.base - a.base || a.id.localeCompare(b.id));
  }
  function overview(data) {
    const all = ranked(data);
    const active = all.filter(f => ['Open','In review'].includes(f.status));
    const fixed = all.filter(f => f.status === 'Fixed');
    const counts = levels.map(level => active.filter(f => f.level === level).length);
    return {all, active, fixed, counts};
  }

  // A structured document keeps browser print and Markdown exports in sync.
  function report(data) {
    validate(data);
    const {active, fixed} = overview(data);
    const blocks = [
      ['h1',data.name], ['p','Scope • ' + data.scope],
      ['h2','Executive summary'], ['p',data.summary],
      ['p',active.length + ' active · ' + fixed.length + ' verified fixed · CVSS v3.1 base scores'],
      ['p','Active findings include open items and those awaiting verification. Scores describe technical severity. Business exposure and existing controls also inform remediation priority.']
    ];
    const reported = [...active, ...fixed];
    if (reported.length) {
      blocks.push(['h2','Findings at a glance'], ['p', reported.map(f =>
        [f.id, f.title, f.level + ' ' + f.base.toFixed(1), f.status].join(' · ')).join('\n')]);
    }
    for (const [title, group] of [['Active findings',active],['Verified fixes',fixed]]) {
      blocks.push(['h2', title]);
      if (!group.length) blocks.push(['p','None recorded.']);
      for (const f of group) {
        blocks.push(['h3',f.id + ' · ' + f.title],
          ['p',[f.level + ' ' + f.base.toFixed(1),f.status,f.cwe,f.asset].join(' · ')],
          ['code',f.vector],['h4','Business impact'],['p',f.impact],
          ['h4','Evidence'],['code',f.evidence],['h4','Remediation'],['p',f.fix]);
        if (f.history.length) blocks.push(['h4','Review history']);
        for (const e of f.history) blocks.push(['p', e.date + ' · ' + e.status + ' — ' + e.note]);
      }
    }
    return blocks;
  }
  function markdown(data) {
    return report(data).map(([tag, value]) => {
      // Keep code inside its fence even if the supplied evidence contains backticks.
      if (tag === 'code') {
        const longest = (value.match(/`+/g) || []).reduce((max, s) => Math.max(max,s.length),2);
        const fence = '`'.repeat(longest + 1);
        return [fence + 'text', value, fence].join('\n');
      }
      const plain = value.split('\n').map(line => line.trim().replace(/[\\`*_{}[\]<>#+|~&=]/g, '\\$&')).join('\\' + '\n');
      return (tag === 'p' ? '' : '#'.repeat(Number(tag[1])) + ' ') + plain;
    }).join('\n\n') + '\n';
  }
  return {score,validate,parse,ranked,overview,report,markdown,states,levels,maxBytes,status};
})();
if (typeof module !== 'undefined') module.exports = Tracebrief;
