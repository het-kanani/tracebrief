'use strict';
const $ = id => document.getElementById(id);
const tb = Tracebrief;
const paths = {
  plus: 'M12 5v14M5 12h14',
  pen: 'M4 16 16 4q1-1 2 0l2 2q1 1 0 2L8 20l-5 1zM14 6l4 4',
  download: 'M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5',
  upload: 'M12 16V3m-5 5 5-5 5 5M4 15v5h16v-5',
  lock: 'M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 14v3',
  search: 'M18 10a7.5 7.5 0 1 1-15 0 7.5 7.5 0 0 1 15 0M16 16l5 5',
  save: 'M4 3h13l4 4v14H3V3zM8 3v6h8V3M8 21v-8h8v8',
  clock: 'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0M12 7v5l4 2',
  list: 'M9 6h12M9 12h12M9 18h12M3 6h1M3 12h1M3 18h1',
  file: 'M5 2h9l5 5v15H5zM14 2v6h5M9 12h6M9 16h6',
  close: 'M6 6l12 12M6 18 18 6',
  check: 'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0M8 12l3 3 5-6',
  ring: 'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0M12 8v5m0 3h.01',
  layers: 'm2 7 10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5',
  chart: 'M4 20v-7m7 7V4m7 16V9'
};
function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
}
function icon(key) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  const path = document.createElementNS(ns, 'path');
  path.setAttribute('d', paths[key]);
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  svg.append(path);
  return svg;
}
document.querySelectorAll('[data-icon]').forEach(i => i.replaceWith(icon(i.dataset.icon)));
function button(label, symbol, click, cls = 'outline') {
  const b = el('button', cls, label);
  b.type = 'button';
  if (symbol) b.prepend(icon(symbol));
  b.onclick = click;
  return b;
}
function options(node, values) {
  for (const value of values) node.append(new Option(value, value));
}
options($('severity'),tb.levels);
options($('status'),tb.states);
let data = tb.validate(structuredClone(sample));
let demo = true, dirty = false, selected, view = 'findings', timer;
function toast(message) {
  $('toast').textContent = message;
  $('toast').hidden = false;
  clearTimeout(timer);
  timer = setTimeout(() => $('toast').hidden = true, 4200);
}
function stats({all,active,fixed,counts}) {
  $('stats').replaceChildren();
  for (const [label, group, symbol] of [['Total findings',all,'layers'],['Active',active,'ring'],['Verified fixed',fixed,'check']]) {
    const stat = el('div','stat ' + symbol);
    const title = el('span','',label);
    title.prepend(icon(symbol));
    stat.append(title,el('strong','',group.length));
    $('stats').append(stat);
  }
  const chart = el('div','stat chart');
  const title = el('span','','Active findings by severity');
  title.prepend(icon('chart'));
  const bars = el('div','bars'), legend = el('div','legend');
  tb.levels.forEach((level,i) => {
    if (level === 'None' && !counts[i]) return;
    for (let n = 0; n < counts[i]; n++) bars.append(el('div',level));
    const key = el('span',level,level + ' ' + counts[i]);
    legend.append(key);
  });
  chart.append(title,bars,legend);
  $('stats').append(chart);
}
function state(f) { return el('span','state ' + f.status.split(' ')[0],f.status); }
function severity(f) {return el('span','score ' + f.level,f.base.toFixed(1));}
function list(all) {
  const query = $('query').value.trim().toLowerCase();
  const filtered = all.filter(f => (!$('status').value || $('status').value === f.status)
    && (!$('severity').value || $('severity').value === f.level)
    && [f.title,f.asset,f.cwe,f.id].join(' ').toLowerCase().includes(query));
  selected = filtered.find(f => f.id === selected)?.id ?? filtered[0]?.id;
  $('rows').replaceChildren();
  for (const f of filtered) {
    const row = button('',null,() => {
      selected = f.id;
      list(all);
      $('rows').querySelector('[aria-pressed=true]').focus({preventScroll:true});
      if (matchMedia('(max-width:900px)').matches) $('detail').scrollIntoView();
    },'row');
    row.setAttribute('aria-pressed', String(selected === f.id));
    const name = el('span','rowName',f.title);
    name.append(el('small','mono',f.id + '  ·  ' + f.cwe));
    row.append(name,severity(f),state(f));
    $('rows').append(row);
  }
  $('total').textContent = 'Showing ' + filtered.length + ' of ' + all.length + ' findings';
  detail(filtered.find(f => f.id === selected));
}
function detail(f) {
  const box = $('detail');
  box.replaceChildren();
  if (!f) {
    box.append(el('p','empty',data.findings.length ? 'No matches. Try clearing your filters.' : 'Add a finding to start your assessment.'));
    return;
  }
  const top = el('div','line');
  top.append(el('span','mono',f.id),state(f),button('Edit','pen',()=>finding(f)));
  const meta = el('div','meta');
  meta.append(severity(f),el('b',f.level,f.level),el('span','','CVSS 3.1'),el('span','mono',f.cwe));
  const vector = el('details');
  vector.append(el('summary','','Score vector'),el('code','',f.vector));
  box.append(top,el('h2','',f.title),el('p','asset',f.asset),meta,vector);
  for (const [label,value,tag] of [['Business impact',f.impact,'p'],['Evidence',f.evidence,'pre'],['Remediation',f.fix,'p']]) {
    box.append(el('h3','',label),el(tag,'',value));
  }
  const latest = f.history.at(-1);
  if (latest) box.append(el('h3','','Latest review · ' + latest.date),el('p','',latest.note));
  box.append(button('Log review','clock',()=>review(f),'outline review'));
}
function render(next = view) {
  view = next;
  $('name').textContent = data.name;
  $('scope').textContent = data.scope;
  $('badge').hidden = !demo;
  $('save').classList.toggle('dirty',dirty);
  $('storage').textContent = dirty ? 'Unsaved changes. Save JSON to keep your work.' : 'Local session only. Keep a JSON copy before leaving.';
  document.querySelectorAll('[data-view]').forEach(b => {
    $(b.dataset.view).hidden = b.dataset.view !== view;
    b.setAttribute('aria-pressed', String(b.dataset.view === view));
  });
  const overview = tb.overview(data);
  stats(overview);
  if (view === 'findings') list(overview.all);
  if (view === 'history') {
    const log = data.findings.flatMap(f => f.history.map(e => ({...e,title:f.title,id:f.id})))
      .reverse().sort((a,b) => b.date.localeCompare(a.date));
    $('history').replaceChildren();
    if (!log.length) $('history').append(el('p','empty','No reviews recorded.'));
    for (const e of log) {
      const entry = el('div','entry');
      entry.append(el('small','mono',e.date),state(e),button(e.id + ' · ' + e.title,null,()=> {
        clearFilters(); selected = e.id; render('findings');
      },'link'),el('p','',e.note));
      $('history').append(entry);
    }
  }
  $('preview').replaceChildren(...tb.report(data).map(([tag,text]) => el(tag === 'code' ? 'pre' : tag,'',text)));
}
function clearFilters() {
  for (const key of ['query','status','severity']) $(key).value = '';
}
function commit(next, id) {
  data = tb.validate(next);
  dirty = true;
  selected = id;
  clearFilters();
  render('findings');
}

// Vector strings remain the single source of truth, including after a paste.
function metricPicker(input) {
  const labels = {
    AV:['Attack vector','Network','Adjacent','Local','Physical'],
    AC:['Attack complexity','Low','High'],
    PR:['Privileges required','None','Low','High'],
    UI:['User interaction','None','Required'],
    S:['Scope','Unchanged','Changed'],
    C:['Confidentiality','None','Low','High'],
    I:['Integrity','None','Low','High'],
    A:['Availability','None','Low','High']
  };
  const picker = el('details','picker');
  picker.append(el('summary','','Choose scoring metrics'));
  const grid = el('div');
  const selects = {};
  for (const [key,[name,...choices]] of Object.entries(labels)) {
    const label = el('label','',name);
    const select = el('select');
    for (const choice of choices) select.append(new Option(choice,choice[0]));
    selects[key] = select;
    select.onchange = () => {
      input.value = 'CVSS:3.1/' + Object.entries(selects).map(([k,s])=>k + ':' + s.value).join('/');
      input.dispatchEvent(new Event('input'));
    };
    label.append(select);
    grid.append(label);
  }
  picker.append(grid);
  const sync = () => {
    try {
      tb.score(input.value);
      for (const part of input.value.trim().split('/').slice(1)) {
        const [k,v] = part.split(':');
        selects[k].value = v;
      }
    } catch { /* Retain the last valid selection until the vector is complete. */ }
  };
  input.addEventListener('input',sync);
  sync();
  return picker;
}

// Dialog edits apply to a copy. Failed validation leaves the workspace unchanged.
function form(title, submit, fields, apply, hint) {
  $('heading').textContent = title;
  $('submit').textContent = submit;
  $('error').textContent = '';
  $('fields').replaceChildren();
  if (hint) $('fields').append(el('p','hint',hint));
  for (const [key,label,value,type] of fields) {
    const wrap = el('label','',label);
    const input = el(Array.isArray(type) ? 'select' : type === 'long' ? 'textarea' : 'input');
    if (Array.isArray(type)) options(input,type);
    if (type === 'date') input.type = 'date';
    input.name = key;
    input.required = true;
    input.value = value ?? '';
    wrap.append(input);
    if (key === 'vector') {
      const feedback = el('small');
      input.oninput = () => {
        try {
          const {base,level} = tb.score(input.value);
          feedback.textContent = base.toFixed(1) + ' · ' + level;
        } catch { feedback.textContent = 'Use all eight base metrics.'; }
      };
      input.oninput();
      wrap.append(feedback);
    }
    $('fields').append(wrap);
    if (key === 'vector') $('fields').append(metricPicker(input));
  }
  $('editor').onsubmit = e => {
    e.preventDefault();
    const values = Object.fromEntries([...new FormData(e.target)].map(([k,v])=>[k,v.trim()]));
    try {
      apply(values);
      $('dialog').close();
    } catch (err) { $('error').textContent = err.message; }
  };
  $('dialog').showModal();
  $('fields').querySelector('input,select,textarea')?.focus();
  $('dialog').scrollTop = 0;
}
function engagement(fresh) {
  const source = fresh ? {} : data;
  form(fresh ? 'New workspace' : 'Edit engagement',fresh ? 'Create workspace' : 'Save changes',[
    ['name','Engagement name',source.name],['scope','Scope',source.scope],
    ['summary','Executive summary',source.summary,'long']
  ],values => {
    if (fresh) {
      commit({version:1,findings:[],...values});
      demo = false;
      render();
    } else commit({...data,...values},selected);
  },fresh ? 'Creating a workspace replaces this tab’s contents. Save your current JSON first.' : '');
}
function finding(f = {}) {
  form(f.id ? 'Edit finding' : 'Add finding','Save finding',[
    ['title','Title',f.title],['asset','Affected asset',f.asset],['cwe','CWE identifier',f.cwe ?? 'CWE-'],
    ['vector','CVSS 3.1 base vector',f.vector ?? 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N'],
    ['impact','Business impact',f.impact,'long'],['evidence','Redacted evidence',f.evidence,'long'],
    ['fix','Remediation',f.fix,'long']
  ],values => {
    const next = structuredClone(data);
    let item = next.findings.find(item => item.id === f.id);
    if (!item) {
      const n = Math.max(0,...next.findings.map(item => Number(item.id.slice(3)))) + 1;
      item = {id:'TB-' + String(n).padStart(3,'0'),history:[]};
      next.findings.push(item);
    }
    Object.assign(item,values);
    commit(next,item.id);
  },'Use sanitized notes only. Remove tokens, personal data and client secrets.');
}
function review(f) {
  const date = new Date();
  date.setMinutes(date.getMinutes() - date.getTimezoneOffset());
  form('Log review · ' + f.id,'Record review',[
    ['status','Outcome',f.status,tb.states],['date','Review date',date.toISOString().slice(0,10),'date'],
    ['note','Evidence and rationale','','long']
  ],values => {
    const next = structuredClone(data);
    next.findings.find(item => item.id === f.id).history.push(values);
    commit(next,f.id);
  },'Record what changed and what you verified. False positives are excluded from reports.');
}
function download(name,content,type) {
  const a = el('a');
  a.href = URL.createObjectURL(new Blob([content],{type}));
  a.download = name;
  a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),30000);
}
$('new').onclick = () => engagement(true);
$('add').onclick = () => finding();
$('edit').onclick = () => engagement(false);
$('cancel').onclick = $('close').onclick = () => $('dialog').close();
$('save').onclick = () => {
  download('tracebrief-workspace.json',JSON.stringify(data),'application/json');
  dirty = false;
  render();
  toast('Download started. Check your saved file before leaving.');
};
$('export').onclick = () => {
  form('Export report','Export',[
    ['format','Format','Markdown',['Markdown','Print / Save as PDF']]
  ],values => {
    if (values.format === 'Markdown') download('tracebrief-report.md',tb.markdown(data),'text/markdown');
    else setTimeout(()=>window.print(),100);
  },'Includes active and fixed findings with their review notes. Check the report preview for sensitive information and turn off browser print headers and footers.');
};
$('import').onclick = () => $('file').click();
$('file').onchange = async e => {
  const file = e.target.files[0];
  if (!file) return;
  e.target.value = '';
  try {
    if (file.size > tb.maxBytes) throw Error('File exceeds 2 MiB.');
    const next = tb.parse(await file.text());
    if (dirty && !confirm('Replace unsaved changes with the imported workspace?')) return;
    data = next;
    demo = dirty = false;
    selected = undefined;
    clearFilters();
    render('findings');
    toast('Workspace imported.');
  } catch (err) {
    toast(err instanceof SyntaxError ? 'Invalid JSON. Workspace unchanged.' : err.message);
  }
};
for (const key of ['query','severity','status']) $(key).oninput = () => list(tb.ranked(data));
document.querySelectorAll('[data-view]').forEach(b => b.onclick = ()=>render(b.dataset.view));
window.addEventListener('beforeunload',e => {
  if (dirty) {e.preventDefault(); e.returnValue = true;}
});
render();
