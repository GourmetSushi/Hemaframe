// Synthetic rows, real viewer filter. No layout, file I/O or packet decoding in timed section.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {execFileSync} from 'node:child_process';

function measure(fn, expected) {
  const check = () => assert.deepEqual(fn(), expected);
  for (let i = 0; i < 2; i++) check();
  const raw = [];
  for (let i = 0; i < 9; i++) {
    const t0 = performance.now();
    const out = fn();
    const dt = performance.now() - t0;
    assert.deepEqual(out, expected);
    raw.push(dt);
  }
  const sorted = raw.slice().sort((a, b) => a - b);
  const median = sorted[4];
  const mad = sorted
    .map(x => Math.abs(x - median))
    .sort((a, b) => a - b)[4];
  return {
    rawMs: raw.map(x => Number(x.toFixed(3))),
    medianMs: median,
    madMs: mad
  };
}

const before='66c36f20e950d1e4083c15e8915f46483285c6d7';
const read=rev=>rev?execFileSync('git',['show',rev+':ui.html'],{encoding:'utf8'}):readFileSync('ui.html','utf8');
function build(source){
 const a=source.indexOf('    function filter()'), b=source.indexOf('    function draw()',a);
 assert.ok(a>=0 && b>a);
 return new Function('all','query',`
 const $=()=>({value:query,setAttribute(){}}),set=()=>{},draw=()=>{},chart=()=>{};
 let filtered,page,onlyNew=false,flow=null;
 ${source.slice(a,b)}
 filter();return filtered.map(p=>p.id);`);
}
const runs=[build(read(before)),build(read())];
const results=[];
for(const size of [3000,30000]){
 const rows=Array.from({length:size},(_,n)=>({id:n+1,src:'2001:db8::1',dst:'2001:db8::2',sp:40000,dp:n%3?80:53,proto:n%3?'HTTP':'DNS',transport:n%3?'TCP':'UDP',info:'lab.example'}));
 for(const [query,match] of [['proto:tcp port:80',i=>i%3!==1],['ip:2001:db8::1 port:53',i=>i%3===1],['',()=>true],['LAB.example',()=>true],['no:21',i=>i===21],['port:65536',()=>false]]){
  const ids=rows.map(r=>r.id).filter(match);
  results.push({size,query,hits:ids.length,samples:runs.map(fn=>measure(()=>fn(rows,query),ids))});
 }
}
console.log(JSON.stringify({before,node:process.version,results}));
