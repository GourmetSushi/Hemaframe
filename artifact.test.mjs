import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
const cwd=fs.mkdtempSync(path.join(process.env.TMPDIR||os.tmpdir(),'viewer-check-'));
try {
  fs.mkdirSync(path.join(cwd,'native'));
  for(const name of ['build.mjs','ui.html','parser.js','core.wasm','native/mark.png','Hemaframe.html'])
    fs.copyFileSync(name,path.join(cwd,name));
  const verify=()=>spawnSync(process.execPath,['build.mjs','--check'],{cwd,encoding:'utf8',timeout:10000});
  const file=path.join(cwd,'Hemaframe.html');
  const good=verify();assert.equal(good.status,0,good.stderr);
  fs.appendFileSync(file,'stale');const snapshot=fs.readFileSync(file);
  assert.equal(verify().status,1,'stale standalone passed');assert.deepEqual(fs.readFileSync(file),snapshot);
  fs.unlinkSync(file);assert.equal(verify().status,1);assert.ok(!fs.existsSync(file));
  console.log('Standalone matches source; stale/missing checks never repair the artifact.');
} finally {fs.rmSync(cwd,{recursive:true,force:true})}
