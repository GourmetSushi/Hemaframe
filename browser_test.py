import os
import subprocess
import tempfile
from pathlib import Path

with tempfile.TemporaryDirectory(
    dir=os.getenv("TMPDIR"), ignore_cleanup_errors=True
) as t:
    path = Path(t) / "exercise.html"
    js = """<script>(async()=>{
 function check(ok){if(!ok)throw Error('UI test failed')}
 check(all.length===8);
 check(document.querySelector('#rows').rows[1].title || document.querySelector('#rows').rows[1].lastElementChild.title);
 const grid=$('grid');grid.focus();
 function jump(key,id){
   const e=new KeyboardEvent('keydown',{key,bubbles:true,cancelable:true});grid.dispatchEvent(e);
   const current=$('rows').querySelectorAll('tr[aria-current="true"]');
   check(grid.getAttribute("aria-label").includes(`frame ${id}.`) && e.defaultPrevented && document.activeElement===grid && selected.id===id && current.length===1 && Number(current[0].cells[0].textContent)===id);
 }
 jump('End',8);jump('Home',1);jump('ArrowDown',2);
 check($('rows').rows[1].textContent.includes('NOERROR · 0 answers declared'));
 const dnsField=name=>Array.from($('fields').children).find(b=>b.textContent.startsWith(name));
 dnsField('Header RCODE').click();check(field[2]===45 && field[3]===1 && $('hex').querySelector('mark[data-byte="45"]'));
 dnsField('Answers').click();check(field[2]===48 && field[3]===2 && $('hex').querySelector('mark[data-byte="49"]'));
 grid.focus();jump('Home',1);
 $('filter').value='port:53';filter();jump('End',2);jump('Home',1);$('filter').value='';filter();
 check($('novel').textContent.includes('1 shared') && $('novel').textContent.includes('0 baseline only'));
 compareAgainst([...all,{flow:'other',proto:'UDP',id:9},{flow:'',proto:'ARP',id:10}],'mixed');
 check($('novel').textContent.includes('1 baseline only') && $('novel').textContent.includes('1 baseline frame'));
 compareAgainst([], 'empty');check($('novel').textContent.includes('No comparable baseline flows') && $('newOnly').disabled);
 $('demoBtn').click();
 check($('compare') && $('changes'));$('newOnly').click();check(filtered.length===6 && selected.id===3);$('newOnly').click();$('changes').querySelector('[data-frame=\"6\"]').click();check(selected.id===6);document.dispatchEvent(new KeyboardEvent('keydown',{key:'/'}));check(document.activeElement===$('filter'));$('filter').value='port:65536';filter();check(!filtered.length&&$('err').textContent);$('filter').dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true}));check(filtered.length===8&&!$('err').textContent);$('filter').value='port:53';filter();check(filtered.length===2);
 $('flow').click();check(filtered.length===2);$('flow').click();check(filtered.length===8);
 $('rows').rows[5].click();check(selected.proto==='HTTP');$('fields').children[2].click();check($('hex').querySelectorAll('mark').length===4);
 const fieldButtons=$('fields').children;
 fieldButtons[2].focus();fieldButtons[2].dispatchEvent(new KeyboardEvent('keydown',{key:'ArrowDown',bubbles:true,cancelable:true}));
 check(document.activeElement===fieldButtons[3] && fieldButtons[3].getAttribute('aria-pressed')==='true' && fieldButtons[2].getAttribute('aria-pressed')==='false');
 check(selected.id===6);
 const at=n=>$('hex').querySelectorAll('[data-byte="'+n+'"]');
 check(at(36).length===2);at(36)[0].click();
 check(field[0]==='Destination port' && at(36)[0].textContent.trim()==='00' && at(37)[0].textContent.trim()==='50');
 check($('hex').querySelectorAll('mark').length===4);
 $('saveRef').click();$('saveRef').click();check($('refs').options.length===2);
 $('reportRef').click();check($('handoff').open);
 const hash='b8f0d079f2756c830b45722156a34ccf34d7a64f99302f73637baa37053c0b1c';
 check(!$('paper').textContent.includes(hash));
 const saveButton=$('downloadReport'), expected=$('expectedHash');
 let attempts=0;
 const countSave=()=>attempts++;
 saveButton.addEventListener('click',countSave);
 const pending=$('fingerprint').onclick();
 check(saveButton.disabled);saveButton.click();
 $('closeReport').click();$('reportRef').click();
 const active=$('fingerprint').onclick();
 await pending;await active;
 check($('paper').querySelectorAll('#captureHash').length===1&&$('paper').textContent.includes(hash));
 expected.value=hash;expected.dispatchEvent(new Event('input'));check(!saveButton.disabled);
 expected.value=hash.slice(0,-1)+'0';expected.dispatchEvent(new Event('input'));
 expected.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true}));
 saveButton.click();check(saveButton.disabled&&attempts===0);
 check(!$('paper').querySelector('.portCode').getClientRects().length);
 saveButton.removeEventListener('click',countSave);
 $('expectedHash').value='0'.repeat(64);$('expectedHash').dispatchEvent(new Event('input'));check($('downloadReport').disabled);
 $('expectedHash').value=hash.toUpperCase();$('expectedHash').dispatchEvent(new Event('input'));check(!$('downloadReport').disabled);
 check($('paper').querySelector('.portCode').getClientRects().length===1);
 const mark=document.querySelector('header img');
 check(mark.naturalWidth>0 && mark.src===document.querySelector('link[rel=icon]').href);
 check($('paper').querySelector('img').src===mark.src);
 const report=$('paper').textContent;
 check(report.includes('Frame 6')&&report.includes('36–37')&&report.includes('00 50')&&report.includes('80'));
 check(!report.includes(selected.src)&&!report.includes(selected.dst)&&!report.includes('/index'));
 $('closeReport').click();check(!$('handoff').open);
 const citation=`HF1:${hash}:6:dst:36:80`;
 check(report.includes('Unsigned report') && $('checkCitation').textContent.includes('not who wrote the report'));
 check(report.includes(citation));$('rows').rows[1].click();
 async function follow(code){$('openCitation').click();$('citation').value=code;await $('verifyCitation').onclick();}
 // Let a valid digest finish only after a new dialog has rejected another code.
 const subtle=crypto.subtle, original=subtle.digest;
 let resume;
 try {
   subtle.digest=function(...args){
     const result=original.apply(this,args);
     return new Promise(resolve=>{resume=()=>resolve(result)});
   };
   const stale=follow(citation);check(typeof resume==='function');
   $('cancelCitation').click();delete subtle.digest;
   await follow(citation.replace(hash,'0'.repeat(64)));
   resume();await stale;
   check(selected.id===2 && $('checkCitation').open && $('citationNote').textContent.includes('different capture'));
   $('cancelCitation').click();
 } finally {delete subtle.digest;}
 const dns=`HF1:${hash}:2:src:34:53`, batch=citation+'\\n'+dns;
 const checking=follow(batch);
 $('citation').value=batch+'1';$('citation').dispatchEvent(new Event('input'));
 await checking;check(!$('citationResults').childElementCount && selected.id===2);$('cancelCitation').click();
 $('filter').value='port:53';filter();await follow(batch);$('citationResults').firstChild.click();
 check($('checkCitation').open && $('citationNote').textContent.includes('hidden') && filtered.length===2);
 $('cancelCitation').click();$('filter').value='';filter();$('rows').rows[1].click();
 await follow(batch);check(selected.id===2 && $('citationResults').children.length===2);
 check($('citationResults').firstChild.textContent.includes('Bytes 36–37') && $('citationResults').lastChild.textContent.includes('Bytes 34–35'));
 const box=$('citation'), style=getComputedStyle(box);
 check(parseFloat(style.paddingTop)>=10 && parseFloat(style.paddingLeft)>=12 && box.scrollWidth<=box.clientWidth);
 $('citationResults').firstChild.click();check(selected.id===6 && field[2]===36);
 await follow(batch);$('citationResults').lastChild.click();check(selected.id===2 && field[2]===34);
 for(const invalid of [batch+'1',batch+'\\n'+dns,Array(33).fill(dns).join('\\n')]){
  await follow(invalid);check(selected.id===2 && $('checkCitation').open && !$('citationResults').childElementCount);$('cancelCitation').click();
 }
 for(const bad of [citation+'x',citation.replace(':36:',':036:'),citation.replace(':80',':080'),citation.replace(hash,'0'.repeat(64)),citation.replace(':36:',':34:'),citation.replace(':80',':81'),citation.replace(':dst:',':src:')]){
  await follow(bad);check(selected.id===2&&$('checkCitation').open);$('cancelCitation').click();
 }
 $('filter').value='port:53';filter();await follow(citation);check(filtered.length===2&&$('checkCitation').open);$('cancelCitation').click();
 $('filter').value='';filter();await follow(citation);
 check(selected.id===6&&!$('checkCitation').open&&field[2]===36&&$('hex').querySelectorAll('mark').length===4);
 at(0)[0].click();$('saveRef').click();$('reportRef').click();
 check(!$('paper').textContent.includes(hash)&&$('paper').textContent.includes('Value withheld')&&!$('paper').textContent.includes(field[1]));
 $('closeReport').click();$('dropRef').click();
 $('filter').value='port:53';filter();$('jumpRef').click();check(filtered.length===2 && $('filter').value==='port:53' && $('refNote').textContent.includes('hidden'));
 $('filter').value='';filter();$('jumpRef').click();check(selected.id===6 && field[0]==='Destination port' && at(36)[1].tagName==='MARK');
 at(34)[1].click();check(field[0]==='Source port' && at(36)[0].tagName!=='MARK');
 at(0)[0].click();check(field[0]!=='Source port' && selected.id===6);
 $('saveRef').click();await follow(dns);$('saveRef').click();
 $('reportRef').click();await $('fingerprint').onclick();
 const originalURL=URL.createObjectURL, originalClick=HTMLAnchorElement.prototype.click;
 let saved;
 try {
  URL.createObjectURL=blob=>{saved=blob;return originalURL.call(URL,blob)};
  HTMLAnchorElement.prototype.click=()=>{};
  saveButton.click();
 } finally {URL.createObjectURL=originalURL;HTMLAnchorElement.prototype.click=originalClick;}
 const exported=new DOMParser().parseFromString(await saved.text(),'text/html');
 const group=exported.querySelector('.portCode code');
 check(group && group.textContent===batch && !exported.querySelector('script'));
 check(exported.body.textContent.includes('Value withheld') && !exported.body.textContent.includes('lab.example'));
 await $('fingerprint').onclick();check(!$('paper').querySelector('.portCode')&&!$('paper').textContent.includes(hash));
 $('closeReport').click();$('demoBtn').click();$('rows').rows[1].click();
 async function restoreCodes(value){
   $('openCitation').click();$('citation').value=value;await $('restoreCitations').onclick();
 }
 $('filter').value='port:53';filter();
 let releaseRestore;
 try {
  subtle.digest=function(...args){
   const pending=original.apply(this,args);
   return new Promise(resolve=>{releaseRestore=()=>resolve(pending)});
  };
  const abandoned=restoreCodes(batch);
  $('cancelCitation').click();$('openCitation').click();$('citation').value=batch;
  releaseRestore();await abandoned;
  check(!refs.size && $('checkCitation').open && selected.id===1);
  $('cancelCitation').click();
 } finally {delete subtle.digest;}
 await restoreCodes(batch.replace(':34:53',':34:54'));check(!refs.size && $('checkCitation').open);$('cancelCitation').click();
 await restoreCodes(batch);check(refs.size===2 && !$('checkCitation').open && filtered.length===2 && selected.id===1);
 await restoreCodes(batch);check(refs.size===2 && $('refs').options.length===3);
 $('filter').value='';filter();
 await follow(group.textContent);check($('citationResults').children.length===2);
 $('citationResults').firstChild.click();check(selected.id===6 && field[2]===36 && at(37)[0].tagName==='MARK');
 await follow(group.textContent);$('citationResults').lastChild.click();check(selected.id===2 && field[2]===34 && at(35)[0].tagName==='MARK');
 $('newOnly').click();$('clear').click();check($('refs').options.length===1 && $('jumpRef').disabled);check(!all.length && !filtered.length && $('newOnly').disabled && !$('changes').children.length);$('demoBtn').click();$('filter').value='port:53';filter();$('removeBase').click();check(filtered.length===8 && $('newOnly').disabled);$('demoBtn').click();
 $('rows').rows[5].click();at(36)[0].click();$('saveRef').click();$('reportRef').click();
 check($('handoff').open && $('paper').textContent.includes('Frame 6'));
 const hashing=$('fingerprint').onclick();
 load(demo().slice(0,24+16+71),'replacement');await hashing;
 check(!digest && refs.size===0 && selected.id===1 && !$('handoff').open);
 check(saveButton.disabled && !$('paper').textContent);
 let buf=demo();load(buf.slice(0,-1),'broken');check(!all.length&&$('err').textContent.length>0&&!$('hex').textContent);
 let joined=new Uint8Array(24+(buf.length-24)*16);joined.set(buf);for(let n=1;n<16;n++)joined.set(buf.slice(24),24+n*(buf.length-24));load(joined,'many');
 await restoreCodes(batch);check(!refs.size && $('citationNote').textContent.includes('different capture'));$('cancelCitation').click();
 const manyHash=await fingerprintOf(joined);
 const tokens=all.slice(0,33).map(p=>{const a=p.fields.find(f=>f[0]==='Destination port');return `HF1:${manyHash}:${p.id}:dst:${a[2]}:${p.bytes[a[2]]*256+p.bytes[a[2]+1]}`});
 await restoreCodes(tokens.slice(0,31).join('\\n'));check(refs.size===31);
 const originalKeys=[...refs.keys()].join();
 await restoreCodes(tokens.slice(31).join('\\n'));check($('citationNote').textContent.includes('32') && [...refs.keys()].join()===originalKeys);$('cancelCitation').click();
 grid.focus();jump('End',128);jump('Home',1);$('next').click();check(selected.id===101);$('prev').click();check(selected.id===1);$('clear').click();check(!all.length);$('demoBtn').click();document.title='Verified';
 })();</script>"""
    path.write_text(
        Path("Hemaframe.html")
        .read_text(encoding="utf8")
        .replace("</html>", js + "</html>"),
        encoding="utf8",
    )
    exe = Path("C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe")
    cmd = [
        exe,
        "--headless",
        "--no-first-run",
        "--user-data-dir=" + t + "/profile",
        "--window-size=1380,990",
        "--hide-scrollbars",
    ]
    r = subprocess.run(
        cmd + ["--virtual-time-budget=3000", "--dump-dom", path.as_uri()], capture_output=True, check=True, timeout=40
    )
    if b"<title>Verified</title>" not in r.stdout:
        raise RuntimeError("UI failed")
    print(
        "Edge: demo, filter, flow toggle, HTTP, hex, broken capture, paging, clear passed"
    )
    subprocess.run(
        cmd
        + [
            "--screenshot=" + str(Path("preview.png").resolve()),
            Path("Hemaframe.html").resolve().as_uri(),
        ],
        check=True,
        capture_output=True,
        timeout=40,
    )