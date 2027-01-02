"""Export synthetic references through Edge, then print and read the resulting offline PDF."""
import base64, os, re, subprocess, tempfile
from pathlib import Path

js = """<script>(async()=>{
 const buf=demo(), joined=new Uint8Array(24+(buf.length-24)*4);
 joined.set(buf);for(let i=1;i<4;i++)joined.set(buf.slice(24),24+(buf.length-24)*i);
 load(joined,'synthetic');
 for(const row of Array.from($('rows').rows)){
  row.click();const field=Array.from($('fields').children).find(x=>x.textContent.startsWith('Destination port'));
  field.click();$('saveRef').click();
 }
 $('reportRef').click();await $('fingerprint').onclick();
 let file;URL.createObjectURL=b=>{file=b;return 'blob:test'};HTMLAnchorElement.prototype.click=()=>{};
 $('downloadReport').click();document.body.textContent='REPORT:'+btoa(String.fromCharCode(...new Uint8Array(await file.arrayBuffer())))+':END';
})();</script>"""
with tempfile.TemporaryDirectory(dir=os.environ['TMPDIR'],ignore_cleanup_errors=True) as tmp:
    d=Path(tmp); page=d/'test.html';report=d/'report.html'; pdf=d/'print.pdf'
    page.write_text(Path('Hemaframe.html').read_text(encoding='utf8').replace('</html>',js+'</html>'),encoding='utf8')
    def edge(*args):
        return subprocess.run(['C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe','--headless','--no-first-run','--user-data-dir='+str(d/'profile'),'--virtual-time-budget=5000',*args],capture_output=True,timeout=45,check=True).stdout
    raw=edge('--dump-dom',page.as_uri())
    data=base64.b64decode(re.search(rb'REPORT:([A-Za-z0-9+/=]+):END',raw)[1]);report.write_bytes(data)
    assert b'<script' not in data and b'lab.example' not in data and b'192.0.2.' not in data
    edge('--no-pdf-header-footer','--print-to-pdf='+str(pdf),report.as_uri())
    out=subprocess.check_output(['pdftotext','-enc','UTF-8',str(pdf),'-'],timeout=15).decode()
    pages=[p for p in out.split('\f') if p.strip()];assert len(pages)>1
    assert re.findall(r'Frame\s+(\d+)',out)==list(map(str,range(1,33)))
    codes=re.findall(rb'HF1:[a-f0-9]{64}:\d+:dst:\d+:\d+',data)
    compact=''.join(out.split()); assert len(codes)==32 and all(code.decode() in compact for code in codes)
    for p in pages:assert p.count('Destination port')==p.count('Bytes '), 'heading separated from bytes'
    assert b'@media print' in data and b'overflow-wrap' in data
    assert b'file:///' not in data and 'lab.example' not in out
    print('PASS offline PDF:',len(pages),'pages, 32 port citations, paired headings and no host data')
