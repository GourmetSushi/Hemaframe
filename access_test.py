import os, subprocess, tempfile, re
from pathlib import Path
js="""<script>
const grid=$('grid'), f=$('filter'), style=el=>getComputedStyle(el);
const audit={forced:matchMedia('(forced-colors:active)').matches,fit:document.documentElement.scrollWidth<=innerWidth+1};
f.focus();f.value='port:99999';filter();
audit.error=f.getAttribute('aria-invalid')==='true'&&f.getAttribute('aria-describedby')==='err'&&!!$('err').textContent;
f.value='port:53';filter();grid.focus();grid.dispatchEvent(new KeyboardEvent('keydown',{key:'End',bubbles:true}));
audit.focus=selected.id===2 && document.activeElement===grid && style(grid).outlineStyle!=='none';
const row=$('rows').rows[1];audit.row=style(row.cells[0]).textDecorationLine.includes('underline');
Array.from($('fields').children).find(b=>b.textContent.startsWith('Answers')).click();
audit.byte=style($('hex').querySelector('mark')).outlineStyle!=='none';
document.title=Object.entries(audit).filter(x=>!x[1]).map(x=>x[0]).join(',')||'Verified';
</script>"""
with tempfile.TemporaryDirectory(dir=os.environ['TMPDIR'],ignore_cleanup_errors=True) as tmp:
    p=Path(tmp)/'access.html';p.write_text(Path('Hemaframe.html').read_text(encoding='utf8').replace('</html>',js+'</html>'),encoding='utf8')
    for width in [620,900,1366]:
        cmd=['C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe','--headless','--no-first-run','--force-high-contrast','--user-data-dir='+tmp+'/profile','--window-size='+str(width)+',768','--dump-dom',p.as_uri()]
        raw=subprocess.run(cmd,check=True,timeout=35,capture_output=True).stdout
        title=re.search(b'<title>(.*?)</title>',raw)[1];print(width,title);assert title==b'Verified'
