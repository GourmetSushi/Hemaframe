"""Optional: regenerate the checked-in mark and Windows icon with Pillow."""
from pathlib import Path
from PIL import Image, ImageDraw

root = Path(__file__).resolve().parent
mark = Image.new('RGBA', (1024, 1024))
d = ImageDraw.Draw(mark)
d.rounded_rectangle((0,0,1023,1023), radius=224, fill='#151c28', outline='#435063', width=20)
# Frame rails, with three packet bars across the centre.
for x in (192, 704):
    d.rectangle((x,192,x+127,831), fill='#ff5979')
for x, y in ((320,448),(448,352),(576,448)):
    d.rectangle((x,y,x+127,575), fill='#fff5f6' if x==448 else '#ff95a8')
mark.resize((512,512), Image.Resampling.LANCZOS).save(root/'mark.png')
mark.save(root/'Hemaframe.ico', sizes=[(s,s) for s in (16,20,24,32,40,48,64,96,128,256)])
