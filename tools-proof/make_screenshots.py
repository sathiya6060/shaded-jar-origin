#!/usr/bin/env python3
"""Render terminal-output proof screenshots (PNG) from real scan JSONs."""
import json, os
from PIL import Image, ImageDraw, ImageFont
BASE = os.path.dirname(os.path.abspath(__file__))
LIBS = ["log4j-core","log4j-api","commons-lang3","gson","jackson-databind","jackson-core","jackson-annotations"]
def font(sz):
    for p in ["/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf","/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf"]:
        if os.path.exists(p): return ImageFont.truetype(p, sz)
    return ImageFont.load_default()
def shot(name, title, lines):
    W, lh, pad = 1180, 30, 28
    H = pad*2 + 44 + lh*len(lines)
    img = Image.new("RGB",(W,H),(18,22,32)); d = ImageDraw.Draw(img)
    d.rectangle([0,0,W,44], fill=(30,38,54))
    for i,c in enumerate([(255,95,86),(255,189,46),(39,201,63)]):
        d.ellipse([16+i*26,14,32+i*26,30], fill=c)
    d.text((100,10), title, font=font(19), fill=(230,237,247))
    y = 44+pad
    for line in lines:
        col = (230,237,247)
        if "MISS" in line or "0/7" in line: col=(255,110,100)
        elif "DETECTED" in line or "7/7" in line: col=(110,231,160)
        elif line.startswith("$"): col=(140,200,255)
        d.text((pad,y), line[:104], font=font(19), fill=col); y+=lh
    out=os.path.join(BASE,name); img.save(out); print(out, img.size)
def cdx(path):
    if not os.path.exists(path): return None
    d=json.load(open(path)); return [(c.get('name'),c.get('version')) for c in d.get('components') or []]
def grype(path):
    if not os.path.exists(path) or os.path.getsize(path)==0: return None
    d=json.load(open(path)); seen=[]
    for m in d.get('matches') or []:
        a=m.get('artifact') or {}; seen.append((a.get('name'),a.get('version')))
    # also artifacts list if present
    for a in d.get('artifacts') or []: seen.append((a.get('name'),a.get('version')))
    return sorted(set(seen))
def owasp(path):
    p=os.path.join(path,"dependency-check-report.json")
    if not os.path.exists(p): return None
    d=json.load(open(p)); out=[]
    for dep in d.get('dependencies') or []:
        ids=[i.get('id') for i in dep.get('packages') or []]
        out.append((dep.get('fileName'), ids, len(dep.get('vulnerabilities') or [])))
    return out
def libcount(items):
    names=" ".join(str(i).lower() for i in items)
    return sum(1 for l in LIBS if l in names)
summary={}
# Trivy
for tool, fn, orig, fat, cmd in [
 ("Trivy 0.77.0", cdx, "trivy-original.cdx.json","trivy-fat.cdx.json","trivy rootfs --format cyclonedx <target>"),
 ("Grype 0.124.0", grype, "grype-original.json","grype-fat.json","grype dir:<target> -o json")]:
    o, f = fn(os.path.join(BASE,orig)), fn(os.path.join(BASE,fat))
    lines=[f"$ {cmd}", ""]
    if o is None: lines+=["ORIGINAL libs: UNVERIFIED (scan output ila)"]
    else:
        lines.append(f"ORIGINAL 7 library jars: {len(o)} package kandupudichiduchu, library {libcount(o)}/7")
        lines += [f"  {n} {v}" for n,v in o[:10]]
    lines.append("")
    if f is None: lines+=["FAT JAR (shaded): UNVERIFIED (scan output ila)"]
    else:
        lines.append(f"FAT JAR shaded+metadata strip: library {libcount(f)}/7  -> {'MISS' if libcount(f)==0 else 'partial'}")
        lines += [f"  {n} {v}" for n,v in f[:10]] or ["  (package onnum ila)"]
    shot(tool.split()[0].lower()+"-proof.png", tool+" scan proof - 29 Dec 2026", lines)
    summary[tool]={"original":o,"fat":f}
# OWASP
o, f = owasp(os.path.join(BASE,"owasp-original")), owasp(os.path.join(BASE,"owasp-fat"))
lines=["$ dependency-check.sh --scan <target> --format JSON",""]
if o is None: lines+=["ORIGINAL libs: UNVERIFIED (NVD DB update mudiyala / output ila)"]
else:
    lines.append(f"ORIGINAL 7 library jars: {len(o)} dependency, library {libcount(o)}/7")
    lines += [f"  {n} vuln={v}" for n,ids,v in o[:10]]
lines.append("")
if f is None: lines+=["FAT JAR (shaded): UNVERIFIED (output ila)"]
else:
    lines.append(f"FAT JAR shaded+metadata strip: library {libcount(f)}/7 -> {'MISS' if libcount(f)==0 else 'partial'}")
    lines += [f"  {n} {ids} vuln={v}" for n,ids,v in f[:10]] or ["  (dependency onnum ila)"]
shot("owasp-proof.png","OWASP Dependency-Check 13.1.0 scan proof - 29 Dec 2026",lines)
summary["OWASP"]={"original":o,"fat":f}
json.dump(summary, open(os.path.join(BASE,"summary.json"),"w"), indent=1, default=str)
print(json.dumps(summary,indent=1,default=str)[:3000])
