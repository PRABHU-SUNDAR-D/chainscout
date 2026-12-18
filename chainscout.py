#!/usr/bin/env python3
"""ChainScout v2: heuristic Solidity triage with optional Slither support."""
from __future__ import annotations
import argparse, html, json, re, shutil, subprocess, sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    file: str
    line: int
    evidence: str
    recommendation: str
    confidence: str = "medium"

RULES = [
 ("CS001","high","tx.origin used",r"\btx\s*\.\s*origin\b","Avoid tx.origin for access control; use msg.sender and explicit authorization.","high"),
 ("CS002","medium","Low-level call",r"\.\s*call\s*(?:\{[^}]*\})?\s*\(","Check the returned success flag and handle failure explicitly.","medium"),
 ("CS003","high","delegatecall",r"\.\s*delegatecall\s*(?:\{[^}]*\})?\s*\(","Restrict target and review authorization and storage-layout assumptions.","high"),
 ("CS004","medium","block.timestamp used",r"\bblock\s*\.\s*timestamp\b","Do not use timestamps as precise randomness or a perfect clock.","medium"),
 ("CS005","high","selfdestruct present",r"\bselfdestruct\s*\(","Review lifecycle semantics for the compiler and chain; constrain destructive behavior.","high"),
 ("CS006","medium","External call; review reentrancy",r"\.(?:call|send|transfer)\s*(?:\{[^}]*\})?\s*\(","Review call ordering and reentrancy across the complete call path.","low"),
 ("CS007","medium","Assembly block present",r"\bassembly\b","Review memory safety, storage access, calldata bounds, and invariants.","low"),
 ("CS008","medium","blockhash used",r"\bblockhash\s*\(","Do not rely on block hashes for high-value randomness or security decisions.","medium"),
 ("CS009","medium","tx.gasprice used",r"\btx\s*\.\s*gasprice\b","Review whether gas price influences user value or security-sensitive logic.","low"),
 ("CS010","low","Legacy block.difficulty used",r"\bblock\s*\.\s*difficulty\b","Review compiler/chain semantics and randomness assumptions.","low"),
]

def strip_comments_preserve_lines(source):
    pat=re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
    def blank(m):
        s=m.group(0)
        if s.startswith(('"',"'")): return " "*len(s)
        return "".join("\n" if c=="\n" else " " for c in s)
    return pat.sub(blank,source)

def scan_text(source, filename="<memory>"):
    clean=strip_comments_preserve_lines(source); lines=source.splitlines(); out=[]
    for rid,sev,title,pattern,recommendation,confidence in RULES:
        for m in re.finditer(pattern,clean):
            line=clean.count("\n",0,m.start())+1
            evidence=lines[line-1].strip()[:240] if line<=len(lines) else ""
            out.append(Finding(rid,sev,title,filename,line,evidence,recommendation,confidence))
    return sorted(out,key=lambda f:(f.line,f.rule_id))

def scan_paths(paths):
    out=[]
    for p in paths:
        candidates=sorted(p.rglob("*.sol")) if p.is_dir() else ([p] if p.is_file() and p.suffix.lower()==".sol" else [])
        for f in candidates:
            try: out.extend(scan_text(f.read_text(encoding="utf-8"),str(f)))
            except (OSError,UnicodeError) as e: print(f"warning: {f}: {e}",file=sys.stderr)
    return out

def run_slither(targets):
    if not shutil.which("slither"):
        raise RuntimeError("Slither not installed. Install with: pip install slither-analyzer")
    out=[]
    for target in targets:
        try:
            p=subprocess.run(["slither",str(target),"--json","-"],capture_output=True,text=True,check=False,timeout=120)
        except subprocess.TimeoutExpired as e:
            raise RuntimeError(f"Slither timed out after 120 seconds for {target}") from e
        if p.returncode not in (0,1) and not p.stdout.strip():
            raise RuntimeError(f"Slither failed for {target}: {(p.stderr or '').strip()[:1000] or p.returncode}")
        if len(p.stdout) > 5_000_000:
            raise RuntimeError(f"Slither output exceeded 5 MB for {target}")
        try: data=json.loads(p.stdout)
        except json.JSONDecodeError as e: raise RuntimeError(f"Invalid Slither JSON for {target}: {e}") from e
        for d in data.get("results",{}).get("detectors",[]):
            el=(d.get("elements") or [{}])[0]; sm=el.get("source_mapping",{})
            out.append(Finding("SLITHER:"+str(d.get("check","unknown")),str(d.get("impact","unknown")).lower(),
                str(d.get("check","Slither finding")).replace("-"," ").title(),
                str(sm.get("filename_relative") or target),int((sm.get("lines") or [0])[0] or 0),
                str(d.get("description",""))[:500],"Validate the detector result against the complete project.",
                str(d.get("confidence","unknown")).lower()))
    return out

def render_html(findings, output):
    levels=("high","medium","low","informational")
    counts={x:sum(f.severity.lower()==x for f in findings) for x in levels}
    rows=[]
    for f in findings:
        rows.append("<tr>"+f"<td>{html.escape(f.severity.upper())}</td><td>{html.escape(f.rule_id)}</td>"
          f"<td>{html.escape(f.title)}</td><td>{html.escape(f.file)}:{f.line}</td>"
          f"<td>{html.escape(f.confidence)}</td><td><code>{html.escape(f.evidence)}</code><br>"
          f"{html.escape(f.recommendation)}</td></tr>")
    body="".join(rows) or '<tr><td colspan="6">No configured patterns found. This does not mean the project is secure.</td></tr>'
    cards="".join(f'<div class="card">{x.title()}: <b>{counts[x]}</b></div>' for x in levels)
    now=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    doc=f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ChainScout Report</title>
<style>body{{font:16px system-ui;max-width:1200px;margin:32px auto;padding:0 18px;line-height:1.5}}.cards{{display:flex;gap:12px;flex-wrap:wrap;margin:20px 0}}.card{{border:1px solid #999;padding:12px;border-radius:8px}}.notice{{padding:12px;border-left:4px solid #c98b24;background:#eee;color:#222;margin:18px 0}}table{{border-collapse:collapse;width:100%;font-size:14px}}td,th{{border:1px solid #aaa;padding:9px;text-align:left;vertical-align:top}}code{{white-space:pre-wrap;overflow-wrap:anywhere}}</style></head>
<body><h1>ChainScout Security Review</h1><p>Generated {now} · {len(findings)} review candidate(s)</p><div class="cards">{cards}</div>
<div class="notice"><b>Important:</b> Automated triage only, not a security audit. Findings may be false positives; a clean report does not prove security. Manually validate every item.</div>
<table><thead><tr><th>Severity</th><th>Rule</th><th>Finding</th><th>Location</th><th>Confidence</th><th>Evidence and recommendation</th></tr></thead><tbody>{body}</tbody></table></body></html>"""
    output.parent.mkdir(parents=True,exist_ok=True); output.write_text(doc,encoding="utf-8")

def render_pdf(findings, output, files_scanned=0):
    """Write a compact, printable PDF report to a path or binary file-like object."""
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether
    from reportlab.lib.utils import simpleSplit

    close_after = False
    if isinstance(output, (str, Path)):
        output = Path(output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output = str(output)
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="SmallCell", parent=styles["BodyText"], fontSize=7, leading=9, spaceAfter=0))
    styles.add(ParagraphStyle(name="ReportTitle", parent=styles["Title"], alignment=TA_CENTER, fontSize=20, leading=24))
    doc = SimpleDocTemplate(output, pagesize=landscape(A4), rightMargin=12*mm, leftMargin=12*mm, topMargin=12*mm, bottomMargin=12*mm)
    story = [Paragraph("ChainScout Security Triage Report", styles["ReportTitle"]), Spacer(1, 5*mm)]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    story.append(Paragraph(f"Generated: {now} &nbsp; | &nbsp; Files scanned: {files_scanned} &nbsp; | &nbsp; Review candidates: {len(findings)}", styles["BodyText"]))
    story.append(Spacer(1, 3*mm))
    story.append(Paragraph("<b>Important:</b> This is automated heuristic triage, not a security audit. Findings may be false positives or missed vulnerabilities. A clean report does not prove the code is secure. Validate every candidate manually.", styles["BodyText"]))
    story.append(Spacer(1, 4*mm))
    levels = ("high", "medium", "low", "informational")
    summary = [["Severity", "Count"]] + [[x.title(), str(sum(f.severity.lower() == x for f in findings))] for x in levels]
    summary_table = Table(summary, colWidths=[35*mm, 20*mm])
    summary_table.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#26364a")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),0.4,colors.grey),("PADDING",(0,0),(-1,-1),5)]))
    story.append(summary_table)
    story.append(Spacer(1, 5*mm))
    data = [[Paragraph(x, styles["SmallCell"]) for x in ["Severity / Rule", "Finding / Location", "Evidence", "Recommendation"]]]
    for f in findings:
        esc = lambda value: html.escape(str(value)).replace("\n", "<br/>")
        data.append([
            Paragraph(f"<b>{esc(f.severity.upper())}</b><br/>{esc(f.rule_id)}", styles["SmallCell"]),
            Paragraph(f"<b>{esc(f.title)}</b><br/>{esc(f.file)}:{f.line}<br/>Confidence: {esc(f.confidence)}", styles["SmallCell"]),
            Paragraph(esc(f.evidence), styles["SmallCell"]),
            Paragraph(esc(f.recommendation), styles["SmallCell"]),
        ])
    if not findings:
        data.append([Paragraph("No configured patterns matched. This does not mean the project is secure.", styles["SmallCell"]), "", "", ""])
    table = Table(data, colWidths=[32*mm, 62*mm, 65*mm, 75*mm], repeatRows=1)
    table.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#26364a")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),0.35,colors.grey),("VALIGN",(0,0),(-1,-1),"TOP"),("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.whitesmoke,colors.white]),("PADDING",(0,0),(-1,-1),5)]))
    story.append(table)
    doc.build(story)

def main():
    ap=argparse.ArgumentParser(description="ChainScout Solidity security triage")
    ap.add_argument("paths",nargs="+"); ap.add_argument("--json",action="store_true")
    ap.add_argument("--html",type=Path); ap.add_argument("--slither",action="store_true")
    a=ap.parse_args(); targets=[Path(x) for x in a.paths]; findings=scan_paths(targets)
    if a.slither:
        try: findings.extend(run_slither(targets))
        except RuntimeError as e: print(f"error: {e}",file=sys.stderr); return 2
    findings.sort(key=lambda f:(f.file,f.line,f.rule_id))
    if a.json: print(json.dumps([asdict(f) for f in findings],indent=2))
    elif not a.html:
        for f in findings: print(f"[{f.severity.upper()}] {f.rule_id} {f.file}:{f.line} — {f.title}\n  {f.evidence}\n  Review: {f.recommendation}")
        print(f"\n{len(findings)} review candidate(s). Manual validation is required.")
    if a.html: render_html(findings,a.html); print(f"HTML report written to {a.html}")
    return 1 if findings else 0
if __name__=="__main__": raise SystemExit(main())
