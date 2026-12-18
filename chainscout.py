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
        p=subprocess.run(["slither",str(target),"--json","-"],capture_output=True,text=True,check=False)
        if p.returncode not in (0,1) and not p.stdout.strip():
            raise RuntimeError(f"Slither failed for {target}: {p.stderr.strip() or p.returncode}")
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
