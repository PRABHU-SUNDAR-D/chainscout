#!/usr/bin/env python3
"""ChainScout v2: heuristic Solidity triage with optional Slither integration."""
from __future__ import annotations
import argparse, html, json, re, shutil, subprocess, sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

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
 ("CS001","high","tx.origin used",re.compile(r"\btx\s*\.\s*origin\b"),"Do not use tx.origin as an authorization identity; prefer msg.sender and explicit access control.","high"),
 ("CS002","medium","Low-level call requires return-value review",re.compile(r"\.\s*call\s*(?:\{[^}]*\})?\s*\("),"Capture and check the returned success flag; handle failure explicitly.","medium"),
 ("CS003","high","delegatecall requires target and storage review",re.compile(r"\.\s*delegatecall\s*(?:\{[^}]*\})?\s*\("),"Restrict the target and review authorization and storage-layout assumptions.","high"),
 ("CS004","medium","block.timestamp used",re.compile(r"\bblock\s*\.\s*timestamp\b"),"Do not use timestamps as precise randomness or a perfect clock.","medium"),
 ("CS005","high","selfdestruct present",re.compile(r"\bselfdestruct\s*\("),"Review lifecycle semantics for the selected compiler and chain; tightly constrain destructive behavior.","high"),
 ("CS006","medium","External call pattern; review reentrancy",re.compile(r"\.(?:call|send|transfer)\s*(?:\{[^}]*\})?\s*\("),"Review call ordering and reentrancy across the complete call path.","low"),
 ("CS007","medium","Assembly block present",re.compile(r"\bassembly\b"),"Manually review memory safety, storage access, calldata bounds, and invariants in assembly.","low"),
 ("CS008","medium","Block-derived value used",re.compile(r"\bblockhash\s*\("),"Do not rely on block hashes for high-value randomness or predictable security decisions.","medium"),
 ("CS009","medium","tx.gasprice used",re.compile(r"\btx\s*\.\s*gasprice\b"),"Review whether transaction gas price can influence user value or security-sensitive logic.","low"),
 ("CS010","low","Legacy block.difficulty field used",re.compile(r"\bblock\s*\.\s*difficulty\b"),"Check compiler and chain semantics; review randomness assumptions and current opcode guidance.","low"),
]

def strip_comments_preserve_lines(source: str) -> str:
    pattern=re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
    def blank(m):
        value=m.group(0)
        if value.startswith(('"',"'")): return " "*len(value)
        return "".join("\n" if c=="\n" else " " for c in value)
    return pattern.sub(blank,source)

def scan_text(source: str, filename: str="<memory>") -> list[Finding]:
    clean=strip_comments_preserve_lines(source); lines=source.splitlines(); findings=[]
    for rid,sev,title,pattern,recommendation,confidence in RULES:
        for match in pattern.finditer(clean):
            line=clean.count("\n",0,match.start())+1
            evidence=lines[line-1].strip()[:240] if line<=len(lines) else ""
            findings.append(Finding(rid,sev,title,filename,line,evidence,recommendation,confidence))
    return sorted(findings,key=lambda f:(f.line,f.rule_id))

def scan_paths(paths: Iterable[Path]) -> list[Finding]:
    findings=[]
    for path in paths:
        candidates=sorted(path.rglob("*.sol")) if path.is_dir() else ([path] if path.is_file() and path.suffix.lower()==".sol" else [])
        for file in candidates:
            try: findings.extend(scan_text(file.read_text(encoding="utf-8"),str(file)))
            except (OSError,UnicodeError) as exc: print(f"warning: cannot read {file}: {exc}",file=sys.stderr)
    return findings

def run_slither(targets: Iterable[Path]) -> list[Finding]:
    if not shutil.which("slither"):
        raise RuntimeError("Slither is not installed. Install with: pip install slither-analyzer")
    findings=[]
    for target in targets:
        proc=subprocess.run(["slither",str(target),"--json","-"],capture_output=True,text=True,check=False)
        if proc.returncode not in (0,1) and not proc.stdout.strip():
            raise RuntimeError(f"Slither failed for {target}: {proc.stderr.strip() or proc.returncode}")
        try: payload=json.loads(proc.stdout)
        except json.JSONDecodeError as exc: raise RuntimeError(f"Could not parse Slither JSON for {target}: {exc}") from exc
        for detector in payload.get("results",{}).get("detectors",[]):
            element=(detector.get("elements") or [{}])[0]
            mapping=element.get("source_mapping",{})
            findings.append(Finding(
                "SLITHER:"+str(detector.get("check","unknown")),
                str(detector.get("impact","unknown")).lower(),
                str(detector.get("check","Slither finding")).replace("-"," ").title(),
                str(mapping.get("filename_relative") or target),
                int((mapping.get("lines") or [0])[0] or 0),
                str(detector.get("description",""))[:500],
                "Review the detector description and validate exploitability in the full project.",
                str(detector.get("confidence","unknown")).lower()))
    return findings

def render_html(findings: list[Finding], output: Path) -> None:
    levels=("high","medium","low","informational")
    counts={level:sum(f.severity.lower()==level for f in findings) for level in levels}
    rows=[]
    for f in findings:
        rows.append("<tr>"+f"<td>{html.escape(f.severity.upper())}</td><td>{html.escape(f.rule_id)}</td>"
          f"<td>{html.escape(f.title)}</td><td>{html.escape(f.file)}:{f.line}</td>"
          f"<td>{html.escape(f.confidence)}</td><td><code>{html.escape(f.evidence)}</code><br>"
          f"{html.escape(f.recommendation)}</td></tr>")
    body="".join(rows) or '<tr><td colspan="6">No configured patterns found. This does not mean the project is secure.</td></tr>'
    generated=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    cards="".join(f'<div class="card"><div>{level.title()}</div><div class="num">{counts[level]}</div></div>' for level in levels)
    document=f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ChainScout Security Review</title><style>
:root{{color-scheme:light dark;font-family:system-ui,sans-serif}}body{{max-width:1200px;margin:32px auto;padding:0 18px;line-height:1.5}}
h1{{margin-bottom:4px}}.muted{{opacity:.7}}.cards{{display:flex;gap:12px;flex-wrap:wrap;margin:22px 0}}
.card{{border:1px solid #8886;border-radius:10px;padding:12px 18px;min-width:110px}}.num{{font-size:1.6rem;font-weight:700}}
table{{border-collapse:collapse;width:100%;font-size:.92rem}}th,td{{border:1px solid #8886;padding:10px;text-align:left;vertical-align:top}}th{{background:#8882}}
code{{white-space:pre-wrap;overflow-wrap:anywhere}}.notice{{border-left:4px solid #c98b24;padding:10px 14px;background:#8881;margin:20px 0}}
</style></head><body><h1>ChainScout Security Review</h1>
<div class="muted">Generated {generated} · {len(findings)} review candidate(s)</div><div class="cards">{cards}</div>
<div class="notice"><strong>Important:</strong> Automated triage only, not a security audit. Findings may be false positives; a clean report does not prove security. Validate every item manually.</div>
<table><thead><tr><th>Severity</th><th>Rule</th><th>Finding</th><th>Location</th><th>Confidence</th><th>Evidence &amp; recommendation</th></tr></thead><tbody>{body}</tbody></table></body></html>"""
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(document,encoding="utf-8")

def main() -> int:
    parser=argparse.ArgumentParser(description="ChainScout Solidity security triage")
    parser.add_argument("paths",nargs="+",help="Solidity files or project directories")
    parser.add_argument("--json",action="store_true",help="print JSON findings")
    parser.add_argument("--html",type=Path,metavar="FILE",help="write an HTML report")
    parser.add_argument("--slither",action="store_true",help="also run Slither on supplied targets")
    args=parser.parse_args(); targets=[Path(p) for p in args.paths]
    findings=scan_paths(targets)
    if args.slither:
        try: findings.extend(run_slither(targets))
        except RuntimeError as exc: print(f"error: {exc}",file=sys.stderr); return 2
    findings.sort(key=lambda f:(f.file,f.line,f.rule_id))
    if args.json: print(json.dumps([asdict(f) for f in findings],indent=2))
    elif not args.html:
        for f in findings:
            print(f"[{f.severity.upper()}] {f.rule_id} {f.file}:{f.line} — {f.title} (confidence: {f.confidence})")
            print(f"  Evidence: {f.evidence}\n  Review: {f.recommendation}")
        print(f"\n{len(findings)} review candidate(s). Manual validation is required.")
    if args.html:
        render_html(findings,args.html); print(f"HTML report written to {args.html} ({len(findings)} finding(s)).")
    return 1 if findings else 0

if __name__=="__main__": raise SystemExit(main())
