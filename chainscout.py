#!/usr/bin/env python3
"""ChainScout: educational Solidity source scanner. Findings require manual validation."""
from __future__ import annotations
import argparse, json, re, sys
from dataclasses import asdict, dataclass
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

RULES = [
 ("CS001","high","tx.origin used in authorization",re.compile(r"\btx\s*\.\s*origin\b"),"Avoid tx.origin for access control; use msg.sender and deliberate authorization."),
 ("CS002","medium","Low-level call requires return-value review",re.compile(r"\.\s*call\s*(?:\{[^}]*\})?\s*\("),"Capture and check the returned success flag; handle failure explicitly."),
 ("CS003","high","delegatecall requires careful target and storage control",re.compile(r"\.\s*delegatecall\s*(?:\{[^}]*\})?\s*\("),"Restrict the target and review authorization and storage-layout assumptions."),
 ("CS004","medium","Timestamp used in contract logic",re.compile(r"\bblock\s*\.\s*timestamp\b"),"Do not use timestamps as precise randomness or a perfect clock."),
 ("CS005","high","selfdestruct opcode present",re.compile(r"\bselfdestruct\s*\("),"Review lifecycle semantics and tightly constrain destructive behavior."),
 ("CS006","medium","External call pattern; review reentrancy",re.compile(r"\.(?:call|send|transfer)\s*(?:\{[^}]*\})?\s*\("),"Review call ordering and reentrancy across the full call path.")
]

def strip_comments_preserve_lines(source: str) -> str:
    pattern = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
    def blank(m):
        s=m.group(0)
        if s.startswith(('"',"'")): return " "*len(s)
        return "".join("\n" if c=="\n" else " " for c in s)
    return pattern.sub(blank,source)

def scan_text(source: str, filename: str="<memory>") -> list[Finding]:
    clean=strip_comments_preserve_lines(source); lines=source.splitlines(); out=[]
    for rid,sev,title,rx,rec in RULES:
        for m in rx.finditer(clean):
            n=clean.count("\n",0,m.start())+1
            out.append(Finding(rid,sev,title,filename,n,lines[n-1].strip()[:240] if n<=len(lines) else "",rec))
    return sorted(out,key=lambda f:(f.line,f.rule_id))

def scan_paths(paths: Iterable[Path]) -> list[Finding]:
    out=[]
    for p in paths:
        candidates=sorted(p.rglob("*.sol")) if p.is_dir() else ([p] if p.suffix==".sol" else [])
        for f in candidates:
            try: out.extend(scan_text(f.read_text(encoding="utf-8"),str(f)))
            except (OSError,UnicodeError) as e: print(f"warning: {f}: {e}",file=sys.stderr)
    return out

def main():
    ap=argparse.ArgumentParser(description="Conservative Solidity source review helper")
    ap.add_argument("paths",nargs="+"); ap.add_argument("--json",action="store_true")
    a=ap.parse_args(); findings=scan_paths(Path(x) for x in a.paths)
    if a.json: print(json.dumps([asdict(x) for x in findings],indent=2))
    elif not findings: print("No configured patterns found. This does not mean the contract is secure.")
    else:
        for f in findings:
            print(f"[{f.severity.upper()}] {f.rule_id} {f.file}:{f.line} — {f.title}")
            print(f"  Evidence: {f.evidence}\n  Review: {f.recommendation}")
    print(f"\n{len(findings)} review candidate(s). Manual validation is required.")
    return 1 if findings else 0
if __name__=="__main__": raise SystemExit(main())
