"""Conservative static text warnings. No shell is ever invoked."""
from dataclasses import dataclass, asdict
from pathlib import Path
import os
import re
import stat
import unicodedata

MAX_BYTES = 256 * 1024
MAX_WARNINGS = 500

@dataclass(frozen=True)
class Finding:
    line: int
    category: str
    severity: str
    explanation: str

# Expressions intentionally match lexical hints even inside quotes/comments.
# They are not shell grammars and do not infer intent or execution reachability.
RULES = (
    ("delete", "high", r"\b(?:rm|rmdir|del|erase|remove-item|clear-content|shred)\b|\bfind\b[^\r\n]{0,200}\s-delete\b",
     "Possible removal or clearing of files."),
    ("disk-reset", "high", r"\b(?:diskpart|format-volume|clear-disk|mkfs(?:\.\w+)?|wipefs|fdisk|format)\b|\bdd\b[^\r\n]{0,200}\bof\s*=",
     "Possible disk, partition or format operation."),
    ("system-change", "warning", r"\b(?:sudo|doas|runas|chmod|chown|icacls|takeown|shutdown|reboot|stop-computer|restart-computer|set-executionpolicy|reg\s+(?:add|delete))\b",
     "Possible privilege, permission or system-state change."),
    ("network", "warning", r"\b(?:curl(?:\.exe)?|wget|invoke-webrequest|invoke-restmethod|irm|iwr|bitsadmin|certutil|start-bitstransfer|scp|sftp)\b",
     "Possible network access or file transfer."),
    ("execution", "high", r"\b(?:invoke-expression|iex|eval|exec|start-process|rundll32|regsvr32|mshta|wscript|cscript)\b|\b(?:powershell(?:\.exe)?|pwsh|cmd(?:\.exe)?|bash|sh)\s+(?:[-/](?:c|command|encodedcommand|enc|e)\b)",
     "Possible dynamic, indirect or interpreter-based execution."),
    ("credential", "high", r"\b(?:password|passwd|passphrase|api[_-]?key|access[_-]?token|client[_-]?secret|secret|authorization)\s*[:=]|(?:--(?:password|token|api-key|secret)|-Password|-Credential)\s*(?:=|\s)|\b(?:bearer|basic)\s+[A-Za-z0-9._+/=-]{5,}",
     "Possible credential literal. Do not share it in command arguments or logs."),
    ("encoded-input", "warning", r"\b(?:frombase64string|base64\s+(?:-d|--decode)|encodedcommand|certutil\s+-decode)\b",
     "Encoded or decoded input can obscure what will be executed."),
)
COMPILED = tuple((c,s,re.compile(p,re.I),e) for c,s,p,e in RULES)
NETWORK = re.compile(r"\b(?:curl(?:\.exe)?|wget|invoke-webrequest|invoke-restmethod|iwr|irm)\b",re.I)
PIPE_SHELL = re.compile(r"\|\s*(?:&\s*)?(?:bash|sh|zsh|fish|pwsh|powershell(?:\.exe)?|cmd(?:\.exe)?|iex|invoke-expression)\b",re.I)
CONTINUATION = re.compile(r"(?:\\|`|\^)\s*$")

def read_text(path: str) -> str:
    p=Path(path)
    if os.name=="nt" and str(p).startswith(("\\\\", "//")):
        raise ValueError("Remote paths are not supported")
    try:
        if p.is_symlink() or not stat.S_ISREG(p.stat().st_mode):
            raise ValueError("Choose a regular local text file")
        with p.open("rb") as f: data=f.read(MAX_BYTES+1)
    except OSError:
        raise ValueError("Unable to read selected file") from None
    if len(data)>MAX_BYTES: raise ValueError("Input exceeds 256 KiB")
    try: return data.decode("utf-8-sig")
    except UnicodeError: raise ValueError("Input must be UTF-8 text") from None

def analyze(text: str) -> dict:
    try: size=len(text.encode("utf-8"))
    except UnicodeError: raise ValueError("Input contains invalid Unicode") from None
    if size>MAX_BYTES: raise ValueError("Input exceeds 256 KiB")
    rows=text.split("\n"); findings=[]; seen=set(); omitted=0
    def add(line,c,s,e):
        nonlocal omitted
        key=(line,c)
        if key in seen: return
        seen.add(key)
        if len(findings)>=MAX_WARNINGS: omitted+=1; return
        findings.append(Finding(line,c,s,e))
    previous=""
    joined_network=False
    for n,row in enumerate(rows,1):
        for c,s,p,e in COMPILED:
            if p.search(row): add(n,c,s,e)
        if any((unicodedata.category(x) in {"Cf","Cc","Zl","Zp"} and x not in "\t\r") or (x=="\r" and (i!=len(row)-1 or n==len(rows))) for i,x in enumerate(row)):
            add(n,"hidden-character","high","Invisible, control or unusual line-separator character detected.")
        if CONTINUATION.search(row):
            add(n,"continuation","warning","A possible line continuation can conceal a joined command.")
        combined=previous+" "+row
        has_network=joined_network or bool(NETWORK.search(combined))
        if has_network and PIPE_SHELL.search(combined):
            add(n,"network-to-shell","high","Possible direct transfer of network content into an interpreter.")
        continues=bool(CONTINUATION.search(row) or row.rstrip().endswith("|"))
        previous=row if continues else ""
        joined_network=has_network if continues else False
    if len(rows)>1 and any(x.strip() for x in rows[1:]):
        add(1,"multiple-lines","warning","Pasted text contains multiple nonempty lines; a shell can execute more than one.")
    findings.sort(key=lambda f:(f.line,f.category))
    return {"input_bytes":size,"line_count":len(rows),"warning_count":len(findings),
      "omitted_warnings":omitted,"findings":[asdict(x) for x in findings],
      "notice":"Heuristic text inspection only. No finding does not mean safe. Commands have not been executed."}
