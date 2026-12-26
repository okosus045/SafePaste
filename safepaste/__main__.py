import argparse
import json
import sys
from .core import analyze, read_text, MAX_BYTES

def main():
    parser=argparse.ArgumentParser(description="Review command text without executing it.")
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--gui",action="store_true")
    mode.add_argument("--file")
    mode.add_argument("--stdin",action="store_true")
    parser.add_argument("--json",action="store_true")
    args=parser.parse_args()
    if args.gui:
        from .gui import run
        run(); return 0
    try:
        if args.stdin:
            data=sys.stdin.buffer.read(MAX_BYTES+1)
            if len(data)>MAX_BYTES: raise ValueError("Input exceeds 256 KiB")
            try: value=data.decode("utf-8-sig")
            except UnicodeError: raise ValueError("Input must be UTF-8 text") from None
        else: value=read_text(args.file)
        report=analyze(value)
    except ValueError as exc:
        print(str(exc),file=sys.stderr); return 2
    if args.json: print(json.dumps(report,ensure_ascii=True,indent=2))
    else:
        print(f"{report['warning_count']} warning(s), {report['line_count']} line(s), {report['omitted_warnings']} omitted")
        for r in report["findings"]: print(f"Line {r['line']} | {r['severity']} | {r['category']} | {r['explanation']}")
        print(report["notice"])
    return 1 if report["warning_count"] else 0
if __name__=="__main__": raise SystemExit(main())
