"""Explicit, local native Tk GUI; never a shell or clipboard monitor."""
import json
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from .core import analyze, read_text

BG="#10151c"; PANEL="#18212b"; TEXT="#dce8f3"; MUTED="#8da4ba"; ACCENT="#67d5bc"

def run():
    root=tk.Tk(); root.title("SafePaste — Command review"); root.geometry("1000x720"); root.minsize(720,580); root.configure(bg=BG)
    style=ttk.Style(root); style.theme_use("clam")
    style.configure("TFrame",background=BG); style.configure("TLabel",background=BG,foreground=TEXT,font=("Segoe UI",10))
    style.configure("TButton",background=PANEL,foreground=TEXT,padding=(12,7),borderwidth=0,font=("Segoe UI",10))
    style.map("TButton",background=[("active","#304358"),("disabled","#202932")])
    style.configure("Treeview",background=PANEL,fieldbackground=PANEL,foreground=TEXT,rowheight=36,borderwidth=0,font=("Segoe UI",10))
    style.configure("Treeview.Heading",background="#243546",foreground=TEXT,font=("Segoe UI",10,"bold"),padding=5)
    style.map("Treeview",background=[("selected","#33516a")])
    body=ttk.Frame(root,padding=20); body.pack(fill="both",expand=True)
    tk.Label(body,text="SafePaste",bg=BG,fg=TEXT,font=("Segoe UI",24,"bold")).pack(anchor="w")
    tk.Label(body,text="LOCAL  /  STATIC COMMAND REVIEW",bg=BG,fg=ACCENT,font=("Segoe UI",10,"bold")).pack(anchor="w",pady=(0,12))
    ttk.Label(body,text="Paste or load command text before running it elsewhere. Nothing here executes.").pack(anchor="w")
    toolbar=ttk.Frame(body); toolbar.pack(fill="x",pady=8)
    input_frame=ttk.Frame(body); input_frame.pack(fill="both",expand=True)
    editor=tk.Text(input_frame,height=9,bg=PANEL,fg=TEXT,insertbackground=TEXT,selectbackground="#33516a",wrap="word",undo=False,relief="flat",padx=10,pady=10,font=("Cascadia Mono",10))
    editor.pack(side="left",fill="both",expand=True)
    bar=ttk.Scrollbar(input_frame,command=editor.yview); bar.pack(side="right",fill="y"); editor.configure(yscrollcommand=bar.set)
    summary=tk.StringVar(value="No review yet"); result=None
    tk.Label(body,textvariable=summary,bg=BG,fg=ACCENT,font=("Segoe UI",12,"bold")).pack(anchor="w",pady=(14,6))
    table_frame=ttk.Frame(body); table_frame.pack(fill="both",expand=True)
    tree=ttk.Treeview(table_frame,columns=("line","severity","category","detail"),show="headings",height=7)
    for name,title,width in (("line","Line",54),("severity","Level",90),("category","Category",155),("detail","Why it matters",475)):
        tree.heading(name,text=title); tree.column(name,width=width,minwidth=40,stretch=name=="detail")
    tree.tag_configure("high",foreground="#ffab98"); tree.tag_configure("warning",foreground="#ffd38d")
    tree.pack(side="left",fill="both",expand=True)
    scroll=ttk.Scrollbar(table_frame,command=tree.yview); scroll.pack(side="right",fill="y"); tree.configure(yscrollcommand=scroll.set)
    ttk.Label(body,text="Warnings are heuristic, not a safety verdict. Reports contain no command text.",wraplength=650).pack(anchor="w",pady=(10,0))

    def invalidate():
        nonlocal result
        result=None
        summary.set("Input changed • review again")
        tree.delete(*tree.get_children())
        copybtn.state(["disabled"])
    def changed(_=None):
        if editor.edit_modified():
            editor.edit_modified(False); invalidate()
    def review(_=None):
        nonlocal result
        try: result=analyze(editor.get("1.0","end-1c"))
        except ValueError as exc:
            invalidate(); messagebox.showwarning("SafePaste",str(exc)); return
        tree.delete(*tree.get_children())
        high=sum(x["severity"]=="high" for x in result["findings"])
        summary.set(f"{result['warning_count']} warnings  •  {high} high  •  {result['line_count']} lines  •  {result['omitted_warnings']} omitted")
        for x in result["findings"]: tree.insert("", "end",values=(x["line"],x["severity"].upper(),x["category"],x["explanation"]),tags=(x["severity"],))
        copybtn.state(["!disabled"])
    def paste():
        try: value=root.clipboard_get()
        except tk.TclError: return
        editor.insert("insert",value)
    def load():
        path=filedialog.askopenfilename(title="Open local command text")
        if not path: return
        try: value=read_text(path)
        except ValueError as exc: messagebox.showwarning("SafePaste",str(exc)); return
        editor.delete("1.0","end"); editor.insert("1.0",value)
    def clear():
        editor.delete("1.0","end"); invalidate()
    def copy_report():
        if result is None: return
        root.clipboard_clear(); root.clipboard_append(json.dumps(result,ensure_ascii=True,indent=2))
    ttk.Button(toolbar,text="Review",command=review).pack(side="left")
    ttk.Button(toolbar,text="Paste",command=paste).pack(side="left",padx=(8,0))
    ttk.Button(toolbar,text="Open text…",command=load).pack(side="left",padx=(8,0))
    ttk.Button(toolbar,text="Clear",command=clear).pack(side="left",padx=(8,0))
    copybtn=ttk.Button(toolbar,text="Copy redacted report",command=copy_report); copybtn.pack(side="right"); copybtn.state(["disabled"])
    editor.bind("<<Modified>>",changed)
    root.bind("<Control-Return>",review)
    editor.focus_set(); root.mainloop()
