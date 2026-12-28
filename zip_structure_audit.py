"""Inspect ZIP central-directory metadata without extracting archive members."""
from __future__ import annotations
import argparse,json,math,re,stat,sys,unicodedata,zipfile
from pathlib import Path,PurePosixPath
from typing import Any

_WINDOWS_RESERVED_NAMES = {"con", "prn", "aux", "nul", *(f"com{number}" for number in "123456789¹²³"), *(f"lpt{number}" for number in "123456789¹²³")}

def _path_findings(name:str)->list[str]:
    normalized=name.replace("\\","/")
    findings=[]
    if normalized.startswith("/") or normalized.startswith("//") or re.match(r"^[A-Za-z]:",normalized): findings.append("absolute_path")
    if ":" in re.sub(r"^[A-Za-z]:", "", normalized): findings.append("alternate_data_stream")
    components=[part for part in normalized.split("/") if part]
    if any(part.endswith((".", " ")) for part in components): findings.append("windows_trailing_dot_or_space")
    if any(part.split(".",1)[0].casefold() in _WINDOWS_RESERVED_NAMES for part in components): findings.append("windows_reserved_name")
    if any(part==".." for part in normalized.split("/")): findings.append("parent_traversal")
    return findings

def audit(path:str|Path,*,max_entries:int=10000,max_expanded_bytes:int=512*1024*1024,max_total_expanded_bytes:int=2*1024*1024*1024,max_ratio:float=1000.0,output_limit:int=1000)->dict[str,Any]:
    archive=Path(path)
    if max_entries<1 or max_expanded_bytes<0 or max_total_expanded_bytes<0 or not math.isfinite(max_ratio) or max_ratio<=0 or output_limit<1: raise ValueError("limits must be positive and finite (expanded byte limits may be zero)")
    with zipfile.ZipFile(archive,"r") as zf:
        infos=zf.infolist()
    entries=[]; global_findings=[]; seen_exact=set(); seen_folded={}; seen_normalized={}
    for info in infos:
        findings=_path_findings(info.filename)
        normalized=info.filename.replace("\\","/")
        if normalized in seen_exact: findings.append("duplicate_name")
        else: seen_exact.add(normalized)
        folded=normalized.casefold()
        if folded in seen_folded and normalized!=seen_folded[folded]: findings.append("case_collision")
        else: seen_folded.setdefault(folded,normalized)
        normalization_key=unicodedata.normalize("NFC",normalized)
        if normalization_key in seen_normalized and normalized!=seen_normalized[normalization_key]: findings.append("unicode_normalization_collision")
        else: seen_normalized.setdefault(normalization_key,normalized)
        mode=(info.external_attr>>16)&0xffff
        if info.create_system==3 and stat.S_ISLNK(mode): findings.append("symlink")
        if info.flag_bits&1: findings.append("encrypted")
        ratio=(info.file_size/info.compress_size) if info.compress_size else (1.0 if info.file_size==0 else None)
        if info.file_size>max_expanded_bytes: findings.append("entry_size_limit")
        if ratio is None or ratio>max_ratio: findings.append("compression_ratio_limit")
        entries.append({"name":info.filename,"compressed_bytes":info.compress_size,"expanded_bytes":info.file_size,"compression_ratio":ratio if ratio is not None else "infinite","findings":sorted(set(findings))})
    expanded_bytes_total=sum(i.file_size for i in infos)
    if len(infos)>max_entries: global_findings.append("entry_count_limit")
    if expanded_bytes_total>max_total_expanded_bytes: global_findings.append("total_expanded_size_limit")
    return {"archive":str(archive),"entries_total":len(infos),"expanded_bytes_total":expanded_bytes_total,"entries_with_findings":sum(bool(e["findings"]) for e in entries),"global_findings":global_findings,"complete":True,"entries":entries[:output_limit],"entries_truncated":len(entries)>output_limit,"limits":{"max_entries":max_entries,"max_expanded_bytes_per_entry":max_expanded_bytes,"max_total_expanded_bytes":max_total_expanded_bytes,"max_compression_ratio":max_ratio}}

def main(argv:list[str]|None=None)->int:
    p=argparse.ArgumentParser(description="Audit ZIP metadata without extracting or executing members.")
    p.add_argument("archive"); p.add_argument("--max-entries",type=int,default=10000); p.add_argument("--max-expanded-bytes",type=int,default=512*1024*1024); p.add_argument("--max-total-expanded-bytes",type=int,default=2*1024*1024*1024); p.add_argument("--max-ratio",type=float,default=1000.0); p.add_argument("--output-limit",type=int,default=1000); p.add_argument("--format",choices=("text","json"),default="text")
    a=p.parse_args(argv)
    try: report=audit(a.archive,max_entries=a.max_entries,max_expanded_bytes=a.max_expanded_bytes,max_total_expanded_bytes=a.max_total_expanded_bytes,max_ratio=a.max_ratio,output_limit=a.output_limit)
    except (OSError,ValueError,zipfile.BadZipFile,zipfile.LargeZipFile) as exc:
        if a.format=="json": print(json.dumps({"archive":a.archive,"error":str(exc)},ensure_ascii=True,indent=2))
        else: print(f"error: {exc}",file=sys.stderr)
        return 2
    if a.format=="json": print(json.dumps(report,ensure_ascii=True,indent=2))
    else:
        print(f"entries={report['entries_total']} expanded_bytes={report['expanded_bytes_total']} findings={report['entries_with_findings']}")
        for entry in report["entries"]:
            for finding in entry["findings"]: print(f"{finding}: {entry['name']}")
        for finding in report["global_findings"]: print(f"{finding}: archive")
        if report["entries_truncated"]: print(f"output limited to {a.output_limit} entries")
        if not report["entries_with_findings"] and not report["global_findings"]: print("no configured metadata limits or path issues found")
        print("Metadata review only; no members were extracted or verified by decompression.")
    return 1 if report["entries_with_findings"] or report["global_findings"] else 0
if __name__=="__main__": raise SystemExit(main())
