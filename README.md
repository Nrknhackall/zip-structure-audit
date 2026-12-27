# zip-structure-audit

Review ZIP central-directory metadata without extracting files. It flags parent-traversal and absolute paths, Windows alternate data stream names, reserved device names, trailing dots/spaces, duplicate names, case-only and Unicode-normalized name collisions, Unix symlink entries, encrypted entries, configurable expanded-size and compression-ratio limits, and large entry counts.

```powershell
py .\zip_structure_audit.py C:\downloads\package.zip
py .\zip_structure_audit.py C:\downloads\package.zip --max-expanded-bytes 104857600 --max-ratio 200 --format json
```

The default per-entry expanded-size limit is 512 MiB, maximum ratio 1000, entry-count limit 10,000, and output limit 1,000 entries. The tool reads archive metadata only: it never extracts or executes members and does not verify payload CRCs by decompressing them. Findings are review signals, not a guarantee that an archive is safe or unsafe. Exit codes: `0` no configured findings, `1` findings, `2` invalid archive, file error, or invalid limits.

Requires Python 3.10 or newer; no third-party dependencies.

Test with:

```powershell
py -m unittest discover -s tests -v
```

MIT License. See [LICENSE](LICENSE).
