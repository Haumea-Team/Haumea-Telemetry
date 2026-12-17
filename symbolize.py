#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""symbolize.py REPORT.json SYMBOLS [--any-build]: a crash report's stack
with function names and source lines.

SYMBOLS is the release's haumea-symbols-<version>.zip (or the folder it
unpacks to). Needs addr2line for Linux builds and llvm-symbolizer for
Windows (PDB, gl3 and d3d9) and macOS (dSYM) builds. The report's build_id
must be one the zip's BUILD_IDS.txt lists for its OS, or the names would be
another binary's; --any-build symbolizes anyway (on Windows, as the build its
frames' module names: haumea.exe or haumea-d3d9.exe).
"""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import symbols  # noqa: E402


def main(argv):
	any_build = '--any-build' in argv
	argv = [a for a in argv if a != '--any-build']
	if len(argv) != 3:
		print(__doc__.strip(), file=sys.stderr)
		return 2
	report = json.loads(Path(argv[1]).read_text())
	source = Path(argv[2])
	with tempfile.TemporaryDirectory() as tmp:
		folder = source
		if source.is_file():
			folder = Path(tmp) / 'symbols'
			symbols.unpack(source, folder)
		platform = symbols.platform_of(folder, report['os'], report.get('build_id'))
		if not platform:
			if not any_build:
				print(f"build_id {report.get('build_id') or '(none)'} is not this release's "
				      f"{'/'.join(symbols.PLATFORMS[report['os']])} build: --any-build to symbolize anyway",
				      file=sys.stderr)
				return 1
			platform = symbols.guess_platform(report)
		debug = symbols.debug_file(folder, platform)
		if not debug:
			print(f'no {platform} symbols in {source}', file=sys.stderr)
			return 1
		own = [i for i, f in enumerate(report['frames']) if f['module'] in symbols.OWN]
		resolved = dict(zip(own, symbols.run_symbolizer(debug, platform,
		                                                [report['frames'][i]['offset'] for i in own])))
	reason = report.get('crash', {}).get('signal') or report.get('crash', {}).get('code') or \
		report.get('error', {}).get('where', '')
	print(f"{report['kind']} {reason} in Haumea Studio {report['version']} ({report.get('commit', '?')}), "
	      f"{report['os']} {report.get('os_version', '')}")
	for i, f in enumerate(report['frames']):
		fn, where = resolved.get(i, (f.get('symbol') or '??', ''))
		print(f"#{i:<3} {f['module']:<18} {f['offset']:<12} {fn}" + (f'  {where}' if where else ''))
	return 0


if __name__ == '__main__':
	sys.exit(main(sys.argv))
