# SPDX-License-Identifier: GPL-2.0-or-later
"""Function names for a report's haumea frames, from the release's
haumea-symbols-<version>.zip:

    linux-amd64/haumea.debug          addr2line (or llvm-symbolizer)
    windows-gl3/haumea.pdb            llvm-symbolizer, through haumea.exe beside it
    windows-d3d9/haumea-d3d9.pdb      the same for the Direct3D 9 build, haumea-d3d9.exe
    macos-arm64/haumea.dSYM/          llvm-symbolizer on the DWARF, at 0x100000000 + offset

Frame offsets are from the module's load base: as they are for addr2line,
plus the Mach-O base on macOS. On Windows they are RVAs, and llvm-symbolizer
won't read a PDB on its own: it takes the .exe as the object, the PDB with
--pdb, and --relative-address so the exe's image base is added for us. Older zips
have only the PDB; for them a stand-in exe (an empty PE, which is all
llvm-symbolizer needs beside the PDB) is written to a temporary folder.

Only a report from the very binary the symbols belong to gets names: its
build_id must be one BUILD_IDS.txt lists for its OS ("<platform> <id>"), and
that line says which build it is (on Windows, gl3 or d3d9). Anything else (a
dev build, the MinGW engine in the Namaka companion, a zip without the file)
keeps its offsets, as names from another binary would be wrong. Zips are
cached in a folder and, when allowed, fetched once from the GitHub release
v<version>-<channel>.
"""
import shutil
import struct
import subprocess
import tempfile
import threading
import urllib.request
import zipfile
from pathlib import Path

OWN = ('haumea', 'haumea.exe', 'haumea-d3d9.exe')
PLATFORMS = {'linux': ('linux-amd64',), 'windows': ('windows-gl3', 'windows-d3d9'), 'macos': ('macos-arm64',)}
WINDOWS = {'windows-gl3': 'haumea', 'windows-d3d9': 'haumea-d3d9'}	# the exe's and PDB's name
MACHO_BASE = 0x100000000


def guess_platform(report):
	"""The build a report is from, by its frames' module (for symbolizing a
	report whatever its build_id)."""
	if report['os'] == 'windows' and any(f['module'] == 'haumea-d3d9.exe' for f in report.get('frames', [])):
		return 'windows-d3d9'
	return PLATFORMS[report['os']][0]


def debug_file(folder, platform):
	"""The file to give the symbolizer for this platform's build, or None."""
	base = Path(folder) / platform
	if platform in WINDOWS:
		f = base / (WINDOWS[platform] + '.pdb')
	elif platform.startswith('linux'):
		f = base / 'haumea.debug'
	else:
		f = base / 'haumea.dSYM' / 'Contents' / 'Resources' / 'DWARF' / 'haumea'
	return f if f.is_file() else None


def platform_of(folder, os_name, build_id):
	"""The platform BUILD_IDS.txt in the symbols folder lists exactly this
	build_id for, among the report's OS's; None if none."""
	ids = Path(folder) / 'BUILD_IDS.txt'
	if not build_id or not ids.is_file():
		return None
	for line in ids.read_text(errors='replace').splitlines():
		parts = line.split()
		if len(parts) == 2 and parts[0] in PLATFORMS.get(os_name, ()) and parts[1] == build_id:
			return parts[0]
	return None


def build_id_matches(folder, os_name, build_id):
	return platform_of(folder, os_name, build_id) is not None


def stand_in_exe(path):
	"""An empty PE32+ (headers, no sections) at the usual x64 image base:
	enough of an object for llvm-symbolizer to read a PDB through."""
	dos = bytearray(64)
	dos[:2] = b'MZ'
	struct.pack_into('<I', dos, 0x3C, len(dos))
	coff = struct.pack('<HHIIIHH', 0x8664, 0, 0, 0, 0, 240, 0x22)	# AMD64, no sections, PE32+ header
	opt = bytearray(240)
	struct.pack_into('<H', opt, 0, 0x20B)
	struct.pack_into('<Q', opt, 24, 0x140000000)	# ImageBase
	struct.pack_into('<II', opt, 32, 0x1000, 0x200)	# SectionAlignment, FileAlignment
	struct.pack_into('<II', opt, 56, 0x1000, 0x200)	# SizeOfImage, SizeOfHeaders
	struct.pack_into('<H', opt, 68, 3)	# console subsystem
	struct.pack_into('<I', opt, 108, 16)	# NumberOfRvaAndSizes
	Path(path).write_bytes(bytes(dos) + b'PE\0\0' + coff + bytes(opt))
	return path


def llvm_symbolizer(args, count):
	"""(function, where) pairs from llvm-symbolizer's output for count
	addresses; ('??', '??:0') for what it couldn't name."""
	tool = shutil.which('llvm-symbolizer')
	if not tool:
		return [('??', '??:0')] * count
	try:
		out = subprocess.run([tool] + args, capture_output=True, text=True, timeout=60).stdout
	except (OSError, subprocess.SubprocessError):
		return [('??', '??:0')] * count
	blocks = out.strip().split('\n\n')
	pairs = []
	for i in range(count):
		lines = blocks[i].splitlines() if i < len(blocks) else []
		pairs.append((lines[0] if lines else '??', lines[1] if len(lines) > 1 else '??:0'))
	return pairs


def run_symbolizer(debug, platform, offsets):
	"""Function and file:line for each offset, as (function, where) pairs."""
	if not offsets:
		return []
	addrs = [int(o, 16) for o in offsets]
	if platform in WINDOWS:
		with tempfile.TemporaryDirectory(prefix='haumea-symbols-') as tmp:
			exe = Path(debug).with_suffix('.exe')
			if not exe.is_file():
				exe = stand_in_exe(Path(tmp) / 'stand-in.exe')
			return llvm_symbolizer(['--demangle', '--functions=linkage', '--relative-address', f'--obj={exe}',
			                        f'--pdb={debug}'] + [hex(a) for a in addrs], len(addrs))
	if platform.startswith('macos'):
		addrs = [a + MACHO_BASE for a in addrs]
	if platform.startswith('linux') and shutil.which('addr2line'):
		cmd = ['addr2line', '-f', '-C', '-e', str(debug)] + [hex(a) for a in addrs]
		try:
			out = subprocess.run(cmd, capture_output=True, text=True, timeout=60).stdout.splitlines()
		except (OSError, subprocess.SubprocessError):
			out = []
		return [(out[i * 2], out[i * 2 + 1]) if i * 2 + 1 < len(out) else ('??', '??:0') for i in range(len(addrs))]
	return llvm_symbolizer(['--demangle', '--functions=linkage', f'--obj={debug}'] + [hex(a) for a in addrs],
	                       len(addrs))


class SymbolCache:
	def __init__(self, folder, releases_url, fetch=True):
		self.folder = Path(folder)
		self.releases = releases_url.rstrip('/')
		self.fetch = fetch
		self.lock = threading.Lock()
		self.missing = set()

	def symbols_dir(self, version, channel):
		"""The unpacked symbols for a version, fetched if allowed; None if
		there are none (dev and pr builds aren't released)."""
		target = self.folder / version
		if target.is_dir():
			return target
		zip_path = self.folder / f'haumea-symbols-{version}.zip'
		with self.lock:
			if target.is_dir():
				return target
			if not zip_path.is_file():
				if not self.fetch or channel not in ('production', 'beta') or version in self.missing:
					return None
				self.folder.mkdir(parents=True, exist_ok=True)
				url = f'{self.releases}/v{version}-{channel}/haumea-symbols-{version}.zip'
				tmp = zip_path.with_suffix('.part')
				try:
					with urllib.request.urlopen(url, timeout=60) as r, open(tmp, 'wb') as f:
						shutil.copyfileobj(r, f, 1 << 20)
					tmp.replace(zip_path)
				except OSError:
					tmp.unlink(missing_ok=True)
					self.missing.add(version)
					return None
			unpack(zip_path, target)
		return target

	def debug_for(self, report):
		"""The debug file for the report's own binary and its platform, or
		(None, None)."""
		folder = self.symbols_dir(report['version'], report['channel'])
		platform = folder and platform_of(folder, report['os'], report.get('build_id'))
		debug = platform and debug_file(folder, platform)
		return (debug, platform) if debug else (None, None)

	def symbolize(self, report):
		"""Function names for every frame of the report ('' for frames
		outside haumea or without symbols); None without symbols."""
		debug, platform = self.debug_for(report)
		if not debug:
			return None
		own = [i for i, f in enumerate(report['frames']) if f['module'] in OWN]
		results = run_symbolizer(debug, platform, [report['frames'][i]['offset'] for i in own])
		names = [''] * len(report['frames'])
		for i, (fn, where) in zip(own, results):
			names[i] = f'{fn} ({where})' if fn != '??' else ''
		return names

	def function_names(self, report):
		"""The function names of the haumea frames, innermost first (for the
		cross-version issue key); [] without symbols."""
		debug, platform = self.debug_for(report)
		if not debug:
			return []
		offsets = [f['offset'] for f in report['frames'] if f['module'] in OWN]
		names = [fn for fn, _ in run_symbolizer(debug, platform, offsets)]
		return names if names and all(n and n != '??' for n in names[:1]) else []


def unpack(zip_path, target):
	"""Unpacks a symbols zip safely (no paths outside the target)."""
	tmp = target.with_name(target.name + '.tmp')
	shutil.rmtree(tmp, ignore_errors=True)
	with zipfile.ZipFile(zip_path) as z:
		for info in z.infolist():
			dest = (tmp / info.filename).resolve()
			if not str(dest).startswith(str(tmp.resolve()) + '/') and dest != tmp.resolve():
				raise ValueError(f'unsafe path in {zip_path.name}: {info.filename}')
		z.extractall(tmp)
	tmp.replace(target)
