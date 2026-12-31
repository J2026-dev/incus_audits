"""Dependency-free, deterministic frontend publisher.

    python -B tools/build_frontend.py

The source tree stays untouched. Caddy serves frontend/.local/public (already
ignored by Git). Publish all immutable assets first, then os.replace index.html
as the sole release pointer. Never prune old assets during an upgrade: existing
tabs may still import them. Serialize concurrent publishers with a directory
lock; a crash leaves the old index usable and requires removing .publish-lock
after verifying no builder is running. No timestamps, Git metadata or secrets
are embedded. Run this explicitly before a manual `docker compose up` too.
In an installed layout, explicitly pass --source frontend-source; defaults
always refer to the checkout's frontend/, never an older installed source tree.

Supported graph: flat local JS/CSS files, static ES imports/re-exports and
literal dynamic imports. Cycles, computed imports and CSS dependencies fail
closed instead of silently shipping an unversioned edge. No npm is required.
"""
from dataclasses import dataclass
import argparse
import hashlib
from html.parser import HTMLParser
import os
from pathlib import Path
import re
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'frontend'
OUTPUT = ROOT / 'frontend' / '.local' / 'public'
ASSET = re.compile(r'[A-Za-z0-9_-]+\.[0-9a-f]{64}\.(?:js|css)\Z')
NAME = re.compile(r'[A-Za-z0-9_-]+\.(?:js|css)\Z')
BUILD_META = '<meta name="ia-frontend-build" content="development" />'
NO_STORE = 'no-store'
IMMUTABLE = 'public, max-age=31536000, immutable'


@dataclass(frozen=True)
class Bundle:
    index: bytes
    assets: dict
    version: str


class EntryHTML(HTMLParser):
    def handle_starttag(self, tag, attrs):
        if tag not in ('script', 'link'):
            return
        attributes = dict(attrs)
        key = 'src' if tag == 'script' else 'href'
        url = attributes.get(key, '')
        if not url.startswith('/') or not NAME.fullmatch(url[1:]):
            raise ValueError('Every entry asset must be an explicit local JS/CSS file')
        if tag == 'script' and attributes.get('type') != 'module':
            raise ValueError('Only module entry scripts are supported')
        if tag == 'link' and attributes.get('rel') != 'stylesheet':
            raise ValueError('Only stylesheet entry links are supported')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def _tokens(source):
    """Locate module specifiers, excluding comments, quoted text and regexes.

    This is a conservative lexer, not a JS minifier/parser. Preserve every
    original byte except module specifiers. Unsupported constructs fail closed.
    """
    out, i, previous, uncertain_slash_line = [], 0, '', None
    while i < len(source):
        c = source[i]
        if c.isspace():
            i += 1
            continue
        start = i
        if source.startswith('//', i):
            end = source.find('\n', i)
            i = len(source) if end < 0 else end
            continue
        if source.startswith('/*', i):
            end = source.find('*/', i + 2)
            if end < 0:
                raise ValueError('Unterminated JS comment')
            i = end + 2
            continue
        if c in '\'"`':
            quote = c
            i += 1
            while i < len(source):
                if source[i] == '\\':
                    i += 2
                elif source[i] == quote:
                    i += 1
                    break
                else:
                    i += 1
            else:
                raise ValueError('Unterminated JS string at line ' + str(source.count('\n', 0, start) + 1))
            value = source[start + 1:i - 1]
            if quote == '`' and re.search(r'\bimport\s*(?:\(|/)', value):
                raise ValueError('Imports inside template expressions are unsupported')
            token = ('template' if quote == '`' else 'string', value, start, i)
        elif c == '/' and previous in ('', '=', '(', '[', '{', ',', ':', ';', '!', '?', '&', '|',
                                       '+', '-', '*', '%', '^', '~', 'return', 'throw',
                                       'yield', 'await', 'case', 'delete', 'typeof', 'void',
                                       'in', 'of', 'instanceof', 'else', 'do', 'break', 'continue'):
            # A regular-expression literal is opaque (including character classes).
            i += 1
            bracket = False
            while i < len(source):
                if source[i] == '\\':
                    i += 2
                    continue
                if source[i] == '[':
                    bracket = True
                elif source[i] == ']':
                    bracket = False
                elif source[i] == '/' and not bracket:
                    i += 1
                    while i < len(source) and source[i].isalpha():
                        i += 1
                    break
                i += 1
            token = ('regex', '', start, i)
        elif c == '/':
            # A slash not proved to begin a regexp may be division, or a regexp
            # after a control head/block. Never rewrite an import-looking token
            # later on that line: doing so could silently mutate a regexp. Rare
            # arithmetic+import combinations can be split onto separate lines.
            uncertain_slash_line = source.count('\n', 0, i)
            i += 1
            token = ('punct', c, start, i)
        elif c.isalpha() or c in '_$':
            i += 1
            while i < len(source) and (source[i].isalnum() or source[i] in '_$'):
                i += 1
            token = ('word', source[start:i], start, i)
            if token[1] == 'import' and uncertain_slash_line == source.count('\n', 0, start):
                raise ValueError('Ambiguous regex/import positioning is unsupported')
        else:
            i += 1
            token = ('punct', c, start, i)
        out.append(token)
        previous = token[1] if token[0] in ('word', 'punct') else 'value'
    return out


def dependencies(source):
    tokens = _tokens(source)
    for i, (kind, value, _, _) in enumerate(tokens):
        if kind != 'word' or value not in ('import', 'export'):
            continue
        if i and tokens[i - 1][1] in ('.', '?.'):
            continue
        rest = tokens[i + 1:]
        if not rest:
            raise ValueError('Incomplete module declaration')
        if value == 'import' and rest[0][1] == '.':  # import.meta
            continue
        if value == 'import' and rest[0][1] == '(':
            if len(rest) < 3 or rest[1][0] != 'string' or rest[2][1] != ')':
                raise ValueError('Computed/options dynamic imports are unsupported')
            spec = rest[1]
        elif value == 'import' and rest[0][0] == 'string':
            spec = rest[0]
        else:
            if value == 'export' and rest[0][1] not in ('*', '{'):
                continue
            spec = None
            for j, token in enumerate(rest):
                if token[1] == ';':
                    break
                if token[:2] == ('word', 'from'):
                    if j + 1 >= len(rest) or rest[j + 1][0] != 'string':
                        raise ValueError('Invalid module specifier')
                    spec = rest[j + 1]
                    break
            if spec is None:
                if value == 'export':
                    continue
                raise ValueError('Unsupported import declaration')
        name = spec[1]
        if not name.startswith('./') or not NAME.fullmatch(name[2:]):
            raise ValueError('Only explicit flat local JS/CSS imports are supported')
        yield spec[2] + 1, spec[3] - 1, name[2:]


def build(source=SOURCE):
    source = Path(source)
    reads, assets, names, active = {}, {}, {}, set()

    def read(name):
        path = source / name
        if path.is_symlink() or not path.is_file():
            raise ValueError('Missing or symlink frontend source: ' + name)
        data = path.read_bytes()
        if len(data) > 4 * 1024 * 1024:
            raise ValueError('Frontend source is too large')
        reads[name] = data
        return data.decode('utf-8')

    def asset(name):
        if name in active:
            raise ValueError('Cyclic ES module graph: ' + name)
        if name in names:
            return names[name]
        if not NAME.fullmatch(name):
            raise ValueError('Invalid frontend source name')
        active.add(name)
        text = read(name)
        if name.endswith('.js'):
            edges = list(dependencies(text))
            for start, end, dep in reversed(edges):
                text = text[:start] + './' + asset(dep) + text[end:]
        elif re.search(r'@import\b|url\s*\(', re.sub(r'/\*.*?\*/', '', text, flags=re.S), re.I):
            raise ValueError('CSS dependencies require explicit builder support')
        data = text.encode('utf-8')
        stem, ext = name.rsplit('.', 1)
        filename = f'{stem}.{digest(data)}.{ext}'
        assets[filename] = data
        names[name] = filename
        active.remove(name)
        return filename

    html = read('index.html')
    EntryHTML().feed(html)
    if html.count(BUILD_META) != 1:
        raise ValueError('Expected one frontend build meta placeholder')
    # The source entry intentionally stays readable and usable without a build.
    pattern = re.compile(r'(<(?:script|link)\b[^>]*?\b(?:src|href)=["\'])/([^"\']+)(["\'])')
    def reference(match):
        return match[1] + '/assets/' + asset(match[2]) + match[3]
    html, count = pattern.subn(reference, html)
    if count < 3 or not {'app.js', 'style.css', 'version.js'} <= names.keys():
        raise ValueError('Expected app, style and version entry assets')
    version = digest(html.encode('utf-8'))
    html = html.replace(BUILD_META, BUILD_META.replace('development', version))
    for name, data in reads.items():
        if (source / name).is_symlink() or (source / name).read_bytes() != data:
            raise ValueError('Frontend source changed during build; retry')
    return Bundle(html.encode('utf-8'), assets, version)


def _atomic(path, data):
    fd, temporary = tempfile.mkstemp(prefix='.publish-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _sync_directory(path):
    # Ensure assets' rename entries reach disk before the release pointer on
    # POSIX. Windows doesn't expose directory fsync via this stdlib interface.
    if os.name == 'posix':
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def publish(bundle, output=OUTPUT):
    output = Path(output)
    if output.is_symlink():
        raise ValueError('Refusing symlink output')
    output.mkdir(parents=True, exist_ok=True, mode=0o755)
    lock = output / '.publish-lock'
    lock.mkdir(mode=0o700)  # Atomic fail-closed publisher exclusion, no stale timeout.
    try:
        folder = output / 'assets'
        if folder.is_symlink():
            raise ValueError('Refusing symlink assets')
        folder.mkdir(exist_ok=True, mode=0o755)
        for name, data in bundle.assets.items():
            if not ASSET.fullmatch(name) or digest(data) != name.split('.')[-2]:
                raise ValueError('Invalid immutable asset')
            path = folder / name
            if path.is_symlink():
                raise ValueError('Refusing symlink asset')
            if path.exists():
                if path.read_bytes() != data:
                    raise ValueError('Existing immutable asset was modified')
            else:
                _atomic(path, data)
        _sync_directory(folder)
        _sync_directory(output)  # Persist a newly-created assets directory too.
        # Only this rename makes the new release visible. Old assets stay intact.
        _atomic(output / 'index.html', bundle.index)
        _sync_directory(output)
    finally:
        lock.rmdir()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=SOURCE)
    parser.add_argument('--output', type=Path, default=OUTPUT)
    args = parser.parse_args()
    bundle = build(args.source)
    publish(bundle, args.output)
    print(f'Frontend {bundle.version}: {len(bundle.assets)} immutable assets published')


if __name__ == '__main__':
    main()
