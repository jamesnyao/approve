"""Build index.html, the one file Pages serves: page.html with style.css and app.js inlined, each pinned by its CSP
hash, so the served page runs no other script or style. Run it after any change and commit index.html with it."""

import base64
import hashlib
from pathlib import Path

HERE = Path(__file__).resolve().parent


def pinned(text):
    return 'sha256-' + base64.b64encode(hashlib.sha256(text.encode('utf-8')).digest()).decode('ascii')


def build():
    style = (HERE / 'style.css').read_text(encoding='utf-8')
    script = (HERE / 'app.js').read_text(encoding='utf-8')
    page = (HERE / 'page.html').read_text(encoding='utf-8')
    for name, value in (('{script_hash}', pinned(script)), ('{style_hash}', pinned(style)), ('{style}', style),
                        ('{script}', script)):
        assert page.count(name) == 1, name
        page = page.replace(name, value)
    (HERE / 'index.html').write_text(page, encoding='utf-8', newline='\n')
    return hashlib.sha256(page.encode('utf-8')).hexdigest()


if __name__ == '__main__':
    print(f'index.html sha256 {build()}')
