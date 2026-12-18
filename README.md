# approve

A static page for registering a phone passkey and, later, approving a pending
action with it. It makes no network request and holds no secrets; the
verifier runs on the approver's PC.

Pages serves `index.html`, which `build.py` builds from `page.html`, `style.css` and `app.js`,
with the inline script and style pinned by CSP hashes.
