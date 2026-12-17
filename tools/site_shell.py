"""Single source for workspace navigation on all full UI routes."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
ROUTES = {"vapt": "Assessments", "tool": "JS analyzer", "home": "Project overview", "help": "Help & methodology", "rules": "Rule reference", "changelog": "Changelog"}
ICONS = {
    "vapt": '<rect x="4" y="4" width="16" height="16" rx="3"/><path d="M4 10h16M10 10v10"/>',
    "tool": '<path d="m8 7-5 5 5 5m8-10 5 5-5 5m-3-13-2 16"/>',
    "home": '<path d="m3 11 9-8 9 8M6 9v12h12V9m-9 12v-7h6v7"/>',
    "help": '<circle cx="12" cy="12" r="9"/><path d="M9 9a3 3 0 0 1 6 0c0 2-3 2-3 4m0 3h.01"/>',
    "rules": '<path d="M5 3h14v18H5zM8 7h8M8 12h8M8 17h5"/>',
    "changelog": '<path d="M4 11a8 8 0 1 1 2 7M4 5v6h6M12 7v5l3 2"/>',
}


def render_header(active):
    def link(route):
        state = ' class="is-active" aria-current="page"' if active == route else ''
        beta = ' <span class="beta-label">Beta</span>' if route == "tool" else ""
        return f'        <a href="../{route}/"{state}><svg viewBox="0 0 24 24" aria-hidden="true">{ICONS[route]}</svg>{ROUTES[route].replace("&", "&amp;")}{beta}</a>'

    nav = link("vapt")
    nav += '\n        <a href="../vapt/#history-section"><svg viewBox="0 0 24 24" aria-hidden="true">' + ICONS['changelog'] + '</svg>Scan history</a>'
    nav += '\n        <span class="nav-label">Tools</span>\n' + link("tool")
    nav += '\n        <span class="nav-label">Resources</span>\n'
    nav += '\n'.join(link(route) for route in ("home", "help", "rules", "changelog"))
    action = '''<a class="engine-pill" href="../home/#setup">Engine setup guide <span aria-hidden="true">↗</span></a>'''
    if active in ("vapt", "home", "tool"):
        action = '''<button class="engine-pill" id="engine-status" type="button" title="Engine status and connection">
          <span class="pulse-dot" id="engine-dot" aria-hidden="true"></span>
          <span class="engine-text" id="engine-status-text">Checking engine…</span>
        </button>'''
    return f'''  <header class="site-header" id="site-header">
    <div class="header-inner">
      <a class="brand" href="../home/" aria-label="ScriptSentry home">
        <span class="mark" aria-hidden="true"><svg viewBox="0 0 32 32" aria-hidden="true" focusable="false">
          <defs><linearGradient id="ssMark" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#69efd0"/><stop offset="1" stop-color="#92bfff"/></linearGradient></defs>
          <path d="M16 2.2 27.5 6v9.6c0 6.6-4.9 12.2-11.5 14.2C9.4 27.8 4.5 22.2 4.5 15.6V6z" fill="none" stroke="url(#ssMark)" stroke-width="2.2" stroke-linejoin="round"/>
          <path d="m13 12-4 4 4 4m6-8 4 4-4 4m-2-9-2 10" fill="none" stroke="#f0f2f5" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
        </svg></span>
        <span class="brand-text"><span class="brand-name">ScriptSentry</span><span class="sub">Security workspace</span></span>
      </a>
      <button class="quick-switch" id="quick-switch" type="button" aria-label="Quick switch" aria-haspopup="dialog"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 4 4"/></svg><span>Quick switch</span><kbd>Ctrl K</kbd></button>
      <nav class="site-nav" id="site-nav" aria-label="Workspace">
        <span class="nav-label">Workspace</span>
{nav}
      </nav>
      <div class="header-actions">{action}</div>
      <button class="nav-toggle" id="nav-toggle" type="button" aria-expanded="false" aria-controls="site-nav" aria-label="Open Navigation Menu"><span class="nav-toggle-bars" aria-hidden="true"></span></button>
    </div>
    <div class="scroll-progress" id="scroll-progress" aria-hidden="true"></div>
  </header>'''


def update_page(src, active):
    return re.sub(r'  <header class="site-header".*?</header>', lambda _: render_header(active), src, count=1, flags=re.S)


def main():
    import sys
    check = '--check' in sys.argv
    stale = []
    for route in ("vapt", "tool", "home", "help"):
        path = ROOT / 'webui' / route / 'index.html'
        old = path.read_text()
        new = update_page(old, route)
        if old != new:
            stale.append(route)
            if not check:
                path.write_text(new)
    if check and stale:
        raise SystemExit('Stale site headers: ' + ', '.join(stale))
    print('Workspace headers are up to date.' if check else 'Updated workspace headers.')


if __name__ == '__main__':
    main()
