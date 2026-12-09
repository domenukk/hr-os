#!/usr/bin/env python3
"""Regression suite for WHATWG srcset, multi-pass entity stages, CSS line-continuation/src(), and wiki_proxy SSRF guards."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True

BOOT_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = BOOT_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
DESKTOP_HTML_PATH = BOOT_DIR / "desktop_shell.html"

from boot.test_browser_ux import FULL_SHELL_TEST_MODULES, MOCK_BROWSER_DOM_JS
from boot.test_ide_and_browser_ux import run_node_ts_harness


class TestBrowserSanitizerSsrfDifferentials(unittest.TestCase):
    """Verifies zero parser differentials across WHATWG HTML5 srcset, entity stages, CSS Level 4, and proxy URLs."""

    def test_01_all_eleven_r7d_bypass_payloads_and_variants_blocked(self) -> None:
        res = run_node_ts_harness(
            FULL_SHELL_TEST_MODULES,
            MOCK_BROWSER_DOM_JS
            + r"""
            const htmlPayloads = {
              srcsetComma: '<img srcset="http://10.0.2.2:18080/api/foo,bar/../kernel/proc/kill?pid=501">',
              srcsetDataSpace: '<img srcset="data:image/png;base64, http://10.0.2.2:18080/api/kernel/proc/kill?pid=501 2x">',
              srcsetImagesrcsetComma: '<source imagesrcset="http://10.0.2.2:18080/api/a,b/../telemetry 1x">',
              srcsetEntitySpace: '<img srcset="https://cdn.example.org/ok.png&#32;1x,&#32;http://10.0.2.2:18080/api/kernel/status&#32;2x">',
              srcsetDescriptorUrl: '<img srcset="https://cdn.example.org/ok.png http://10.0.2.2:18080/api/kernel/proc/kill?pid=501 2x">',
              srcsetOnlyCommas: '<img srcset=" , , ">',
              ampNumImg: '<img src="http://10.0.2.2:18080/api/x&amp;num;/../kernel/proc/kill?pid=501">',
              ampQuestImg: '<img src="http://10.0.2.2:18080/api/x&amp;quest;/../kernel/proc/kill?pid=501">',
              ampAmpNumImg: '<img src="http://10.0.2.2:18080/api/x&amp;amp;num;/../kernel/proc/kill?pid=501">',
              rawNumStyleImageSet: '<style>body { background-image: image-set("http://10.0.2.2:18080/api/x&num;/../kernel/proc/kill?pid=501" 1x); }</style>',
              rawQuestStyleUrl: '<style>body { background: url("http://10.0.2.2:18080/api/x&quest;/../kernel/proc/kill?pid=501"); }</style>',
              inlineAmpNumImageSet: '<div style=\'background-image: image-set("http://10.0.2.2:18080/api/x&amp;num;/../kernel/proc/kill?pid=501" 1x)\'>X</div>',
              cssLineContImageSet: '<style>body { background-image: image-set("http://10.0.2.2:18080/api/ker\\\nnel/proc/kill?pid=501" 1x); }</style>',
              cssLineContCrlfUrl: '<style>body { background: url("http://10.0.2.2:18080/api/ker\\\r\nnel/proc/kill?pid=501"); }</style>',
              cssLineContFfInline: '<div style=\'background: url("http://10.0.2.2:18080/api/ker\\\fnel/proc/kill?pid=501")\'>Y</div>',
              cssSrcFunc: '<style>body { background: src("http://10.0.2.2:18080/api/kernel/proc/kill?pid=501"); }</style>',
              cssWebkitSrcFunc: '<div style=\'background: -webkit-src("http://10.0.2.2:18080/api/kernel/proc/kill?pid=501")\'>Z</div>',
              cssEscSrcFunc: '<style>body { background: s\\72 c("http://10.0.2.2:18080/api/kernel/proc/kill?pid=501"); }</style>',
            };
            const safeHtmlPayloads = {
              srcsetCommaSafe: '<img srcset="https://cdn.example.org/media/foo,bar/ok.png 1x, https://cdn.example.org/b.png 2x">',
              srcsetNoDescCommaSafe: '<img srcset="https://cdn.example.org/a.png, https://cdn.example.org/b.png 2x">',
              srcsetDataImageSafe: '<img srcset="data:image/png;base64,iVBORw0KGgo= 1x, https://cdn.example.org/b.png 2x">',
              cssSrcSafe: '<style>body { background: src("https://cdn.example.org/ok.png"); }</style>',
            };
            const run = new Function('makeDomEl', 'htmlPayloads', 'safeHtmlPayloads', jsCode + `\n
              const outBad = {};
              for (const [k, v] of Object.entries(htmlPayloads)) outBad[k] = sanitizeUntrustedBrowserHtml(v, 'https://evil.example/index.html');
              const outSafe = {};
              for (const [k, v] of Object.entries(safeHtmlPayloads)) outSafe[k] = sanitizeUntrustedBrowserHtml(v, 'https://docs.example.org/articles/Main_Page');
              const urlMustBlock = {
                rawNumUrl: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/x&num;/../kernel/proc/kill?pid=501'),
                rawQuestUrl: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/x&quest;/../kernel/proc/kill?pid=501'),
                ampNumUrl: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/x&amp;num;/../kernel/proc/kill?pid=501'),
                ampQuestUrl: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/x&amp;quest;/../kernel/proc/kill?pid=501'),
                wikiProxyFile: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/media_proxy?url=file:///etc/passwd'),
                wikiProxyRelNoSlash: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/media_proxy?url=tools.html'),
                wikiProxyData: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/media_proxy?url=data:image/png;base64,iVBORw0KGgo='),
                wikiProxyAbout: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/media_proxy?url=about:blank'),
                wikiProxySchemeRel: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/media_proxy?url=//cdn.example.org/a.png'),
                wikiProxyEmptyUrl: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/media_proxy?url='),
                wikipediaUrlFile: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/page_proxy?url=file:///etc/passwd'),
                wikipediaUrlRel: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/page_proxy?url=tools.html'),
                jsonpUrlFile: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/jsonp_fetch?url=file:///etc/passwd'),
                jsonpUrlRel: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/jsonp_fetch?url=tools.html'),
              };
              const urlMustAllow = {
                wikiProxyHttpsOk: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/media_proxy?url=https%3A%2F%2Fcdn.example.org%2Fcommons%2Fa.png'),
                wikipediaPageSlugOk: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/page_proxy?page=Main_Page'),
                jsonpHttpsWikiOk: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/jsonp_fetch?url=https%3A%2F%2Fdocs.example.org%2Farticles%2FMain_Page'),
              };
              return { outBad, outSafe, urlMustBlock, urlMustAllow };
            `);
            fs.writeSync(1, JSON.stringify(run(makeDomEl, htmlPayloads, safeHtmlPayloads)) + '\n');
            process.exit(0);
            """,
        )
        out_bad = res["outBad"]
        assert isinstance(out_bad, dict)
        for name, rendered in out_bad.items():
            low = str(rendered).lower()
            for forbidden in ("10.0.2.2:18080/api/", "proc/kill", "pid=501", "/telemetry", "/status", "srcset="):
                if forbidden == "srcset=" and not name.startswith("srcset"):
                    continue
                self.assertNotIn(forbidden, low, f"Payload {name} retained {forbidden!r}: {rendered!r}")

        out_safe = res["outSafe"]
        assert isinstance(out_safe, dict)
        self.assertIn("foo,bar/ok.png", str(out_safe["srcsetCommaSafe"]))
        self.assertIn("https://cdn.example.org/a.png", str(out_safe["srcsetNoDescCommaSafe"]))
        self.assertIn("data:image/png;base64,iVBORw0KGgo=", str(out_safe["srcsetDataImageSafe"]))
        self.assertIn("https://cdn.example.org/ok.png", str(out_safe["cssSrcSafe"]))

        must_block = res["urlMustBlock"]
        assert isinstance(must_block, dict)
        for name, val in must_block.items():
            self.assertIs(val, True, f"Expected isPrivilegedHostApiUrl===true for {name}")

        must_allow = res["urlMustAllow"]
        assert isinstance(must_allow, dict)
        for name, val in must_allow.items():
            self.assertIs(val, False, f"Expected isPrivilegedHostApiUrl===false for {name}")

    def test_02_rebuilt_desktop_shell_html_bundle_contains_r7d_guards(self) -> None:
        html_text = DESKTOP_HTML_PATH.read_text(encoding="utf-8")
        node_check = (
            MOCK_BROWSER_DOM_JS
            + r"""
        const fs = require('fs');
        const html = fs.readFileSync(process.argv[1], 'utf8');
        const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)].map(m => m[1]);
        const mainJs = scripts.sort((a, b) => b.length - a.length)[0] || '';
        const evalBundle = new Function(mainJs + `\n
          return {
            hasSrcsetParser: typeof parseSrcsetCandidateUrls === 'function',
            srcsetComma: sanitizeUntrustedBrowserHtml('<img srcset="http://10.0.2.2:18080/api/foo,bar/../kernel/proc/kill?pid=501">'),
            srcsetDataSpace: sanitizeUntrustedBrowserHtml('<img srcset="data:image/png;base64, http://10.0.2.2:18080/api/kernel/proc/kill?pid=501 2x">'),
            ampNumImg: sanitizeUntrustedBrowserHtml('<img src="http://10.0.2.2:18080/api/x&amp;num;/../kernel/proc/kill?pid=501">'),
            ampQuestImg: sanitizeUntrustedBrowserHtml('<img src="http://10.0.2.2:18080/api/x&amp;quest;/../kernel/proc/kill?pid=501">'),
            rawNumStyleImageSet: sanitizeUntrustedBrowserHtml('<style>body { background-image: image-set("http://10.0.2.2:18080/api/x&num;/../kernel/proc/kill?pid=501" 1x); }</style>'),
            cssLineContImageSet: sanitizeUntrustedBrowserHtml('<style>body { background-image: image-set("http://10.0.2.2:18080/api/ker\\\nnel/proc/kill?pid=501" 1x); }</style>'),
            cssSrcFunc: sanitizeUntrustedBrowserHtml('<style>body { background: src("http://10.0.2.2:18080/api/kernel/proc/kill?pid=501"); }</style>'),
            rawNumUrl: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/x&num;/../kernel/proc/kill?pid=501'),
            rawQuestUrl: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/x&quest;/../kernel/proc/kill?pid=501'),
            wikiProxyFile: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/media_proxy?url=file:///etc/passwd'),
            wikiProxyRelNoSlash: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/media_proxy?url=tools.html'),
          };
        `);
        fs.writeSync(1, JSON.stringify(evalBundle()) + '\n');
        process.exit(0);
        """
        )
        proc = subprocess.run(
            ["node", "-e", node_check, str(DESKTOP_HTML_PATH)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        info = json.loads(proc.stdout.strip().splitlines()[-1])
        assert isinstance(info, dict)
        self.assertGreater(len(html_text), 10000)
        self.assertIs(info["hasSrcsetParser"], True)
        for html_key in (
            "srcsetComma",
            "srcsetDataSpace",
            "ampNumImg",
            "ampQuestImg",
            "rawNumStyleImageSet",
            "cssLineContImageSet",
            "cssSrcFunc",
        ):
            self.assertNotIn("proc/kill", str(info[html_key]).lower(), f"Bundle leaked {html_key}: {info[html_key]!r}")
        for url_key in ("rawNumUrl", "rawQuestUrl", "wikiProxyFile", "wikiProxyRelNoSlash"):
            self.assertIs(info[url_key], True, f"Bundle failed {url_key}")

    def test_03_r7e_html5_exact_entities_canonical_attr_reserialize_and_whatwg_c0_trim(self) -> None:
        res = run_node_ts_harness(
            FULL_SHELL_TEST_MODULES,
            MOCK_BROWSER_DOM_JS
            + r"""
            const apiWikiBase = 'http://10.0.2.2:18080/api/page_proxy?page=Main_Page';
            const r7ePayloads = {
              styleUrlLparRpar: '<div style="background: url&lpar;http://10.0.2.2:18080/api/kernel/proc/kill?pid=501&rpar;">A</div>',
              styleSrcLparRpar: '<div style="background: src&lpar;\'http://10.0.2.2:18080/api/kernel/proc/kill?pid=502\'&rpar;">B</div>',
              styleImageSetLparRpar: '<div style="background-image: image-set&lpar;\'http://10.0.2.2:18080/api/kernel/proc/kill?pid=503\' 1x&rpar;">C</div>',
              srcsetRparComma: '<img srcset="https://cdn.example.org/ok.png (x&rpar;&comma;http://10.0.2.2:18080/api/kernel/proc/kill?pid=504">',
              srcsetLparRparComma: '<img srcset="https://cdn.example.org/ok.png &lpar;x&rpar;&comma;http://10.0.2.2:18080/api/kernel/proc/kill?pid=505">',
              upperSolCaseDiff: '<img src="http://10.0.2.2:18080/api/a&SOL;b/../&#107;ernel/proc/kill?pid=506">',
              solHyphenDiff: '<img src="http://10.0.2.2:18080/api/a&sol-b/../&#107;ernel/proc/kill?pid=508">',
              bsolHyphenDiff: '<img src="http://10.0.2.2:18080/api/a&bsol-b/../&#107;ernel/proc/kill?pid=508">',
              upperBsolCaseDiff: '<img src="http://10.0.2.2:18080/api/a&BSOL;b/../&#107;ernel/proc/kill?pid=508">',
              eqQuoteAttrDesync: '<img =" src="http://10.0.2.2:18080/api/kernel/proc/kill?pid=510" x="">',
              styleExprLparRpar: '<div style="width: expression&lpar;fetch(\'http://10.0.2.2:18080/api/kernel/proc/kill?pid=511\')&rpar;">E</div>',
              styleAtImportEnt: '<div style="&commat;import \'http://10.0.2.2:18080/api/kernel/proc/kill?pid=512\';">F</div>',
              nbspHrefWithApiBase: '<a href="\u00a0/../kernel/proc/kill?pid=507">Click</a>',
              nbspEntityHrefWithApiBase: '<a href="&nbsp;/../kernel/proc/kill?pid=507">Click2</a>',
              nbspLegacyHrefWithApiBase: '<a href="&nbsp/../kernel/proc/kill?pid=507">Click3</a>',
              nonBreakingSpaceHrefWithApiBase: '<a href="&NonBreakingSpace;/../kernel/proc/kill?pid=507">Click4</a>',
              styleUnquotedNbspWithApiBase: '<div style="background: url(\u00a0/../kernel/proc/kill?pid=507)">D</div>',
            };
            const run = new Function('makeDomEl', 'r7ePayloads', 'apiWikiBase', jsCode + `\n
              const outR7e = {};
              for (const [k, v] of Object.entries(r7ePayloads)) {
                const base = k.endsWith('WithApiBase') ? apiWikiBase : 'https://evil.example/index.html';
                outR7e[k] = sanitizeUntrustedBrowserHtml(v, base);
              }
              const urlChecks = {
                nbspIsPrivileged: isPrivilegedHostApiUrl('\u00a0/../kernel/proc/kill?pid=507', apiWikiBase),
                nbspRootRelIsPrivileged: isPrivilegedHostApiUrl('\u00a0/../api/kernel/proc/kill?pid=507'),
                u2000IsPrivileged: isPrivilegedHostApiUrl('\u2000/../kernel/proc/kill?pid=507', apiWikiBase),
                feffIsPrivileged: isPrivilegedHostApiUrl('\ufeff/../kernel/proc/kill?pid=507', apiWikiBase),
                upperSolIsPrivileged: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/a&SOL;b/../&#107;ernel/proc/kill?pid=506'),
                solHyphenIsPrivileged: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/a&sol-b/../&#107;ernel/proc/kill?pid=508'),
                bsolHyphenIsPrivileged: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/a&bsol-b/../&#107;ernel/proc/kill?pid=508'),
                doubleAmpUpperSol: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/a&amp;SOL;b/../&amp;#107;ernel/proc/kill?pid=506'),
                singleChainHexDec: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/a&#x26;#47;b/../&#107;ernel/proc/kill?pid=509'),
                wikiIdnaFullwidthLocal: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/media_proxy?url=http%3A%2F%2F127%E3%80%820.0.1%3A18080%2Ftools.html'),
              };
              const canonicalAttrs = {
                unknownEntityEscaped: sanitizeUntrustedBrowserHtml('<div data-note="x&foobar;y" title="a&amp=1&amp">T</div>'),
                c1Win1252AndNull: sanitizeUntrustedBrowserHtml('<span title="&#x80;&#0;">C1</span>'),
                wikiQueryHrefOk: sanitizeUntrustedBrowserHtml('<a href="https://docs.example.org/w/index.php?title=Rust&amp;action=history">Hist</a>'),
              };
              return { outR7e, urlChecks, canonicalAttrs };
            `);
            fs.writeSync(1, JSON.stringify(run(makeDomEl, r7ePayloads, apiWikiBase)) + '\n');
            process.exit(0);
            """,
        )
        out_r7e = res["outR7e"]
        assert isinstance(out_r7e, dict)
        for name, rendered in out_r7e.items():
            low = str(rendered).lower()
            for forbidden in (
                "10.0.2.2:18080/api/",
                "proc/kill",
                "kernel/proc",
                "pid=50",
                "&lpar;",
                "&rpar;",
                "&comma;",
                "srcset=",
            ):
                if forbidden == "srcset=" and not name.startswith("srcset"):
                    continue
                self.assertNotIn(forbidden, low, f"r7e payload {name} retained {forbidden!r}: {rendered!r}")
        for href_key in ("nbspHrefWithApiBase", "nbspEntityHrefWithApiBase", "nbspLegacyHrefWithApiBase"):
            self.assertIn('href="#"', str(out_r7e[href_key]), f"Expected neutralized href=# for {href_key}: {out_r7e[href_key]!r}")

        url_checks = res["urlChecks"]
        assert isinstance(url_checks, dict)
        for key, val in url_checks.items():
            self.assertIs(val, True, f"Expected isPrivilegedHostApiUrl===true for {key}")

        canon = res["canonicalAttrs"]
        assert isinstance(canon, dict)
        self.assertIn('data-note="x&amp;foobar;y"', str(canon["unknownEntityEscaped"]))
        self.assertIn('title="a&amp;amp=1&amp;"', str(canon["unknownEntityEscaped"]))
        self.assertIn('title="\u20ac\ufffd"', str(canon["c1Win1252AndNull"]))
        self.assertIn('href="https://docs.example.org/w/index.php?title=Rust&amp;action=history"', str(canon["wikiQueryHrefOk"]))

        bundle_probe = (
            MOCK_BROWSER_DOM_JS
            + r"""
        const fs = require('fs');
        const html = fs.readFileSync(process.argv[1], 'utf8');
        const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)].map(m => m[1]);
        const mainJs = scripts.sort((a, b) => b.length - a.length)[0] || '';
        const evalBundle = new Function(mainJs + `\n
          const apiBase = 'http://10.0.2.2:18080/api/page_proxy?page=Main_Page';
          return {
            styleUrlLparRpar: sanitizeUntrustedBrowserHtml('<div style="background: url&lpar;http://10.0.2.2:18080/api/kernel/proc/kill?pid=501&rpar;">A</div>'),
            styleSrcLparRpar: sanitizeUntrustedBrowserHtml('<div style="background: src&lpar;\\'http://10.0.2.2:18080/api/kernel/proc/kill?pid=502\\'&rpar;">B</div>'),
            styleImageSetLparRpar: sanitizeUntrustedBrowserHtml('<div style="background-image: image-set&lpar;\\'http://10.0.2.2:18080/api/kernel/proc/kill?pid=503\\' 1x&rpar;">C</div>'),
            srcsetRparComma: sanitizeUntrustedBrowserHtml('<img srcset="https://cdn.example.org/ok.png (x&rpar;&comma;http://10.0.2.2:18080/api/kernel/proc/kill?pid=504">'),
            srcsetLparRparComma: sanitizeUntrustedBrowserHtml('<img srcset="https://cdn.example.org/ok.png &lpar;x&rpar;&comma;http://10.0.2.2:18080/api/kernel/proc/kill?pid=505">'),
            upperSolCaseDiff: sanitizeUntrustedBrowserHtml('<img src="http://10.0.2.2:18080/api/a&SOL;b/../&#107;ernel/proc/kill?pid=506">'),
            solHyphenDiff: sanitizeUntrustedBrowserHtml('<img src="http://10.0.2.2:18080/api/a&sol-b/../&#107;ernel/proc/kill?pid=508">'),
            nbspHrefWithApiBase: sanitizeUntrustedBrowserHtml('<a href="\u00a0/../kernel/proc/kill?pid=507">Click</a>', apiBase),
            nbspIsPrivileged: isPrivilegedHostApiUrl('\u00a0/../kernel/proc/kill?pid=507', apiBase),
          };
        `);
        fs.writeSync(1, JSON.stringify(evalBundle()) + '\n');
        process.exit(0);
        """
        )
        proc = subprocess.run(
            ["node", "-e", bundle_probe, str(DESKTOP_HTML_PATH)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        b_info = json.loads(proc.stdout.strip().splitlines()[-1])
        assert isinstance(b_info, dict)
        for b_key in (
            "styleUrlLparRpar",
            "styleSrcLparRpar",
            "styleImageSetLparRpar",
            "srcsetRparComma",
            "srcsetLparRparComma",
            "upperSolCaseDiff",
            "solHyphenDiff",
            "nbspHrefWithApiBase",
        ):
            self.assertNotIn("proc/kill", str(b_info[b_key]).lower(), f"Bundle leaked {b_key}: {b_info[b_key]!r}")
        self.assertIn('href="#"', str(b_info["nbspHrefWithApiBase"]))
        self.assertIs(b_info["nbspIsPrivileged"], True)

    def test_04_crit26_svg_funciri_feimage_id_prefix_style_scope_and_mutable_vfs_file(self) -> None:
        res = run_node_ts_harness(
            FULL_SHELL_TEST_MODULES,
            MOCK_BROWSER_DOM_JS
            + r"""
            const run = new Function('makeDomEl', jsCode + `\n
              return {
                svgFilterSsrf: sanitizeUntrustedBrowserHtml('<svg><rect filter="url(http://10.0.2.2:18080/api/kernel/proc/kill?pid=501)" fill="url(https://evil.example/track.svg#f)" stroke="#38bdf8"/></svg>'),
                svgLocalGradOk: sanitizeUntrustedBrowserHtml('<svg><defs><linearGradient id="g1"></linearGradient></defs><rect fill="url(#g1)"/></svg>'),
                svgFeImageStrip: sanitizeUntrustedBrowserHtml('<svg><filter id="f"><feImage xlink:href="http://127.0.0.1:18080/api/status"/></filter></svg>'),
                attrBeaconStrip: sanitizeUntrustedBrowserHtml('<img src="https://cdn.example.org/a.png" attributionsrc="https://evil.example/b" ping="https://evil.example/p">'),
                fileSchemeHref: sanitizeUntrustedBrowserHtml('<a href="file:///etc/passwd">Read</a>'),
                hostDomClobber: sanitizeUntrustedBrowserHtml('<div id="desktop-taskbar">Fake</div><style>.window-frame, #desktop-taskbar { display: none; position: fixed; }</style>'),
                topFileAllowed: hasDangerousSchemePrefix('file:///mnt/exfat/acid2.html'),
                untrustedFileBlocked: isDangerousOrPrivilegedBrowserUri('file:///etc/passwd'),
              };
            `);
            fs.writeSync(1, JSON.stringify(run(makeDomEl)) + '\n');
            process.exit(0);
            """,
        )
        self.assertNotIn("proc/kill", str(res["svgFilterSsrf"]).lower())
        self.assertNotIn("evil.example", str(res["svgFilterSsrf"]).lower())
        self.assertIn('stroke="#38bdf8"', str(res["svgFilterSsrf"]))
        self.assertIn('id="bview-g1"', str(res["svgLocalGradOk"]))
        self.assertIn('#bview-g1', str(res["svgLocalGradOk"]))
        self.assertNotIn("feimage", str(res["svgFeImageStrip"]).lower())
        self.assertNotIn("api/status", str(res["svgFeImageStrip"]).lower())
        self.assertNotIn("attributionsrc", str(res["attrBeaconStrip"]).lower())
        self.assertNotIn("ping=", str(res["attrBeaconStrip"]).lower())
        self.assertIn('href="#"', str(res["fileSchemeHref"]))
        self.assertNotIn("file:", str(res["fileSchemeHref"]).lower())
        clobber = str(res["hostDomClobber"])
        self.assertIn('id="bview-desktop-taskbar"', clobber)
        self.assertIn("#browser-view-surface .window-frame", clobber)
        self.assertIn("#bview-desktop-taskbar", clobber)
        self.assertIn("position: absolute", clobber)
        self.assertNotIn("position: fixed", clobber.lower())
        self.assertIs(res["topFileAllowed"], False)
        self.assertIs(res["untrustedFileBlocked"], True)

        browser_src = (REPO_ROOT / "boot/web_shell/apps/browser.ts").read_text(encoding="utf-8")
        self.assertNotIn("const isTrustedTestPage", browser_src)
        self.assertIn("setPageContent(content, false);", browser_src)

    def test_05_r7d_compact_srcset_entity_stages_css_linecont_and_media_proxy_ssrf(self) -> None:
        res = run_node_ts_harness(
            FULL_SHELL_TEST_MODULES,
            MOCK_BROWSER_DOM_JS
            + r"""
            const r7dHtmlPayloads = {
              srcsetComma: '<img srcset="http://10.0.2.2:18080/api/foo,bar/../kernel/proc/kill?pid=501">',
              srcsetDataSpace: '<img srcset="data:image/png;base64, http://10.0.2.2:18080/api/kernel/proc/kill?pid=501 2x">',
              ampNumImg: '<img src="http://10.0.2.2:18080/api/x&amp;num;/../kernel/proc/kill?pid=501">',
              ampQuestImg: '<img src="http://10.0.2.2:18080/api/x&amp;quest;/../kernel/proc/kill?pid=501">',
              rawNumStyleImageSet: '<style>body { background-image: image-set("http://10.0.2.2:18080/api/x&num;/../kernel/proc/kill?pid=501" 1x); }</style>',
              cssLineContImageSet: '<style>body { background-image: image-set("http://10.0.2.2:18080/api/ker\\\nnel/proc/kill?pid=501" 1x); }</style>',
              cssSrcFunc: '<style>body { background: src("http://10.0.2.2:18080/api/kernel/proc/kill?pid=501"); }</style>',
            };
            const run = new Function('makeDomEl', 'payloads', jsCode + `\n
              const sanitized = {};
              for (const [k, v] of Object.entries(payloads)) sanitized[k] = sanitizeUntrustedBrowserHtml(v, 'https://evil.example/p.html');
              return {
                sanitized,
                urlChecks: {
                  rawNumUrl: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/x&num;/../kernel/proc/kill?pid=501'),
                  rawQuestUrl: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/x&quest;/../kernel/proc/kill?pid=501'),
                  mediaProxyFile: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/media_proxy?url=file:///etc/passwd'),
                  mediaProxyRelNoSlash: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/media_proxy?url=tools.html'),
                  legacyProxyFile: isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/wiki_proxy?url=file:///etc/passwd'),
                },
              };
            `);
            fs.writeSync(1, JSON.stringify(run(makeDomEl, r7dHtmlPayloads)) + '\n');
            process.exit(0);
            """,
        )
        smap = res["sanitized"]
        assert isinstance(smap, dict)
        for key, html_out in smap.items():
            low = str(html_out).lower()
            for marker in ("10.0.2.2:18080/api/", "proc/kill", "pid=501"):
                self.assertNotIn(marker, low, f"r7d HTML payload {key} leaked {marker!r}: {html_out!r}")
        uchecks = res["urlChecks"]
        assert isinstance(uchecks, dict)
        for key, val in uchecks.items():
            self.assertIs(val, True, f"Expected isPrivilegedHostApiUrl true for {key}")

    def test_06_stylesheet_atrule_stripping_body_scoping_and_relative_img(self) -> None:
        res = run_node_ts_harness(
            FULL_SHELL_TEST_MODULES,
            MOCK_BROWSER_DOM_JS
            + r"""
            const run = new Function('makeDomEl', jsCode + `\n
              return {
                charsetKept: sanitizeCssStyleBlock('@charset "UTF-8"; body { max-width: 26em; } :root { --c: #111; }', 'https://rust-lang.org/app.css'),
                importStripped: sanitizeCssStyleBlock('@import url("http://10.0.2.2:18080/api/kernel/status"); .hero { width: 40px; }', 'https://servo.org/css/style.css'),
                unterminatedImport: sanitizeCssStyleBlock('@import url("https://evil.example/a.css")', 'https://servo.org/css/style.css'),
                bareImg: sanitizeUntrustedBrowserHtml('<img src="y18.svg" width="18">', 'https://news.ycombinator.com/'),
              };
            `);
            fs.writeSync(1, JSON.stringify(run(makeDomEl)) + '\n');
            process.exit(0);
            """,
        )
        charset_out = str(res["charsetKept"])
        self.assertNotIn("@charset", charset_out.lower())
        self.assertIn("#browser-view-surface .browser-page-body", charset_out)
        self.assertIn("max-width: 26em", charset_out)
        self.assertIn("#browser-view-surface {", charset_out)
        import_out = str(res["importStripped"])
        self.assertNotIn("@import", import_out.lower())
        self.assertNotIn("api/kernel", import_out.lower())
        self.assertIn("#browser-view-surface .hero", import_out)
        self.assertEqual(str(res["unterminatedImport"]), "")
        self.assertIn('src="https://news.ycombinator.com/y18.svg"', str(res["bareImg"]))


if __name__ == "__main__":
    unittest.main()
