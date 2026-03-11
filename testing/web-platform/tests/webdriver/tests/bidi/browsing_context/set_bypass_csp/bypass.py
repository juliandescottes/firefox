import pytest

from webdriver.bidi.modules.script import ContextTarget


pytestmark = pytest.mark.asyncio


CSP_HTML = """
<!DOCTYPE html>
<html>
<head>
<meta http-equiv="Content-Security-Policy" content="script-src 'none'">
<title>CSP Test</title>
</head>
<body>
<script>
window.scriptExecuted = true;
</script>
</body>
</html>
"""

CSP_NONCE_HTML = """
<!DOCTYPE html>
<html>
<head>
<meta http-equiv="Content-Security-Policy" content="script-src 'nonce-abc123'">
<title>CSP Nonce Test</title>
</head>
<body>
<script nonce="abc123">
window.scriptWithNonce = true;
</script>
<script>
window.scriptWithoutNonce = true;
</script>
</body>
</html>
"""

CSP_HASH_HTML = """
<!DOCTYPE html>
<html>
<head>
<meta http-equiv="Content-Security-Policy" content="script-src 'sha256-wronghash123456789012345678901234567890123='">
<title>CSP Hash Test</title>
</head>
<body>
<script>
window.scriptWithWrongHash = true;
</script>
</body>
</html>
"""

CSP_EXTERNAL_SCRIPT_HTML = """
<!DOCTYPE html>
<html>
<head>
<meta http-equiv="Content-Security-Policy" content="script-src 'self'">
<title>CSP External Script Test</title>
</head>
<body>
<script src="data:text/javascript,window.externalScriptExecuted = true;"></script>
</body>
</html>
"""


async def test_bypass_csp_enabled(bidi_session, inline, new_tab):
    url = inline(CSP_HTML)

    await bidi_session.browsing_context.set_bypass_CSP(
        contexts=[new_tab["context"]],
        bypass=True
    )

    await bidi_session.browsing_context.navigate(
        context=new_tab["context"],
        url=url,
        wait="complete"
    )

    result = await bidi_session.script.evaluate(
        expression="window.scriptExecuted",
        target=ContextTarget(new_tab["context"]),
        await_promise=False,
    )

    assert result["value"] is True


async def test_bypass_csp_disabled(bidi_session, inline, new_tab):
    url = inline(CSP_HTML)

    await bidi_session.browsing_context.navigate(
        context=new_tab["context"],
        url=url,
        wait="complete"
    )

    result = await bidi_session.script.evaluate(
        expression="window.scriptExecuted",
        target=ContextTarget(new_tab["context"]),
        await_promise=False,
    )

    assert result["type"] == "undefined"


async def test_bypass_csp_reset(bidi_session, inline, new_tab):
    url = inline(CSP_HTML)

    await bidi_session.browsing_context.set_bypass_CSP(
        contexts=[new_tab["context"]],
        bypass=True
    )

    await bidi_session.browsing_context.set_bypass_CSP(
        contexts=[new_tab["context"]],
        bypass=None
    )

    await bidi_session.browsing_context.navigate(
        context=new_tab["context"],
        url=url,
        wait="complete"
    )

    result = await bidi_session.script.evaluate(
        expression="window.scriptExecuted",
        target=ContextTarget(new_tab["context"]),
        await_promise=False,
    )

    assert result["type"] == "undefined"


async def test_bypass_csp_with_nonce_allowed(bidi_session, inline, new_tab):
    url = inline(CSP_NONCE_HTML)

    await bidi_session.browsing_context.navigate(
        context=new_tab["context"],
        url=url,
        wait="complete"
    )

    result_with_nonce = await bidi_session.script.evaluate(
        expression="window.scriptWithNonce",
        target=ContextTarget(new_tab["context"]),
        await_promise=False,
    )
    assert result_with_nonce["value"] is True

    result_without_nonce = await bidi_session.script.evaluate(
        expression="window.scriptWithoutNonce",
        target=ContextTarget(new_tab["context"]),
        await_promise=False,
    )
    assert result_without_nonce["type"] == "undefined"


async def test_bypass_csp_with_nonce_bypassed(bidi_session, inline, new_tab):
    url = inline(CSP_NONCE_HTML)

    await bidi_session.browsing_context.set_bypass_CSP(
        contexts=[new_tab["context"]],
        bypass=True
    )

    await bidi_session.browsing_context.navigate(
        context=new_tab["context"],
        url=url,
        wait="complete"
    )

    result_with_nonce = await bidi_session.script.evaluate(
        expression="window.scriptWithNonce",
        target=ContextTarget(new_tab["context"]),
        await_promise=False,
    )
    assert result_with_nonce["value"] is True

    result_without_nonce = await bidi_session.script.evaluate(
        expression="window.scriptWithoutNonce",
        target=ContextTarget(new_tab["context"]),
        await_promise=False,
    )
    assert result_without_nonce["value"] is True


async def test_bypass_csp_with_wrong_hash(bidi_session, inline, new_tab):
    url = inline(CSP_HASH_HTML)

    await bidi_session.browsing_context.navigate(
        context=new_tab["context"],
        url=url,
        wait="complete"
    )

    result = await bidi_session.script.evaluate(
        expression="window.scriptWithWrongHash",
        target=ContextTarget(new_tab["context"]),
        await_promise=False,
    )
    assert result["type"] == "undefined"


async def test_bypass_csp_with_wrong_hash_bypassed(bidi_session, inline, new_tab):
    url = inline(CSP_HASH_HTML)

    await bidi_session.browsing_context.set_bypass_CSP(
        contexts=[new_tab["context"]],
        bypass=True
    )

    await bidi_session.browsing_context.navigate(
        context=new_tab["context"],
        url=url,
        wait="complete"
    )

    result = await bidi_session.script.evaluate(
        expression="window.scriptWithWrongHash",
        target=ContextTarget(new_tab["context"]),
        await_promise=False,
    )
    assert result["value"] is True


async def test_bypass_csp_external_script_blocked(bidi_session, inline, new_tab):
    url = inline(CSP_EXTERNAL_SCRIPT_HTML)

    await bidi_session.browsing_context.navigate(
        context=new_tab["context"],
        url=url,
        wait="complete"
    )

    result = await bidi_session.script.evaluate(
        expression="window.externalScriptExecuted",
        target=ContextTarget(new_tab["context"]),
        await_promise=False,
    )
    assert result["type"] == "undefined"


async def test_bypass_csp_external_script_bypassed(bidi_session, inline, new_tab):
    url = inline(CSP_EXTERNAL_SCRIPT_HTML)

    await bidi_session.browsing_context.set_bypass_CSP(
        contexts=[new_tab["context"]],
        bypass=True
    )

    await bidi_session.browsing_context.navigate(
        context=new_tab["context"],
        url=url,
        wait="complete"
    )

    result = await bidi_session.script.evaluate(
        expression="window.externalScriptExecuted",
        target=ContextTarget(new_tab["context"]),
        await_promise=False,
    )
    assert result["value"] is True


CSP_INLINE_STYLE_HTML = """
<!DOCTYPE html>
<html>
<head>
<meta http-equiv="Content-Security-Policy" content="style-src 'none'">
<title>CSP Inline Style Test</title>
<style>
body { background-color: red; }
</style>
</head>
<body>
<div id="test" style="color: blue;">Test</div>
</body>
</html>
"""


async def test_bypass_csp_inline_style_blocked(bidi_session, inline, new_tab):
    url = inline(CSP_INLINE_STYLE_HTML)

    await bidi_session.browsing_context.navigate(
        context=new_tab["context"],
        url=url,
        wait="complete"
    )

    # Check that inline style is blocked
    result = await bidi_session.script.evaluate(
        expression="getComputedStyle(document.body).backgroundColor",
        target=ContextTarget(new_tab["context"]),
        await_promise=False,
    )
    # Should not be red if style was blocked
    assert result["value"] != "rgb(255, 0, 0)"


async def test_bypass_csp_inline_style_bypassed(bidi_session, inline, new_tab):
    url = inline(CSP_INLINE_STYLE_HTML)

    await bidi_session.browsing_context.set_bypass_CSP(
        contexts=[new_tab["context"]],
        bypass=True
    )

    await bidi_session.browsing_context.navigate(
        context=new_tab["context"],
        url=url,
        wait="complete"
    )

    # Check that inline style is allowed
    result = await bidi_session.script.evaluate(
        expression="getComputedStyle(document.body).backgroundColor",
        target=ContextTarget(new_tab["context"]),
        await_promise=False,
    )
    # Should be red if style was applied
    assert result["value"] == "rgb(255, 0, 0)"


CSP_FRAME_ANCESTORS_HTML = """
<!DOCTYPE html>
<html>
<head>
<meta http-equiv="Content-Security-Policy" content="frame-ancestors 'none'">
<title>CSP Frame Ancestors Test</title>
</head>
<body>
<div id="loaded">Content loaded</div>
</body>
</html>
"""


async def test_bypass_csp_frame_ancestors_bypassed(bidi_session, inline, new_tab):
    await bidi_session.browsing_context.set_bypass_CSP(
        contexts=[new_tab["context"]],
        bypass=True
    )

    frame_url = inline(CSP_FRAME_ANCESTORS_HTML)

    parent_html = f"""
    <!DOCTYPE html>
    <html>
    <body>
    <iframe id="test-frame" src="{frame_url}"></iframe>
    <script>
    window.frameLoaded = false;
    document.getElementById('test-frame').onload = function() {{
      try {{
        const frameDoc = this.contentDocument || this.contentWindow.document;
        if (frameDoc && frameDoc.getElementById('loaded')) {{
          window.frameLoaded = true;
        }}
      }} catch (e) {{
        window.frameLoaded = false;
      }}
    }};
    </script>
    </body>
    </html>
    """

    url = inline(parent_html)

    await bidi_session.browsing_context.navigate(
        context=new_tab["context"],
        url=url,
        wait="complete"
    )

    # Wait for iframe to load
    await bidi_session.script.evaluate(
        expression="new Promise(resolve => setTimeout(resolve, 500))",
        target=ContextTarget(new_tab["context"]),
        await_promise=True,
    )

    result = await bidi_session.script.evaluate(
        expression="window.frameLoaded",
        target=ContextTarget(new_tab["context"]),
        await_promise=False,
    )
    # Frame should be allowed
    assert result["value"] is True


CSP_IMG_SRC_HTML = """
<!DOCTYPE html>
<html>
<head>
<meta http-equiv="Content-Security-Policy" content="img-src 'none'">
<title>CSP img-src Test</title>
</head>
<body>
<img id="test-img" src="data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7" />
<script>
window.imageLoaded = false;
document.getElementById('test-img').onload = function() {
  window.imageLoaded = true;
};
document.getElementById('test-img').onerror = function() {
  window.imageLoaded = false;
};
</script>
</body>
</html>
"""


async def test_bypass_csp_img_src_blocked(bidi_session, inline, new_tab):
    url = inline(CSP_IMG_SRC_HTML)

    await bidi_session.browsing_context.navigate(
        context=new_tab["context"],
        url=url,
        wait="complete"
    )

    # Wait for image load attempt
    await bidi_session.script.evaluate(
        expression="new Promise(resolve => setTimeout(resolve, 200))",
        target=ContextTarget(new_tab["context"]),
        await_promise=True,
    )

    result = await bidi_session.script.evaluate(
        expression="window.imageLoaded",
        target=ContextTarget(new_tab["context"]),
        await_promise=False,
    )
    assert result["value"] is False


async def test_bypass_csp_img_src_bypassed(bidi_session, inline, new_tab):
    url = inline(CSP_IMG_SRC_HTML)

    await bidi_session.browsing_context.set_bypass_CSP(
        contexts=[new_tab["context"]],
        bypass=True
    )

    await bidi_session.browsing_context.navigate(
        context=new_tab["context"],
        url=url,
        wait="complete"
    )

    # Wait for image to load
    await bidi_session.script.evaluate(
        expression="new Promise(resolve => setTimeout(resolve, 200))",
        target=ContextTarget(new_tab["context"]),
        await_promise=True,
    )

    result = await bidi_session.script.evaluate(
        expression="window.imageLoaded",
        target=ContextTarget(new_tab["context"]),
        await_promise=False,
    )
    assert result["value"] is True


CSP_CHILD_IFRAME_HTML = """
<!DOCTYPE html>
<html>
<head>
<meta http-equiv="Content-Security-Policy" content="script-src 'unsafe-inline'; child-src 'none'">
<title>CSP child-src Test</title>
</head>
<body>
<script>
window.iframeLoaded = false;
window.iframeBlocked = false;
const iframe = document.createElement('iframe');
iframe.src = 'data:text/html,<html><body>Iframe Content</body></html>';
iframe.onload = function() {
  window.iframeLoaded = true;
};
iframe.onerror = function() {
  window.iframeBlocked = true;
};
document.addEventListener('securitypolicyviolation', function(e) {
  if (e.violatedDirective.startsWith('child-src') || e.violatedDirective.startsWith('frame-src')) {
    window.iframeBlocked = true;
  }
});
document.body.appendChild(iframe);
</script>
</body>
</html>
"""


async def test_bypass_csp_child_src_blocked(bidi_session, inline, new_tab):
    url = inline(CSP_CHILD_IFRAME_HTML)

    await bidi_session.browsing_context.navigate(
        context=new_tab["context"],
        url=url,
        wait="complete"
    )

    # Wait for iframe load attempt
    await bidi_session.script.evaluate(
        expression="new Promise(resolve => setTimeout(resolve, 200))",
        target=ContextTarget(new_tab["context"]),
        await_promise=True,
    )

    result_blocked = await bidi_session.script.evaluate(
        expression="window.iframeBlocked",
        target=ContextTarget(new_tab["context"]),
        await_promise=False,
    )
    assert result_blocked["value"] is True


async def test_bypass_csp_child_src_bypassed(bidi_session, inline, new_tab):
    url = inline(CSP_CHILD_IFRAME_HTML)

    await bidi_session.browsing_context.set_bypass_CSP(
        contexts=[new_tab["context"]],
        bypass=True
    )

    await bidi_session.browsing_context.navigate(
        context=new_tab["context"],
        url=url,
        wait="complete"
    )

    # Wait for iframe to load
    await bidi_session.script.evaluate(
        expression="new Promise(resolve => setTimeout(resolve, 200))",
        target=ContextTarget(new_tab["context"]),
        await_promise=True,
    )

    result_loaded = await bidi_session.script.evaluate(
        expression="window.iframeLoaded",
        target=ContextTarget(new_tab["context"]),
        await_promise=False,
    )
    assert result_loaded["value"] is True

    result_blocked = await bidi_session.script.evaluate(
        expression="window.iframeBlocked",
        target=ContextTarget(new_tab["context"]),
        await_promise=False,
    )
    assert result_blocked["value"] is False
