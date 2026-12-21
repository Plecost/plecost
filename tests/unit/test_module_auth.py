import pytest
import respx
import httpx
from plecost.engine.context import ScanContext
from plecost.engine.http_client import PlecostHTTPClient
from plecost.models import ScanOptions
from plecost.modules.auth import AuthModule


@pytest.fixture
def ctx_with_creds():
    ctx = ScanContext(ScanOptions(url="https://example.com", credentials=("admin", "secret")))
    ctx.is_wordpress = True
    return ctx


@pytest.fixture
def ctx_no_creds():
    ctx = ScanContext(ScanOptions(url="https://example.com"))
    ctx.is_wordpress = True
    return ctx


@pytest.mark.asyncio
async def test_skips_if_no_credentials(ctx_no_creds):
    async with respx.mock:
        async with PlecostHTTPClient(ctx_no_creds.opts) as http:
            await AuthModule().run(ctx_no_creds, http)
    assert not any(f.module == "auth" for f in ctx_no_creds.findings)


@pytest.mark.asyncio
async def test_detects_open_registration(ctx_with_creds):
    async with respx.mock:
        # Register more specific routes first
        respx.route(url__regex=r".*wp-login\.php\?action=register.*").mock(
            return_value=httpx.Response(200, text='<form id="registerform"><input name="user_email"/></form>')
        )
        respx.post("https://example.com/wp-login.php").mock(
            return_value=httpx.Response(302, headers={"location": "/wp-admin/"})
        )
        respx.get("https://example.com/wp-admin/").mock(
            return_value=httpx.Response(200, text="<html>Dashboard</html>")
        )
        respx.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        async with PlecostHTTPClient(ctx_with_creds.opts) as http:
            await AuthModule().run(ctx_with_creds, http)
    # Auth module should have run without crashing
    assert any(f.id == "PC-AUTH-002" for f in ctx_with_creds.findings)


_LOGIN_FAILED_HTML = """<!DOCTYPE html>
<html lang="en-US"><head><title>Log In &lsaquo; Site &#8212; WordPress</title></head>
<body class="login login-action-login wp-core-ui">
<div id="login"><div id="login_error"><strong>Error:</strong> The password you entered for the username <strong>admin</strong> is incorrect.</div>
<form name="loginform" id="loginform" action="https://example.com/wp-login.php" method="post">
<input type="text" name="log" id="user_login" value="admin" />
<input type="password" name="pwd" id="user_pass" value="" />
<input type="submit" name="wp-submit" id="wp-submit" value="Log In" />
<input type="hidden" name="redirect_to" value="https://example.com/wp-admin/" />
<input type="hidden" name="testcookie" value="1" />
</form><p id="backtoblog"><a href="https://example.com/">&larr; Go to Site</a></p></div></body></html>"""

_REGISTER_OPEN_HTML = """<!DOCTYPE html><html><body class="login login-action-register">
<div id="login"><form name="registerform" id="registerform" action="https://example.com/wp-login.php?action=register" method="post">
<input type="text" name="user_login" id="user_login" value="" />
<input type="email" name="user_email" id="user_email" value="" />
<input type="submit" name="wp-submit" id="wp-submit" value="Register" /></form></div></body></html>"""


async def _run(ctx, *, login, register):
    async with respx.mock:
        respx.post("https://example.com/wp-login.php").mock(return_value=login)
        respx.get(url__regex=r"https://example\.com/wp-login\.php\?action=register.*").mock(
            return_value=register
        )
        respx.get(url__regex=r"https://example\.com/wp-login\.php\?registration=disabled").mock(
            return_value=httpx.Response(200, text=_LOGIN_FAILED_HTML)
        )
        respx.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        async with PlecostHTTPClient(ctx.opts) as http:
            await AuthModule().run(ctx, http)
    return {f.id for f in ctx.findings}


async def test_auth_001_failed_login_page_is_not_success(ctx_with_creds):
    ids = await _run(
        ctx_with_creds,
        login=httpx.Response(200, text=_LOGIN_FAILED_HTML),
        register=httpx.Response(404),
    )
    assert "PC-AUTH-001" not in ids


async def test_auth_001_real_login_detected(ctx_with_creds):
    ids = await _run(
        ctx_with_creds,
        login=httpx.Response(
            302,
            headers=[
                ("location", "https://example.com/wp-admin/"),
                ("set-cookie", "wordpress_logged_in_abc=admin%7C123; path=/; HttpOnly"),
            ],
        ),
        register=httpx.Response(404),
    )
    assert "PC-AUTH-001" in ids


async def test_auth_001_redirect_to_login_is_not_success(ctx_with_creds):
    ids = await _run(
        ctx_with_creds,
        login=httpx.Response(302, headers={"location": "https://example.com/wp-login.php?loggedout=true"}),
        register=httpx.Response(404),
    )
    assert "PC-AUTH-001" not in ids


@pytest.mark.parametrize("follow", [True, False])
async def test_auth_002_closed_registration_is_not_open(follow):
    ctx = ScanContext(ScanOptions(
        url="https://example.com", credentials=("admin", "secret"), follow_redirects=follow,
    ))
    ctx.is_wordpress = True
    ids = await _run(
        ctx,
        login=httpx.Response(200, text=_LOGIN_FAILED_HTML),
        register=httpx.Response(
            302, headers={"location": "https://example.com/wp-login.php?registration=disabled"}
        ),
    )
    assert "PC-AUTH-002" not in ids


async def test_auth_002_open_registration_detected(ctx_with_creds):
    ids = await _run(
        ctx_with_creds,
        login=httpx.Response(200, text=_LOGIN_FAILED_HTML),
        register=httpx.Response(200, text=_REGISTER_OPEN_HTML),
    )
    assert "PC-AUTH-002" in ids
