"""Checks for the findings of the security audit over the whole tree.

The audit read every module against one question each: can a secret leave,
can untrusted input steer a request, can one caller spend the box. What it
found is here, each entry putting the original defect back so the test that
is supposed to notice has to notice.

See tools/checks/__init__.py for the shape of an entry.
"""

from __future__ import annotations

Edit = tuple[str, str, str]

CHECKS: list[tuple[str, list[Edit], str]] = [
    # --- a secret leaving on a redirect ------------------------------------
    (
        # urllib copies ordinary headers onto a redirect, to whichever host
        # the Location names, over plain http if it says so. ghsa_client had
        # been fixed for the GitHub token; the NVD key had not.
        "the NVD API key follows a redirect to any host",
        [("modules/nvd_client.py",
          '        req.add_unredirected_header("apiKey", key)',
          '        req.add_header("apiKey", key)')],
        "test_nvd_client",
    ),

    # --- untrusted input steering a request --------------------------------
    (
        # `\w` in a str pattern is Unicode-aware, and a reference URL is
        # whatever the publisher wrote. `github.com/aѕome/repo` with a
        # Cyrillic s ranked beside the real repository, and asking GitHub
        # about it raised UnicodeEncodeError -- a ValueError, which nothing
        # between there and /api/v1/repos caught, so the board 500ed and was
        # never written.
        "a non-ASCII repository name reaches the GitHub lookup",
        [("modules/repos.py",
          r'    r"(?P<owner>[A-Za-z0-9][A-Za-z0-9._-]*)/"' + "\n"
          r'    r"(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*?)(?:\.git)?"',
          r'    r"(?P<owner>[A-Za-z0-9][\w.-]*)/"' + "\n"
          r'    r"(?P<name>[A-Za-z0-9][\w.-]*?)(?:\.git)?"')],
        "test_repos",
    ),
    (
        "one repository name can sink a whole board",
        [("modules/ghsa_client.py",
          "    except (GhsaError, ValueError) as e:",
          "    except GhsaError as e:")],
        "test_ghsa_client",
    ),

    # --- one caller spending the box ---------------------------------------
    (
        # published / affects / severity are applied in Python, after a row
        # is read and inflated, so a filter that matches nothing walks the
        # whole ecosystem. npm is over 200,000 records and the index is read
        # newest first, so `published: 1970-01-01..1970-12-31` guarantees it.
        "one OSV query can walk and inflate a whole ecosystem",
        [("modules/osv_client.py",
          "                if not budget.spend():\n"
          "                    return out\n",
          "")],
        "test_osv_client",
    ),
    (
        "a walk that was cut short is handed over as a complete answer",
        [("modules/search_service.py",
          '                if budget.truncated:\n'
          '                    warnings.append(_osv_truncated("OSV"))\n',
          "")],
        "test_search_service",
    ),
    (
        # The view approves a request on categories x advisories, which is
        # what it plans to spend. A retry spends too, and the retryable
        # failure is the one an advisory's own text can provoke: a model
        # answering in prose returns no JSON object. With eight keys that
        # turned an approved 500 calls into 4,000.
        "the AI cost cap counts planned calls rather than spent ones",
        [("modules/ai_classifier.py",
          "        if budget is not None and not budget.take():",
          "        if False:")],
        "test_ai_classifier",
    ),
    (
        "each category gets the whole request's AI budget again",
        [("modules/ai_classifier.py",
          "            classify_many(cfg, todo, category, on_result=_persist,\n"
          "                          budget=budget))",
          "            classify_many(cfg, todo, category, on_result=_persist,\n"
          "                          budget=CallBudget(config.MAX_AI_CALLS_PER_REQUEST)))")],
        "test_ai_classifier",
    ),
    (
        # read() with no argument buffers whatever arrives, on each of eight
        # worker threads, so the ceiling on this process's memory was the
        # upstream's to choose.
        "an upstream chooses how much memory a response takes",
        [("modules/nvd_client.py",
          '            return http_retry.read_capped(resp, what="NVD response")',
          "            return resp.read()")],
        "test_http_retry",
    ),

    # --- the session cookie and what carries it ----------------------------
    (
        # The function sees a plain http scheme on Vercel, which serves
        # HTTPS only, so the flag waited on the operator setting a variable.
        "the session cookie loses Secure on a platform that serves only HTTPS",
        [("app.py",
          "        if security.tls_terminated_by_platform():\n"
          "            return True\n",
          "")],
        "test_app",
    ),
    (
        "a TLS deployment never announces HSTS",
        [("app.py",
          '            response.headers.setdefault(\n'
          '                "Strict-Transport-Security", "max-age=31536000; includeSubDomains")',
          "            pass")],
        "test_app",
    ),
    (
        # The platform adds its own at the edge, after this response has
        # left, so setdefault cannot see it: sending one here replaced two
        # years with preload by one year without.
        "the app overrides a stronger HSTS header the platform sends",
        [("app.py",
          "        if _secure_cookies() and not security.on_vercel():",
          "        if _secure_cookies():")],
        "test_app",
    ),
    (
        # There is no proxy to configure there and no peer address to see:
        # every request arrives from the platform, so one stranger's ten
        # wrong passwords answered 429 to everybody's sign-in.
        "a whole deployment shares one rate-limit bucket",
        [("modules/security.py",
          '    if forwarded_for and (env_flag("VULNSIGHT_TRUST_PROXY", False) or on_vercel()):',
          '    if forwarded_for and env_flag("VULNSIGHT_TRUST_PROXY", False):')],
        "test_security",
    ),
    (
        "publishing the development server past loopback says nothing",
        [("modules/security.py",
          "    if is_loopback_bind(host):\n        return \"\"\n    return (\n"
          '        f"WARNING: serving on {host}, past loopback, with Werkzeug\'s "',
          "    if True:\n        return \"\"\n    return (\n"
          '        f"WARNING: serving on {host}, past loopback, with Werkzeug\'s "')],
        "test_security",
    ),

    # --- stored keys -------------------------------------------------------
    (
        # The AEAD binds a ciphertext to its provider, which is one row's
        # worth short: two keys of one provider share a context, so swapping
        # their blobs decrypts cleanly and each row's fingerprint -- what
        # cooldowns and `ai key remove` are keyed on -- names the other key.
        "a key served under a fingerprint that is not its own",
        [("modules/ai_store.py",
          "            if crypto.key_fingerprint(token) != fingerprint:",
          "            if False:")],
        "test_ai_store",
    ),

    # --- what the browser keeps --------------------------------------------
    (
        # /login takes any account's credentials and returns to next_url, so
        # the restore ran for whoever signed in, with a toast calling the
        # query theirs.
        "a second account is handed the query the first one was running",
        # pendingQueryKey leaves main.ts's import with its last use, or
        # ESLint refuses the revert for an unused name before the suite
        # ever runs.
        [("frontend/src/dom.ts",
          "      sessionStorage.setItem(pendingQueryKey(scope), JSON.stringify(pendingQuery));",
          "      sessionStorage.setItem(LEGACY_PENDING_QUERY_KEY, JSON.stringify(pendingQuery));"),
         ("frontend/src/main.ts",
          "  pendingQueryKey, redirectToSignIn,",
          "  redirectToSignIn,"),
         ("frontend/src/main.ts",
          "const PENDING_QUERY_KEY = pendingQueryKey(BOOT.HISTORY_SCOPE);",
          "const PENDING_QUERY_KEY = LEGACY_PENDING_QUERY_KEY;")],
        "test_frontend_unit",
    ),

    # --- what an anonymous caller can learn ---------------------------------
    (
        # Flask answers OPTIONS itself, with an `Allow` header built from
        # the route table. Waved past the guard, a registered path answered
        # 200 with its methods and an unregistered one answered 404, and
        # the pair is an oracle: a sweep with no credentials recovered the
        # whole table, POST /api/jobs and the OpenAPI routes included.
        "OPTIONS is waved past the guard and advertises the route table",
        [("app.py",
          "        g.user = None\n",
          "        g.user = None\n"
          '        if request.method == "OPTIONS":\n'
          "            return None\n")],
        "test_app",
    ),

    (
        # /api/docs answered a browser with a redirect while an
        # unregistered path under /api/ answered a JSON 401, so the pair
        # still said which of the two exists after OPTIONS was closed.
        "the refusal shape is chosen per endpoint and says which paths exist",
        [("app.py",
          '        if request.path.startswith("/api/") and not _prefers_html():',
          "        if _is_api_request():")],
        "test_app",
    ),

    # --- what a burst can buy -----------------------------------------------
    (
        # Peek, then scrypt, then record: everything already inside the
        # password check when the budget ran out still finished, so
        # arriving together bought extra guesses. Measured on the live
        # deployment: one failure plus twenty at once were all evaluated.
        "the sign-in budget is peeked before the password and recorded after",
        [("app.py",
          "        if limiter is not None and not limiter.allow(key):\n"
          '            return _form("Too many failed sign-in attempts. '
          'Wait a few minutes and try again.",',
          "        if limiter is not None and limiter.exhausted(key):\n"
          '            return _form("Too many failed sign-in attempts. '
          'Wait a few minutes and try again.",'),
         ("app.py",
          "            # One message for unknown email and wrong password: telling them\n"
          "            # apart tells an attacker which accounts exist. The hit stays.\n"
          '            return _form("Incorrect email or password.", 401, email)\n'
          "        if limiter is not None:\n"
          "            limiter.refund(key)\n",
          "            if limiter is not None:\n"
          "                limiter.allow(key)\n"
          "            # One message for unknown email and wrong password: telling them\n"
          "            # apart tells an attacker which accounts exist.\n"
          '            return _form("Incorrect email or password.", 401, email)\n')],
        "test_app",
    ),

    # --- what one account can do to another --------------------------------
    (
        # Accounts here are peers with no roles, which licenses spending the
        # AI budget and not ending a colleague's running script. Deleting
        # goes further: it erases the record that the token existed, which
        # is the whole reason a revoked row is kept, and the password it
        # asks for is the acting person's, so it answers a borrowed browser
        # and not a second account.
        "one account can revoke and delete another account's API tokens",
        [("modules/accounts.py",
          '    where, params = "", (token_id,)\n'
          "    if owner is not None:\n"
          "        where, params = _OWNED_BY, (token_id, owner.id)\n"
          "    with db.autocommit() as conn:\n"
          "        cur = conn.execute(\n"
          '            "UPDATE api_tokens SET revoked_at = now() "',
          '    where, params = "", (token_id,)\n'
          "    with db.autocommit() as conn:\n"
          "        cur = conn.execute(\n"
          '            "UPDATE api_tokens SET revoked_at = now() "'),
         ("modules/accounts.py",
          '    where, params = "", (token_id,)\n'
          "    if owner is not None:\n"
          "        where, params = _OWNED_BY, (token_id, owner.id)\n"
          "    with db.autocommit() as conn:\n"
          '        cur = conn.execute("DELETE FROM api_tokens WHERE id = %s" + where, params)',
          '    where, params = "", (token_id,)\n'
          "    with db.autocommit() as conn:\n"
          '        cur = conn.execute("DELETE FROM api_tokens WHERE id = %s" + where, params)')],
        "test_accounts",
    ),
    (
        "the dialog offers actions on a token the server will refuse",
        [("frontend/src/tokens.ts",
          "  const mine = token.mine !== false;",
          "  const mine = true;")],
        "test_frontend_unit",
    ),

    # --- what ships, and what must not -------------------------------------
    (
        # `docker compose config` prints the resolved configuration, which
        # is the first thing anyone pastes into a bug report. Naming the
        # DSN in `environment:` interpolated the operator's own into the
        # compose file, adding a second copy of a credential the command
        # already prints out of .env.
        "the compose file interpolates the operator's DSN into itself",
        [("docker-compose.yml",
          "      GH_TOKEN: ${GH_TOKEN:-}",
          "      DATABASE_URL: ${DATABASE_URL:-postgresql://vulnsight:"
          "${POSTGRES_PASSWORD:-vulnsight}@db:5432/vulnsight}\n"
          "      GH_TOKEN: ${GH_TOKEN:-}")],
        "test_deployment",
    ),
    (
        "a bare container quietly looks for a database called db",
        [("docker-entrypoint.sh",
          'if [ -z "${DATABASE_URL:-}" ] && [ -n "${COMPOSE_DB:-}" ]; then',
          'if [ -z "${DATABASE_URL:-}" ]; then')],
        "test_deployment",
    ),
    (
        # A tag is mutable: the same name resolves to different bytes over
        # time, so two builds from one commit are not the same image and a
        # re-pushed upstream tag arrives without a word.
        "the base image goes back to a mutable tag",
        [("Dockerfile",
          "FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64",
          "FROM python:3.12-slim-bookworm")],
        "test_deployment",
    ),
    (
        # docker-compose.yml tells the operator to run
        # `gh auth token > .gh_token`, which leaves a live PAT in the working
        # directory of a repository that pushes to a public fork.
        "the file the operator is told to put a GitHub token in is committable",
        [(".gitignore", "\n.gh_token\n*.token", "")],
        "test_deployment",
    ),
    (
        # The pip install layer is keyed on requirements.txt, so a Werkzeug
        # or Jinja2 security release changed nothing in it and the cached
        # layer shipped the old wheel. Those two are the request parser and
        # the template engine.
        "the libraries on the request path float again",
        [("requirements.txt", "\nWerkzeug==3.1.9", "")],
        "test_deployment",
    ),
    (
        "the production HTTP server is pinned where no tool looks",
        [("Dockerfile",
          "COPY requirements.txt requirements-server.txt ./\n"
          "RUN pip install --no-cache-dir -r requirements.txt -r requirements-server.txt",
          "COPY requirements.txt .\n"
          'RUN pip install --no-cache-dir -r requirements.txt "gunicorn==23.0.0"')],
        "test_deployment",
    ),
]
