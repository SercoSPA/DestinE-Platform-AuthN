# Changelog

All notable changes to this project will be documented in this file.

This changelog should be updated with every pull request with some information about what has been changed. These changes can be added under a temporary title 'pre-release'.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Each release can have sections: "Added", "Changed", "Deprecated", "Removed", "Fixed" and "Security".

# [1.3.2] - 21-12-2026

## security

- verify tokens against the configured issuer and client (azp) instead of the token's own issuer, restrict to RS256, require https and timeouts for key discovery
- raise AuthenticationError when token verification fails instead of returning a token with decoded=None
- create ~/.netrc and ~/.polytopeapirc with owner-only permissions from the start, and tighten looser existing ones
- match the exact .netrc machine name and refuse tokens containing whitespace
- CI exposes DESP credentials only to the live authentication steps
- security reports are gitignored and kept local

## added

- security.yml (Semgrep, Checkov, pip-audit) called from CI, and monthly security scan workflow (Semgrep only, no ZAP baseline)

## changed

- CI also runs on push to main and gates the release in cd.yml
- cd.yml sets empty top-level permissions and passes DESP secrets to the CI run
- changelog check runs on pull requests only
- group pip Dependabot updates
- update pre-commit hook versions (ruff kept at v0.6.4)
- ignore scan-raw/, .env.* and coverage output in .gitignore
- bump git checkout version from 6 to 7
- bump version action-gh-release to v3
- bump tarides/changelog-check-action from v3 to v5

# [1.3.1] - 27-04-2026

## fix

- Use 'joserfc' library instead of deprecated 'authlib.jose'

## added

- badges and banner to readme including test status

# [1.3.0] - 20-03-2026

## added

- config_path input to get_token allows users to easily authenticate against custom services

## fixed

- service option in CLI is now --service instead of --SERVICE
- clarify configuration parameter priority between cli, environment variables and configuration files

# [1.2.1] - 18-03-2026

## fixed

- correct version number exposed with the '__version__' attribute of the package

# [1.2.0] - 05-03-2026

## added

- Automatically write to ~/.polytopeapirc when authenticating with Polytope

# [1.1.1] - 04-03-2026

## added

- OTP testing and config precendence
- test_cli.py and test_get_token.py to cover core API and CLI functionality
- test_token_ops to test token exchange and JWT verification

## changed

- Simplify tests to remove unnecessary mocking and focus on core functionality
- Make 'print' and 'write_netrc' options mutually exclusive for CLI
- Username and OTP are no longer masked inputs

## removed

- test_exceptions

# [1.1.0] - 20-01-2026

## added

- authentication for data lake HDA
- authentication for Polytope

## changed

- renamed api.py to get_token.py
- renamed auth.py to cli.py
- refactored service configuration system to use YAML files instead of Python dictionaries
- service configurations now stored in `destinepyauth/configs/` directory
- improved configuration priority: CLI args → env vars → user config files → service defaults

## fix

- add small leeway (30s) for token verification to avoid errors about token being issued in the future

# [1.0.0] - 05-01-2026

## added

- 2FA support: users will be prompted to enter OTP if 2FA is enabled
- instructions for adding a new service

# [0.2.3] - 12-12-2025

## security

- avoid accidentally printing token when write_netrc=True or using CLI

# [0.2.2] - 11-12-2025

## added

- automatic version update and github release with git tagging

# [0.2.1] - 10-12-2025

## added

- CD to publish to PyPI

## changed

- changed repository visibility to public
- remove unnecessary dependencies and classifiers from pyproject.toml

# [0.2.0] - 10-12-2025

## added

- test authentication in CI

## security

- prompt for credentials ONLY
- dependabot to check vulenrabilities
- detect secrets in pre-commit

## removed

- API parameters username, password

# [0.1.0] - 10-12-2025

### added

- Generate access tokens for DESP using CLI or the function "get_tokens"
- Github actions workflow to install, check linter errors, run tests on pull request
