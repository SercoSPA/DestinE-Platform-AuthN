"""Authentication service for DESP OAuth2 flows."""

import getpass
import json
import logging
import os
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from typing import Tuple, Optional, Dict, Any
from dataclasses import dataclass

import requests
from lxml import html
from lxml.etree import ParserError

from joserfc import jwt as joserfc_jwt
from joserfc.jwk import KeySet

from destinepyauth.configs import BaseConfig
from destinepyauth.exceptions import AuthenticationError, handle_http_errors

logger = logging.getLogger(__name__)

_TOKEN_ENDPOINT_SUFFIX = "/protocol/openid-connect/token"
_ALLOWED_ALGORITHMS = ["RS256"]


def _write_private_file(path: Path, content: str) -> None:
    """Write a file readable only by its owner, with no window where it is readable by others."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    path.chmod(0o600)  # an existing file keeps its old mode on open
    with os.fdopen(fd, "w") as f:
        f.write(content)


@dataclass
class TokenResult:
    """Result of an authentication operation."""

    access_token: str
    """The access token string."""

    refresh_token: Optional[str] = None
    """The refresh token string (if available)."""

    decoded: Optional[Dict[str, Any]] = None
    """Decoded token payload (if verification succeeded)."""

    def __str__(self) -> str:
        return self.access_token


class AuthenticationService:
    """Service for handling DESP OAuth2 authentication flows."""

    def __init__(
        self,
        config: BaseConfig,
        service_name: Optional[str] = None,
        netrc_host: Optional[str] = None,
    ) -> None:
        """
        Initialize the authentication service.

        Args:
            config: Configuration containing IAM URL, realm, client, credentials, scope, and exchange_config.
            service_name: Name of the target service.
            netrc_host: Hostname for .netrc entry. If None, extracted from redirect_uri.
        """
        self.config = config
        self.service_name = service_name
        self.scope = config.scope
        self.exchange_config = config.exchange_config
        self.decoded_token: Optional[Dict[str, Any]] = None
        self.session = requests.Session()
        self.jwks_uri: Optional[str] = None
        self.netrc_host = netrc_host
        if not self.netrc_host and config.iam_redirect_uri:
            self.netrc_host = urlparse(config.iam_redirect_uri).netloc

        logger.debug("Configuration loaded:")
        logger.debug(f"  IAM URL: {self.config.iam_url}")
        logger.debug(f"  IAM Realm: {self.config.iam_realm}")
        logger.debug(f"  IAM Client: {self.config.iam_client}")
        logger.debug(f"  Service Name: {self.service_name}")
        logger.debug(f"  Redirect URI: {self.config.iam_redirect_uri}")
        logger.debug(f"  Scope: {self.scope}")
        logger.debug(f"  Netrc Host: {self.netrc_host}")

        if self.exchange_config:
            logger.debug("Exchange config loaded")

    def _get_credentials(self) -> Tuple[str, str]:
        """
        Retrieve user credentials from config or interactive prompt.

        The password uses masked input (getpass) when prompted
        to prevent credentials from appearing in terminal logs or recordings.

        Returns:
            Tuple of (username, password).
        """
        user = self.config.user if self.config.user else input("Username: ")
        password = self.config.password if self.config.password else getpass.getpass("Password: ")
        return user, password

    def _get_otp(self) -> str:
        """
        Retrieve user OTP from interactive prompt.

        Returns:
            String of OTP.
        """
        otp_code = input("OTP: ")
        return otp_code

    @handle_http_errors("Failed to get login page")
    def _get_auth_url_action(self) -> str:
        """Fetch the login page and extract the form action URL."""
        auth_endpoint = f"{self.config.iam_url}/realms/{self.config.iam_realm}/protocol/openid-connect/auth"
        params: Dict[str, str] = {
            "client_id": self.config.iam_client,
            "redirect_uri": self.config.iam_redirect_uri,
            "scope": self.scope,
            "response_type": "code",
        }

        response = self.session.get(url=auth_endpoint, params=params, timeout=10)
        response.raise_for_status()

        try:
            tree = html.fromstring(response.content.decode())
            forms = tree.forms
            if not forms:
                raise AuthenticationError("No login form found in response")
            return str(forms[0].action)
        except (ParserError, AttributeError) as e:
            raise AuthenticationError(f"Failed to parse login page: {e}")

    @handle_http_errors("Failed to submit credentials")
    def _perform_login(self, auth_url_action: str, user: str, passw: str) -> requests.Response:
        """Submit user credentials to the login form."""
        return self.session.post(
            auth_url_action,
            data={"username": user, "password": passw},
            allow_redirects=False,
            timeout=10,
        )

    def _extract_otp_action(self, login_response: requests.Response) -> str:
        """Extract the OTP form action URL from a 2FA challenge page."""
        try:
            tree = html.fromstring(login_response.content.decode())
            forms = tree.forms
            if not forms:
                raise AuthenticationError("No OTP form found in response")
            return str(forms[0].action)
        except AuthenticationError:
            raise
        except (ParserError, AttributeError) as e:
            raise AuthenticationError(f"Failed to parse OTP page: {e}")

    @handle_http_errors("Failed to submit OTP")
    def _submit_otp(self, otp_action_url: str, otp_code: str) -> requests.Response:
        """Submit an OTP code to the IdP OTP form."""
        # Match the example flow: urlencoded payload with "otp" and "login" fields.
        return self.session.post(
            otp_action_url,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            data={"otp": otp_code, "login": "Sign In"},
            allow_redirects=False,
            timeout=10,
        )

    def _extract_auth_code(self, login_response: requests.Response) -> str:
        """Extract the authorization code from the login response redirect."""
        location = login_response.headers.get("Location", "")
        parsed = parse_qs(urlparse(location).query)

        if "error" in parsed:
            error = parsed.get("error", ["unknown"])[0]
            desc = parsed.get("error_description", [""])[0]
            raise AuthenticationError(f"Authentication error: {error}. {desc}")

        if "code" not in parsed:
            raise AuthenticationError("Authorization code not found in redirect")

        return parsed["code"][0]

    @handle_http_errors("Failed to exchange code for token")
    def _exchange_code_for_token(self, auth_code: str) -> Dict[str, Any]:
        """Exchange the authorization code for access and refresh tokens."""
        token_endpoint = f"{self.config.iam_url}/realms/{self.config.iam_realm}/protocol/openid-connect/token"

        response = self.session.post(
            token_endpoint,
            data={
                "client_id": self.config.iam_client,
                "redirect_uri": self.config.iam_redirect_uri,
                "code": auth_code,
                "grant_type": "authorization_code",
                "scope": "",
            },
            timeout=10,
        )

        if response.status_code != 200:
            try:
                error_data: Dict[str, Any] = response.json()
                error_msg = error_data.get("error_description", error_data.get("error", "Unknown"))
            except Exception:
                error_msg = response.text[:100]
            raise AuthenticationError(f"Token exchange failed: {error_msg}")

        data: Dict[str, Any] = response.json()

        if "access_token" not in data and "refresh_token" not in data:
            raise AuthenticationError("No token in response")

        return data

    def _write_netrc(self, token: str, netrc_path: Optional[Path] = None) -> None:
        """Write or update credentials in .netrc file."""
        if not self.netrc_host:
            raise AuthenticationError("Cannot write to .netrc: no host configured")
        if not token or any(c.isspace() for c in token):
            raise AuthenticationError("Cannot write to .netrc: token is empty or contains whitespace")

        netrc_path = netrc_path or Path.home() / ".netrc"

        existing_lines: list[str] = []
        if netrc_path.exists():
            existing_lines = netrc_path.read_text().splitlines()

        entry = [f"machine {self.netrc_host}", "    login anonymous", f"    password {token}"]
        updated = False
        output_lines: list[str] = []
        i = 0
        while i < len(existing_lines):
            line = existing_lines[i]
            if line.split()[:2] == ["machine", self.netrc_host]:
                output_lines.extend(entry)
                updated = True
                i += 1
                # Skip the following indented lines (login, password) of this machine
                while i < len(existing_lines) and (
                    existing_lines[i].startswith("    ")
                    or existing_lines[i].startswith("\t")
                    or existing_lines[i].strip().startswith("login")
                    or existing_lines[i].strip().startswith("password")
                ):
                    i += 1
            else:
                output_lines.append(line)
                i += 1

        if not updated:
            if output_lines and output_lines[-1].strip():
                output_lines.append("")  # Add blank line before new entry
            output_lines.extend(entry)

        _write_private_file(netrc_path, "\n".join(output_lines) + "\n")
        logger.info(f"Updated .netrc entry for {self.netrc_host}")

    def _write_polytopeapirc(self, token: str, outpath: Optional[Path] = None) -> None:
        """Write Polytope refresh token to ~/.polytopeapirc."""
        outpath = outpath or Path.home() / ".polytopeapirc"
        _write_private_file(outpath, json.dumps({"user_key": token}) + "\n")
        logger.info(f"Updated Polytope token file at {outpath}")

    def _expected_issuer(self) -> str:
        """Issuer the final access token must come from: the exchange realm if configured, else the IAM realm."""
        if self.exchange_config:
            token_url = self.exchange_config.token_url or ""
            if not token_url.endswith(_TOKEN_ENDPOINT_SUFFIX):
                raise AuthenticationError(f"Cannot derive issuer from exchange token_url: {token_url!r}")
            issuer = token_url[: -len(_TOKEN_ENDPOINT_SUFFIX)]
        else:
            issuer = f"{self.config.iam_url}/realms/{self.config.iam_realm}"
        if urlparse(issuer).scheme != "https":
            raise AuthenticationError(f"Issuer must use https: {issuer}")
        return issuer

    @handle_http_errors("Failed to fetch token signing keys")
    def _fetch_jwks(self, issuer: str) -> KeySet:
        """Fetch the signing keys of the expected issuer via OIDC discovery."""
        oidc_response = self.session.get(f"{issuer}/.well-known/openid-configuration", timeout=10)
        oidc_response.raise_for_status()
        jwks_uri = oidc_response.json()["jwks_uri"]
        if urlparse(jwks_uri).scheme != "https":
            raise AuthenticationError(f"JWKS URI must use https: {jwks_uri}")
        jwks_response = self.session.get(jwks_uri, timeout=10)
        jwks_response.raise_for_status()
        return KeySet.import_key_set(jwks_response.json())

    def _verify_and_decode(self, token: str, leeway: int = 30) -> Dict[str, Any]:
        """
        Verify the token signature and claims against the configured issuer and client.

        Args:
            token: The JWT access token to verify.
            leeway: time leeway to avoid 'token was issued in future' errors.

        Returns:
            The decoded token payload.

        Raises:
            AuthenticationError: If the token cannot be verified.
        """
        logger.debug("Verifying token...")
        issuer = self._expected_issuer()
        jwks = self._fetch_jwks(issuer)

        try:
            claims = dict(joserfc_jwt.decode(token, jwks, algorithms=_ALLOWED_ALGORITHMS).claims)
        except Exception as e:
            raise AuthenticationError(f"Token signature verification failed: {e}")

        if claims.get("iss") != issuer:
            raise AuthenticationError(f"Invalid token: issuer {claims.get('iss')!r}, expected {issuer!r}")

        expected_client = self.exchange_config.client_id if self.exchange_config else self.config.iam_client
        if expected_client and claims.get("azp") != expected_client:
            raise AuthenticationError(
                f"Invalid token: authorized party {claims.get('azp')!r}, expected {expected_client!r}"
            )

        now = int(time.time())
        exp = claims.get("exp")
        if exp is not None and now > int(exp) + leeway:
            raise AuthenticationError("Token expired")

        nbf = claims.get("nbf")
        if nbf is not None and now + leeway < int(nbf):
            raise AuthenticationError("Token not yet valid")

        iat = claims.get("iat")
        if iat is not None and now + leeway < int(iat):
            raise AuthenticationError("Token was issued in the future")

        logger.info("Token verified successfully")
        logger.debug(json.dumps(claims, indent=2))
        return claims

    @handle_http_errors("Failed to exchange token")
    def _exchange_token(self, subject_token: str) -> str:
        """
        Exchange an OAuth2 access token using the token-exchange grant.

        This is used when a service validates tokens against a different issuer
        than the one used for the initial interactive login.

        Args:
            subject_token: The original access token to exchange.

        Returns:
            The exchanged access token.

        Raises:
            AuthenticationError: If exchange fails or config is missing.
        """
        if not self.exchange_config:
            raise AuthenticationError("No exchange configuration provided")

        data: Dict[str, Any] = {
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": subject_token,
            "subject_issuer": self.exchange_config.subject_issuer,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "client_id": self.exchange_config.client_id,
            "audience": self.exchange_config.audience,
        }

        logger.debug("Exchanging token via RFC8693")
        logger.debug(f"Token URL: {self.exchange_config.token_url}")
        logger.debug(f"Client ID: {self.exchange_config.client_id}")
        logger.debug(f"Audience: {self.exchange_config.audience}")
        logger.debug(f"Subject issuer: {self.exchange_config.subject_issuer}")

        response = self.session.post(
            self.exchange_config.token_url,
            data=data,
            timeout=10,
        )

        if response.status_code != 200:
            try:
                error_data = response.json()
                error_msg = error_data.get("error_description", error_data.get("error", "Unknown"))
            except Exception:
                error_msg = response.text[:200]
            raise AuthenticationError(f"Exchange failed: {error_msg}")

        result: Dict[str, Any] = response.json()
        exchanged_token: Optional[str] = result.get("access_token")
        if not exchanged_token:
            raise AuthenticationError("No access token in exchange response")

        logger.info("Token exchanged successfully")
        return exchanged_token

    def login(
        self,
        write_netrc: bool = False,
    ) -> TokenResult:
        """
        Execute the full authentication flow.

        Args:
            write_netrc: If True, write/update the token in ~/.netrc file.

        Returns:
            TokenResult containing the access token and decoded payload.

        Raises:
            AuthenticationError: If authentication fails.
        """
        user, password = self._get_credentials()

        logger.info(f"Authenticating on {self.config.iam_url}")

        # Get login form action, submit credentials and extract auth code
        auth_action_url = self._get_auth_url_action()
        login_response = self._perform_login(auth_action_url, user, password)
        if login_response.status_code == 302:
            # 302 means success with no OTP required
            auth_code = self._extract_auth_code(login_response)
        elif login_response.status_code == 200:
            # 200 can be either: (a) login error page, or (b) OTP challenge page
            try:
                tree = html.fromstring(login_response.content)
            except (ParserError, ValueError, TypeError) as e:
                raise AuthenticationError(f"Login failed: could not parse IdP HTML (HTTP 200): {e}")
            error_msg = tree.xpath('//span[@id="input-error"]/text()')
            if error_msg:
                raise AuthenticationError(f"Login failed: {error_msg[0].strip()}")
            # No explicit error => treat as OTP challenge, but fail if OTP form can't be extracted
            otp_action_url = self._extract_otp_action(login_response)
            otp_code = self._get_otp()
            otp_response = self._submit_otp(otp_action_url, otp_code)
            auth_code = self._extract_auth_code(otp_response)
        else:
            raise AuthenticationError(f"Login failed: Unexpected status {login_response.status_code}")
        token_data = self._exchange_code_for_token(auth_code)

        if not token_data:
            raise AuthenticationError("Failed to obtain token data")

        access_token = token_data.get("access_token")
        refresh_token = token_data.get("refresh_token")

        # Exchange token if exchange config is provided
        if self.exchange_config and access_token:
            access_token = self._exchange_token(access_token)

        # Verify and decode using access token (if available)
        self.decoded_token = self._verify_and_decode(access_token)

        # Polytope compatibility: write refresh token to ~/.polytopeapirc by default
        if self.service_name == "polytope":
            if not refresh_token:
                raise AuthenticationError("No refresh token available for Polytope token file")
            self._write_polytopeapirc(refresh_token)

        if write_netrc:
            # Write refresh token to .netrc
            if not refresh_token:
                raise AuthenticationError("No token available to write to .netrc")
            self._write_netrc(refresh_token)

        return TokenResult(access_token=access_token, refresh_token=refresh_token, decoded=self.decoded_token)
